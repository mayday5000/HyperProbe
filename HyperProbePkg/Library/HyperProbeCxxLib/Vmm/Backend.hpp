/**
 * @file    Backend.hpp
 * @brief   Vendor-neutral VMM core types: Vcpu, the ArchBackend concept, the
 *          CRTP BackendBase, and the exit-event observer interface.
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Design:  Static polymorphism. VmxBackend and SvmBackend derive from
 *          BackendBase<Self>; the core's exit dispatcher is a template over
 *          the backend type, so the hot path (VM exit -> handler -> resume)
 *          contains no virtual calls and the compiler can inline the backend
 *          accessors. The concept documents and enforces the contract.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "../Runtime/HpCxxBridge.hpp"

namespace hp::vmm {

using kstd::u16;
using kstd::u32;
using kstd::u64;
using kstd::u8;

/// Exit reasons mirrored as a scoped enum (values identical to HP_EXIT_REASON).
enum class Exit : u32 {
  Unknown = HP_EXIT_UNKNOWN,
  Cpuid = HP_EXIT_CPUID,
  MsrRead = HP_EXIT_MSR_READ,
  MsrWrite = HP_EXIT_MSR_WRITE,
  CrAccess = HP_EXIT_CR_ACCESS,
  Io = HP_EXIT_IO,
  Hypercall = HP_EXIT_HYPERCALL,
  Exception = HP_EXIT_EXCEPTION,
  Nmi = HP_EXIT_NMI,
  ExtInterrupt = HP_EXIT_EXT_INTERRUPT,
  Npf = HP_EXIT_NPF,
  Xsetbv = HP_EXIT_XSETBV,
  Init = HP_EXIT_INIT,
  Sipi = HP_EXIT_SIPI,
  Hlt = HP_EXIT_HLT,
  PreemptTimer = HP_EXIT_PREEMPT_TIMER,
  Mtf = HP_EXIT_MTF,
  TripleFault = HP_EXIT_TRIPLE_FAULT,
  VmInstr = HP_EXIT_VMINSTR,
  InvalidState = HP_EXIT_INVALID_STATE,
  Count = HP_EXIT_MAX,
};

/// Short names for logs, the UI exit histogram and `[break] ring_1 = exit:"..."`.
constexpr const char *exit_name (Exit e) noexcept
{
  constexpr const char *names[] = {"unknown",   "cpuid",        "msr-read", "msr-write",     "cr",  "io",
                                   "hypercall", "exception",    "nmi",      "intr",          "npf", "xsetbv",
                                   "init",      "sipi",         "hlt",      "preempt-timer", "mtf", "triple-fault",
                                   "vm-instr",  "invalid-state"};
  static_assert (sizeof (names) / sizeof (names[0]) == HP_EXIT_MAX, "keep names in sync with HP_EXIT_REASON");
  return u32 (e) < u32 (Exit::Count) ? names[u32 (e)] : "?";
}

/// Event to inject on the next VM entry (exception, NMI, external interrupt).
struct Event {
  enum class Type : u8 { ExtInt = 0, Nmi = 2, HwException = 3, SwInt = 4 };
  u8 vector = 0;
  Type type = Type::HwException;
  bool has_error = false;
  u32 error = 0;
};

/**
 * @brief Per-vCPU state owned by the core. One per physical CPU (we never
 *        oversubscribe: HyperProbe virtualises the machine 1:1).
 * Context: lives in the host area; touched only by its own CPU in VMX root,
 *          or by the BSP while that CPU is parked in the debugger.
 */
struct Vcpu {
  u32 index = 0;

  void *arch = nullptr;    ///< VMCS (VMX) or Vmcb* (SVM), page-aligned
  HP_GPRS *gprs = nullptr; ///< save area written by the asm stub
  HP_GUEST_STATE cached{}; ///< lazily read guest state
  bool cached_valid = false;
  bool in_debugger = false;
  bool devirt_requested = false;
  bool single_stepping = false;
  bool boot_ok_seen = false;
  bool pending_ext_intr = false;
  bool in_l2_guest = false;
  u64 exit_count[HP_EXIT_MAX]{};
};

inline constexpr kstd::usize kMaxCpus = 64;

/**
 * @brief The contract every architecture backend fulfils (checked at compile time).
 *
 * Context of the members:
 *  - probe(): UEFI app, BSP, before any VMX/SVM state exists.
 *  - enable()/setup_guest()/launch(): UEFI app on each CPU via EFI_MP_SERVICES.
 *  - everything else: VMX root / SVM host, interrupts off, on the vCPU's CPU.
 */
template <class B>
concept ArchBackend = requires (B &b, const B &cb, const HP_CPU_INFO &cpu, Vcpu &v, const HP_EXIT_INFO &e,
                                HP_GUEST_STATE &s, const Event &ev, u64 native) {
  { B::kName } -> kstd::same_as<const char *const &>;
  { cb.probe (cpu) } -> kstd::same_as<Result<>>;
  { b.enable (v) } -> kstd::same_as<Result<>>;
  { b.launch (v) } -> kstd::same_as<Result<>>;
  { b.read_state (v, s) } -> kstd::same_as<void>;
  { b.write_state (v, s) } -> kstd::same_as<void>;
  { b.advance_rip (v, e) } -> kstd::same_as<void>;
  { b.inject (v, ev) } -> kstd::same_as<void>;
  { b.set_single_step (v, true) } -> kstd::same_as<void>;
  { b.set_exception_intercept (v, u8{}, true) } -> kstd::same_as<void>;
  { b.arm_poll_timer (v) } -> kstd::same_as<void>;
  { B::normalise (native) } -> kstd::same_as<Exit>;
};

/**
 * @brief CRTP base: shared helpers implemented once on top of the backend's
 *        primitives (e.g. "refresh cached state", "commit + advance").
 */
template <class Derived> class BackendBase {
public:
  /// Read guest state into v.cached once per exit.
  void ensure_cached (Vcpu &v) noexcept
  {
    if (!v.cached_valid) {
      self ().read_state (v, v.cached);
      v.cached_valid = true;
    }
  }
  /// Write back the cached state and skip the exiting instruction.
  void commit_and_skip (Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    self ().write_state (v, v.cached);
    self ().advance_rip (v, e);
  }
  /// Reflect a hardware exception (#UD for rejected hypercalls, etc.).
  void raise (Vcpu &v, u8 vector, bool has_error = false, u32 error = 0) noexcept
  {
    self ().inject (v, Event{vector, Event::Type::HwException, has_error, error});
  }

private:
  // Only the derived backend can construct its base (CRTP misuse guard).
  BackendBase () = default;
  friend Derived;
  Derived &self () noexcept { return static_cast<Derived &> (*this); }
};

/**
 * @brief Observer of VM exits and break-ins (UI exit counters, [break]
 *        ring_1 exit filter, SMN trace...). Registered at init, notified on
 *        the exit path: implementations must be O(1) and lock-free.
 */
class ExitObserver {
public:
  virtual void on_exit (const Vcpu &v, const HP_EXIT_INFO &e) noexcept = 0;

  virtual void on_break (const Vcpu &v, const char *why) noexcept
  {
    (void)v;
    (void)why;
  }

protected:
  ~ExitObserver () = default; // never deleted through the base
};

/// Register an observer (UEFI app context, before launch). @return false if full.
bool add_exit_observer (ExitObserver *o) noexcept;

} // namespace hp::vmm
