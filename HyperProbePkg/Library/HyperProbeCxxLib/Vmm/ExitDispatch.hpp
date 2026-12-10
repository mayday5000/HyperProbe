/**
 * @file    ExitDispatch.hpp
 * @brief   Vendor-neutral VM-exit policy, templated on the backend so the
 *          handler table is built at compile time (consteval) per backend.
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Context: VMX root / SVM host, interrupts off, on the exiting vCPU's CPU.
 *          Handlers must be bounded: no waits on devices, no allocation.
 *
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "Backend.hpp"

namespace hp::vmm {

/// Called by handlers to stop in the debugger. Defined in VmmCore.cpp.
void enter_debugger (Vcpu &v, const char *why) noexcept;
/// Notify registered ExitObservers. Defined in VmmCore.cpp.
void notify_exit (const Vcpu &v, const HP_EXIT_INFO &e) noexcept;
/// CPUID policy (hide VMX/SVM, own 0x4000000x leaves). Defined in VmmCore.cpp.
void emulate_cpuid (HP_GUEST_STATE &s) noexcept;
/// I/O exits: PS/2 hotkey snoop, VMware backdoor. @return true if a break-in was requested.
bool handle_io (HP_GUEST_STATE &s, const HP_EXIT_INFO &e) noexcept;
/// Serial escape polling from the preemption timer. @return true on break-in request.
bool poll_serial_break () noexcept;

/**
 * @brief Exit dispatcher for backend @p B.
 * Each handler returns false to stop the VM (fatal), true to resume.
 */
template <ArchBackend B> class Dispatcher {
public:
  using Handler = bool (*) (B &, Vcpu &, const HP_EXIT_INFO &) noexcept;

  /// Entry point from the backend's exit trampoline glue.
  static bool dispatch (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    const u32 r = u32 (e.Reason) < u32 (Exit::Count) ? u32 (e.Reason) : 0;

    ++v.exit_count[r];
    notify_exit (v, e);
    b.ensure_cached (v);
    const bool keep = kTable[r](b, v, e);

    v.cached_valid = false;
    return keep;
  }

private:
  // --- handlers ------------------------------------------------------------
  static bool on_cpuid (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    emulate_cpuid (v.cached);
    b.commit_and_skip (v, e);
    return true;
  }
  /// Hypercall ABI (Vmm.h): CPL0 only, else #UD (vector 6).
  static bool on_hypercall (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    HP_GUEST_STATE &s = v.cached;

    if (s.Cpl != 0) {
      b.raise (v, 6);
      return true;
    }

    switch (s.Gpr.Rax) {
      case HP_HC_PING: s.Gpr.Rax = 0x42530001; break;
      case HP_HC_BREAK: enter_debugger (v, "hypercall"); break;
      case HP_HC_MARK_EVENT: HP_INFO ("guest milestone %lx\n", s.Gpr.Rcx); break;
      default: b.raise (v, 6); return true;
    }

    b.commit_and_skip (v, e);
    return true;
  }

  static bool on_io (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    const bool brk = handle_io (v.cached, e);

    b.commit_and_skip (v, e);

    if (brk) enter_debugger (v, "PS/2 hotkey");
    return true;
  }

  static bool on_timer (B &b, Vcpu &v, const HP_EXIT_INFO &) noexcept
  {
    if (poll_serial_break ()) enter_debugger (v, "serial escape");
    b.arm_poll_timer (v);
    return true;
  }

  static bool on_nmi (B &, Vcpu &v, const HP_EXIT_INFO &) noexcept
  {
    enter_debugger (v, "NMI");
    return true;
  }

  static bool on_exception (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    if (e.Vector == 1 || e.Vector == 3) {
      enter_debugger (v, e.Vector == 3 ? "#BP" : "#DB");
      return true;
    }

    b.raise (v, e.Vector, e.ErrorCode != 0, e.ErrorCode); // reflect to the guest
    return true;
  }

  static bool on_mtf (B &, Vcpu &v, const HP_EXIT_INFO &) noexcept
  {
    enter_debugger (v, "single-step");
    return true;
  }

  static bool on_npf (B &, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    HP_WARN ("nested page fault gpa=%lx qual=%lx rip=%lx\n", e.GuestPhys, e.Qual1, v.cached.Rip);
    enter_debugger (v, "EPT/NPT violation");
    return true;
  }

  static bool on_fatal (B &, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    HP_ERR ("fatal guest exit %s (native 0x%lx) rip=%lx\n", exit_name (Exit (e.Reason)), e.NativeCode, v.cached.Rip);
    enter_debugger (v, "fatal");
    return false;
  }

  static bool on_unhandled (B &, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    HP_WARN ("unhandled exit %s (native 0x%lx)\n", exit_name (Exit (e.Reason)), e.NativeCode);
    enter_debugger (v, "unhandled exit");
    return true;
  }

  /// Compile-time handler table indexed by Exit. Unlisted reasons -> on_unhandled.
  static consteval kstd::array<Handler, HP_EXIT_MAX> make_table ()
  {
    kstd::array<Handler, HP_EXIT_MAX> t{};

    for (auto &h : t) h = &on_unhandled;
    t[u32 (Exit::Cpuid)] = &on_cpuid;
    t[u32 (Exit::Hypercall)] = &on_hypercall;
    t[u32 (Exit::Io)] = &on_io;
    t[u32 (Exit::PreemptTimer)] = &on_timer;
    t[u32 (Exit::Nmi)] = &on_nmi;
    t[u32 (Exit::Exception)] = &on_exception;
    t[u32 (Exit::Mtf)] = &on_mtf;
    t[u32 (Exit::Npf)] = &on_npf;
    t[u32 (Exit::TripleFault)] = &on_fatal;
    t[u32 (Exit::InvalidState)] = &on_fatal;
    return t;
  }

  static constexpr kstd::array<Handler, HP_EXIT_MAX> kTable = make_table ();
};

} // namespace hp::vmm
