/**
 * @file    ExitDispatch.hpp
 * @brief   Vendor-neutral VM-exit policy, templated on the backend so the
 *          handler table is built at compile time per backend.
 *
 * Handles CPUID, Hypercall (PING/BREAK/MARK_EVENT/DEVIRT), I/O, MSR read/write,
 * CR access, XSETBV, HLT, nested VM instructions (#UD), NMI, Exceptions, MTF,
 * EPT/NPT violations, and fatal exits.
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Context: VMX root / SVM host, interrupts off, on the exiting vCPU's CPU.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "Backend.hpp"

namespace hp::vmm {

/// Called by handlers to stop in the debugger (freezes sibling vCPUs, opens UI/console/GDB).
void enter_debugger (Vcpu &v, const char *why) noexcept;
/// Notify registered ExitObservers. Defined in VmmCore.cpp.
void notify_exit (const Vcpu &v, const HP_EXIT_INFO &e) noexcept;
/// CPUID policy (hide VMX/SVM, own 0x4000000x leaves). Defined in VmmCore.cpp.
void emulate_cpuid (HP_GUEST_STATE &s) noexcept;
/// I/O exits: PS/2 hotkey snoop, VMware backdoor. @return true if a break-in was requested.
bool handle_io (HP_GUEST_STATE &s, const HP_EXIT_INFO &e) noexcept;
/// MSR read/write policy (shadow EFER.SVME, IA32_FEATURE_CONTROL, nested VMX/SVM MSRs). @return false to inject #GP(0).
bool handle_msr (Vcpu &v, HP_GUEST_STATE &s, bool is_write) noexcept;
/// CR access policy (Intel VMX & AMD SVM CR3/CR4 decoding; hide CR4.VMXE). @return false to inject #GP(0).
bool handle_cr_access (Vcpu &v, HP_GUEST_STATE &s, const HP_EXIT_INFO &e) noexcept;
/// XSETBV policy (validate ECX==0 and XCR0). @return false to inject #GP(0).
bool handle_xsetbv (HP_GUEST_STATE &s) noexcept;
/// Record guest milestone (clears rollback counter on HP_EVENT_BOOT_OK).
void handle_mark_event (Vcpu &v, u64 event_code) noexcept;
/// Handle Microsoft Hypervisor TLFS VTL switch hypercall (0x0011 / 0x0012).
/// Sets @p reflected_to_l1 = true if running L2 under L0 nested VT-x/SVM (caller must NOT advance L2 RIP!).
const char *handle_vtl_hypercall (Vcpu &v, HP_GUEST_STATE &s, const HP_EXIT_INFO &e,
                                  bool &handled, bool &reflected_to_l1) noexcept;
/// Emulate L1 VMX (exits 19..27) or AMD VMRUN (0x80) when nested_virt is enabled.
/// Returns false to inject #UD. Sets @p skip_rip_advance = true on L1->L2 entry.
bool handle_nested_vm_instr (Vcpu &v, HP_GUEST_STATE &s, const HP_EXIT_INFO &e,
                             bool &skip_rip_advance, const char *&brk_why) noexcept;
/// Handle CR3 switch for Windows Session # correlation and implicit VTL 1->0 preemption. Returns break reason or nullptr.
const char *handle_cr3_session_check (Vcpu &v, const HP_GUEST_STATE &s) noexcept;
/// Serial escape polling from the preemption timer. @return true on break-in request.
bool poll_serial_break () noexcept;

/**
 * @brief Exit dispatcher for backend @p B.
 * Each handler returns:
 *   - true  -> resume guest (or continue after debugger resume)
 *   - false -> exit VM loop (if v.devirt_requested -> clean devirt; else fatal stop)
 */
template <ArchBackend B> class Dispatcher {
public:
  using Handler = bool (*) (B &, Vcpu &, const HP_EXIT_INFO &) noexcept;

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
  static bool on_cpuid (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    emulate_cpuid (v.cached);
    b.commit_and_skip (v, e);
    return true;
  }

  /// Hypercall ABI (Vmm.h): HyperProbe hypercalls (RAX = HP_HC_MAGIC|fn) and
  /// Microsoft Hypervisor TLFS VTL switches (RCX[15:0] = 0x0011 / 0x0012).
  static bool on_hypercall (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    HP_GUEST_STATE &s = v.cached;

    if (s.Cpl != 0) {
      b.raise (v, 6);
      return true;
    }

    /* 1. Check for Hyper-V TLFS VTL switch hypercalls (0x0011 EnterVtl / 0x0012 ReturnFromVtl). */
    if ((s.Gpr.Rax & 0xFFFFFFFF00000000ull) != HP_HC_MAGIC &&
        (s.Gpr.Rax & 0xFFFF0000ull) != HP_HC_MAGIC) {
      bool vtl_handled     = false;
      bool reflected_to_l1 = false;
      const char *brk_why  = handle_vtl_hypercall (v, s, e, vtl_handled, reflected_to_l1);
      if (vtl_handled) {
        if (reflected_to_l1) {
          /* L0 Nested mode: L2 RIP was saved verbatim into VMCS12/VMCB12; resume L1 host RIP. */
          b.write_state (v, s);
        } else {
          s.Gpr.Rax = 0; /* HV_STATUS_SUCCESS */
          b.commit_and_skip (v, e);
        }
        if (brk_why) enter_debugger (v, brk_why);
        return !v.devirt_requested;
      }
    }

    /* 2. HyperProbe native hypercalls. */
    switch (s.Gpr.Rax) {
      case HP_HC_PING:
        s.Gpr.Rax = 0x42530001;
        break;
      case HP_HC_BREAK:
        b.commit_and_skip (v, e);
        enter_debugger (v, "hypercall");
        return !v.devirt_requested;
      case HP_HC_MARK_EVENT:
        handle_mark_event (v, s.Gpr.Rcx);
        s.Gpr.Rax = 0;
        break;
      case HP_HC_DEVIRT:
        s.Gpr.Rax = 0;
        b.commit_and_skip (v, e);
        v.devirt_requested = true;
        return false;
      default:
        b.raise (v, 6);
        return true;
    }

    b.commit_and_skip (v, e);
    return true;
  }

  static bool on_io (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    const bool brk = handle_io (v.cached, e);

    b.commit_and_skip (v, e);
    if (brk) enter_debugger (v, "PS/2 hotkey");
    return !v.devirt_requested;
  }

  static bool on_msr_read (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    if (!handle_msr (v, v.cached, false)) {
      b.raise (v, 13, true, 0);
      return true;
    }
    b.commit_and_skip (v, e);
    return true;
  }

  static bool on_msr_write (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    if (!handle_msr (v, v.cached, true)) {
      b.raise (v, 13, true, 0);
      return true;
    }
    b.commit_and_skip (v, e);
    return true;
  }

  static bool on_cr_access (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    if (!handle_cr_access (v, v.cached, e)) {
      b.raise (v, 13, true, 0);
      return true;
    }
    b.commit_and_skip (v, e);
    if (const char *why = handle_cr3_session_check (v, v.cached)) {
      enter_debugger (v, why);
    }
    return !v.devirt_requested;
  }

  static bool on_ext_interrupt (B &, Vcpu &v, const HP_EXIT_INFO &) noexcept
  {
    /* Flag pending external interrupt so subsequent EPTP/CR3 switch detects implicit VTL 1 -> 0 preemption. */
    v.pending_ext_intr = true;
    return true;
  }

  static bool on_xsetbv (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    if (!handle_xsetbv (v.cached)) {
      b.raise (v, 13, true, 0);
      return true;
    }
    b.commit_and_skip (v, e);
    return true;
  }

  static bool on_hlt (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    b.commit_and_skip (v, e);
    if (poll_serial_break ()) enter_debugger (v, "serial escape (HLT)");
    return !v.devirt_requested;
  }

  static bool on_vm_instr (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    bool        skip_advance = false;
    const char *brk_why      = nullptr;
    if (handle_nested_vm_instr (v, v.cached, e, skip_advance, brk_why)) {
      if (skip_advance) b.write_state (v, v.cached);
      else              b.commit_and_skip (v, e);
      if (brk_why) enter_debugger (v, brk_why);
      return !v.devirt_requested;
    }
    /* Nested virt disabled or non-CPL0: reject cleanly with #UD. */
    b.raise (v, 6);
    return true;
  }

  static bool on_timer (B &b, Vcpu &v, const HP_EXIT_INFO &) noexcept
  {
    if (poll_serial_break ()) enter_debugger (v, "serial escape");
    b.arm_poll_timer (v);
    return !v.devirt_requested;
  }

  static bool on_nmi (B &, Vcpu &v, const HP_EXIT_INFO &) noexcept
  {
    enter_debugger (v, "NMI");
    return !v.devirt_requested;
  }

  static bool on_exception (B &b, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    if (e.Vector == 1 || e.Vector == 3) {
      if (e.Vector == 1 && v.single_stepping) {
        v.single_stepping = false;
        b.set_single_step (v, false);
        enter_debugger (v, "single-step");
        return !v.devirt_requested;
      }
      enter_debugger (v, e.Vector == 3 ? "#BP" : "#DB");
      return !v.devirt_requested;
    }

    b.raise (v, e.Vector, e.ErrorCode != 0, e.ErrorCode);
    return true;
  }

  static bool on_mtf (B &b, Vcpu &v, const HP_EXIT_INFO &) noexcept
  {
    v.single_stepping = false;
    b.set_single_step (v, false);
    enter_debugger (v, "single-step");
    return !v.devirt_requested;
  }

  static bool on_npf (B &, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    HP_WARN ("nested page fault gpa=%lx qual=%lx rip=%lx\n", e.GuestPhys, e.Qual1, v.cached.Rip);
    enter_debugger (v, "EPT/NPT violation");
    return !v.devirt_requested;
  }

  static bool on_fatal (B &, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    HP_ERR ("fatal guest exit %s (native 0x%lx) rip=%lx\n", exit_name (Exit (e.Reason)), e.NativeCode, v.cached.Rip);
    HpCrashRecordWrite (v.index, e.Reason, e.NativeCode, v.cached.Rip, v.cached.Gpr.Rsp,
                        v.cached.Cr2, v.cached.Cr3, e.Reason, "fatal guest exit");
    enter_debugger (v, "fatal");
    return false;
  }

  static bool on_unhandled (B &, Vcpu &v, const HP_EXIT_INFO &e) noexcept
  {
    HP_WARN ("unhandled exit %s (native 0x%lx)\n", exit_name (Exit (e.Reason)), e.NativeCode);
    enter_debugger (v, "unhandled exit");
    return !v.devirt_requested;
  }

  /// Compile-time handler table indexed by Exit. Unlisted reasons -> on_unhandled.
  static constexpr kstd::array<Handler, HP_EXIT_MAX> make_table () noexcept
  {
    kstd::array<Handler, HP_EXIT_MAX> t{};

    for (u32 i = 0; i < HP_EXIT_MAX; ++i) t[i] = &on_unhandled;
    t[u32 (Exit::Cpuid)]        = &on_cpuid;
    t[u32 (Exit::MsrRead)]      = &on_msr_read;
    t[u32 (Exit::MsrWrite)]     = &on_msr_write;
    t[u32 (Exit::CrAccess)]     = &on_cr_access;
    t[u32 (Exit::Io)]           = &on_io;
    t[u32 (Exit::Hypercall)]    = &on_hypercall;
    t[u32 (Exit::Exception)]    = &on_exception;
    t[u32 (Exit::Nmi)]          = &on_nmi;
    t[u32 (Exit::ExtInterrupt)] = &on_ext_interrupt;
    t[u32 (Exit::Npf)]          = &on_npf;
    t[u32 (Exit::Xsetbv)]       = &on_xsetbv;
    t[u32 (Exit::Hlt)]          = &on_hlt;
    t[u32 (Exit::PreemptTimer)] = &on_timer;
    t[u32 (Exit::Mtf)]          = &on_mtf;
    t[u32 (Exit::TripleFault)]  = &on_fatal;
    t[u32 (Exit::VmInstr)]      = &on_vm_instr;
    t[u32 (Exit::InvalidState)] = &on_fatal;
    return t;
  }

  static constexpr kstd::array<Handler, HP_EXIT_MAX> kTable = make_table ();
};

} // namespace hp::vmm
