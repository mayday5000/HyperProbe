/**
 * @file    SvmBackend.cpp
 * @brief   AMD SVM backend implementation (phase 1: probe, VMCB accessors,
 *          exit normalisation; launch TODO(phase 2)).
 *
 * Module:  HyperProbeCxxLib/Vmm
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#include "SvmBackend.hpp"

namespace hp::vmm {

/**
 * @brief Probe.
 *
 * @param c
 * @return
 */
Result<> SvmBackend::probe (const HP_CPU_INFO &c) const noexcept
{
  if (c.Vendor != HpCpuAmd || !c.SvmSupported) return fail (Status::unsupported);
  if (c.SvmDisabledByBios) {
    HP_ERR ("SVM disabled by firmware (VM_CR.SVMDIS)\n");
    return fail (Status::access_denied);
  }

  if (!c.SvmNpt) {
    HP_ERR ("SVM without nested paging is not supported\n");
    return fail (Status::unsupported);
  }

  if (!c.SvmNrips) HP_WARN ("no NRIPS: RIP advance will need an instruction decoder\n");
  return {};
}

/**
 * @brief Enable.
 *
 * @param v
 * @return
 */
Result<> SvmBackend::enable (Vcpu &v) noexcept
{
  (void)v;
  return fail (Status::not_implemented);
} // TODO(phase 2)
/**
 * @brief Launch.
 *
 * @param v
 * @return
 */
Result<> SvmBackend::launch (Vcpu &v) noexcept
{
  (void)v;
  return fail (Status::not_implemented);
} // TODO(phase 2)

/**
 * @brief Read state.
 *
 * @param v
 * @param s
 */
void SvmBackend::read_state (Vcpu &v, HP_GUEST_STATE &s) noexcept
{
  s = HP_GUEST_STATE{};
  svm::Vmcb *vm = vmcb (v);

  if (!vm) return;
  if (v.gprs) s.Gpr = *v.gprs;
  const auto &st = vm->state;

  s.Gpr.Rax = st.rax;
  s.Gpr.Rsp = st.rsp; // RAX/RSP are switched by VMRUN itself
  s.Rip = st.rip;
  s.Rflags = st.rflags;
  s.Cr0 = st.cr0;
  s.Cr2 = st.cr2;
  s.Cr3 = st.cr3;
  s.Cr4 = st.cr4;
  s.Efer = st.efer;
  s.Dr7 = st.dr7;
  s.Cpl = st.cpl;
  s.GdtrBase = st.gdtr.base;
  s.GdtrLimit = u16 (st.gdtr.limit);
  s.IdtrBase = st.idtr.base;
  s.IdtrLimit = u16 (st.idtr.limit);
  s.Cs = st.cs.selector;
  s.Ss = st.ss.selector;
  s.Tr = st.tr.selector;
  s.FsBase = st.fs.base;
  s.GsBase = st.gs.base;
  s.KernelGsBase = st.kernel_gs_base;
  s.Lstar = st.lstar;
  s.Star = st.star;
  s.Fmask = st.sfmask;
  s.SysenterEip = st.sysenter_eip;
}

/**
 * @brief Write state.
 *
 * @param v
 * @param s
 */
void SvmBackend::write_state (Vcpu &v, const HP_GUEST_STATE &s) noexcept
{
  svm::Vmcb *vm = vmcb (v);

  if (!vm) return;
  if (v.gprs) *v.gprs = s.Gpr;
  vm->state.rax = s.Gpr.Rax;
  vm->state.rsp = s.Gpr.Rsp;
  vm->state.rip = s.Rip;
  vm->state.rflags = s.Rflags;
}

/**
 * @brief Advance rip.
 *
 * @param v
 * @param e
 */
void SvmBackend::advance_rip (Vcpu &v, const HP_EXIT_INFO &e) noexcept
{
  (void)e;
  svm::Vmcb *vm = vmcb (v);

  if (vm && vm->control.nrip) vm->state.rip = vm->control.nrip; // TODO(phase 2): decoder fallback w/o NRIPS
}

/**
 * @brief Inject.
 *
 * @param v
 * @param ev
 */
void SvmBackend::inject (Vcpu &v, const Event &ev) noexcept
{
  svm::Vmcb *vm = vmcb (v);

  if (!vm) return;
  vm->control.event_inj = u64 (ev.vector) | (u64 (kstd::to_underlying (ev.type)) << 8) |
                          (ev.has_error ? kstd::bit (11) : 0) | kstd::bit (31) | (u64 (ev.error) << 32);
}

/**
 * @brief Set single step.
 *
 * @param v
 * @param on
 */
void SvmBackend::set_single_step (Vcpu &v, bool on) noexcept
{
  svm::Vmcb *vm = vmcb (v);

  if (!vm) return;
  if (on)
    vm->state.rflags |= kstd::bit (8);
  else
    vm->state.rflags &= ~kstd::bit (8); // RFLAGS.TF
  set_exception_intercept (v, 1, on);   // #DB
}

/**
 * @brief Set exception intercept.
 *
 * @param v
 * @param vector
 * @param on
 */
void SvmBackend::set_exception_intercept (Vcpu &v, u8 vector, bool on) noexcept
{
  svm::Vmcb *vm = vmcb (v);

  if (!vm || vector >= 32) return;
  if (on)
    vm->control.intercept_exceptions |= u32 (kstd::bit (vector));
  else
    vm->control.intercept_exceptions &= ~u32 (kstd::bit (vector));
  vm->control.vmcb_clean &= ~kstd::bit (0); // clean bit 0 = intercepts/TSC offset group dirty (APM 15.15.3)
}

/**
 * @brief Arm poll timer.
 *
 * @param v
 */
void SvmBackend::arm_poll_timer (Vcpu &v) noexcept
{
  (void)v;
} // TODO(phase 2)

/**
 * @brief Normalise.
 *
 * @param code
 * @return
 */
Exit SvmBackend::normalise (u64 code) noexcept
{
  using svm::Exit;

  if (code <= 0x01F) return vmm::Exit::CrAccess; // CR0-15 read/write
  if (code >= u64 (Exit::ExceptionBase) && code < u64 (Exit::ExceptionBase) + 32) return vmm::Exit::Exception;
  switch (code) { // switch on the raw code: unknown values must not be cast to the enum
    case u64 (Exit::Intr): return vmm::Exit::ExtInterrupt;
    case u64 (Exit::Nmi): return vmm::Exit::Nmi;
    case u64 (Exit::Init): return vmm::Exit::Init;
    case u64 (Exit::Cpuid): return vmm::Exit::Cpuid;
    case u64 (Exit::Hlt): return vmm::Exit::Hlt;
    case u64 (Exit::Ioio): return vmm::Exit::Io;
    case u64 (Exit::Msr): return vmm::Exit::MsrRead; // EXITINFO1: 0 = RDMSR, 1 = WRMSR (split by caller)
    case u64 (Exit::Shutdown): return vmm::Exit::TripleFault;
    case u64 (Exit::Vmrun): return vmm::Exit::VmInstr;
    case u64 (Exit::Vmmcall): return vmm::Exit::Hypercall;
    case u64 (Exit::Xsetbv): return vmm::Exit::Xsetbv;
    case u64 (Exit::Npf): return vmm::Exit::Npf;
    case u64 (Exit::Invalid): return vmm::Exit::InvalidState;
    default: return vmm::Exit::Unknown;
  }
}

} // namespace hp::vmm
