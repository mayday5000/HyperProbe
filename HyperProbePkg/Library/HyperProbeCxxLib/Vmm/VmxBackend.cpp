/**
 * @file    VmxBackend.cpp
 * @brief   Intel VT-x backend implementation (phase 1: probe + exit
 *          normalisation; launch path TODO(phase 2)).
 *
 * Module:  HyperProbeCxxLib/Vmm
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#include "VmxBackend.hpp"
#include "VmcsBuilder.hpp"

namespace hp::vmm {

/**
 * @brief Probe.
 *
 * @param c
 * @return
 */
Result<> VmxBackend::probe (const HP_CPU_INFO &c) const noexcept
{
  if (c.Vendor != HpCpuIntel || !c.VmxSupported) return fail (Status::unsupported);
  if (c.VmxLockedOff) {
    HP_ERR ("VT-x disabled and locked by firmware (IA32_FEATURE_CONTROL)\n");
    return fail (Status::access_denied);
  }

  if (!c.VmxEpt || !c.VmxUnrestricted) {
    HP_ERR ("VT-x without EPT/unrestricted guest is not supported\n");
    return fail (Status::unsupported);
  }
  // IA32_VMX_BASIC (SDM A.1): [30:0] VMCS revision id, [44:32] region size,
  // [53:50] memory type (6 = WB), [55] TRUE_* capability MSRs present.
  const u64 basic = HpRdmsr (vmx::msr::Basic);

  if (((basic >> 50) & 0xF) != 6)
    HP_WARN ("VMCS memory type is not WB (IA32_VMX_BASIC[53:50]=%u)\n", u32 ((basic >> 50) & 0xF));
  HP_INFO ("VMX: VMCS rev 0x%x size %u, TRUE ctls %s\n", u32 (basic & 0x7FFFFFFF), u32 ((basic >> 32) & 0x1FFF),
           (basic & kstd::bit (55)) ? "yes" : "no");
  return {};
}

/**
 * @brief Enable.
 *
 * @param v
 * @return
 */
Result<> VmxBackend::enable (Vcpu &v) noexcept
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
Result<> VmxBackend::launch (Vcpu &v) noexcept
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
void VmxBackend::read_state (Vcpu &v, HP_GUEST_STATE &s) noexcept
{
  // TODO(phase 2): VMREAD guest-state fields (GuestRip/Rsp/Rflags/Cr*/segments) + copy v.gprs.
  s = HP_GUEST_STATE{};

  if (v.gprs) s.Gpr = *v.gprs;
}

/**
 * @brief Write state.
 *
 * @param v
 * @param s
 */
void VmxBackend::write_state (Vcpu &v, const HP_GUEST_STATE &s) noexcept
{
  if (v.gprs) *v.gprs = s.Gpr; // TODO(phase 2): VMWRITE RIP/RSP/RFLAGS when changed
}

/**
 * @brief Advance rip.
 *
 * @param v
 * @param e
 */
void VmxBackend::advance_rip (Vcpu &v, const HP_EXIT_INFO &e) noexcept
{
  (void)v;
  (void)e;
} // TODO(phase 2)
/**
 * @brief Inject.
 *
 * @param v
 * @param ev
 */
void VmxBackend::inject (Vcpu &v, const Event &ev) noexcept
{
  (void)v;
  (void)ev;
} // TODO(phase 2)
/**
 * @brief Set single step.
 *
 * @param v
 * @param on
 */
void VmxBackend::set_single_step (Vcpu &v, bool on) noexcept
{
  (void)v;
  (void)on;
} // TODO(phase 2)
/**
 * @brief Set exception intercept.
 *
 * @param v
 * @param vec
 * @param on
 */
void VmxBackend::set_exception_intercept (Vcpu &v, u8 vec, bool on) noexcept
{
  (void)v;
  (void)vec;
  (void)on;
} // TODO(phase 2)
/**
 * @brief Arm poll timer.
 *
 * @param v
 */
void VmxBackend::arm_poll_timer (Vcpu &v) noexcept
{
  (void)v;
} // TODO(phase 2)

/**
 * @brief Normalise.
 *
 * @param basic
 * @return
 */
Exit VmxBackend::normalise (u64 basic) noexcept
{
  using vmx::Exit;

  switch (vmx::Exit (basic & 0xFFFF)) {                   // bits 15:0 = basic reason; bit 31 = entry failure
    case Exit::ExceptionNmi: return vmm::Exit::Exception; // NMI split later via intr-info type 2
    case Exit::ExtInterrupt: return vmm::Exit::ExtInterrupt;
    case Exit::TripleFault: return vmm::Exit::TripleFault;
    case Exit::Init: return vmm::Exit::Init;
    case Exit::Sipi: return vmm::Exit::Sipi;
    case Exit::Cpuid: return vmm::Exit::Cpuid;
    case Exit::Hlt: return vmm::Exit::Hlt;
    case Exit::Vmcall: return vmm::Exit::Hypercall;
    case Exit::CrAccess: return vmm::Exit::CrAccess;
    case Exit::Io: return vmm::Exit::Io;
    case Exit::Rdmsr: return vmm::Exit::MsrRead;
    case Exit::Wrmsr: return vmm::Exit::MsrWrite;
    case Exit::InvalidGuestState: return vmm::Exit::InvalidState;
    case Exit::Mtf: return vmm::Exit::Mtf;
    case Exit::EptViolation:
    case Exit::EptMisconfig: return vmm::Exit::Npf;
    case Exit::PreemptionTimer: return vmm::Exit::PreemptTimer;
    case Exit::Xsetbv: return vmm::Exit::Xsetbv;
  }
  // 19..27 = VMCLEAR, VMLAUNCH, VMPTRLD, VMPTRST, VMREAD, VMRESUME, VMWRITE, VMXOFF, VMXON
  const u64 r = basic & 0xFFFF;

  return (r >= 19 && r <= 27) ? vmm::Exit::VmInstr : vmm::Exit::Unknown;
}

} // namespace hp::vmm
