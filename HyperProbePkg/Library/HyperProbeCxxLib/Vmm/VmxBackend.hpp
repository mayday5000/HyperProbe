/**
 * @file    VmxBackend.hpp
 * @brief   Intel VT-x backend (CRTP, satisfies vmm::ArchBackend).
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Requirements: VMX + EPT + unrestricted guest (UEFI AP start-up runs real
 *          mode code; UG avoids a real-mode emulator — course "MP" lesson).
 * Phase-2 bring-up order (Intel/UEFI course progression, SDM ch. 24-31):
 *   FEATURE_CONTROL check -> CR0/CR4 fixed bits -> VMXON -> VMCLEAR/VMPTRLD ->
 *   guest state from the live CPU -> host state (own GDT/TSS/IDT/CR3/stack) ->
 *   controls via TRUE_* capability MSRs -> MSR bitmap (only EFER, LSTAR,
 *   FEATURE_CONTROL, VMX MSRs trapped) -> CR0/CR4 masks + shadows (hide
 *   CR4.VMXE) -> EPT identity map (MTRR types) + VPID -> VMLAUNCH in place.
 *
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "Backend.hpp"
#include "VmxDefs.hpp"

namespace hp::vmm {

class VmxBackend : public BackendBase<VmxBackend> {
public:
  static constexpr const char *kName = "Intel VT-x";

  /**
   * @brief  Check that VT-x can host HyperProbe on this CPU.
   * @return unsupported (not Intel / no VMX / no EPT+UG), access_denied
   *         (disabled+locked in IA32_FEATURE_CONTROL, SDM 23.7).
   */
  Result<> probe (const HP_CPU_INFO &c) const noexcept;
  /// VMXON + VMCLEAR/VMPTRLD for @p v. TODO(phase 2).
  Result<> enable (Vcpu &v) noexcept;
  /// Fill the VMCS from the current CPU and VMLAUNCH in place. TODO(phase 2).
  Result<> launch (Vcpu &v) noexcept;

  void read_state (Vcpu &v, HP_GUEST_STATE &s) noexcept;
  void write_state (Vcpu &v, const HP_GUEST_STATE &s) noexcept;
  /// RIP += VM-exit instruction length (0x440C); clears STI/MOV-SS blocking (0x4824 bits 1:0).
  void advance_rip (Vcpu &v, const HP_EXIT_INFO &e) noexcept;
  /// VM-entry interruption-information (0x4016): vector | type<<8 | deliver-error<<11 | valid<<31.
  void inject (Vcpu &v, const Event &ev) noexcept;
  /// Toggle the monitor trap flag (primary proc-based bit 27).
  void set_single_step (Vcpu &v, bool on) noexcept;
  /// Exception bitmap (0x4004) bit @p vector.
  void set_exception_intercept (Vcpu &v, u8 vector, bool on) noexcept;
  /// Re-arm the VMX-preemption timer (0x482E) for hotkey/serial polling.
  void arm_poll_timer (Vcpu &v) noexcept;
  /// Basic exit reason (VMCS 0x4402 bits 15:0) -> vendor-neutral Exit.
  static Exit normalise (u64 basic) noexcept;
};

static_assert (ArchBackend<VmxBackend>);

} // namespace hp::vmm
