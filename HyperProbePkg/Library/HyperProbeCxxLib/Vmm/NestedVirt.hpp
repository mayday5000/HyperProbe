/**
 * @file    NestedVirt.hpp
 * @brief   Dual-vendor L0 Nested Hyper-V virtualization engine:
 *            - Intel VT-x (hvix64.exe): VMCS12 shadowing, VMXON/VMXOFF/VMCLEAR/
 *              VMPTRLD/VMPTRST/VMREAD/VMWRITE/VMLAUNCH/VMRESUME emulation,
 *              Enlightened VMCS (HvEnlightenedVmcs) page parser, shadow EPTP
 *              tracking, and ReflectVmExitToL1 (preserving L2 RIP).
 *            - AMD-V SVM (hvax64.exe): VMCB12 / eVMCB12 GPA-in-RAX extraction,
 *              VMRUN (0x80) interception, shadow nCR3 (0x0B0) + ASID (0x058)
 *              tracking, VMCB02 Clean Bits (0x0C0) bit 4 (NP) & bit 5 (CRx)
 *              invalidation, and VMMCALL (0x81) reflection to L1 VMCB12.
 *
 * Host-testable, zero heap allocation, exact Intel SDM & AMD APM offsets.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#pragma once
#include "SvmDefs.hpp"
#include "VmxDefs.hpp"
#include "VtlSessionTracker.hpp"

namespace hp::vmm {

enum class EvmcsMode : u8 {
  Disable = 0, /**< clear CPUID 0x4000000A eVMCS/eVMCB so L1 uses standard VMREAD/VMWRITE */
  Parse   = 1, /**< allow eVMCS/eVMCB and read EPT_POINTER/GUEST_CR3 from guest GPA page */
};

/** Microsoft TLFS HvEnlightenedVmcs offsets (4 KiB page). */
namespace evmcs {
inline constexpr usize kRevisionId   = 0x000; /* u32 */
inline constexpr usize kCleanFields  = 0x008; /* u32 */
inline constexpr usize kExitReason   = 0x0E4; /* u32 */
inline constexpr usize kHostRsp      = 0x100; /* u64 */
inline constexpr usize kHostRip      = 0x108; /* u64 */
inline constexpr usize kEptPointer   = 0x168; /* u64 */
inline constexpr usize kGuestCr3     = 0x1D0; /* u64 */
inline constexpr usize kGuestGsBase  = 0x1F8; /* u64 */
inline constexpr usize kGuestRsp     = 0x200; /* u64 */
inline constexpr usize kGuestRip     = 0x208; /* u64 */
inline constexpr usize kGuestRflags  = 0x210; /* u64 */
inline constexpr usize kPageSize     = 0x1000;
} // namespace evmcs

/** Intel VMCS12 shadow fields owned by one virtualized L1 vCPU. */
struct Vmcs12 {
  u64 ept_pointer        = 0; /* 0x201A */
  u64 guest_cr3          = 0; /* 0x6802 */
  u64 guest_gs_base      = 0; /* 0x6810 */
  u64 guest_rsp          = 0; /* 0x681C */
  u64 guest_rip          = 0; /* 0x681E */
  u64 guest_rflags       = 0; /* 0x6820 */
  u64 host_cr3           = 0; /* 0x6C02 */
  u64 host_rsp           = 0; /* 0x6C14 */
  u64 host_rip           = 0; /* 0x6C16 */
  u32 proc_controls      = 0; /* 0x4002 */
  u32 proc_controls2     = 0; /* 0x401E */
  u32 exit_reason        = 0; /* 0x4402 */
  u32 exit_instr_len     = 0; /* 0x440C */
  u64 exit_qualification = 0; /* 0x6400 */
  u32 vm_instr_error     = 0; /* 0x4400 */

  /* Spillover cache for arbitrary additional VMWRITE fields (32 entries). */
  struct ExtraField {
    u32  encoding = 0;
    u64  value    = 0;
    bool valid    = false;
  };
  ExtraField extra[32]{};
};

struct NestedEntryOutcome {
  bool            ok           = false;
  u64             l2_slat_root = 0;
  u32             l2_asid      = 0;
  u64             l2_cr3       = 0;
  u64             l2_gs_base   = 0;
  u64             l2_rip       = 0;
  u64             l2_rsp       = 0;
  u64             l2_rflags    = 0;
  VtlSwitchResult vtl_result{};
  SessionSwitchResult session_result{};
};

/**
 * @brief Per-vCPU L0 nested virtualization state (Intel VMCS12 + AMD VMCB12).
 */
class NestedVirtState {
public:
  constexpr NestedVirtState () noexcept = default;

  void reset () noexcept { *this = NestedVirtState{}; }

  bool vmxon_active () const noexcept { return vmxon_active_; }
  bool in_l2 () const noexcept { return in_l2_; }
  u64  active_vmcs12_pa () const noexcept { return active_vmcs12_pa_; }
  u64  active_vmcb12_pa () const noexcept { return active_vmcb12_pa_; }
  u64  l1_hsave_pa () const noexcept { return l1_hsave_pa_; }
  void set_l1_hsave_pa (u64 pa) noexcept { l1_hsave_pa_ = pa; }
  u64  reflected_exits () const noexcept { return reflected_exits_; }
  const Vmcs12 &vmcs12 () const noexcept { return vmcs12_; }

  /* ======================== Intel VT-x L0 (VMCS12 / eVMCS) ======================== */

  /** Emulate L1 VMXON (returns 0=VMsucceed, 1=VMfailInvalid). */
  u8 on_vmxon (u64 vmxon_pa) noexcept
  {
    if (vmxon_pa == 0 || (vmxon_pa & 0xFFFull) != 0 || vmxon_active_) return 1;
    vmxon_pa_     = vmxon_pa;
    vmxon_active_ = true;
    return 0;
  }

  /** Emulate L1 VMXOFF. */
  u8 on_vmxoff () noexcept
  {
    if (!vmxon_active_) return 1;
    vmxon_active_     = false;
    in_l2_            = false;
    active_vmcs12_pa_ = 0;
    vmcs12_launched_  = false;
    return 0;
  }

  /** Emulate L1 VMCLEAR. */
  u8 on_vmclear (u64 vmcs_pa) noexcept
  {
    if (!vmxon_active_ || vmcs_pa == 0 || (vmcs_pa & 0xFFFull) != 0) return 1;
    if (vmcs_pa == active_vmcs12_pa_) {
      active_vmcs12_pa_ = 0;
      vmcs12_launched_  = false;
    }
    return 0;
  }

  /** Emulate L1 VMPTRLD (sets active VMCS12 / eVMCS GPA). */
  u8 on_vmptrld (u64 vmcs_pa) noexcept
  {
    if (!vmxon_active_ || vmcs_pa == 0 || (vmcs_pa & 0xFFFull) != 0) return 1;
    active_vmcs12_pa_ = vmcs_pa;
    return 0;
  }

  u64 on_vmptrst () const noexcept { return active_vmcs12_pa_; }

  /** Emulate L1 VMWRITE into VMCS12. Returns 0=VMsucceed, 1=VMfailInvalid. */
  u8 on_vmwrite (u32 field, u64 value) noexcept
  {
    if (!vmxon_active_ || active_vmcs12_pa_ == 0) return 1;
    using hp::vmx::Field;
    switch (Field (field)) {
      case Field::EptPointer:        vmcs12_.ept_pointer        = value; return 0;
      case Field::GuestCr3:          vmcs12_.guest_cr3          = value; return 0;
      case Field::GuestGsBase:       vmcs12_.guest_gs_base      = value; return 0;
      case Field::GuestRsp:          vmcs12_.guest_rsp          = value; return 0;
      case Field::GuestRip:          vmcs12_.guest_rip          = value; return 0;
      case Field::GuestRflags:       vmcs12_.guest_rflags       = value; return 0;
      case Field::HostCr3:           vmcs12_.host_cr3           = value; return 0;
      case Field::HostRsp:           vmcs12_.host_rsp           = value; return 0;
      case Field::HostRip:           vmcs12_.host_rip           = value; return 0;
      case Field::ProcControls:      vmcs12_.proc_controls      = static_cast<u32> (value); return 0;
      case Field::ProcControls2:     vmcs12_.proc_controls2     = static_cast<u32> (value); return 0;
      case Field::ExitReason:        vmcs12_.exit_reason        = static_cast<u32> (value); return 0;
      case Field::ExitInstrLen:      vmcs12_.exit_instr_len     = static_cast<u32> (value); return 0;
      case Field::ExitQualification: vmcs12_.exit_qualification = value; return 0;
      case Field::VmInstructionError:vmcs12_.vm_instr_error     = static_cast<u32> (value); return 0;
      default: break;
    }
    for (auto &e : vmcs12_.extra) {
      if (e.valid && e.encoding == field) { e.value = value; return 0; }
    }
    for (auto &e : vmcs12_.extra) {
      if (!e.valid) { e.encoding = field; e.value = value; e.valid = true; return 0; }
    }
    return 0;
  }

  /** Emulate L1 VMREAD from VMCS12. Returns 0=VMsucceed, 1=VMfailInvalid. */
  u8 on_vmread (u32 field, u64 &out) const noexcept
  {
    if (!vmxon_active_ || active_vmcs12_pa_ == 0) return 1;
    using hp::vmx::Field;
    switch (Field (field)) {
      case Field::EptPointer:        out = vmcs12_.ept_pointer;        return 0;
      case Field::GuestCr3:          out = vmcs12_.guest_cr3;          return 0;
      case Field::GuestGsBase:       out = vmcs12_.guest_gs_base;      return 0;
      case Field::GuestRsp:          out = vmcs12_.guest_rsp;          return 0;
      case Field::GuestRip:          out = vmcs12_.guest_rip;          return 0;
      case Field::GuestRflags:       out = vmcs12_.guest_rflags;       return 0;
      case Field::HostCr3:           out = vmcs12_.host_cr3;           return 0;
      case Field::HostRsp:           out = vmcs12_.host_rsp;           return 0;
      case Field::HostRip:           out = vmcs12_.host_rip;           return 0;
      case Field::ProcControls:      out = vmcs12_.proc_controls;      return 0;
      case Field::ProcControls2:     out = vmcs12_.proc_controls2;     return 0;
      case Field::ExitReason:        out = vmcs12_.exit_reason;        return 0;
      case Field::ExitInstrLen:      out = vmcs12_.exit_instr_len;     return 0;
      case Field::ExitQualification: out = vmcs12_.exit_qualification; return 0;
      case Field::VmInstructionError:out = vmcs12_.vm_instr_error;     return 0;
      default: break;
    }
    for (const auto &e : vmcs12_.extra) {
      if (e.valid && e.encoding == field) { out = e.value; return 0; }
    }
    out = 0;
    return 0;
  }

  /** Sync VMCS12 fields directly from a 4 KiB Microsoft HvEnlightenedVmcs (eVMCS) page. */
  bool sync_from_evmcs_page (const u8 *page_4k, usize len) noexcept
  {
    if (!page_4k || len < evmcs::kPageSize) return false;
    vmcs12_.ept_pointer   = rd_u64 (page_4k + evmcs::kEptPointer);
    vmcs12_.guest_cr3     = rd_u64 (page_4k + evmcs::kGuestCr3);
    vmcs12_.guest_gs_base = rd_u64 (page_4k + evmcs::kGuestGsBase);
    vmcs12_.guest_rsp     = rd_u64 (page_4k + evmcs::kGuestRsp);
    vmcs12_.guest_rip     = rd_u64 (page_4k + evmcs::kGuestRip);
    vmcs12_.guest_rflags  = rd_u64 (page_4k + evmcs::kGuestRflags);
    vmcs12_.host_rsp      = rd_u64 (page_4k + evmcs::kHostRsp);
    vmcs12_.host_rip      = rd_u64 (page_4k + evmcs::kHostRip);
    return true;
  }

  /**
   * @brief Emulate L1 VMLAUNCH (20) / VMRESUME (24): track shadow EPTP & GUEST_CR3,
   *        catch asynchronous ISR VTL 1 -> 0 preemptions, and transition into L2.
   */
  NestedEntryOutcome on_vmx_l1_to_l2_entry (bool is_launch, VtlSessionEngine &tracker) noexcept
  {
    NestedEntryOutcome out{};
    if (!vmxon_active_ || active_vmcs12_pa_ == 0) return out;
    if (is_launch && vmcs12_launched_) { vmcs12_.vm_instr_error = 4; return out; }
    if (!is_launch && !vmcs12_launched_) { vmcs12_.vm_instr_error = 5; return out; }

    vmcs12_launched_ = true;
    in_l2_           = true;
    out.ok           = true;
    out.l2_slat_root = vmcs12_.ept_pointer;
    out.l2_cr3       = vmcs12_.guest_cr3;
    out.l2_gs_base   = vmcs12_.guest_gs_base;
    out.l2_rip       = vmcs12_.guest_rip;
    out.l2_rsp       = vmcs12_.guest_rsp;
    out.l2_rflags    = vmcs12_.guest_rflags;

    out.vtl_result     = tracker.on_l1_to_l2_entry (vmcs12_.ept_pointer, 0, vmcs12_.guest_cr3, vmcs12_.guest_rip);
    out.session_result = tracker.on_cr3_load (vmcs12_.guest_cr3, vmcs12_.guest_rip);
    return out;
  }

  /**
   * @brief Reflect an L2 VM-exit (e.g. VMCALL exit 18) back to L1 Hyper-V (VMCS12).
   *
   * Per Intel SDM Vol. 3C: does NOT advance L2 RIP!
   * Saves L2 registers into VMCS12 and outputs L1 host RIP/RSP/CR3 so L1 resumes.
   */
  bool reflect_vmx_exit_to_l1 (u32 exit_reason, u64 exit_qual, u32 exit_ilen,
                               u64 l2_cr3, u64 l2_rip, u64 l2_rsp, u64 l2_rflags, u64 l2_gs_base,
                               u64 &out_l1_rip, u64 &out_l1_rsp, u64 &out_l1_cr3) noexcept
  {
    if (!in_l2_) return false;
    vmcs12_.guest_cr3          = l2_cr3;
    vmcs12_.guest_rip          = l2_rip; /* preserved: L1 hvix64.exe advances RIP after handling VMCALL */
    vmcs12_.guest_rsp          = l2_rsp;
    vmcs12_.guest_rflags       = l2_rflags;
    vmcs12_.guest_gs_base      = l2_gs_base;
    vmcs12_.exit_reason        = exit_reason;
    vmcs12_.exit_qualification = exit_qual;
    vmcs12_.exit_instr_len     = exit_ilen;

    in_l2_ = false;
    ++reflected_exits_;
    out_l1_rip = vmcs12_.host_rip;
    out_l1_rsp = vmcs12_.host_rsp;
    out_l1_cr3 = vmcs12_.host_cr3;
    return true;
  }

  /* ======================== AMD-V SVM L0 (VMCB12 / VMCB02 / eVMCB) ======================== */

  /**
   * @brief Emulate L1 VMRUN (VMEXIT_VMRUN = 0x80) with VMCB12 / eVMCB12 GPA in RAX.
   *
   * Reads nCR3 (0x0B0), guest_asid (0x058), CR3 (0x550), GS.base (0x458), RIP (0x578),
   * and RSP (0x5D8) from @p vmcb12. Clears VMCB02 Clean Bits (0x0C0) bit 4 (NP) &
   * bit 5 (CRx) whenever nCR3, ASID, or CR3 changes between VTL 0 and VTL 1!
   */
  NestedEntryOutcome on_svm_vmrun (u64 vmcb12_gpa, const svm::Vmcb &vmcb12,
                                   u64 l1_next_rip, u64 l1_rsp, u64 l1_cr3,
                                   svm::Vmcb *vmcb02, VtlSessionEngine &tracker) noexcept
  {
    NestedEntryOutcome out{};
    if (vmcb12_gpa == 0 || (vmcb12_gpa & 0xFFFull) != 0) return out;

    active_vmcb12_pa_ = vmcb12_gpa;
    l1_svm_next_rip_  = l1_next_rip;
    l1_svm_rsp_       = l1_rsp;
    l1_svm_cr3_       = l1_cr3;
    in_l2_            = true;

    const u64 ncr3    = vmcb12.control.ncr3;
    const u32 asid    = vmcb12.control.guest_asid;
    const u64 cr3     = vmcb12.state.cr3;
    const u64 gs_base = vmcb12.state.gs.base;
    const u64 rip     = vmcb12.state.rip;
    const u64 rsp     = vmcb12.state.rsp;
    const u64 rflags  = vmcb12.state.rflags;

    const bool context_changed = (ncr3 != last_svm_ncr3_) || (asid != last_svm_asid_) || (cr3 != last_svm_cr3_);
    if (vmcb02 != nullptr && context_changed) {
      /* APM Vol.2 §15.15.3: clear NP (bit 4) and CRx (bit 5) clean bits so CPU flushes cached NPT/CR3. */
      vmcb02->control.vmcb_clean &= ~(svm::clean::Np | svm::clean::Crx | svm::clean::Asid);
      vmcb02->control.tlb_control = 3; /* flush guest's ASID TLB entries */
    }
    last_svm_ncr3_ = ncr3;
    last_svm_asid_ = asid;
    last_svm_cr3_  = cr3;

    out.ok           = true;
    out.l2_slat_root = ncr3;
    out.l2_asid      = asid;
    out.l2_cr3       = cr3;
    out.l2_gs_base   = gs_base;
    out.l2_rip       = rip;
    out.l2_rsp       = rsp;
    out.l2_rflags    = rflags;

    out.vtl_result     = tracker.on_l1_to_l2_entry (ncr3, asid, cr3, rip);
    out.session_result = tracker.on_cr3_load (cr3, rip);
    return out;
  }

  /**
   * @brief Reflect an L2 SVM #VMEXIT (e.g. VMMCALL 0x81) back to L1 Hyper-V (VMCB12).
   *
   * Does NOT advance L2 RIP; writes exit_code/exit_info1/2 and L2 state into VMCB12
   * and returns L1's resume RIP/RSP/CR3 (right after L1's VMRUN).
   */
  bool reflect_svm_exit_to_l1 (u64 exit_code, u64 exit_info1, u64 exit_info2,
                               u64 l2_cr3, u64 l2_rip, u64 l2_rsp, u64 l2_rflags, u64 l2_rax, u64 l2_gs_base,
                               svm::Vmcb *vmcb12_out,
                               u64 &out_l1_rip, u64 &out_l1_rsp, u64 &out_l1_cr3) noexcept
  {
    if (!in_l2_) return false;
    if (vmcb12_out != nullptr) {
      vmcb12_out->control.exit_code  = exit_code;
      vmcb12_out->control.exit_info1 = exit_info1;
      vmcb12_out->control.exit_info2 = exit_info2;
      vmcb12_out->state.cr3          = l2_cr3;
      vmcb12_out->state.rip          = l2_rip; /* preserved: L1 hvax64.exe advances RIP */
      vmcb12_out->state.rsp          = l2_rsp;
      vmcb12_out->state.rflags       = l2_rflags;
      vmcb12_out->state.rax          = l2_rax;
      vmcb12_out->state.gs.base      = l2_gs_base;
    }
    in_l2_ = false;
    ++reflected_exits_;
    out_l1_rip = l1_svm_next_rip_;
    out_l1_rsp = l1_svm_rsp_;
    out_l1_cr3 = l1_svm_cr3_;
    return true;
  }

private:
  bool   vmxon_active_     = false;
  bool   vmcs12_launched_  = false;
  bool   in_l2_            = false;
  u64    vmxon_pa_         = 0;
  u64    active_vmcs12_pa_ = 0;
  u64    active_vmcb12_pa_ = 0;
  u64    l1_hsave_pa_      = 0;
  u64    l1_svm_next_rip_  = 0;
  u64    l1_svm_rsp_       = 0;
  u64    l1_svm_cr3_       = 0;
  u64    last_svm_ncr3_    = 0;
  u32    last_svm_asid_    = 0;
  u64    last_svm_cr3_     = 0;
  u64    reflected_exits_  = 0;
  Vmcs12 vmcs12_{};

  static u64 rd_u64 (const u8 *p) noexcept
  {
    u64 v = 0;
    for (usize i = 0; i < 8; ++i) v |= u64 (p[i]) << (i * 8u);
    return v;
  }
};

} // namespace hp::vmm
