/**
 * @file    VmmPolicy.hpp
 * @brief   Host-testable dual-vendor VMM exit policies:
 *            - CR3/CR4 access decoding for both Intel VT-x (ExitQualification)
 *              and AMD-V SVM (exit_code 0x00..0x1F + exit_info1).
 *            - MSR read/write policy reconciling hide_hypervisor and
 *              nested_virt (L0 Nested Hyper-V hvix64/hvax64 MSR exposure).
 *
 * Zero dependencies beyond kstd/base.hpp so both freestanding firmware and
 * ASan/UBSan host tests execute identical logic.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#pragma once
#include <kstd/base.hpp>

namespace hp::vmm {

using kstd::u32;
using kstd::u64;
using kstd::u8;

namespace policy_msr {
inline constexpr u32 kIa32FeatureControl = 0x0000003Au;
inline constexpr u32 kIa32VmxFirst       = 0x00000480u;
inline constexpr u32 kIa32VmxLast        = 0x00000491u;
inline constexpr u32 kIa32Efer           = 0xC0000080u;
inline constexpr u32 kAmdVmHsavePa       = 0xC0010117u;
inline constexpr u64 kEferSvmeBit        = 1ull << 12;
inline constexpr u64 kFeatCtrlLockBit    = 1ull << 0;
inline constexpr u64 kFeatCtrlVmxOutSmx  = 1ull << 2;
} // namespace policy_msr

/** Decoded guest MOV-to/from-CR access (normalised across Intel VT-x & AMD SVM). */
struct CrAccessDecoded {
  u8   cr_num   = 0;
  u8   gpr_idx  = 0;
  bool is_write = false;
  bool valid    = false;
};

/**
 * @brief Decode a CR-access VM-exit for Intel VT-x or AMD-V SVM.
 *
 * - Intel SDM Vol. 3C §28.2.1 Table 28-3:
 *     qual1[3:0]  = CR number
 *     qual1[5:4]  = access type (0 = MOV to CR, 1 = MOV from CR, 2 = CLTS, 3 = LMSW)
 *     qual1[11:8] = GPR index (0=RAX .. 15=R15)
 * - AMD APM Vol. 2 §15.10:
 *     native_code 0x00..0x0F = CR read, 0x10..0x1F = CR write
 *     qual1[3:0]  = GPR index; qual1[63] = 1 for MOV CRx (0 for LMSW/CLTS on CR0)
 */
constexpr CrAccessDecoded decode_cr_access (bool is_svm, u64 native_code, u64 qual1) noexcept
{
  CrAccessDecoded out{};
  if (is_svm) {
    if (native_code > 0x1Full) return out;
    const u8   cr       = static_cast<u8> (native_code & 0xFull);
    const bool is_write = (native_code & 0x10ull) != 0;
    const bool is_movcr = (cr != 0) || (((qual1 >> 63) & 1ull) != 0);
    if (!is_movcr) return out;
    out.cr_num   = cr;
    out.gpr_idx  = static_cast<u8> (qual1 & 0xFull);
    out.is_write = is_write;
    out.valid    = true;
    return out;
  }

  const u32 acc_type = static_cast<u32> ((qual1 >> 4) & 3u);
  if (acc_type != 0u && acc_type != 1u) return out;
  out.cr_num   = static_cast<u8> (qual1 & 0xFull);
  out.gpr_idx  = static_cast<u8> ((qual1 >> 8) & 0xFull);
  out.is_write = (acc_type == 0u);
  out.valid    = true;
  return out;
}

enum class MsrAction : u8 {
  Passthrough  = 0, /**< execute host RDMSR / WRMSR via safe helper */
  EmulateValue = 1, /**< return synthesised value (read) or absorb cleanly (write) */
  InjectGp     = 2, /**< inject #GP(0) into guest */
};

/**
 * @brief Decide how to handle a guest RDMSR exit under hide_hypervisor / nested_virt.
 *
 * When @p nested_virt is true, L1 Hyper-V (hvix64/hvax64) must be able to read
 * IA32_FEATURE_CONTROL (locked + VMX outside SMX), IA32_VMX_* capability MSRs,
 * and EFER.SVME even when @p hide_hypervisor is also enabled.
 */
constexpr MsrAction decide_msr_read (u32 msr, bool hide_hypervisor, bool nested_virt,
                                     u64 guest_efer, u64 host_msr_val, u64 &out_val) noexcept
{
  using namespace policy_msr;
  if (msr == kIa32Efer) {
    out_val = (hide_hypervisor && !nested_virt) ? (guest_efer & ~kEferSvmeBit) : guest_efer;
    return MsrAction::EmulateValue;
  }
  if (msr == kAmdVmHsavePa || (msr >= kIa32VmxFirst && msr <= kIa32VmxLast)) {
    if (hide_hypervisor && !nested_virt) return MsrAction::InjectGp;
    return MsrAction::Passthrough;
  }
  if (msr == kIa32FeatureControl) {
    if (nested_virt) {
      out_val = host_msr_val | kFeatCtrlLockBit | kFeatCtrlVmxOutSmx;
      return MsrAction::EmulateValue;
    }
    if (hide_hypervisor) {
      out_val = host_msr_val & ~kFeatCtrlVmxOutSmx;
      return MsrAction::EmulateValue;
    }
    out_val = host_msr_val;
    return MsrAction::EmulateValue;
  }
  return MsrAction::Passthrough;
}

/**
 * @brief Decide how to handle a guest WRMSR exit under hide_hypervisor / nested_virt.
 *
 * Note: MSR_AMD_VM_HSAVE_PA and MSR_IA32_FEATURE_CONTROL are NEVER forwarded
 * to physical WRMSR when nested_virt is enabled, preventing L1 from clobbering
 * L0 HyperProbe's own HSAVE physical address or feature-control lock bits.
 */
constexpr MsrAction decide_msr_write (u32 msr, bool hide_hypervisor, bool nested_virt) noexcept
{
  using namespace policy_msr;
  if (msr == kIa32Efer) return MsrAction::EmulateValue;
  if (msr == kIa32FeatureControl || msr == kAmdVmHsavePa) {
    if (nested_virt) return MsrAction::EmulateValue;
    return hide_hypervisor ? MsrAction::InjectGp : MsrAction::EmulateValue;
  }
  return MsrAction::Passthrough;
}

} // namespace hp::vmm
