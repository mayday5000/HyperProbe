/**
 * @file    VmxDefs.hpp
 * @brief   Intel VT-x constants as constexpr/enum class: VMCS field encodings,
 *          basic exit reasons, execution-control bits, capability MSRs, EPT bits.
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Sources: Intel SDM Vol.3C (Dec 2024): App. B "Field Encoding in VMCS",
 *          App. C "VMX Basic Exit Reasons", ch. 25 "VMCS", 29.3 "EPT",
 *          App. A "VMX Capability Reporting Facility". Written from the SDM.
 *          Phase 2 may switch to wbenny/ia32-doc generated headers (MIT).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include <kstd/base.hpp>

namespace hp::vmx {

using kstd::bit;
using kstd::u32;
using kstd::u64;

/**
 * @brief VMCS field encodings (SDM App. B). Encoding bits: [0] access type
 *        (high half of 64-bit field), [9:1] index, [11:10] type
 *        (0 control, 1 exit-info, 2 guest, 3 host), [14:13] width
 *        (0 16-bit, 1 64-bit, 2 32-bit, 3 natural).
 */
enum class Field : u32 {
  // 16-bit
  Vpid = 0x0000,
  GuestEsSel = 0x0800,
  GuestCsSel = 0x0802,
  GuestSsSel = 0x0804,
  GuestDsSel = 0x0806,
  GuestFsSel = 0x0808,
  GuestGsSel = 0x080A,
  GuestLdtrSel = 0x080C,
  GuestTrSel = 0x080E,
  HostEsSel = 0x0C00,
  HostCsSel = 0x0C02,
  HostSsSel = 0x0C04,
  HostDsSel = 0x0C06,
  HostFsSel = 0x0C08,
  HostGsSel = 0x0C0A,
  HostTrSel = 0x0C0C,
  // 64-bit
  IoBitmapA = 0x2000,
  IoBitmapB = 0x2002,
  MsrBitmap = 0x2004,
  EptPointer = 0x201A,
  GuestPhysicalAddress = 0x2400,
  VmcsLinkPointer = 0x2800,
  GuestIa32Pat = 0x2804,
  GuestIa32Efer = 0x2806,
  HostIa32Pat = 0x2C00,
  HostIa32Efer = 0x2C02,
  // 32-bit
  PinControls = 0x4000,
  ProcControls = 0x4002,
  ExceptionBitmap = 0x4004,
  ExitControls = 0x400C,
  EntryControls = 0x4012,
  EntryIntrInfo = 0x4016,
  EntryExceptionError = 0x4018,
  EntryInstrLen = 0x401A,
  ProcControls2 = 0x401E,
  VmInstructionError = 0x4400,
  ExitReason = 0x4402,
  ExitIntrInfo = 0x4404,
  ExitIntrError = 0x4406,
  ExitInstrLen = 0x440C,
  GuestEsLimit = 0x4800,
  GuestCsLimit = 0x4802,
  GuestSsLimit = 0x4804,
  GuestDsLimit = 0x4806,
  GuestFsLimit = 0x4808,
  GuestGsLimit = 0x480A,
  GuestLdtrLimit = 0x480C,
  GuestTrLimit = 0x480E,
  GuestGdtrLimit = 0x4810,
  GuestIdtrLimit = 0x4812,
  GuestEsAr = 0x4814,
  GuestCsAr = 0x4816,
  GuestSsAr = 0x4818,
  GuestDsAr = 0x481A,
  GuestFsAr = 0x481C,
  GuestGsAr = 0x481E,
  GuestLdtrAr = 0x4820,
  GuestTrAr = 0x4822,
  GuestInterruptibility = 0x4824,
  GuestActivityState = 0x4826,
  GuestSysenterCs = 0x482A,
  PreemptionTimer = 0x482E,
  HostSysenterCs = 0x4C00,
  // natural width
  Cr0GuestHostMask = 0x6000,
  Cr4GuestHostMask = 0x6002,
  Cr0ReadShadow = 0x6004,
  Cr4ReadShadow = 0x6006,
  ExitQualification = 0x6400,
  GuestLinearAddress = 0x640A,
  GuestCr0 = 0x6800,
  GuestCr3 = 0x6802,
  GuestCr4 = 0x6804,
  GuestEsBase = 0x6806,
  GuestCsBase = 0x6808,
  GuestSsBase = 0x680A,
  GuestDsBase = 0x680C,
  GuestFsBase = 0x680E,
  GuestGsBase = 0x6810,
  GuestLdtrBase = 0x6812,
  GuestTrBase = 0x6814,
  GuestGdtrBase = 0x6816,
  GuestIdtrBase = 0x6818,
  GuestDr7 = 0x681A,
  GuestRsp = 0x681C,
  GuestRip = 0x681E,
  GuestRflags = 0x6820,
  GuestSysenterEsp = 0x6824,
  GuestSysenterEip = 0x6826,
  HostCr0 = 0x6C00,
  HostCr3 = 0x6C02,
  HostCr4 = 0x6C04,
  HostFsBase = 0x6C06,
  HostGsBase = 0x6C08,
  HostTrBase = 0x6C0A,
  HostGdtrBase = 0x6C0C,
  HostIdtrBase = 0x6C0E,
  HostSysenterEsp = 0x6C10,
  HostSysenterEip = 0x6C12,
  HostRsp = 0x6C14,
  HostRip = 0x6C16,
};

/// Field width class decoded from the encoding (bits 14:13).
enum class Width : u32 { W16 = 0, W64 = 1, W32 = 2, Natural = 3 };

constexpr Width width_of (Field f) noexcept
{
  return Width ((u32 (f) >> 13) & 3);
}

static_assert (width_of (Field::GuestRip) == Width::Natural);
static_assert (width_of (Field::EptPointer) == Width::W64);
static_assert (width_of (Field::ExitReason) == Width::W32);

/// Basic exit reasons (SDM App. C, table C-1) — the subset HyperProbe handles.
enum class Exit : u32 {
  ExceptionNmi = 0,
  ExtInterrupt = 1,
  TripleFault = 2,
  Init = 3,
  Sipi = 4,
  Cpuid = 10,
  Hlt = 12,
  Vmcall = 18,
  Vmclear = 19,
  Vmlaunch = 20,
  Vmptrld = 21,
  Vmptrst = 22,
  Vmread = 23,
  Vmresume = 24,
  Vmwrite = 25,
  Vmxoff = 26,
  Vmxon = 27,
  CrAccess = 28,
  Io = 30,
  Rdmsr = 31,
  Wrmsr = 32,
  InvalidGuestState = 33,
  Mtf = 37,
  EptViolation = 48,
  EptMisconfig = 49,
  PreemptionTimer = 52,
  Xsetbv = 55,
  Vmfunc = 59,
};

// Execution controls (SDM 25.6). Requested values are filtered through the
// capability MSRs by adjust_controls() — never written raw.
namespace pin {                                  // Pin-based (25.6.1)
inline constexpr u32 NmiExiting = u32 (bit (3)); ///< NMI -> VM exit (break-in IPI)
inline constexpr u32 VirtualNmis = u32 (bit (5));

inline constexpr u32 PreemptionTimer = u32 (bit (6)); ///< hotkey/serial polling
} // namespace pin
namespace proc { // Primary processor-based (25.6.2)
inline constexpr u32 Cr3LoadExiting = u32 (bit (15));  ///< MOV to CR3 -> VM exit (Session tracking)
inline constexpr u32 Cr3StoreExiting = u32 (bit (16));
inline constexpr u32 UseIoBitmaps = u32 (bit (25));

inline constexpr u32 MonitorTrapFlag = u32 (bit (27)); ///< single-step
inline constexpr u32 UseMsrBitmaps = u32 (bit (28));   ///< otherwise every RDMSR/WRMSR exits
inline constexpr u32 ActivateSecondary = u32 (bit (31));
} // namespace proc
namespace proc2 { // Secondary processor-based (25.6.2)
inline constexpr u32 EnableEpt = u32 (bit (1));

inline constexpr u32 EnableRdtscp = u32 (bit (3)); ///< else RDTSCP #UD in the guest
inline constexpr u32 EnableVpid = u32 (bit (5));

inline constexpr u32 UnrestrictedGuest = u32 (bit (7)); ///< real-mode AP start-up w/o emulation
inline constexpr u32 EnableInvpcid = u32 (bit (12));
inline constexpr u32 EnableXsaves = u32 (bit (20));
} // namespace proc2
namespace exitc {                                       // VM-exit controls (25.7.1)
inline constexpr u32 HostAddrSpaceSize = u32 (bit (9)); ///< host is 64-bit
inline constexpr u32 SaveEfer = u32 (bit (20));
inline constexpr u32 LoadEfer = u32 (bit (21));
} // namespace exitc
namespace entry { // VM-entry controls (25.8.1)
inline constexpr u32 Ia32eModeGuest = u32 (bit (9));
inline constexpr u32 LoadEfer = u32 (bit (15));
} // namespace entry

/// Capability MSRs (SDM App. A). TRUE_* variants apply when IA32_VMX_BASIC[55]=1.
namespace msr {
inline constexpr u32 Basic = 0x480;
inline constexpr u32 PinbasedCtls = 0x481, ProcbasedCtls = 0x482, ExitCtls = 0x483, EntryCtls = 0x484;
inline constexpr u32 Cr0Fixed0 = 0x486, Cr0Fixed1 = 0x487, Cr4Fixed0 = 0x488, Cr4Fixed1 = 0x489;
inline constexpr u32 ProcbasedCtls2 = 0x48B, EptVpidCap = 0x48C;
inline constexpr u32 TruePinbasedCtls = 0x48D, TrueProcbasedCtls = 0x48E, TrueExitCtls = 0x48F, TrueEntryCtls = 0x490;
} // namespace msr

/**
 * @brief  Apply a capability MSR to a desired control value (SDM A.3.1):
 *         low dword = allowed-0 settings (bits that must be 1),
 *         high dword = allowed-1 settings (bits that may be 1).
 */
constexpr u32 adjust_controls (u32 desired, u64 cap) noexcept
{
  return (desired | u32 (cap)) & u32 (cap >> 32);
}

static_assert (adjust_controls (0, 0x0000'0016'0000'0016ull) == 0x16, "must-be-1 bits are forced");
static_assert (adjust_controls (0x80, 0x0000'0016'0000'0000ull) == 0, "unsupported bits are dropped");

/// EPT paging-structure entry bits (SDM 29.3.2, tables 29-1..29-6).
namespace ept {
inline constexpr u64 Read = bit (0), Write = bit (1), Exec = bit (2);

inline constexpr unsigned MemTypeShift = 3; ///< bits 5:3 in leaf entries (0 UC, 6 WB)
inline constexpr u64 IgnorePat = bit (6);

inline constexpr u64 Large = bit (7); ///< 2 MiB (PDE) / 1 GiB (PDPTE) leaf
inline constexpr u64 Accessed = bit (8), Dirty = bit (9);
/// EPTP (SDM 25.6.11): memory type WB (6) in bits 2:0, page-walk length - 1 = 3 in bits 5:3.
constexpr u64 eptp_wb_4level (u64 pml4_pa) noexcept
{
  return pml4_pa | 6 | (3u << 3);
}
} // namespace ept

} // namespace hp::vmx
