/**
 * @file    SvmDefs.hpp
 * @brief   AMD SVM VMCB layout (control area + state-save area), intercept
 *          bits and exit codes, with compile-time offset checks.
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Sources: AMD64 APM Vol.2 (rev 3.42): App. B "Layout of VMCB" (tables B-1,
 *          B-2), App. C "SVM Intercept Exit Codes", 15.13 intercept bits.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include <kstd/base.hpp>

namespace hp::svm {

using kstd::bit;
using kstd::u16;
using kstd::u32;
using kstd::u64;
using kstd::u8;

#pragma pack(push, 1)
/// VMCB segment register image (APM table B-2): selector, attrib (packed), limit, base.
struct Segment {
  u16 selector;
  u16 attrib;
  u32 limit;
  u64 base;
};

/// VMCB control area, offsets 000h-3FFh (APM table B-1).
struct ControlArea {
  u32 intercept_cr;         ///< 000h: [15:0] CR reads, [31:16] CR writes
  u32 intercept_dr;         ///< 004h
  u32 intercept_exceptions; ///< 008h: bit n = exception vector n
  u32 intercept_misc1;      ///< 00Ch: INTR, NMI, SMI, INIT, ... CPUID(18), HLT(24), IOIO(27), MSR(28)
  u32 intercept_misc2;      ///< 010h: VMRUN(0), VMMCALL(1), ... XSETBV(13)
  u32 intercept_misc3;      ///< 014h
  u8 reserved1[0x03C - 0x018];

  u16 pause_filter_threshold; ///< 03Ch
  u16 pause_filter_count;     ///< 03Eh
  u64 iopm_base_pa;           ///< 040h: 12 KiB I/O permission map
  u64 msrpm_base_pa;          ///< 048h: 8 KiB MSR permission map
  u64 tsc_offset;             ///< 050h
  u32 guest_asid;             ///< 058h: must be non-zero
  u8 tlb_control;             ///< 05Ch: 1 flush all, 3 flush this ASID, 7 non-global
  u8 reserved2[3];

  u64 vintr;                ///< 060h
  u64 interrupt_shadow;     ///< 068h
  u64 exit_code;            ///< 070h
  u64 exit_info1;           ///< 078h
  u64 exit_info2;           ///< 080h
  u64 exit_int_info;        ///< 088h
  u64 np_enable;            ///< 090h: bit0 NP, bit1 SEV, bit2 SEV-ES
  u64 avic_apic_bar;        ///< 098h
  u64 ghcb_pa;              ///< 0A0h
  u64 event_inj;            ///< 0A8h: vector | type<<8 | EV<<11 | V<<31 | errcode<<32
  u64 ncr3;                 ///< 0B0h: nested page table root (NPT)
  u64 lbr_virt_enable;      ///< 0B8h
  u64 vmcb_clean;           ///< 0C0h: clean bits; clear a bit when its group changed
  u64 nrip;                 ///< 0C8h: next RIP (NRIPS feature)
  u8 num_bytes_fetched;     ///< 0D0h
  u8 guest_instr_bytes[15]; ///< 0D1h (DecodeAssists)
  u8 reserved3[0x400 - 0x0E0];
};

/// VMCB state-save area, offsets 400h-FFFh (APM table B-2).
struct StateSaveArea {
  Segment es, cs, ss, ds, fs, gs, gdtr, ldtr, idtr, tr; ///< 400h-49Fh
  u8 reserved1[0x4CB - 0x4A0];

  u8 cpl; ///< 4CBh
  u32 reserved2;

  u64 efer; ///< 4D0h
  u8 reserved3[0x548 - 0x4D8];

  u64 cr4, cr3, cr0, dr7, dr6, rflags, rip; ///< 548h-57Fh
  u8 reserved4[0x5D8 - 0x580];

  u64 rsp;                                          ///< 5D8h
  u64 s_cet, ssp, isst_addr;                        ///< 5E0h-5F7h
  u64 rax;                                          ///< 5F8h
  u64 star, lstar, cstar, sfmask, kernel_gs_base;   ///< 600h-627h
  u64 sysenter_cs, sysenter_esp, sysenter_eip, cr2; ///< 628h-647h
  u8 reserved5[0x668 - 0x648];

  u64 g_pat; ///< 668h: guest PAT when NP is on
  u8 reserved6[0x1000 - 0x670];
};

/// One 4 KiB VMCB (must be 4 KiB aligned, physical address goes in RAX for VMRUN).
struct Vmcb {
  ControlArea control;
  StateSaveArea state;
};
#pragma pack(pop)

static_assert (sizeof (Vmcb) == 0x1000);
static_assert (__builtin_offsetof (Vmcb, control.guest_asid) == 0x058);
static_assert (__builtin_offsetof (Vmcb, control.ncr3) == 0x0B0);
static_assert (__builtin_offsetof (Vmcb, control.vmcb_clean) == 0x0C0);
static_assert (__builtin_offsetof (Vmcb, control.nrip) == 0x0C8);
static_assert (__builtin_offsetof (Vmcb, state.gs) + 8 == 0x458);
static_assert (__builtin_offsetof (Vmcb, state.efer) == 0x4D0);
static_assert (__builtin_offsetof (Vmcb, state.cr3) == 0x550);
static_assert (__builtin_offsetof (Vmcb, state.rip) == 0x578);
static_assert (__builtin_offsetof (Vmcb, state.rsp) == 0x5D8);
static_assert (__builtin_offsetof (Vmcb, state.rax) == 0x5F8);
static_assert (__builtin_offsetof (Vmcb, state.g_pat) == 0x668);

namespace clean { // VMCB Clean Bits (APM Vol.2 §15.15.3, VMCB offset 0C0h)
inline constexpr u64 Intercepts = bit (0);
inline constexpr u64 Iopm       = bit (1);
inline constexpr u64 Asid       = bit (2);
inline constexpr u64 Tpr        = bit (3);
inline constexpr u64 Np         = bit (4); ///< Nested paging / nCR3 / gPAT
inline constexpr u64 Crx        = bit (5); ///< CR0 / CR3 / CR4 / EFER
inline constexpr u64 Drx        = bit (6);
inline constexpr u64 Dt         = bit (7);
inline constexpr u64 Seg        = bit (8);
inline constexpr u64 Cr2        = bit (9);
inline constexpr u64 Lbr        = bit (10);
inline constexpr u64 Avic       = bit (11);
} // namespace clean

namespace misc1 { // intercept_misc1 bits (APM 15.13, VMCB offset 00Ch)
inline constexpr u32 Intr = u32 (bit (0)), Nmi = u32 (bit (1)), Init = u32 (bit (3)), Cpuid = u32 (bit (18));
inline constexpr u32 Hlt = u32 (bit (24)), Ioio = u32 (bit (27)), Msr = u32 (bit (28)), Shutdown = u32 (bit (31));
} // namespace misc1
namespace misc2 { // intercept_misc2 bits (VMCB offset 010h)
inline constexpr u32 Vmrun = u32 (bit (0)), Vmmcall = u32 (bit (1)), Xsetbv = u32 (bit (13));
}

/// SVM exit codes (APM App. C, table C-1).
enum class Exit : u64 {
  Cr0Read = 0x000,
  Cr0Write = 0x010,
  ExceptionBase = 0x040,
  Intr = 0x060,
  Nmi = 0x061,
  Init = 0x063,
  Cpuid = 0x072,
  Hlt = 0x078,
  Ioio = 0x07B,
  Msr = 0x07C,
  Shutdown = 0x07F,
  Vmrun = 0x080,
  Vmmcall = 0x081,
  Xsetbv = 0x08D,
  Npf = 0x400,
  Invalid = ~u64{0},
};

/// EFER.SVME (bit 12) enables SVM; VM_CR (C001_0114) bit 4 SVMDIS = disabled by firmware.
inline constexpr u32 MsrEfer = 0xC0000080, MsrVmCr = 0xC0010114, MsrVmHsavePa = 0xC0010117;
inline constexpr u64 EferSvme = bit (12);

} // namespace hp::svm
