/**
 * @file    SegmentDesc.hpp
 * @brief   Host-testable x86-64 GDT segment descriptor decoder producing
 *          Intel VMCS access-rights / base / limit and AMD VMCB segment
 *          attributes for real-silicon & nested-virt VMLAUNCH / VMRUN.
 *
 * Specs:
 *   - Intel SDM Vol. 3A §3.4.5 (Segment Descriptors) & §7.2.3 (64-bit TSS)
 *   - Intel SDM Vol. 3C §24.4.1 (Guest Register State) & §26.3.1.2
 *   - AMD64 APM Vol. 2 §15.5.1 & Table B-2 (VMCB Segment Attributes)
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#pragma once
#include <kstd/base.hpp>

namespace hp::vmm {

using kstd::u16;
using kstd::u32;
using kstd::u64;
using kstd::u8;

struct DecodedSegment {
  u16 selector   = 0;
  u32 limit      = 0;
  u32 vmx_ar     = 0x10000u; /**< bit 16 = unusable (SDM §24.4.1) */
  u16 svm_attrib = 0;        /**< packed 12-bit SVM attribute word (APM Table B-2) */
  u64 base       = 0;
  bool valid     = false;
};

/**
 * @brief Decode a GDT descriptor at @p selector into VMX & SVM segment fields.
 *
 * @param gdt            Pointer to GDT bytes (from SGDT.Base).
 * @param gdt_limit      GDT limit in bytes (from SGDT.Limit).
 * @param selector       16-bit segment selector.
 * @param is_system_16b  True for 64-bit system descriptors (TR / LDTR, 16 bytes).
 */
inline DecodedSegment decode_gdt_segment (const u8 *gdt, u16 gdt_limit, u16 selector,
                                          bool is_system_16b = false) noexcept
{
  DecodedSegment out{};
  out.selector = selector;

  /* Null selector or LDT-indexed selector (TI=1): mark unusable. */
  const u16 index_off = selector & 0xFFF8u;
  if (index_off == 0 || (selector & 0x0004u) != 0 || gdt == nullptr) {
    out.vmx_ar     = 0x10000u;
    out.svm_attrib = 0;
    out.valid      = false;
    return out;
  }

  const u32 desc_size = is_system_16b ? 16u : 8u;
  const u32 gdt_bytes = u32 (gdt_limit) + 1u;
  if (u32 (index_off) + desc_size > gdt_bytes) {
    out.vmx_ar     = 0x10000u;
    out.svm_attrib = 0;
    out.valid      = false;
    return out;
  }

  const u8 *d = gdt + index_off;
  u64 raw = 0;
  for (u32 i = 0; i < 8; ++i) raw |= u64 (d[i]) << (i * 8u);

  const u32 lim_lo   = u32 (raw & 0xFFFFull);
  const u32 lim_hi   = u32 ((raw >> 48) & 0xFull);
  u32       limit    = lim_lo | (lim_hi << 16);
  const bool gran    = ((raw >> 55) & 1ull) != 0;
  if (gran) limit = (limit << 12) | 0xFFFu;

  u64 base = ((raw >> 16) & 0xFFFFFFull) | (((raw >> 56) & 0xFFull) << 24);

  const u8 access = static_cast<u8> ((raw >> 40) & 0xFFull);
  const u8 flags  = static_cast<u8> ((raw >> 52) & 0x0Full);

  /* System descriptor (S=0): extend base to 64 bits from the upper 8 bytes. */
  const bool is_sys = (access & 0x10u) == 0;
  if (is_system_16b && is_sys) {
    u64 hi = 0;
    for (u32 i = 0; i < 4; ++i) hi |= u64 (d[8 + i]) << (i * 8u);
    base |= (hi << 32);
  }

  /* VMX access rights (SDM §24.4.1): bits [7:0] = access, [15:12] = flags, [11:8] = 0. */
  u32 vmx_ar = u32 (access) | (u32 (flags) << 12);
  /* Present bit clear -> unusable in VMX. */
  if ((access & 0x80u) == 0) vmx_ar = 0x10000u;

  /* SVM packed 12-bit attribute word (APM Table B-2): [7:0] = access, [11:8] = flags. */
  const u16 svm_attr = static_cast<u16> (u16 (access) | (u16 (flags) << 8));

  out.limit      = limit;
  out.base       = base;
  out.vmx_ar     = vmx_ar;
  out.svm_attrib = svm_attr;
  out.valid      = (access & 0x80u) != 0;
  return out;
}

/**
 * @brief Minimal 64-bit GDT + 104-byte TSS block (used when UEFI leaves TR == 0).
 *
 * Layout:
 *   0x00: null
 *   0x08: 64-bit code (L=1, P=1, DPL=0, type=0xB)
 *   0x10: 64-bit data (P=1, DPL=0, type=0x3)
 *   0x18: 64-bit TSS (16-byte system descriptor, type=0x9 available -> 0xB busy after LTR)
 */
struct alignas(16) HostGdtTss {
  u64 gdt[5]{};
  u8  tss[104]{};

  static constexpr u16 kCodeSel = 0x08u;
  static constexpr u16 kDataSel = 0x10u;
  static constexpr u16 kTssSel  = 0x18u;

  void init (u64 tss_base) noexcept
  {
    gdt[0] = 0;
    gdt[1] = 0x00AF9B000000FFFFull; /* 64-bit code, G=1, L=1, P=1, S=1, accessed */
    gdt[2] = 0x00CF93000000FFFFull; /* 64-bit data, G=1, D/B=1, P=1, S=1, accessed */

    const u64 lim = sizeof (tss) - 1u;
    gdt[3] = (lim & 0xFFFFull) |
             ((tss_base & 0xFFFFFFull) << 16) |
             (0x89ull << 40) | /* P=1, DPL=0, S=0, Type=9 (64-bit available TSS) */
             (((lim >> 16) & 0xFull) << 48) |
             (((tss_base >> 24) & 0xFFull) << 56);
    gdt[4] = (tss_base >> 32) & 0xFFFFFFFFull;

    for (u32 i = 0; i < sizeof (tss); ++i) tss[i] = 0;
    /* I/O map base = sizeof(tss) disables TSS I/O permission bitmap. */
    tss[102] = static_cast<u8> (sizeof (tss) & 0xFFu);
    tss[103] = static_cast<u8> ((sizeof (tss) >> 8) & 0xFFu);
  }
};

/** Set one port bit in a 4 KiB VMX I/O bitmap (A: 0..0x7FFF, B: 0x8000..0xFFFF) or 12 KiB SVM IOPM. */
inline void bitmap_set_io_port (u8 *bitmap, u32 bitmap_bytes, u16 port) noexcept
{
  const u32 byte_idx = u32 (port) >> 3;
  if (!bitmap || byte_idx >= bitmap_bytes) return;
  bitmap[byte_idx] = static_cast<u8> (bitmap[byte_idx] | (1u << (port & 7u)));
}

/** Set read/write intercept bits in an Intel 4 KiB VMX MSR bitmap (SDM §24.6.9). */
inline bool vmx_bitmap_set_msr (u8 *msrbm, u32 msr, bool intercept_read, bool intercept_write) noexcept
{
  if (!msrbm) return false;
  u32 base_off = 0;
  u32 idx      = 0;
  if (msr <= 0x1FFFu) {
    base_off = 0;
    idx      = msr;
  } else if (msr >= 0xC0000000u && msr <= 0xC0001FFFu) {
    base_off = 1024u;
    idx      = msr - 0xC0000000u;
  } else {
    return false;
  }
  const u32 byte_i = idx >> 3;
  const u8  mask   = static_cast<u8> (1u << (idx & 7u));
  if (intercept_read)  msrbm[base_off + byte_i]        |= mask;
  if (intercept_write) msrbm[2048u + base_off + byte_i] |= mask;
  return true;
}

/** Set read/write intercept bits in an AMD 8 KiB SVM MSRPM (APM Vol. 2 §15.11). */
inline bool svm_bitmap_set_msr (u8 *msrpm, u32 msr, bool intercept_read, bool intercept_write) noexcept
{
  if (!msrpm) return false;
  u32 base_off = 0;
  u32 idx      = 0;
  if (msr <= 0x1FFFu) {
    base_off = 0x0000u;
    idx      = msr;
  } else if (msr >= 0xC0000000u && msr <= 0xC0001FFFu) {
    base_off = 0x0800u;
    idx      = msr - 0xC0000000u;
  } else if (msr >= 0xC0010000u && msr <= 0xC0011FFFu) {
    base_off = 0x1000u;
    idx      = msr - 0xC0010000u;
  } else {
    return false;
  }
  const u32 bit_pos = idx * 2u;
  const u32 byte_i  = base_off + (bit_pos >> 3);
  const u32 shift   = bit_pos & 7u;
  if (intercept_read)  msrpm[byte_i] = static_cast<u8> (msrpm[byte_i] | (1u << shift));
  if (intercept_write) msrpm[byte_i] = static_cast<u8> (msrpm[byte_i] | (1u << (shift + 1u)));
  return true;
}

} // namespace hp::vmm
