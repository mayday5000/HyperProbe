/**
 * @file    SlatTables.hpp
 * @brief   Host-testable SLAT (Intel EPT / AMD NPT) page-table builder with
 *          dynamic >4 GiB RAM support, 2 MiB -> 4 KiB page splitting, 4 KiB
 *          host-page cloaking, and GPA -> HPA translation walking.
 *
 * Zero heap allocation in core helpers: operates on caller-provided 4 KiB
 * aligned page arrays so both firmware (EfiRuntimeServicesData) and
 * ASan/UBSan host tests exercise the exact same code.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#pragma once
#include "VmxDefs.hpp"
#include <kstd/base.hpp>

namespace hp::vmm {

using kstd::u64;
using kstd::usize;

/** 6x 4 KiB page-aligned tables covering 0..4 GiB with 2 MiB pages:
 *  pml4[1] + pdpt[1] + pd[4] = 24 KiB total. Above 4 GiB, pdpt[4..max_gib-1]
 *  can hold 1 GiB leaf entries or pointers to dynamically allocated 2 MiB PDs. */
struct alignas(4096) IdentitySlat {
  static constexpr usize kEntries    = 512;
  static constexpr usize kPdCount    = 4;
  static constexpr u64   kPage4K     = 4096ull;
  static constexpr u64   kPage2M     = 2ull * 1024ull * 1024ull;
  static constexpr u64   kPage1G     = 1024ull * 1024ull * 1024ull;
  static constexpr u64   kMappedSize = u64 (kPdCount) * kEntries * kPage2M; /* 4 GiB base */

  u64 pml4[kEntries]{};
  u64 pdpt[kEntries]{};
  u64 pd[kPdCount][kEntries]{};
};

static_assert (sizeof (IdentitySlat) == 6 * 4096, "IdentitySlat must be 6x 4 KiB pages");

/** Build an Intel EPT 2 MiB identity map (WB RAM below mmio_start, UC for MMIO, optional >4 GiB 1 GiB WB leaves). */
inline u64 build_ept_identity (IdentitySlat &slat, u64 slat_pa,
                               u64 max_phys_bytes = IdentitySlat::kMappedSize,
                               u64 mmio_start = 0xC0000000ull,
                               bool allow_1g_above_4g = true) noexcept
{
  using namespace hp::vmx::ept;
  constexpr u64 kRwx    = Read | Write | Exec;
  constexpr u64 kWbType = 6ull << MemTypeShift;
  constexpr u64 kUcType = 0ull << MemTypeShift;

  for (usize i = 0; i < IdentitySlat::kEntries; ++i) {
    slat.pml4[i] = 0;
    slat.pdpt[i] = 0;
  }

  const u64 pdpt_pa = slat_pa + 4096ull;
  slat.pml4[0] = (pdpt_pa & ~0xFFFull) | kRwx;

  for (usize g = 0; g < IdentitySlat::kPdCount; ++g) {
    const u64 pd_pa = slat_pa + (2ull + g) * 4096ull;
    slat.pdpt[g] = (pd_pa & ~0xFFFull) | kRwx;

    for (usize e = 0; e < IdentitySlat::kEntries; ++e) {
      const u64 gpa   = (u64 (g) * IdentitySlat::kEntries + e) * IdentitySlat::kPage2M;
      const u64 mtype = (gpa >= mmio_start) ? kUcType : kWbType;
      slat.pd[g][e]   = gpa | kRwx | Large | mtype;
    }
  }

  /* Map RAM above 4 GiB up to max_phys_bytes (capped at 512 GiB) using 1 GiB WB leaves. */
  if (allow_1g_above_4g && max_phys_bytes > IdentitySlat::kMappedSize) {
    usize max_g = static_cast<usize> ((max_phys_bytes + IdentitySlat::kPage1G - 1ull) / IdentitySlat::kPage1G);
    if (max_g > IdentitySlat::kEntries) max_g = IdentitySlat::kEntries;
    for (usize g = IdentitySlat::kPdCount; g < max_g; ++g) {
      const u64 gpa = u64 (g) * IdentitySlat::kPage1G;
      slat.pdpt[g] = gpa | kRwx | Large | kWbType;
    }
  }

  return hp::vmx::ept::eptp_wb_4level (slat_pa);
}

/** Build an AMD NPT 2 MiB identity map (standard x86-64 flags: P|RW|US|PS, optional >4 GiB 1 GiB leaves). */
inline u64 build_npt_identity (IdentitySlat &slat, u64 slat_pa,
                               u64 max_phys_bytes = IdentitySlat::kMappedSize,
                               u64 mmio_start = 0xC0000000ull,
                               bool allow_1g_above_4g = true) noexcept
{
  constexpr u64 kPresent  = 1ull << 0;
  constexpr u64 kWrite    = 1ull << 1;
  constexpr u64 kUser     = 1ull << 2; /* NPT requires U/S=1 on all levels (APM 15.25.5) */
  constexpr u64 kPcd      = 1ull << 4; /* UC for MMIO */
  constexpr u64 kLarge    = 1ull << 7;
  constexpr u64 kDirFlags = kPresent | kWrite | kUser;

  for (usize i = 0; i < IdentitySlat::kEntries; ++i) {
    slat.pml4[i] = 0;
    slat.pdpt[i] = 0;
  }

  const u64 pdpt_pa = slat_pa + 4096ull;
  slat.pml4[0] = (pdpt_pa & ~0xFFFull) | kDirFlags;

  for (usize g = 0; g < IdentitySlat::kPdCount; ++g) {
    const u64 pd_pa = slat_pa + (2ull + g) * 4096ull;
    slat.pdpt[g] = (pd_pa & ~0xFFFull) | kDirFlags;

    for (usize e = 0; e < IdentitySlat::kEntries; ++e) {
      const u64 gpa   = (u64 (g) * IdentitySlat::kEntries + e) * IdentitySlat::kPage2M;
      const u64 cache = (gpa >= mmio_start) ? kPcd : 0ull;
      slat.pd[g][e]   = gpa | kDirFlags | kLarge | cache;
    }
  }

  if (allow_1g_above_4g && max_phys_bytes > IdentitySlat::kMappedSize) {
    usize max_g = static_cast<usize> ((max_phys_bytes + IdentitySlat::kPage1G - 1ull) / IdentitySlat::kPage1G);
    if (max_g > IdentitySlat::kEntries) max_g = IdentitySlat::kEntries;
    for (usize g = IdentitySlat::kPdCount; g < max_g; ++g) {
      const u64 gpa = u64 (g) * IdentitySlat::kPage1G;
      slat.pdpt[g] = gpa | kDirFlags | kLarge;
    }
  }

  return slat_pa & ~0xFFFull;
}

/** Remap a 2 MiB GPA range to a dummy page (hide host runtime memory from guest). */
inline bool slat_hide_2m_range (IdentitySlat &slat, u64 gpa, u64 dummy_pa) noexcept
{
  if (gpa >= IdentitySlat::kMappedSize) return false;
  const usize g = static_cast<usize> (gpa / (IdentitySlat::kEntries * IdentitySlat::kPage2M));
  const usize e = static_cast<usize> ((gpa / IdentitySlat::kPage2M) % IdentitySlat::kEntries);
  const u64 flags = slat.pd[g][e] & 0x1FFFFFull;
  slat.pd[g][e] = (dummy_pa & ~0x1FFFFFull) | flags;
  return true;
}

/**
 * @brief Split one 2 MiB SLAT PDE entry into 512 x 4 KiB PT entries so
 *        individual 4 KiB host runtime pages can be cloaked without hiding
 *        adjacent OS memory.
 */
inline bool slat_split_2m_to_4k (IdentitySlat &slat, u64 gpa, u64 *pt_4k, u64 pt_4k_pa, bool is_ept) noexcept
{
  if (!pt_4k || gpa >= IdentitySlat::kMappedSize) return false;
  const usize g   = static_cast<usize> (gpa / (IdentitySlat::kEntries * IdentitySlat::kPage2M));
  const usize e   = static_cast<usize> ((gpa / IdentitySlat::kPage2M) % IdentitySlat::kEntries);
  const u64   pde = slat.pd[g][e];

  constexpr u64 kLargeBit = 1ull << 7;
  if ((pde & kLargeBit) == 0) return true; /* already split */

  const u64 base_2m    = pde & ~0x1FFFFFull;
  const u64 leaf_flags = pde & (is_ept ? 0x3Full : 0x1Full); /* RWX+MemType (EPT) or P|RW|US|PWT|PCD (NPT) */
  const u64 dir_flags  = is_ept ? (hp::vmx::ept::Read | hp::vmx::ept::Write | hp::vmx::ept::Exec) : 0x7ull;

  for (usize i = 0; i < IdentitySlat::kEntries; ++i) {
    pt_4k[i] = (base_2m + u64 (i) * IdentitySlat::kPage4K) | leaf_flags;
  }
  slat.pd[g][e] = (pt_4k_pa & ~0xFFFull) | dir_flags;
  return true;
}

/** Redirect one 4 KiB page in a split PT table to @p dummy_pa (or mark non-present if dummy_pa == 0). */
inline bool slat_hide_4k_page (u64 *pt_4k, u64 gpa, u64 dummy_pa, bool is_ept) noexcept
{
  if (!pt_4k) return false;
  const usize idx = static_cast<usize> ((gpa >> 12) & 0x1FFull);
  if (dummy_pa == 0) {
    pt_4k[idx] = 0;
    return true;
  }
  const u64 leaf_flags = pt_4k[idx] & (is_ept ? 0x3Full : 0x1Full);
  pt_4k[idx] = (dummy_pa & ~0xFFFull) | leaf_flags;
  return true;
}

/**
 * @brief Tracks 2 MiB -> 4 KiB split page tables so multiple host-private
 *        4 KiB pages within the same 2 MiB range share one PT cleanly and
 *        host tests avoid physical-address-to-pointer casts.
 */
struct SlatSplitPool {
  static constexpr usize kMaxSplits = 32;
  struct Entry {
    u64  base_2m = 0;
    u64 *pt_va   = nullptr;
    u64  pt_pa   = 0;
    bool used    = false;
  };
  Entry entries[kMaxSplits]{};
  usize count = 0;

  u64 *find (u64 gpa) const noexcept
  {
    const u64 b2m = gpa & ~0x1FFFFFull;
    for (usize i = 0; i < count; ++i) {
      if (entries[i].used && entries[i].base_2m == b2m) return entries[i].pt_va;
    }
    return nullptr;
  }

  bool record (u64 gpa, u64 *pt_va, u64 pt_pa) noexcept
  {
    if (!pt_va || count >= kMaxSplits) return false;
    entries[count++] = Entry{gpa & ~0x1FFFFFull, pt_va, pt_pa, true};
    return true;
  }
};

using SlatPtAllocFn = u64 *(*) (void *ctx, u64 &out_pa) noexcept;

/**
 * @brief Cloak @p pages contiguous 4 KiB host-private pages starting at @p base_pa
 *        by splitting covering 2 MiB PDEs on demand and redirecting each 4 KiB PTE
 *        to @p dummy_pa. Adjacent guest OS pages stay identity-mapped.
 *
 * @return Number of 4 KiB pages successfully cloaked.
 */
inline usize slat_cloak_host_pages (IdentitySlat &slat, SlatSplitPool &pool, bool is_ept,
                                    u64 base_pa, u64 pages, u64 dummy_pa,
                                    SlatPtAllocFn alloc_pt, void *ctx) noexcept
{
  if (!alloc_pt || pages == 0) return 0;
  usize cloaked = 0;
  for (u64 i = 0; i < pages; ++i) {
    const u64 pa = (base_pa & ~0xFFFull) + i * IdentitySlat::kPage4K;
    if (pa >= IdentitySlat::kMappedSize) continue;

    u64 *pt = pool.find (pa);
    if (!pt) {
      if (pool.count >= SlatSplitPool::kMaxSplits) break;
      u64 pt_pa = 0;
      pt = alloc_pt (ctx, pt_pa);
      if (!pt) break;
      if (!slat_split_2m_to_4k (slat, pa, pt, pt_pa, is_ept)) break;
      pool.record (pa, pt, pt_pa);
    }
    if (slat_hide_4k_page (pt, pa, dummy_pa, is_ept)) ++cloaked;
  }
  return cloaked;
}

/** Translate one GPA -> HPA by walking @p slat in software (supports 1 GiB, 2 MiB, and split 4 KiB leaves). */
inline bool slat_translate_gpa (const IdentitySlat &slat, u64 gpa, bool is_ept, u64 &out_hpa,
                                const u64 *split_pt_override = nullptr) noexcept
{
  const u64 pml4_idx = (gpa >> 39) & 0x1FFull;
  if (pml4_idx != 0) return false;
  const u64 pdpt_idx = (gpa >> 30) & 0x1FFull;
  const u64 pdpte    = slat.pdpt[pdpt_idx];
  const u64 present  = is_ept ? 0x7ull : 0x1ull;
  if ((pdpte & present) == 0) return false;

  constexpr u64 kLargeBit = 1ull << 7;
  if ((pdpte & kLargeBit) != 0) {
    out_hpa = (pdpte & ~0x3FFFFFFFull) | (gpa & 0x3FFFFFFFull);
    return true;
  }
  if (pdpt_idx >= IdentitySlat::kPdCount) return false;

  const u64 pd_idx = (gpa >> 21) & 0x1FFull;
  const u64 pde    = slat.pd[pdpt_idx][pd_idx];
  if ((pde & present) == 0) return false;

  if ((pde & kLargeBit) != 0) {
    out_hpa = (pde & ~0x1FFFFFull) | (gpa & 0x1FFFFFull);
    return true;
  }

  /* 4 KiB split PT: caller may pass host pointer override (host tests) or use identity physical address (firmware). */
  const u64 *pt = split_pt_override
                      ? split_pt_override
                      : reinterpret_cast<const u64 *> (static_cast<kstd::uptr> (pde & 0x000FFFFFFFFFF000ull));
  if (!pt) return false;
  const u64 pt_idx = (gpa >> 12) & 0x1FFull;
  const u64 pte    = pt[pt_idx];
  if ((pte & present) == 0) return false;
  out_hpa = (pte & 0x000FFFFFFFFFF000ull) | (gpa & 0xFFFull);
  return true;
}

} // namespace hp::vmm
