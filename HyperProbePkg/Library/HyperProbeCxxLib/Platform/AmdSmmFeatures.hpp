/**
 * @file    AmdSmmFeatures.hpp
 * @brief   AMD-specific SMM and SMRAM features.
 *
 * SMM_ADDR (MSR 0xC0010112) and SMM_MASK (MSR 0xC0010113) describe TSeg.
 * HWCR bit 0 (SMMLOCK) freezes them. A valid, locked TSeg is the expected
 * state on a production platform.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::amd {

constexpr kstd::u32 kMsrSmmAddr = 0xC0010112;
constexpr kstd::u32 kMsrSmmMask = 0xC0010113;
constexpr kstd::u32 kHwcrSmmLockBit = 0;

struct SmmState {
  bool valid = false;
  kstd::u64 addr = 0;
  kstd::u64 mask = 0;
  bool locked = false;
  kstd::u32 smi_count = 0;
};

/* APM Vol. 2 §10.2.5: SMM_MASK[47:17] holds TSegMask; bits [16:0] are AValid/TValid/MType. */
constexpr kstd::u64 kSmmMaskAddrBits = 0x0000FFFFFFFE0000ull;

/** TSeg granularity: lowest set bit of SMM_MASK after clearing control bits [16:0]. */
constexpr kstd::u64 tseg_size(kstd::u64 mask) noexcept
{
  const kstd::u64 addr_mask = mask & kSmmMaskAddrBits;
  if (addr_mask == 0) return 0;
  return addr_mask & ~(addr_mask - 1);
}

constexpr bool tseg_locked(const SmmState &s) noexcept
{
  return s.valid && s.locked;
}

/**
 * @brief True when an address falls inside the AMD TSeg window.
 *        An invalid or zero-size window contains nothing.
 */
constexpr bool in_tseg(const SmmState &s, kstd::u64 pa) noexcept
{
  if (!s.valid) return false;
  const kstd::u64 size = tseg_size(s.mask);
  if (size == 0) return false;
  return pa >= s.addr && pa < s.addr + size;
}

} // namespace hp::amd
