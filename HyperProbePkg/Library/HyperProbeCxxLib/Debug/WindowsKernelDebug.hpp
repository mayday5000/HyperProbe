/**
 * @file    WindowsKernelDebug.hpp
 * @brief   Host-testable model of a Windows kernel debug session.
 *
 * Mirrors the firmware path in WinIntrospect.c: read KUSER_SHARED_DATA,
 * decide Windows 10 or 11 from the build, and walk backward from an
 * address inside ntoskrnl looking for an MZ/PE header. A small EPROCESS
 * list lets tests cover a real inspection, edit, and export without a
 * guest.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::win {

constexpr kstd::u32 kNtMajor10 = 10;
constexpr kstd::u32 kWin11Build = 22000;
constexpr kstd::u32 kNtBuildMask = 0xFFFF;
constexpr kstd::u64 kKuserVa = 0xFFFFF78000000000ull;
constexpr kstd::u32 kPageSize = 0x1000;
constexpr kstd::u32 kDosELfanew = 0x3C;
constexpr kstd::u32 kPeOffsetMax = 0xF00;
constexpr kstd::u32 kPeSignature = 0x00004550;
constexpr kstd::usize kSearchPages = 8;

struct NtVersion {
  kstd::u32 major = 0;
  kstd::u32 minor = 0;
  kstd::u32 build = 0;
  bool found = false;
};

constexpr bool is_windows_11(const NtVersion &v) noexcept
{
  return v.found && v.major == kNtMajor10 && v.build >= kWin11Build;
}

/**
 * @brief Parse the three KUSER_SHARED_DATA dwords. Rejects a short buffer
 *        and a major other than 10. The build number is the low 16 bits.
 */
constexpr NtVersion parse_kuser(const kstd::u32 *dwords, kstd::usize count) noexcept
{
  NtVersion v;
  if (dwords == nullptr || count < 3) return v;
  v.major = dwords[0];
  v.minor = dwords[1];
  v.build = dwords[2] & kNtBuildMask;
  v.found = v.major == kNtMajor10;
  return v;
}

struct PeHit {
  bool found = false;
  kstd::u64 base = 0;
};

/**
 * @brief Walk backward from @p inside, page by page, looking for MZ and a
 *        PE signature at e_lfanew. @p read returns false on a fault.
 *        Stops at @p pages or at the first valid header.
 */
template <typename Read>
PeHit find_kernel_base(kstd::u64 inside, kstd::usize pages, Read read) noexcept
{
  PeHit hit;
  kstd::u64 va = inside & ~(static_cast<kstd::u64>(kPageSize) - 1);
  if (pages > kSearchPages) pages = kSearchPages;

  for (kstd::usize page = 0; page < pages; ++page) {
    kstd::u8 header[0x40]{};
    if (read(va, header, sizeof(header))) {
      const bool mz = header[0] == 'M' && header[1] == 'Z';
      if (mz) {
        const kstd::u32 pe_off = static_cast<kstd::u32>(header[kDosELfanew]) |
                                 (static_cast<kstd::u32>(header[kDosELfanew + 1]) << 8) |
                                 (static_cast<kstd::u32>(header[kDosELfanew + 2]) << 16) |
                                 (static_cast<kstd::u32>(header[kDosELfanew + 3]) << 24);
        if (pe_off <= kPeOffsetMax) {
          kstd::u8 sig[4]{};
          if (read(va + pe_off, sig, sizeof(sig))) {
            const kstd::u32 s = static_cast<kstd::u32>(sig[0]) |
                                (static_cast<kstd::u32>(sig[1]) << 8) |
                                (static_cast<kstd::u32>(sig[2]) << 16) |
                                (static_cast<kstd::u32>(sig[3]) << 24);
            if (s == kPeSignature) {
              hit.found = true;
              hit.base = va;
              return hit;
            }
          }
        }
      }
    }
    if (va < kPageSize) break;
    va -= kPageSize;
  }
  return hit;
}

/** One EPROCESS in a synthetic active-process list. */
struct Process {
  kstd::u64 address = 0;
  kstd::u64 pid = 0;
  kstd::u64 links = 0;
  char image[16] = {};
};

constexpr kstd::usize kProcessCap = 8;

/**
 * @brief A short active-process list the inspector can walk, edit, and export.
 */
class ProcessList {
public:
  constexpr bool add(kstd::u64 address, kstd::u64 pid, const char *image) noexcept
  {
    if (count_ >= kProcessCap || image == nullptr) return false;
    Process &p = procs_[count_++];
    p.address = address;
    p.pid = pid;
    kstd::usize i = 0;
    for (; image[i] != '\0' && i + 1 < sizeof(p.image); ++i) p.image[i] = image[i];
    p.image[i] = '\0';
    return true;
  }

  constexpr kstd::usize count() const noexcept { return count_; }
  const Process &at(kstd::usize i) const noexcept
  {
    static const Process kEmpty{};
    if (i >= count_) return kEmpty;
    return procs_[i];
  }

  /** Edit a PID. Returns false if the index is out of range. */
  constexpr bool set_pid(kstd::usize i, kstd::u64 pid) noexcept
  {
    if (i >= count_) return false;
    procs_[i].pid = pid;
    return true;
  }

  /**
   * @brief Walk from @p start, following links, at most @p cap steps.
   *        A repeated address ends the walk so a cycle cannot spin.
   *        Returns the number of unique processes visited.
   */
  constexpr kstd::usize walk(kstd::u64 start, kstd::usize cap) const noexcept
  {
    kstd::usize n = 0;
    kstd::u64 seen[kProcessCap]{};
    kstd::u64 cur = start;
    while (n < cap && n < kProcessCap) {
      for (kstd::usize i = 0; i < n; ++i) {
        if (seen[i] == cur) return n;
      }
      const Process *p = find(cur);
      if (p == nullptr) return n;
      seen[n++] = cur;
      cur = p->links;
      if (cur == 0 || cur == start) return n;
    }
    return n;
  }

  constexpr void link_in_order() noexcept
  {
    for (kstd::usize i = 0; i < count_; ++i) {
      procs_[i].links = procs_[(i + 1) % count_].address;
    }
  }

private:
  constexpr const Process *find(kstd::u64 address) const noexcept
  {
    for (kstd::usize i = 0; i < count_; ++i) {
      if (procs_[i].address == address) return &procs_[i];
    }
    return nullptr;
  }

  Process procs_[kProcessCap]{};
  kstd::usize count_ = 0;
};

} // namespace hp::win
