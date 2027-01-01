/**
 * @file    BcdParse.hpp
 * @brief   Boot Configuration Data element IDs and lookup reader.
 *
 * Uses the canonical Microsoft BCD element type identifiers:
 *   0x16000048  BCDE_LIBRARY_TYPE_DISABLE_INTEGRITY_CHECKS (nointegritychecks)
 *   0x16000049  BCDE_LIBRARY_TYPE_ALLOW_PRERELEASE_SIGNATURES (testsigning)
 *   0x16000009  BCDE_OSLOADER_TYPE_RECOVERY_ENABLED (recoveryenabled)
 *
 * Supports both real Windows regf hives (walking Objects -> Elements -> <hexid>
 * -> "Element" vk value) and compact 8-byte (u32 id, u32 value) synthetic blobs.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::sb {

enum class BcdElement : kstd::u32 {
  NoIntegrityChecks = 0x16000048u,
  TestSigning       = 0x16000049u,
  RecoveryEnabled   = 0x16000009u,
};

struct BcdBlob {
  const kstd::u8 *data = nullptr;
  kstd::usize size = 0;
};

namespace detail {

inline kstd::u32 rd_u32(const kstd::u8 *p) noexcept
{
  return static_cast<kstd::u32>(p[0])
       | (static_cast<kstd::u32>(p[1]) << 8)
       | (static_cast<kstd::u32>(p[2]) << 16)
       | (static_cast<kstd::u32>(p[3]) << 24);
}

inline kstd::u16 rd_u16(const kstd::u8 *p) noexcept
{
  return static_cast<kstd::u16>(p[0])
       | static_cast<kstd::u16>(static_cast<kstd::u16>(p[1]) << 8);
}

inline void hex8_lower(kstd::u32 v, char out[9]) noexcept
{
  static constexpr char kHex[] = "0123456789abcdef";
  for (int i = 7; i >= 0; --i) {
    out[i] = kHex[v & 0xFu];
    v >>= 4;
  }
  out[8] = '\0';
}

inline bool eq_ascii_ci(const kstd::u8 *a, kstd::usize alen, const char *b) noexcept
{
  kstd::usize i = 0;
  for (; i < alen && b[i] != '\0'; ++i) {
    char ca = static_cast<char>(a[i]);
    char cb = b[i];
    if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca + ('a' - 'A'));
    if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb + ('a' - 'A'));
    if (ca != cb) return false;
  }
  return i == alen && b[i] == '\0';
}

/** Walk allocated cells in a regf hive (hbin starting at 0x1000) to locate an
    "nk" key named <8-hex-digit element id> and read its "Element" vk value. */
inline bool bcd_find_in_regf(const BcdBlob &blob, BcdElement element, kstd::u64 *out) noexcept
{
  constexpr kstd::usize kBaseBlock = 0x1000;
  constexpr kstd::usize kHbinHdr   = 0x20;
  if (blob.size < kBaseBlock + kHbinHdr) return false;
  if (blob.data[0] != 'r' || blob.data[1] != 'e' || blob.data[2] != 'g' || blob.data[3] != 'f') {
    return false;
  }
  if (blob.data[kBaseBlock] != 'h' || blob.data[kBaseBlock + 1] != 'b' ||
      blob.data[kBaseBlock + 2] != 'i' || blob.data[kBaseBlock + 3] != 'n') {
    return false;
  }

  char want_name[9];
  hex8_lower(static_cast<kstd::u32>(element), want_name);

  /* Scan hbin cells starting at 0x1020 for matching nk key with a value list. */
  kstd::usize pos = kBaseBlock + kHbinHdr;
  while (pos + 8 <= blob.size) {
    const kstd::i32 raw_sz = static_cast<kstd::i32>(rd_u32(blob.data + pos));
    if (raw_sz == 0) break;
    const kstd::usize csz = static_cast<kstd::usize>(raw_sz < 0 ? -raw_sz : raw_sz);
    if (csz < 8 || csz > blob.size - pos) break;

    if (raw_sz < 0 && csz >= 80 && blob.data[pos + 4] == 'n' && blob.data[pos + 5] == 'k') {
      const kstd::u8 *nk = blob.data + pos + 4; /* nk record starts after 4-byte cell size */
      const kstd::u16 name_len = rd_u16(nk + 72);
      if (76u + name_len <= csz - 4 && eq_ascii_ci(nk + 76, name_len, want_name)) {
        const kstd::u32 val_count = rd_u32(nk + 36);
        const kstd::u32 vlist_off = rd_u32(nk + 40);
        if (val_count > 0 && vlist_off != 0xFFFFFFFFu &&
            kBaseBlock + vlist_off + 8 <= blob.size) {
          const kstd::u32 vk_rel = rd_u32(blob.data + kBaseBlock + vlist_off + 4);
          if (vk_rel != 0xFFFFFFFFu && kBaseBlock + vk_rel + 24 <= blob.size) {
            const kstd::u8 *vk = blob.data + kBaseBlock + vk_rel + 4;
            if (vk[0] == 'v' && vk[1] == 'k') {
              const kstd::u32 dlen = rd_u32(vk + 4);
              const kstd::u32 doff = rd_u32(vk + 8);
              if ((dlen & 0x80000000u) != 0) {
                const kstd::u32 sz = dlen & 0x7FFFFFFFu;
                const kstd::u64 mask = (sz == 0 || sz >= 4) ? 0xFFFFFFFFull : ((1ull << (sz * 8)) - 1ull);
                *out = static_cast<kstd::u64>(doff) & mask;
                return true;
              }
              if (doff != 0xFFFFFFFFu && kBaseBlock + doff + 5 <= blob.size) {
                *out = blob.data[kBaseBlock + doff + 4];
                return true;
              }
            }
          }
        }
      }
    }
    pos += csz;
  }
  return false;
}

} // namespace detail

/**
 * @brief Look up a BCD element value in either a real regf hive or a raw
 *        8-byte (id, value) test blob.
 */
inline bool bcd_find(const BcdBlob &blob, BcdElement element, kstd::u64 *out) noexcept
{
  if (blob.data == nullptr || out == nullptr || blob.size < 8) return false;
  if (blob.size >= 0x1020 && blob.data[0] == 'r' && blob.data[1] == 'e' &&
      blob.data[2] == 'g' && blob.data[3] == 'f') {
    return detail::bcd_find_in_regf(blob, element, out);
  }
  const kstd::u32 want = static_cast<kstd::u32>(element);
  for (kstd::usize i = 0; i + 8 <= blob.size; i += 4) {
    const kstd::u32 id = detail::rd_u32(blob.data + i);
    if (id != want) continue;
    *out = static_cast<kstd::u64>(detail::rd_u32(blob.data + i + 4));
    return true;
  }
  return false;
}

} // namespace hp::sb
