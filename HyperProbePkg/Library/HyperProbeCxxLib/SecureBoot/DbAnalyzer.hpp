/**
 * @file    DbAnalyzer.hpp
 * @brief   db and dbx analyzer with overflow-safe EFI_SIGNATURE_LIST parsing
 *          and 40-byte EFI_VARIABLE_AUTHENTICATION_2 header construction.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::sb {

enum class DbWhich : kstd::u8 { Db = 0, Dbx };

struct SigEntry {
  char owner[40] = {};
  char kind[16] = {};     ///< "X509", "SHA256", or "OTHER"
  bool present = false;
};

class DbAnalyzer {
public:
  static constexpr kstd::usize kCap = 16;
  static constexpr kstd::usize kAuth2HeaderSize = 40; /* EFI_TIME(16) + WIN_CERTIFICATE_UEFI_GUID(24) */

  constexpr bool open(DbWhich which) noexcept
  {
    which_ = which;
    visible_ = true;
    return true;
  }

  constexpr bool visible() const noexcept { return visible_; }
  constexpr DbWhich which() const noexcept { return which_; }
  constexpr void close() noexcept { visible_ = false; }
  constexpr void clear() noexcept { count_ = 0; dirty_ = false; updated_ = false; }

  constexpr bool add(const char *owner, const char *kind) noexcept
  {
    if (count_ >= kCap || owner == nullptr || kind == nullptr) return false;
    SigEntry &e = entries_[count_++];
    copy(e.owner, owner, sizeof(e.owner));
    copy(e.kind, kind, sizeof(e.kind));
    e.present = true;
    return true;
  }

  constexpr kstd::usize count() const noexcept { return count_; }

  const SigEntry &entry(kstd::usize i) const noexcept
  {
    static const SigEntry kEmpty{};
    if (i >= count_) return kEmpty;
    return entries_[i];
  }

  constexpr bool export_to(const char *path) noexcept
  {
    if (path == nullptr || path[0] == '\0') return false;
    copy(export_path_, path, sizeof(export_path_));
    return true;
  }

  constexpr const char *export_path() const noexcept { return export_path_; }

  constexpr bool import_key(const char *owner, const char *kind) noexcept
  {
    if (!add(owner, kind)) return false;
    dirty_ = true;
    return true;
  }

  constexpr bool dirty() const noexcept { return dirty_; }

  /**
   * @brief Overflow-safe signature counter for an EFI_SIGNATURE_LIST blob.
   *        Rejects null pointers, truncated headers, header_size > list_size - 28,
   *        zero signature sizes, and non-divisible payloads.
   */
  static kstd::usize count_signatures(const kstd::u8 *blob, kstd::usize len) noexcept
  {
    constexpr kstd::usize kListHeader = 28;
    if (blob == nullptr || len < kListHeader) return 0;

    kstd::usize off = 0;
    kstd::usize total = 0;
    while (off <= len && len - off >= kListHeader) {
      kstd::u32 list_size = 0, header_size = 0, sig_size = 0;
      for (kstd::usize b = 0; b < 4; ++b) {
        list_size   |= static_cast<kstd::u32>(blob[off + 16 + b]) << (8 * b);
        header_size |= static_cast<kstd::u32>(blob[off + 20 + b]) << (8 * b);
        sig_size    |= static_cast<kstd::u32>(blob[off + 24 + b]) << (8 * b);
      }
      if (list_size < kListHeader || list_size > len - off || sig_size == 0) return 0;
      if (header_size > list_size - kListHeader) return 0;
      const kstd::u32 body = list_size - static_cast<kstd::u32>(kListHeader) - header_size;
      if (body == 0 || (body % sig_size) != 0) return 0;
      total += body / sig_size;
      off += list_size;
    }
    return total;
  }

  /**
   * @brief Populate entries_[] from a raw EFI_SIGNATURE_LIST blob.
   *        Returns the number of entries added.
   */
  kstd::usize load_from_esl(const kstd::u8 *blob, kstd::usize len) noexcept
  {
    static constexpr kstd::u8 kX509[16] = {
      0xA1, 0x59, 0xC0, 0xA5, 0xE4, 0x94, 0xA7, 0x4A,
      0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72
    };
    static constexpr kstd::u8 kSha256[16] = {
      0x26, 0x16, 0xC4, 0xC1, 0x4C, 0x50, 0x92, 0x40,
      0xAC, 0xA9, 0x41, 0xF9, 0x36, 0x93, 0x43, 0x28
    };
    constexpr kstd::usize kListHeader = 28;
    clear();
    if (blob == nullptr || len < kListHeader) return 0;

    kstd::usize off = 0;
    kstd::usize added = 0;
    while (off <= len && len - off >= kListHeader && count_ < kCap) {
      kstd::u32 list_size = 0, header_size = 0, sig_size = 0;
      for (kstd::usize b = 0; b < 4; ++b) {
        list_size   |= static_cast<kstd::u32>(blob[off + 16 + b]) << (8 * b);
        header_size |= static_cast<kstd::u32>(blob[off + 20 + b]) << (8 * b);
        sig_size    |= static_cast<kstd::u32>(blob[off + 24 + b]) << (8 * b);
      }
      if (list_size < kListHeader || list_size > len - off || sig_size < 16) break;
      if (header_size > list_size - kListHeader) break;
      const kstd::u32 body = list_size - static_cast<kstd::u32>(kListHeader) - header_size;
      const kstd::usize n = body / sig_size;
      const char *kind = guid_eq(blob + off, kX509)   ? "X509"
                       : guid_eq(blob + off, kSha256) ? "SHA256"
                                                      : "OTHER";
      for (kstd::usize s = 0; s < n && count_ < kCap; ++s) {
        char owner_hex[33]{};
        const kstd::u8 *og = blob + off + kListHeader + header_size + s * sig_size;
        format_guid_short(og, owner_hex);
        if (add(owner_hex, kind)) ++added;
      }
      off += list_size;
    }
    return added;
  }

  /**
   * @brief Build a spec-compliant 40-byte EFI_VARIABLE_AUTHENTICATION_2 header:
   *        16-byte EFI_TIME + 24-byte WIN_CERTIFICATE_UEFI_GUID (wRevision 0x0200,
   *        wCertificateType 0x0EF1, EFI_CERT_TYPE_PKCS7_GUID).
   *        Returns 40 on success, or 0 if buf is null or cap < 40.
   */
  static kstd::usize build_auth_header(kstd::u8 *buf, kstd::usize cap,
                                       kstd::u16 year, kstd::u8 month, kstd::u8 day) noexcept
  {
    static constexpr kstd::u8 kPkcs7Guid[16] = {
      0x9D, 0xD2, 0xAF, 0x4A, 0xDF, 0x68, 0xEE, 0x49,
      0x8A, 0xA9, 0x34, 0x7D, 0x37, 0x56, 0x65, 0xA7
    };
    if (buf == nullptr || cap < kAuth2HeaderSize) return 0;
    for (kstd::usize i = 0; i < kAuth2HeaderSize; ++i) buf[i] = 0;

    /* EFI_TIME at [0..15] */
    buf[0] = static_cast<kstd::u8>(year & 0xFFu);
    buf[1] = static_cast<kstd::u8>((year >> 8) & 0xFFu);
    buf[2] = month;
    buf[3] = day;

    /* WIN_CERTIFICATE_UEFI_GUID at [16..39] */
    buf[16] = 24;   /* dwLength = 24 (header only; caller adds PKCS7 signature bytes) */
    buf[20] = 0x00; /* wRevision = 0x0200 */
    buf[21] = 0x02;
    buf[22] = 0xF1; /* wCertificateType = WIN_CERT_TYPE_EFI_GUID (0x0EF1) */
    buf[23] = 0x0E;
    for (kstd::usize i = 0; i < 16; ++i) buf[24 + i] = kPkcs7Guid[i];
    return kAuth2HeaderSize;
  }

  constexpr bool update() noexcept
  {
    if (!dirty_) return false;
    dirty_ = false;
    updated_ = true;
    return true;
  }

  constexpr bool updated() const noexcept { return updated_; }

private:
  static bool guid_eq(const kstd::u8 *a, const kstd::u8 *b) noexcept
  {
    for (kstd::usize i = 0; i < 16; ++i) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  static void format_guid_short(const kstd::u8 *g, char out[33]) noexcept
  {
    static constexpr char kHex[] = "0123456789abcdef";
    for (kstd::usize i = 0; i < 16; ++i) {
      out[i * 2]     = kHex[g[i] >> 4];
      out[i * 2 + 1] = kHex[g[i] & 0xFu];
    }
    out[32] = '\0';
  }

  constexpr void copy(char *dst, const char *src, kstd::usize cap) noexcept
  {
    kstd::usize i = 0;
    for (; src[i] != '\0' && i + 1 < cap; ++i) dst[i] = src[i];
    dst[i] = '\0';
  }

  bool visible_ = false;
  bool dirty_ = false;
  bool updated_ = false;
  DbWhich which_ = DbWhich::Db;
  kstd::usize count_ = 0;
  SigEntry entries_[kCap]{};
  char export_path_[96]{};
};

} // namespace hp::sb
