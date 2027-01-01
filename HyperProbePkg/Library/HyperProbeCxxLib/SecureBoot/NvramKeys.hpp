/**
 * @file    NvramKeys.hpp
 * @brief   UEFI NVRAM Secure Boot key stores: PK, KEK, db, dbx.
 *
 * These live in NVRAM, not on the ESP. The panel can export each one to
 * the UEFI file system, and can stage a live replace from a file the user
 * picked in the existing file browser.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::sb {

enum class KeyStore : kstd::u8 {
  Pk = 0,
  Kek,
  Db,
  Dbx,
  Count
};

constexpr const char *key_store_name(KeyStore k) noexcept
{
  switch (k) {
    case KeyStore::Pk: return "PK";
    case KeyStore::Kek: return "KEK";
    case KeyStore::Db: return "db";
    case KeyStore::Dbx: return "dbx";
    case KeyStore::Count: return "";
  }
  return "";
}

struct KeyExport {
  KeyStore store = KeyStore::Pk;
  char path[96] = {};
  bool set = false;
};

class NvramPanel {
public:
  constexpr bool open(bool available) noexcept
  {
    available_ = available;
    visible_ = available;
    return available;
  }

  constexpr bool visible() const noexcept { return visible_; }
  constexpr void close() noexcept { visible_ = false; }

  constexpr kstd::usize count() const noexcept
  {
    return static_cast<kstd::usize>(KeyStore::Count);
  }

  constexpr bool export_to(KeyStore k, const char *path) noexcept
  {
    const kstd::usize idx = static_cast<kstd::usize>(k);
    if (!available_ || idx >= static_cast<kstd::usize>(KeyStore::Count) ||
        path == nullptr || path[0] == '\0') return false;
    KeyExport &e = exports_[idx];
    e.store = k;
    copy(e.path, path);
    e.set = true;
    return true;
  }

  const KeyExport &exported(KeyStore k) const noexcept
  {
    static const KeyExport kEmpty{};
    const kstd::usize idx = static_cast<kstd::usize>(k);
    if (idx >= static_cast<kstd::usize>(KeyStore::Count)) return kEmpty;
    return exports_[idx];
  }

  /** Stage a replace of a key store from a browser-selected file. */
  constexpr bool replace_with(KeyStore k, const char *source) noexcept
  {
    if (!available_ || source == nullptr || source[0] == '\0') return false;
    replace_store_ = k;
    copy(replace_source_, source);
    replace_pending_ = true;
    return true;
  }

  constexpr bool replace_pending() const noexcept { return replace_pending_; }
  constexpr KeyStore replace_store() const noexcept { return replace_store_; }
  constexpr const char *replace_source() const noexcept { return replace_source_; }

private:
  constexpr void copy(char *dst, const char *src) noexcept
  {
    kstd::usize i = 0;
    for (; src[i] != '\0' && i + 1 < 96; ++i) dst[i] = src[i];
    dst[i] = '\0';
  }

  bool visible_ = false;
  bool available_ = false;
  KeyExport exports_[static_cast<kstd::usize>(KeyStore::Count)]{};
  bool replace_pending_ = false;
  KeyStore replace_store_ = KeyStore::Pk;
  char replace_source_[96]{};
};

} // namespace hp::sb
