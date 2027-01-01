/**
 * @file    EspBootBinaries.hpp
 * @brief   EFI System Partition boot binaries.
 *
 * Available while Boot Services are up or at a firmware-stage break, which
 * is when the ESP and NVRAM can still be read. Each entry can be exported
 * to the UEFI file system, or replaced by a file chosen in the existing
 * file browser.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::sb {

enum class BootFile : kstd::u8 {
  Bootmgfw = 0,
  Bootx64,
  Bcd,
  Winload,
  Count
};

constexpr const char *boot_file_name(BootFile f) noexcept
{
  switch (f) {
    case BootFile::Bootmgfw: return "bootmgfw.efi";
    case BootFile::Bootx64: return "bootx64.efi";
    case BootFile::Bcd: return "BCD";
    case BootFile::Winload: return "winload.efi";
    case BootFile::Count: return "";
  }
  return "";
}

constexpr const char *boot_file_path(BootFile f) noexcept
{
  switch (f) {
    case BootFile::Bootmgfw: return "\\EFI\\Microsoft\\Boot\\bootmgfw.efi";
    case BootFile::Bootx64: return "\\EFI\\Boot\\bootx64.efi";
    case BootFile::Bcd: return "\\EFI\\Microsoft\\Boot\\BCD";
    case BootFile::Winload: return "\\Windows\\System32\\winload.efi";
    case BootFile::Count: return "";
  }
  return "";
}

/** True when the ESP can be read: Boot Services up, or a firmware break. */
constexpr bool esp_available(bool boot_services_up, bool firmware_break) noexcept
{
  return boot_services_up || firmware_break;
}

struct Replace {
  BootFile target = BootFile::Bootmgfw;
  char source[96] = {};
  bool pending = false;
};

/**
 * @brief Catalog of the four boot binaries, with export and replace.
 */
class EspCatalog {
public:
  constexpr bool open(bool boot_services_up, bool firmware_break) noexcept
  {
    available_ = esp_available(boot_services_up, firmware_break);
    visible_ = available_;
    return available_;
  }

  constexpr bool visible() const noexcept { return visible_; }
  constexpr bool available() const noexcept { return available_; }
  constexpr void close() noexcept { visible_ = false; }

  constexpr kstd::usize count() const noexcept
  {
    return static_cast<kstd::usize>(BootFile::Count);
  }

  constexpr BootFile file_at(kstd::usize i) const noexcept
  {
    return static_cast<BootFile>(i);
  }

  /**
   * @brief Record an export path for one binary. Returns false if the
   *        catalog is not available or the path is empty.
   */
  constexpr bool export_to(BootFile f, const char *path) noexcept
  {
    const kstd::usize idx = static_cast<kstd::usize>(f);
    if (!available_ || idx >= static_cast<kstd::usize>(BootFile::Count) ||
        path == nullptr || path[0] == '\0') return false;
    copy(export_path_[idx], path);
    return true;
  }

  constexpr const char *export_path(BootFile f) const noexcept
  {
    const kstd::usize idx = static_cast<kstd::usize>(f);
    if (idx >= static_cast<kstd::usize>(BootFile::Count)) return "";
    return export_path_[idx];
  }

  /**
   * @brief Stage a live replace. @p source is a file the user picked in
   *        the existing UEFI file-system browser.
   */
  constexpr bool replace_with(BootFile target, const char *source) noexcept
  {
    if (!available_ || source == nullptr || source[0] == '\0') return false;
    replace_.target = target;
    copy(replace_.source, source);
    replace_.pending = true;
    return true;
  }

  constexpr const Replace &pending_replace() const noexcept { return replace_; }

private:
  constexpr void copy(char *dst, const char *src) noexcept
  {
    kstd::usize i = 0;
    for (; src[i] != '\0' && i + 1 < 96; ++i) dst[i] = src[i];
    dst[i] = '\0';
  }

  bool visible_ = false;
  bool available_ = false;
  char export_path_[static_cast<kstd::usize>(BootFile::Count)][96]{};
  Replace replace_{};
};

} // namespace hp::sb
