/**
 * @file    FsBrowser.hpp
 * @brief   Multi-volume attached UEFI file-system browser model.
 *
 * Supports live navigation across all attached EFI_SIMPLE_FILE_SYSTEM_PROTOCOL
 * volumes (fs0:, fs1:, USB, NVMe, CD/ISO partitions):
 *   - Volume root list (volume_index == kVolumeList)
 *   - Directory descent & parent ascent ([..] / Backspace)
 *   - Up to 128 entries per directory with sliding viewport scrolling
 *   - Canonical fsN:\dir\file path builder for boot targets, configs, BIOS, SB
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::ui {

struct FsEntry {
  char       name[64]     = {};
  char       label[48]    = {};
  kstd::u64  size         = 0;
  bool       directory    = false;
  bool       selectable   = false;   ///< a file the user can pick as target / config / BIOS
  bool       is_volume    = false;   ///< top-level attached UEFI volume (fs0:, fs1:, ...)
  bool       is_parent    = false;   ///< synthetic ".." entry to ascend directory / back to volumes
  kstd::u32  volume_index = 0;
};

/**
 * @brief Interactive UEFI filesystem browser with sliding viewport & path stack.
 */
class FsBrowser {
public:
  static constexpr kstd::usize kCap        = 128;
  static constexpr kstd::u32   kVolumeList = 0xFFFFFFFFu;

  constexpr bool visible() const noexcept { return visible_; }
  constexpr void open() noexcept { visible_ = true; exit_requested_ = false; }
  constexpr void request_exit() noexcept { exit_requested_ = true; }
  constexpr bool exit_requested() const noexcept { return exit_requested_; }
  constexpr void close() noexcept { visible_ = false; exit_requested_ = false; }

  constexpr void set_viewport_rows(kstd::usize rows) noexcept
  {
    viewport_rows_ = rows > 0 ? rows : 1;
    clamp_scroll();
  }

  constexpr kstd::usize viewport_rows() const noexcept { return viewport_rows_; }
  constexpr kstd::usize scroll_offset() const noexcept { return scroll_; }
  constexpr kstd::u32   volume_index() const noexcept { return volume_index_; }
  constexpr bool        in_volume_list() const noexcept { return volume_index_ == kVolumeList; }
  constexpr const char *cwd() const noexcept { return cwd_; }

  constexpr void set_location(kstd::u32 vol_idx, const char *dir_path) noexcept
  {
    volume_index_ = vol_idx;
    if (vol_idx == kVolumeList || dir_path == nullptr || dir_path[0] == '\0') {
      copy_str(cwd_, sizeof(cwd_), "\\");
    } else {
      copy_str(cwd_, sizeof(cwd_), dir_path);
    }
    cursor_ = 0;
    scroll_ = 0;
  }

  constexpr bool add(const char *name, bool directory, bool selectable,
                     kstd::u64 size = 0, bool is_volume = false, bool is_parent = false,
                     kstd::u32 vol_idx = 0, const char *label = nullptr) noexcept
  {
    if (name == nullptr || name[0] == '\0' || count_ >= kCap) return false;
    FsEntry &e = entries_[count_++];
    e = FsEntry{};
    copy_str(e.name, sizeof(e.name), name);
    if (label != nullptr) copy_str(e.label, sizeof(e.label), label);
    e.size         = size;
    e.directory    = directory;
    e.selectable   = selectable;
    e.is_volume    = is_volume;
    e.is_parent    = is_parent;
    e.volume_index = vol_idx;
    return true;
  }

  constexpr void clear() noexcept { count_ = 0; cursor_ = 0; scroll_ = 0; }
  constexpr kstd::usize count() const noexcept { return count_; }

  const FsEntry &entry(kstd::usize i) const noexcept
  {
    static const FsEntry kEmpty{};
    if (i >= count_) return kEmpty;
    return entries_[i];
  }

  constexpr void move(kstd::i32 delta) noexcept
  {
    if (count_ == 0) return;
    const kstd::i32 next = static_cast<kstd::i32>(cursor_) + delta;
    if (next < 0) cursor_ = 0;
    else if (static_cast<kstd::usize>(next) >= count_) cursor_ = count_ - 1;
    else cursor_ = static_cast<kstd::usize>(next);
    clamp_scroll();
  }

  constexpr kstd::usize cursor() const noexcept { return cursor_; }

  /** Current entry regardless of type (volume, parent, directory, or file). */
  constexpr const FsEntry *current_entry() const noexcept
  {
    if (count_ == 0) return nullptr;
    return &entries_[cursor_];
  }

  /** Current entry if it is a selectable file. nullptr otherwise. */
  constexpr const FsEntry *selection() const noexcept
  {
    if (count_ == 0) return nullptr;
    const FsEntry &e = entries_[cursor_];
    return e.selectable ? &e : nullptr;
  }

  /** Build the directory path for descending into directory entry @p e. */
  constexpr void build_child_dir(const FsEntry &e, char *out, kstd::usize cap) const noexcept
  {
    if (out == nullptr || cap == 0) return;
    kstd::usize pos = 0;
    if (cwd_[0] == '\0' || (cwd_[0] == '\\' && cwd_[1] == '\0')) {
      append_ch(out, cap, pos, '\\');
    } else {
      append_str(out, cap, pos, cwd_);
      if (pos > 0 && out[pos - 1] != '\\') append_ch(out, cap, pos, '\\');
    }
    append_str(out, cap, pos, e.name);
    out[pos] = '\0';
  }

  /** Build parent directory (returns out_vol == kVolumeList when ascending out of root "\"). */
  constexpr void build_parent_dir(char *out, kstd::usize cap, kstd::u32 &out_vol) const noexcept
  {
    if (out == nullptr || cap == 0) return;
    if (volume_index_ == kVolumeList || cwd_[0] == '\0' || (cwd_[0] == '\\' && cwd_[1] == '\0')) {
      out_vol = kVolumeList;
      out[0]  = '\0';
      return;
    }
    out_vol = volume_index_;
    kstd::usize len = 0;
    while (cwd_[len] != '\0') ++len;
    while (len > 1 && cwd_[len - 1] == '\\') --len;
    kstd::usize slash = 0;
    for (kstd::usize i = 0; i < len; ++i) {
      if (cwd_[i] == '\\') slash = i;
    }
    if (slash == 0) {
      copy_str(out, cap, "\\");
      return;
    }
    kstd::usize n = slash < cap - 1 ? slash : cap - 1;
    for (kstd::usize i = 0; i < n; ++i) out[i] = cwd_[i];
    out[n] = '\0';
  }

  /** Build canonical firmware spec "fsN:\dir\file" (or verbatim name if not attached to a volume). */
  constexpr void build_full_spec(const FsEntry &e, char *out, kstd::usize cap) const noexcept
  {
    if (out == nullptr || cap == 0) return;
    kstd::usize pos = 0;
    if (volume_index_ != kVolumeList && !e.is_volume) {
      append_str(out, cap, pos, "fs");
      append_u32(out, cap, pos, volume_index_);
      append_ch(out, cap, pos, ':');
      if (cwd_[0] == '\0' || (cwd_[0] == '\\' && cwd_[1] == '\0')) {
        append_ch(out, cap, pos, '\\');
      } else {
        append_str(out, cap, pos, cwd_);
        if (pos > 0 && out[pos - 1] != '\\') append_ch(out, cap, pos, '\\');
      }
      append_str(out, cap, pos, e.name);
      out[pos] = '\0';
      return;
    }
    copy_str(out, cap, e.name);
  }

private:
  constexpr void clamp_scroll() noexcept
  {
    if (cursor_ < scroll_) scroll_ = cursor_;
    if (viewport_rows_ > 0 && cursor_ >= scroll_ + viewport_rows_) {
      scroll_ = cursor_ - viewport_rows_ + 1;
    }
  }

  static constexpr void copy_str(char *dst, kstd::usize cap, const char *src) noexcept
  {
    if (dst == nullptr || cap == 0) return;
    kstd::usize i = 0;
    if (src != nullptr) {
      for (; src[i] != '\0' && i + 1 < cap; ++i) dst[i] = src[i];
    }
    dst[i] = '\0';
  }

  static constexpr void append_ch(char *dst, kstd::usize cap, kstd::usize &pos, char c) noexcept
  {
    if (pos + 1 < cap) dst[pos++] = c;
  }

  static constexpr void append_str(char *dst, kstd::usize cap, kstd::usize &pos, const char *s) noexcept
  {
    if (s == nullptr) return;
    for (kstd::usize i = 0; s[i] != '\0'; ++i) append_ch(dst, cap, pos, s[i]);
  }

  static constexpr void append_u32(char *dst, kstd::usize cap, kstd::usize &pos, kstd::u32 v) noexcept
  {
    char tmp[12]{};
    kstd::usize n = 0;
    do {
      tmp[n++] = static_cast<char>('0' + (v % 10u));
      v /= 10u;
    } while (v != 0 && n < sizeof(tmp));
    while (n > 0) append_ch(dst, cap, pos, tmp[--n]);
  }

  bool        visible_        = false;
  bool        exit_requested_ = false;
  kstd::u32   volume_index_   = kVolumeList;
  char        cwd_[128]       = "\\";
  kstd::usize count_          = 0;
  kstd::usize cursor_         = 0;
  kstd::usize scroll_         = 0;
  kstd::usize viewport_rows_  = 20;
  FsEntry     entries_[kCap]{};
};

} // namespace hp::ui
