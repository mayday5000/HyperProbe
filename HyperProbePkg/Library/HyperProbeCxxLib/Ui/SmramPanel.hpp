/**
 * @file    SmramPanel.hpp
 * @brief   SMRAM inspection panel: read, write, and export to the UEFI FS.
 *
 * The panel holds one range. Read fills the buffer from a memory accessor
 * the caller supplies. Write pushes the buffer back. Export records a
 * UEFI file-system path so the dump can be read after the debug session.
 *
 * The accessor is a function pointer so host tests can supply a fake
 * SMRAM without linking firmware code.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::ui {

/** Read @p len bytes at @p pa into @p dst. Return false on a fault. */
using SmramReadFn = bool (*)(kstd::u64 pa, void *dst, kstd::usize len, void *ctx);

/** Write @p len bytes at @p pa from @p src. Return false on a fault. */
using SmramWriteFn = bool (*)(kstd::u64 pa, const void *src, kstd::usize len, void *ctx);

struct SmramRange {
  kstd::u64 base = 0;
  kstd::usize length = 0;
};

/**
 * @brief One SMRAM window the user can read, edit, and export.
 */
class SmramPanel {
public:
  static constexpr kstd::usize kCap = 256;

  constexpr bool visible() const noexcept { return visible_; }
  constexpr void show() noexcept { visible_ = true; }
  constexpr void hide() noexcept { visible_ = false; }

  constexpr SmramRange range() const noexcept { return range_; }
  constexpr kstd::usize filled() const noexcept { return filled_; }
  constexpr bool dirty() const noexcept { return dirty_; }
  constexpr const char *export_path() const noexcept { return export_path_; }

  /**
   * @brief Read @p length bytes at @p base through @p read.
   *        Length is clamped to kCap. Returns false if the read fails.
   */
  bool read_range(kstd::u64 base, kstd::usize length, SmramReadFn read, void *ctx) noexcept
  {
    if (read == nullptr || length == 0) return false;
    if (length > kCap) length = kCap;

    if (!read(base, buffer_, length, ctx)) return false;

    range_.base = base;
    range_.length = length;
    filled_ = length;
    dirty_ = false;
    visible_ = true;
    return true;
  }

  /**
   * @brief Overwrite one byte in the panel buffer. Marks the panel dirty
   *        so a later write_back is required to push it to SMRAM.
   */
  constexpr bool poke(kstd::usize offset, kstd::u8 value) noexcept
  {
    if (offset >= filled_) return false;
    buffer_[offset] = value;
    dirty_ = true;
    return true;
  }

  /**
   * @brief Write the panel buffer back through @p write.
   */
  bool write_back(SmramWriteFn write, void *ctx) noexcept
  {
    if (write == nullptr || filled_ == 0) return false;
    if (!write(range_.base, buffer_, filled_, ctx)) return false;
    dirty_ = false;
    return true;
  }

  /**
   * @brief Record a UEFI file-system path for the export.
   *        The firmware writer uses this path after the session.
   *        Returns false if @p path is empty.
   */
  constexpr bool set_export_path(const char *path) noexcept
  {
    if (path == nullptr || path[0] == '\0') return false;
    kstd::usize i = 0;
    for (; path[i] != '\0' && i + 1 < sizeof(export_path_); ++i) {
      export_path_[i] = path[i];
    }
    export_path_[i] = '\0';
    export_ready_ = filled_ > 0;
    return export_ready_;
  }

  constexpr bool export_ready() const noexcept { return export_ready_ && filled_ > 0; }
  constexpr const kstd::u8 *bytes() const noexcept { return buffer_; }

private:
  bool visible_ = false;
  bool dirty_ = false;
  bool export_ready_ = false;
  SmramRange range_{};
  kstd::usize filled_ = 0;
  kstd::u8 buffer_[kCap]{};
  char export_path_[96]{};
};

} // namespace hp::ui
