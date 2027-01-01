/**
 * @file    ShellPanel.hpp
 * @brief   UEFI shell panel that sits under the top bar.
 *
 * Enter opens a large panel. The top bar stays drawn; the menu is not
 * replaced. Exit returns to the menu that was active. Output is a ring
 * of lines so scrolling stays bounded and does not grow without limit.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::ui {

/**
 * @brief Scrollable shell output under a persistent top bar.
 */
class ShellPanel {
public:
  static constexpr kstd::usize kLineCap = 64;
  static constexpr kstd::usize kLineLen = 80;

  constexpr bool active() const noexcept { return active_; }

  /** Open the panel. The caller keeps drawing the top bar above it. */
  constexpr void enter() noexcept
  {
    active_ = true;
    scroll_ = 0;
  }

  /** Close the panel and return to the menu. Output is kept. */
  constexpr void exit() noexcept { active_ = false; }

  /** Clear all buffered shell lines and reset scroll to top. */
  constexpr void clear() noexcept
  {
    count_ = 0;
    head_ = 0;
    scroll_ = 0;
  }

  /**
   * @brief Append one line. When the buffer is full the oldest line is
   *        overwritten in place. A head index makes this O(1).
   */
  constexpr bool print(const char *line) noexcept
  {
    if (line == nullptr) return false;
    const kstd::usize slot = (head_ + count_) % kLineCap;
    copy_line(lines_[slot], line);
    if (count_ == kLineCap) head_ = (head_ + 1) % kLineCap;
    else count_ += 1;
    follow_tail();
    return true;
  }

  constexpr kstd::usize line_count() const noexcept { return count_; }

  /** Lines visible in the panel. The rest are reached by scrolling. */
  constexpr void set_view_rows(kstd::usize rows) noexcept
  {
    view_rows_ = rows == 0 ? 1 : rows;
    clamp_scroll();
  }

  constexpr kstd::usize view_rows() const noexcept { return view_rows_; }

  /**
   * @brief Scroll by @p delta lines. Positive moves toward newer lines.
   *        Clamped so the view never runs past the buffer.
   */
  constexpr void scroll(kstd::i32 delta) noexcept
  {
    const kstd::i32 next = static_cast<kstd::i32>(scroll_) + delta;
    if (next < 0) scroll_ = 0;
    else scroll_ = static_cast<kstd::usize>(next);
    clamp_scroll();
  }

  constexpr void scroll_to_end() noexcept { follow_tail(); }
  constexpr kstd::usize scroll_offset() const noexcept { return scroll_; }

  /** First line index drawn in the current view. */
  constexpr kstd::usize view_start() const noexcept { return scroll_; }

  constexpr const char *line(kstd::usize i) const noexcept
  {
    if (i >= count_) return "";
    return lines_[(head_ + i) % kLineCap];
  }

private:
  constexpr void copy_line(char *dst, const char *src) noexcept
  {
    kstd::usize i = 0;
    for (; src[i] != '\0' && i + 1 < kLineLen; ++i) dst[i] = src[i];
    dst[i] = '\0';
  }

  constexpr kstd::usize max_scroll() const noexcept
  {
    if (count_ <= view_rows_) return 0;
    return count_ - view_rows_;
  }

  constexpr void clamp_scroll() noexcept
  {
    const kstd::usize max = max_scroll();
    if (scroll_ > max) scroll_ = max;
  }

  constexpr void follow_tail() noexcept
  {
    scroll_ = max_scroll();
  }

  bool active_ = false;
  kstd::usize count_ = 0;
  kstd::usize head_ = 0;
  kstd::usize scroll_ = 0;
  kstd::usize view_rows_ = 20;
  char lines_[kLineCap][kLineLen]{};
};

} // namespace hp::ui
