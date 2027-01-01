/**
 * @file    RebootMenu.hpp
 * @brief   Reboot menu: cold boot and warm boot.
 *
 * Cold boot asks the firmware for a full platform reset (EfiResetCold).
 * Warm boot asks for a reset that keeps some hardware state (EfiResetWarm).
 * Both are available while Runtime Services are up, including after
 * ExitBootServices. Neither one swaps the BIOS file; that still needs a
 * host relaunch.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::ui {

enum class RebootKind : kstd::u8 {
  None = 0,
  Cold,    ///< full platform reset
  Warm     ///< reset, keep some hardware state
};

constexpr const char *reboot_name(RebootKind kind) noexcept
{
  switch (kind) {
    case RebootKind::None: return "none";
    case RebootKind::Cold: return "cold boot";
    case RebootKind::Warm: return "warm boot";
  }
  return "none";
}

class RebootMenu {
public:
  constexpr bool visible() const noexcept { return visible_; }
  constexpr void open() noexcept { visible_ = true; pending_ = RebootKind::None; }
  constexpr void close() noexcept { visible_ = false; }

  constexpr void choose(RebootKind kind) noexcept { pending_ = kind; }
  constexpr RebootKind pending() const noexcept { return pending_; }

  /** True once the user has picked cold or warm. The firmware then calls ResetSystem. */
  constexpr bool confirmed() const noexcept
  {
    return pending_ == RebootKind::Cold || pending_ == RebootKind::Warm;
  }

private:
  bool visible_ = false;
  RebootKind pending_ = RebootKind::None;
};

} // namespace hp::ui
