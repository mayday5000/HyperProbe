/**
 * @file    DisasmView.hpp
 * @brief   Disassembly mode: top-bar options, side watch panel, bottom
 *          command panel.
 *
 * When disassembly mode is on:
 *   - the top bar gains extra options (Watch, Commands, Registers)
 *   - the watch panel is a side pane, shown only when Watch is on
 *   - the command panel is always visible at the bottom
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include "SmmCommands.hpp"
#include "UiModel.hpp"
#include "WindbgCommands.hpp"
#include <kstd/kstd.hpp>

namespace hp::ui {

struct WatchEntry {
  char expression[48] = {};
  kstd::u64 value = 0;
  bool valid = false;
};

/**
 * @brief Layout and contents of the disassembly window.
 */
class DisasmView {
public:
  constexpr bool active() const noexcept { return active_; }
  constexpr void activate() noexcept { active_ = true; }
  constexpr void deactivate() noexcept { active_ = false; }

  /** Watch pane is only meaningful while disassembly mode is on. */
  constexpr bool watch_visible() const noexcept { return active_ && watch_on_; }
  constexpr void toggle_watch() noexcept { watch_on_ = !watch_on_; }

  /** Command panel is always on in disassembly mode. */
  constexpr bool commands_visible() const noexcept { return active_; }

  constexpr GuestOs guest() const noexcept { return guest_; }
  constexpr void set_guest(GuestOs os) noexcept { guest_ = os; }

  /**
   * @brief SMM commands appear on the top bar only while the break is in
   *        ring -2 and disassembly mode is on.
   */
  constexpr bool smm_commands_visible(Ring ring) const noexcept
  {
    return active_ && ring == Ring::Smm;
  }

  constexpr kstd::usize smm_count() const noexcept { return smm_command_count(); }
  constexpr const Command *smm_command_at(kstd::usize i) const noexcept
  {
    return smm_command(i);
  }

  /**
   * @brief Run a command by name. "r" fills @p regs through @p reader.
   *        Returns the number of registers filled, or 0 when the command
   *        is unknown or the reader rejects.
   */
  template <class Reader>
  kstd::usize execute(const char *name, Reader reader, kstd::u64 *regs, kstd::usize cap) noexcept
  {
    if (name == nullptr || regs == nullptr) return 0;
    if (name[0] == 'r' && name[1] == '\0') {
      kstd::usize filled = 0;
      for (kstd::usize i = 0; i < cap && i < 16; ++i) {
        if (!reader(i, &regs[i])) break;
        filled += 1;
      }
      return filled;
    }
    return 0;
  }

  constexpr kstd::usize command_count() const noexcept
  {
    return command_count_for(guest_);
  }

  constexpr const Command *command(kstd::usize i) const noexcept
  {
    return command_at(guest_, i);
  }

  /**
   * @brief Add a watch. Returns false when the pane is full or the
   *        expression is empty.
   */
  constexpr bool add_watch(const char *expression) noexcept
  {
    if (expression == nullptr || expression[0] == '\0') return false;
    if (watch_n_ >= kWatchCap) return false;

    WatchEntry &entry = watches_[watch_n_++];
    kstd::usize i = 0;
    for (; expression[i] != '\0' && i + 1 < sizeof(entry.expression); ++i) {
      entry.expression[i] = expression[i];
    }
    entry.expression[i] = '\0';
    entry.valid = false;
    entry.value = 0;
    return true;
  }

  /**
   * @brief Evaluate watches that are a bare hex address. @p reader returns
   *        false when the address cannot be read; that watch stays invalid.
   */
  template <class Reader>
  kstd::usize evaluate(Reader reader) noexcept
  {
    kstd::usize filled = 0;
    for (kstd::usize i = 0; i < watch_n_; ++i) {
      kstd::u64 addr = 0;
      const char *p = watches_[i].expression;
      if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
      bool ok = true;
      bool any_digit = false;
      for (; *p != '\0'; ++p) {
        kstd::u64 d;
        if (*p >= '0' && *p <= '9') d = static_cast<kstd::u64>(*p - '0');
        else if (*p >= 'a' && *p <= 'f') d = static_cast<kstd::u64>(*p - 'a' + 10);
        else if (*p >= 'A' && *p <= 'F') d = static_cast<kstd::u64>(*p - 'A' + 10);
        else { ok = false; break; }
        any_digit = true;
        addr = (addr << 4) | d;
      }
      if (!ok || !any_digit) { watches_[i].valid = false; continue; }
      kstd::u64 value = 0;
      if (reader(addr, &value, sizeof(value))) {
        watches_[i].value = value;
        watches_[i].valid = true;
        filled += 1;
      } else {
        watches_[i].valid = false;
      }
    }
    return filled;
  }

  constexpr kstd::usize watch_count() const noexcept { return watch_n_; }
  const WatchEntry &watch(kstd::usize i) const noexcept
  {
    static const WatchEntry kEmpty{};
    if (i >= watch_n_) return kEmpty;
    return watches_[i];
  }

private:
  static constexpr kstd::usize kWatchCap = 8;

  bool active_ = false;
  bool watch_on_ = false;
  GuestOs guest_ = GuestOs::Unknown;
  WatchEntry watches_[kWatchCap]{};
  kstd::usize watch_n_ = 0;
};

} // namespace hp::ui
