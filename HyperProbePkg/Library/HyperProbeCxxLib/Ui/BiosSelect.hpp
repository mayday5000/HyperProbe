/**
 * @file    BiosSelect.hpp
 * @brief   BIOS file selection and when it may be changed.
 *
 * The BIOS file (OVMF / platform firmware) is chosen by the host before
 * QEMU starts. HyperProbe is already running inside that firmware, so the
 * UI can record a new path for the next launch but cannot swap the
 * firmware that is executing.
 *
 * What can change, and when:
 *
 *   Host scripts (run-qemu.sh, labs)
 *     Always. They pass -bios / pflash before the machine starts.
 *
 *   UI, Boot Services still up, no guest launched
 *     The user may pick a new BIOS path and a new OS/EFI/kernel target.
 *     The BIOS path is stored for the next host launch. The OS target
 *     can still be StartImage'd in this session.
 *
 *   UI, after ExitBootServices or a guest is running
 *     Neither the BIOS path nor the running image can be applied.
 *     A cold or warm reboot returns to firmware; the new BIOS path is
 *     used only if the host relaunches QEMU with it.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::ui {

enum class ChangeWhen : kstd::u8 {
  HostScript = 0,     ///< before QEMU starts
  BeforeGuest,        ///< Boot Services up, nothing StartImage'd
  AfterGuest          ///< guest owns the machine
};

struct BiosChoice {
  char path[96] = {};
  bool set = false;
};

/**
 * @brief True when the UI may record a new BIOS path.
 *        Recording is allowed before the guest launches. Applying it
 *        always requires a host relaunch.
 */
constexpr bool can_record_bios(ChangeWhen when) noexcept
{
  return when == ChangeWhen::HostScript || when == ChangeWhen::BeforeGuest;
}

/** True when the recorded path will take effect without a host relaunch. */
constexpr bool bios_applies_now(ChangeWhen when) noexcept
{
  /* Never from inside the running firmware. */
  return when == ChangeWhen::HostScript;
}

/** OS / EFI / kernel target can still be launched in this session. */
constexpr bool can_change_os_target(ChangeWhen when) noexcept
{
  return when == ChangeWhen::HostScript || when == ChangeWhen::BeforeGuest;
}

constexpr const char *change_when_name(ChangeWhen when) noexcept
{
  switch (when) {
    case ChangeWhen::HostScript: return "host script, before QEMU starts";
    case ChangeWhen::BeforeGuest: return "UI, Boot Services up, no guest yet";
    case ChangeWhen::AfterGuest: return "guest running; reboot, then relaunch";
  }
  return "";
}

class BiosPicker {
public:
  constexpr bool visible() const noexcept { return visible_; }
  constexpr void open() noexcept { visible_ = true; }
  constexpr void close() noexcept { visible_ = false; }

  /**
   * @brief Record a BIOS path chosen from the file browser.
   *        Returns false when the current situation does not allow it.
   */
  constexpr bool select(const char *path, ChangeWhen when) noexcept
  {
    if (!can_record_bios(when) || path == nullptr || path[0] == '\0') return false;
    kstd::usize i = 0;
    for (; path[i] != '\0' && i + 1 < sizeof(choice_.path); ++i) {
      choice_.path[i] = path[i];
    }
    choice_.path[i] = '\0';
    choice_.set = true;
    applies_now_ = bios_applies_now(when);
    return true;
  }

  /** @brief Clear the recorded BIOS override back to default OVMF. */
  constexpr void clear() noexcept
  {
    choice_.path[0] = '\0';
    choice_.set = false;
    applies_now_ = false;
  }

  constexpr const BiosChoice &choice() const noexcept { return choice_; }
  constexpr bool applies_now() const noexcept { return applies_now_; }

private:
  bool visible_ = false;
  bool applies_now_ = false;
  BiosChoice choice_{};
};

} // namespace hp::ui
