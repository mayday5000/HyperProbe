/**
 * @file    SystemInfo.hpp
 * @brief   System-info panel for the top bar.
 *
 * Shows processor brand, architecture, physical memory, and BIOS version.
 * Filled by the firmware probe; host tests drive it directly.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::ui {

enum class Arch : kstd::u8 {
  Unknown = 0,
  X86_64,
  Aarch64,
  Riscv64
};

constexpr const char *arch_name(Arch a) noexcept
{
  switch (a) {
    case Arch::Unknown: return "unknown";
    case Arch::X86_64: return "x86_64";
    case Arch::Aarch64: return "aarch64";
    case Arch::Riscv64: return "riscv64";
  }
  return "unknown";
}

struct SystemInfo {
  char processor[48] = {};
  Arch arch = Arch::Unknown;
  kstd::u64 memory_bytes = 0;
  char bios_vendor[32] = {};
  char bios_version[32] = {};
  kstd::u32 cpu_count = 0;
};

class SystemInfoPanel {
public:
  constexpr bool visible() const noexcept { return visible_; }
  constexpr void toggle() noexcept { visible_ = !visible_; }
  constexpr void show() noexcept { visible_ = true; }
  constexpr void hide() noexcept { visible_ = false; }

  constexpr void set(const SystemInfo &info) noexcept { info_ = info; }
  constexpr const SystemInfo &info() const noexcept { return info_; }

  /** Memory in MiB, rounded down. */
  constexpr kstd::u64 memory_mib() const noexcept
  {
    return info_.memory_bytes >> 20;
  }

  constexpr bool complete() const noexcept
  {
    return info_.processor[0] != '\0' && info_.arch != Arch::Unknown &&
           info_.memory_bytes > 0 && info_.bios_version[0] != '\0';
  }

private:
  bool visible_ = false;
  SystemInfo info_{};
};

} // namespace hp::ui
