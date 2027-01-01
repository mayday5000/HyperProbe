/**
 * @file    SmmCommands.hpp
 * @brief   Commands shown on the top bar when the break is in the SMM ring.
 *
 * These are listed only while the current ring is -2. They cover SMRAM
 * inspection and the SMM save-state area.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include "WindbgCommands.hpp"
#include <kstd/kstd.hpp>

namespace hp::ui {

inline constexpr Command kSmmCommands[] = {
    {"smbase", "current SMBASE", true},
    {"smram", "SMRAM range and lock state", true},
    {"smi-count", "SMI count since virtualization on", true},
    {"save-state", "dump the SMM save-state area", true},
    {"smram-read", "read an SMRAM range into the panel", true},
    {"smram-write", "write the panel buffer back to SMRAM", true},
    {"smram-export", "export the panel buffer to the UEFI file system", true},
};

constexpr kstd::usize smm_command_count() noexcept
{
  return sizeof(kSmmCommands) / sizeof(kSmmCommands[0]);
}

constexpr const Command *smm_command(kstd::usize i) noexcept
{
  if (i >= smm_command_count()) return nullptr;
  return &kSmmCommands[i];
}

} // namespace hp::ui
