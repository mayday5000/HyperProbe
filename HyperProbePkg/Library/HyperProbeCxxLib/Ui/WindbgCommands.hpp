/**
 * @file    WindbgCommands.hpp
 * @brief   Inspection commands offered by the disassembly command panel.
 *
 * The common set is always available. When the guest is detected as
 * Windows, the NT set is appended. Commands are data, not parsers: the
 * panel lists them and the debugger backend interprets the ones it knows.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::ui {

enum class GuestOs : kstd::u8 {
  Unknown = 0,
  Linux,
  Windows
};

struct Command {
  const char *name;
  const char *help;
  bool windows_only;
};

/**
 * Common inspection commands, in the order the panel lists them.
 * Names follow WinDbg so a user who knows that debugger can type them.
 */
inline constexpr Command kCommonCommands[] = {
    {"r", "show registers", false},
    {"u", "unassemble at the current IP", false},
    {"db", "dump bytes", false},
    {"dw", "dump words", false},
    {"dd", "dump dwords", false},
    {"dq", "dump qwords", false},
    {"k", "stack trace", false},
    {"bp", "set a breakpoint", false},
    {"bl", "list breakpoints", false},
    {"bc", "clear a breakpoint", false},
    {"g", "go / continue", false},
    {"p", "step over", false},
    {"t", "step into", false},
    {"lm", "list modules", false},
};

/**
 * Windows / NT commands. Shown only when the guest is Windows.
 */
inline constexpr Command kWindowsCommands[] = {
    {"!process", "current EPROCESS and thread list", true},
    {"!thread", "current ETHREAD", true},
    {"!peb", "process environment block", true},
    {"!teb", "thread environment block", true},
    {"!handle", "handle table walk", true},
    {"!object", "object manager lookup", true},
    {"!drvobj", "driver object", true},
    {"!devobj", "device object", true},
    {"!irp", "I/O request packet", true},
    {"!pool", "pool allocation", true},
    {"dt nt!_EPROCESS", "dump EPROCESS layout", true},
    {"dt nt!_KPCR", "dump KPCR", true},
};

constexpr kstd::usize common_command_count() noexcept
{
  return sizeof(kCommonCommands) / sizeof(kCommonCommands[0]);
}

constexpr kstd::usize windows_command_count() noexcept
{
  return sizeof(kWindowsCommands) / sizeof(kWindowsCommands[0]);
}

/**
 * @brief How many commands the panel should list for this guest.
 */
constexpr kstd::usize command_count_for(GuestOs os) noexcept
{
  if (os == GuestOs::Windows) {
    return common_command_count() + windows_command_count();
  }
  return common_command_count();
}

/**
 * @brief Command at index @p i for this guest. Windows commands follow
 *        the common set. Returns nullptr past the end.
 */
constexpr const Command *command_at(GuestOs os, kstd::usize i) noexcept
{
  if (i < common_command_count()) {
    return &kCommonCommands[i];
  }
  if (os != GuestOs::Windows) {
    return nullptr;
  }
  const kstd::usize win = i - common_command_count();
  if (win >= windows_command_count()) {
    return nullptr;
  }
  return &kWindowsCommands[win];
}

} // namespace hp::ui
