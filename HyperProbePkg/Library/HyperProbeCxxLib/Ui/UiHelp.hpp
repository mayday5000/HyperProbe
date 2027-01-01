/**
 * @file    UiHelp.hpp
 * @brief   Help catalog for the whole UI, including the command panel.
 *
 * F1 opens help from any tab. The catalog is data so the firmware can
 * render it and host tests can check that every function is documented.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::ui {

struct HelpTopic {
  const char *key;      ///< shortcut or command that opens this topic
  const char *title;
  const char *body;
};

/**
 * Topics, in the order the help panel lists them.
 * Covers navigation, transport, breakpoints, disassembly, watch, commands,
 * Secure Boot, and SMRAM.
 */
inline constexpr HelpTopic kHelpTopics[] = {
    {"F1", "Help",
     "Open this panel from any tab. Esc closes it."},
    {"1-0", "Tabs",
     "1:Overview, 2:Boot, 3:CPU, 4:Kernel, 5:Memory, 6:SMM, 7:Breakpoints, 8:Settings, 9:Log, 0:Secure Boot."},
    {"F5", "Play",
     "Resume the guest. Stops again on the next armed break-on-entry."},
    {"F6", "Stop",
     "Halt the guest and keep the current ring and instruction."},
    {"7", "Breakpoints",
     "Open tab 7 to arm break-on-entry for rings -3..3, VTL 0/1, or Windows Session #."},
    {"A", "Target arch",
     "Cycle target architecture (x86_64/aarch64/riscv64/riscv32/armv7) in Boot or Settings."},
    {"s", "Save config",
     "Persist target_arch, target_file, bios_image, VMM, and [break] rules to hyperprobe.toml."},
    {"Ring", "Ring legend",
     "-3 ME/PSP, -2 SMM, -1 hypervisor, 0 kernel, 1 and 2 drivers, 3 user."},
    {"VTL", "VTL / Session",
     "Top bar right of Ring shows VTL 0/1 (HvCallEnterVtl/ReturnFromVtl) and Windows Session # once Session Manager runs. "
     "Tab 7 Breakpoints and hp> bp-vtl / bp-session arm breaks on VTL 0, VTL 1, Session 0, or any Session #."},
    {"F4", "Disassembly",
     "Open the disassembly window. Watch (w) toggles the side pane; command panel stays visible at the bottom."},
    {"w", "Watch",
     "In disassembly mode, toggle the side watch pane. Up to 8 expressions."},
    {"?", "Command help",
     "In the command panel, list every inspection command for the current guest."},
    {"r/u/db", "Inspection",
     "r registers, u unassemble, db/dw/dd/dq dump memory, k stack, bp/bl/bc breakpoints."},
    {"g/p/t", "Stepping",
     "g continue, p step over, t step into. Same names as WinDbg."},
    {"NT", "Windows commands",
     "When the guest is Windows: !process, !thread, !peb, !teb, !handle, dt nt!_EPROCESS."},
    {"SMM", "SMM commands",
     "When the break is in ring -2: smbase, smram, smi-count, save-state, smram-read, smram-write, smram-export."},
    {"m", "SMRAM panel",
     "Read, write, and export an SMRAM range to the UEFI file system."},
    {"SB", "Secure Boot",
     "Overview shows PK, KEK, db, dbx, shim MOK, SBAT, and whether a TPM 2.0 is present."},
    {"f", "File browser",
     "Top bar. Lists UEFI volumes and files. Exit closes the panel without a selection."},
    {"B", "BIOS file",
     "Pick a BIOS/OVMF image (.fd/.rom/.bin) in B or Settings, then press s to save to hyperprobe.toml. "
     "Host scripts (--config / --bios) apply it on the next QEMU launch."},
    {"OS", "OS target",
     "ISO, EFI, or kernel path. Changeable in the UI while Boot Services are up and no image has started. "
     "After the guest runs, only a reboot returns control."},
    {"R", "Reboot",
     "Open the Reboot menu (cold or warm boot via ResetSystem)."},
    {"U", "Rollback",
     "Roll back staged config changes to the previous saved settings."},
    {"F10", "UEFI shell",
     "Enter opens a large shell panel under the top bar. The menu is not replaced. "
     "PageUp and PageDown scroll the output. Esc or F10 exits back to the menu."},
    {"n", "NT structures",
     "In debugging mode, when the guest is Windows: a window lists _EPROCESS, _KPCR, and _PEB. "
     "Tab and Shift-Tab move between fields. Enter edits the current field. "
     "x exports the structure to a file on the UEFI file system."},
    {"i", "System info",
     "Top bar. Shows processor brand, architecture, CPU count, physical memory, and BIOS vendor and version."},
    {"L", "Linux debug",
     "Synthetic and live Linux session: linux_banner version, KASLR slide, and the task_struct list. "
     "A cycle in tasks.next ends the walk."},
    {"A", "AMD SMM",
     "On AMD: SMM_ADDR and SMM_MASK (MSR C001_0112/0113) give the TSeg window. "
     "HWCR.SMMLOCK freezes it. The panel shows whether an address is inside TSeg and the SMI count."},
    {"M", "SMRAM analyzer",
     "Opens a panel with the SMRAM window. Choose a structure, Tab through its fields, "
     "edit field bytes, then F5 Play applies them and shows the effect. "
     "Intel offers save-state, smrr, and smi. AMD offers save-state, tseg, and smi."},
    {"E", "ESP binaries",
     "When Boot Services are up or at a firmware break: bootmgfw.efi, bootx64.efi, BCD, and winload.efi. "
     "Export writes a copy to the UEFI file system. Replace uses the file browser to pick a new file."},
    {"K", "NVRAM keys",
     "PK, KEK, db, and dbx. Export each to the UEFI file system, or replace one from a file chosen in the browser."},
    {"D", "db analyzer",
     "Lists db or dbx signature entries. Export the list, import a new key, then update applies it."},
    {"C", "BCD analyzer",
     "Shows nointegritychecks, testsigning, and recoveryenabled. Change a value and apply it."},
};

constexpr kstd::usize help_topic_count() noexcept
{
  return sizeof(kHelpTopics) / sizeof(kHelpTopics[0]);
}

constexpr const HelpTopic *help_topic(kstd::usize i) noexcept
{
  if (i >= help_topic_count()) return nullptr;
  return &kHelpTopics[i];
}

/**
 * @brief Help panel state. F1 toggles it.
 */
class HelpPanel {
public:
  constexpr bool visible() const noexcept { return visible_; }
  constexpr void toggle() noexcept { visible_ = !visible_; }
  constexpr void show() noexcept { visible_ = true; }
  constexpr void hide() noexcept { visible_ = false; }

  constexpr kstd::usize count() const noexcept { return help_topic_count(); }
  constexpr const HelpTopic *topic(kstd::usize i) const noexcept { return help_topic(i); }

private:
  bool visible_ = false;
};

} // namespace hp::ui
