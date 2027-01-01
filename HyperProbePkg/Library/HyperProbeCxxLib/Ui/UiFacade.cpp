/**
 * @file    UiFacade.cpp
 * @brief   Freestanding MVI C façade over the HyperProbe C++ UI models.
 *
 * Strictly freestanding: uses HpSPrint (no <cstdio>), every file-scope global
 * is constinit with a trivial destructor (0 .init_array / .fini_array entries).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#include <HyperProbe/UiFacade.h>
#include <kstd/kstd.hpp>
extern "C" size_t HpSPrint(char *Buf, size_t Size, const char *Fmt, ...);
#include "UiHelp.hpp"
#include "ShellPanel.hpp"
#include "SystemInfo.hpp"
#include "SmramAnalyzer.hpp"
#include "SmramPanel.hpp"
#include "NtInspector.hpp"
#include "RebootMenu.hpp"
#include "DisasmView.hpp"
#include "FsBrowser.hpp"
#include "BiosSelect.hpp"
#include "../SecureBoot/EspBootBinaries.hpp"
#include "../SecureBoot/NvramKeys.hpp"
#include "../SecureBoot/DbAnalyzer.hpp"
#include "../SecureBoot/BcdAnalyzer.hpp"

namespace {

/* UEFI scan codes mirrored from Ui.h (avoiding circular C header dependency). */
constexpr uint16_t kKeyUp    = 0x01;
constexpr uint16_t kKeyDown  = 0x02;
constexpr uint16_t kKeyRight = 0x03;
constexpr uint16_t kKeyLeft  = 0x04;
constexpr uint16_t kKeyPgUp  = 0x09;
constexpr uint16_t kKeyPgDn  = 0x0A;
constexpr uint16_t kKeyF5    = 0x0F;
constexpr uint16_t kKeyF10   = 0x14;
constexpr uint16_t kKeyEsc   = 0x17;

/* Single-producer / single-consumer one-shot UI effect queue (power of 2). */
constexpr size_t kEffectCap = 16;

struct EffectQueue {
  HP_UI_EFFECT items[kEffectCap]{};
  size_t head = 0;
  size_t tail = 0;

  void push(HP_UI_EFFECT_KIND kind, uint32_t idx = 0, uint64_t val = 0, const char *txt = nullptr) noexcept
  {
    const size_t next = (tail + 1) % kEffectCap;
    if (next == head) return;
    HP_UI_EFFECT &e = items[tail];
    e.kind  = kind;
    e.index = idx;
    e.value = val;
    size_t i = 0;
    if (txt != nullptr) {
      for (; txt[i] != '\0' && i + 1 < sizeof(e.text); ++i) e.text[i] = txt[i];
    }
    e.text[i] = '\0';
    tail = next;
  }

  bool pop(HP_UI_EFFECT *out) noexcept
  {
    if (out == nullptr || head == tail) return false;
    *out = items[head];
    head = (head + 1) % kEffectCap;
    return true;
  }

  void clear() noexcept { head = tail = 0; }
};

/* All globals are constinit with trivial destructors -> zero .init_array! */
constinit hp::ui::HelpPanel        g_help{};
constinit hp::ui::ShellPanel       g_shell{};
constinit hp::ui::SystemInfoPanel  g_sysinfo{};
constinit hp::smram::Analyzer      g_smram{};
constinit hp::ui::SmramPanel       g_smram_mem{};
constinit hp::ui::NtInspector      g_nt{};
constinit hp::sb::EspCatalog       g_esp{};
constinit hp::sb::NvramPanel       g_nvram{};
constinit hp::sb::DbAnalyzer       g_db{};
constinit hp::sb::BcdAnalyzer      g_bcd{};
constinit hp::ui::RebootMenu       g_reboot{};
constinit hp::ui::DisasmView       g_disasm{};
constinit hp::ui::FsBrowser        g_files{};
constinit hp::ui::BiosPicker       g_bios{};
constinit EffectQueue              g_fx{};

constinit hp::ui::Ring       g_ring       = hp::ui::Ring::Hypervisor;
constinit hp::smram::Vendor  g_vendor     = hp::smram::Vendor::Intel;
constinit HP_UI_COMMAND      g_open       = HpCmdNone;
constinit size_t             g_cursor        = 0;
constinit size_t             g_scroll        = 0;
constinit size_t             g_viewport_rows = 20;
constinit size_t             g_nt_struct     = 0;
constinit size_t             g_smram_str     = 0;
constinit HP_UI_COMMAND      g_picker_for    = HpCmdNone;
constinit uint32_t           g_picker_idx    = 0;
constinit char               g_target_arch[16] = "x86_64";

/* Authoritative shortcut table shared by footer and key dispatcher. */
constexpr HP_UI_KEYBIND kBinds[] = {
    {"F1",  HpCmdHelp,     "Help"},
    {"F4",  HpCmdDisasm,   "Disasm"},
    {"F5",  HpCmdPlay,     "Play"},
    {"F6",  HpCmdStop,     "Stop"},
    {"F10", HpCmdShell,    "Shell"},
    {"f",   HpCmdFiles,    "Files"},
    {"B",   HpCmdBios,     "BIOS"},
    {"R",   HpCmdReboot,   "Reboot"},
    {"i",   HpCmdSysinfo,  "Sysinfo"},
    {"n",   HpCmdNt,       "NT"},
    {"M",   HpCmdSmram,    "SMRAM"},
    {"m",   HpCmdSmramMem, "SMRAM-Mem"},
    {"E",   HpCmdEsp,      "ESP"},
    {"K",   HpCmdNvram,    "NVRAM"},
    {"D",   HpCmdDb,       "db"},
    {"C",   HpCmdBcd,      "BCD"},
};

bool same(const char *a, const char *b) noexcept
{
  if (a == nullptr || b == nullptr) return false;
  while (*a != '\0' && *a == *b) { ++a; ++b; }
  return *a == '\0' && *b == '\0';
}

void copy(char *dst, size_t cap, const char *src) noexcept
{
  if (dst == nullptr || cap == 0) return;
  size_t i = 0;
  if (src != nullptr) {
    for (; src[i] != '\0' && i + 1 < cap; ++i) dst[i] = src[i];
  }
  dst[i] = '\0';
}

} // namespace

extern "C" const HP_UI_KEYBIND *HpUiKeybinds(size_t *count)
{
  if (count) *count = sizeof(kBinds) / sizeof(kBinds[0]);
  return kBinds;
}

extern "C" HP_UI_COMMAND HpUiCommandFor(const char *key)
{
  for (const auto &b : kBinds) {
    if (same(b.key, key)) return b.command;
  }
  return HpCmdNone;
}

extern "C" bool HpUiFacadeOpen(HP_UI_COMMAND command)
{
  g_cursor = 0;
  g_scroll = 0;

  switch (command) {
    case HpCmdHelp:
      g_help.show();
      break;
    case HpCmdShell:
      g_shell.enter();
      if (g_shell.line_count() == 0) {
        g_shell.print("HyperProbe UEFI Shell - Enter: run cmd, PgUp/PgDn: scroll, Esc/F10: exit");
      }
      break;
    case HpCmdSysinfo:
      g_sysinfo.show();
      break;
    case HpCmdSmram:
      g_smram.open(g_vendor);
      g_smram_str = 0;
      if (const auto *s = g_smram.structure(0)) g_smram.select(s->name);
      break;
    case HpCmdSmramMem:
      g_smram_mem.show();
      break;
    case HpCmdNt:
      g_nt.open();
      g_nt_struct = 0;
      g_nt.select("_EPROCESS");
      break;
    case HpCmdEsp:
      g_esp.open(true, false);
      break;
    case HpCmdNvram:
      g_nvram.open(true);
      break;
    case HpCmdDb:
      g_db.open(hp::sb::DbWhich::Db);
      break;
    case HpCmdBcd:
      g_bcd.open();
      break;
    case HpCmdReboot:
      g_reboot.open();
      break;
    case HpCmdFiles:
      g_files.open();
      break;
    case HpCmdBios:
      g_bios.open();
      break;
    case HpCmdDisasm:
      g_disasm.activate();
      break;
    case HpCmdPlay:
      g_fx.push(HpFxPlayGuest, 0, 0, "Resume guest (F5 Play)");
      return true;
    case HpCmdStop:
      g_fx.push(HpFxStopGuest, 0, 0, "Pause guest (F6 Stop)");
      return true;
    default:
      return false;
  }
  g_open = command;
  return true;
}

extern "C" void HpUiFacadeClose(void)
{
  g_help.hide();
  g_shell.exit();
  g_sysinfo.hide();
  g_smram.close();
  g_smram_mem.hide();
  g_nt.close();
  g_esp.close();
  g_nvram.close();
  g_db.close();
  g_bcd.close();
  g_reboot.close();
  g_files.close();
  g_bios.close();
  g_disasm.deactivate();
  g_open = HpCmdNone;
  g_picker_for = HpCmdNone;
}

extern "C" bool HpUiFacadeIsOpen(void) { return g_open != HpCmdNone; }
extern "C" HP_UI_COMMAND HpUiFacadeActiveCommand(void) { return g_open; }

extern "C" const char *HpUiFacadeTitle(void)
{
  switch (g_open) {
    case HpCmdHelp:     return "Help (F1)";
    case HpCmdShell:    return "UEFI Shell (F10)";
    case HpCmdSysinfo:  return "System Information (i)";
    case HpCmdSmram:    return "SMRAM Analyzer (M)";
    case HpCmdSmramMem: return "SMRAM Memory (m)";
    case HpCmdNt:       return "NT Kernel Structs (n)";
    case HpCmdEsp:      return "ESP Boot Binaries (E)";
    case HpCmdNvram:    return "NVRAM Key Stores (K)";
    case HpCmdDb:       return "db / dbx Analyzer (D)";
    case HpCmdBcd:      return "BCD Analyzer (C)";
    case HpCmdReboot:   return "Reboot Menu (R)";
    case HpCmdFiles:    return "Attached UEFI FS Browser (f)";
    case HpCmdBios:     return "BIOS File Picker (B)";
    case HpCmdDisasm:   return "Disassembly & Watch (F4)";
    default:            return "Panel";
  }
}

extern "C" bool HpUiFacadeHandleKey(uint16_t scan, uint16_t ch, bool shift)
{
  if (g_open == HpCmdNone) return false;

  if (scan == kKeyEsc || (g_open == HpCmdShell && scan == kKeyF10)) {
    HpUiFacadeClose();
    return true;
  }

  switch (g_open) {
    case HpCmdHelp: {
      const size_t n = g_help.count();
      if (scan == kKeyDown && g_scroll + 1 < n) ++g_scroll;
      else if (scan == kKeyUp && g_scroll > 0) --g_scroll;
      else if (scan == kKeyPgDn) g_scroll = (g_scroll + 8 < n) ? g_scroll + 8 : (n ? n - 1 : 0);
      else if (scan == kKeyPgUp) g_scroll = (g_scroll > 8) ? g_scroll - 8 : 0;
      return true;
    }

    case HpCmdShell: {
      if (scan == kKeyPgUp) g_shell.scroll(-8);
      else if (scan == kKeyPgDn) g_shell.scroll(8);
      else if (scan == kKeyUp) g_shell.scroll(-1);
      else if (scan == kKeyDown) g_shell.scroll(1);
      else if (ch == '\r') g_fx.push(HpFxRequestTextEdit, 0, 0, "shell>");
      return true;
    }

    case HpCmdNt: {
      const size_t sc = hp::ui::nt_struct_count();
      if (ch == ']' && sc > 0) {
        g_nt_struct = (g_nt_struct + 1) % sc;
        if (const auto *s = hp::ui::nt_struct(g_nt_struct)) g_nt.select(s->name);
      } else if (ch == '[' && sc > 0) {
        g_nt_struct = (g_nt_struct == 0) ? sc - 1 : g_nt_struct - 1;
        if (const auto *s = hp::ui::nt_struct(g_nt_struct)) g_nt.select(s->name);
      } else if ((ch == '\t' && !shift) || scan == kKeyDown) {
        g_nt.tab_next();
      } else if ((ch == '\t' && shift) || scan == kKeyUp) {
        g_nt.tab_prev();
      } else if (ch == '\r') {
        const auto *f = g_nt.current_field();
        if (f != nullptr) {
          g_fx.push(HpFxRequestHexEdit, static_cast<uint32_t>(g_nt.field_index()),
                    g_nt.value(g_nt.field_index()).value, f->name);
        }
      } else if (scan == kKeyF5) {
        g_fx.push(HpFxApplyNt, static_cast<uint32_t>(g_nt.edited_count()), 0,
                  g_nt.current() ? g_nt.current()->name : "");
      } else if (ch == 'x' || ch == 'X') {
        g_nt.set_export_path("\\EFI\\HyperProbe\\nt_struct.txt");
        g_fx.push(HpFxExportNt, 0, 0, g_nt.export_path());
      }
      return true;
    }

    case HpCmdSmram: {
      const size_t sc = g_smram.struct_count();
      if (ch == ']' && sc > 0) {
        g_smram_str = (g_smram_str + 1) % sc;
        if (const auto *s = g_smram.structure(g_smram_str)) g_smram.select(s->name);
      } else if (ch == '[' && sc > 0) {
        g_smram_str = (g_smram_str == 0) ? sc - 1 : g_smram_str - 1;
        if (const auto *s = g_smram.structure(g_smram_str)) g_smram.select(s->name);
      } else if ((ch == '\t' && !shift) || scan == kKeyDown) {
        g_smram.tab_next();
      } else if ((ch == '\t' && shift) || scan == kKeyUp) {
        g_smram.tab_prev();
      } else if (ch == '\r') {
        const auto *f = g_smram.current_field();
        if (f != nullptr) {
          g_fx.push(HpFxRequestHexEdit, static_cast<uint32_t>(g_smram.field_index()),
                    g_smram.staged_value(g_smram.field_index()), f->name);
        }
      } else if (scan == kKeyF5) {
        g_fx.push(HpFxApplySmram, 0, 0, g_smram.current() ? g_smram.current()->name : "");
      }
      return true;
    }

    case HpCmdSmramMem:
      if (ch == 'x' || ch == 'X') {
        g_smram_mem.set_export_path("\\EFI\\HyperProbe\\smram_dump.bin");
        g_fx.push(HpFxExportSmramMem, 0, 0, "\\EFI\\HyperProbe\\smram_dump.bin");
      }
      return true;

    case HpCmdEsp: {
      const size_t n = g_esp.count();
      if (scan == kKeyDown && g_cursor + 1 < n) ++g_cursor;
      else if (scan == kKeyUp && g_cursor > 0) --g_cursor;
      else if (ch == 'x' || ch == 'X') {
        const auto f = g_esp.file_at(g_cursor);
        g_esp.export_to(f, hp::sb::boot_file_path(f));
        g_fx.push(HpFxExportEsp, static_cast<uint32_t>(g_cursor), 0, hp::sb::boot_file_path(f));
      } else if (ch == '\r') {
        g_picker_for = HpCmdEsp;
        g_picker_idx = static_cast<uint32_t>(g_cursor);
        g_files.open();
        g_open = HpCmdFiles;
        g_fx.push(HpFxOpenFilePicker, g_picker_idx, 0, "Select replacement ESP binary");
      }
      return true;
    }

    case HpCmdNvram: {
      const size_t n = g_nvram.count();
      if (scan == kKeyDown && g_cursor + 1 < n) ++g_cursor;
      else if (scan == kKeyUp && g_cursor > 0) --g_cursor;
      else if (ch == 'x' || ch == 'X') {
        const auto k = static_cast<hp::sb::KeyStore>(g_cursor);
        g_nvram.export_to(k, hp::sb::key_store_name(k));
        g_fx.push(HpFxExportNvram, static_cast<uint32_t>(g_cursor), 0, hp::sb::key_store_name(k));
      } else if (ch == '\r') {
        g_picker_for = HpCmdNvram;
        g_picker_idx = static_cast<uint32_t>(g_cursor);
        g_files.open();
        g_open = HpCmdFiles;
        g_fx.push(HpFxOpenFilePicker, g_picker_idx, 0, "Select signed .auth file for NVRAM");
      }
      return true;
    }

    case HpCmdDb: {
      if (ch == '[' || ch == ']') {
        const auto next = (g_db.which() == hp::sb::DbWhich::Db) ? hp::sb::DbWhich::Dbx : hp::sb::DbWhich::Db;
        g_db.open(next);
      } else if (ch == '\r') {
        g_picker_for = HpCmdDb;
        g_picker_idx = static_cast<uint32_t>(g_db.which());
        g_files.open();
        g_open = HpCmdFiles;
        g_fx.push(HpFxOpenFilePicker, g_picker_idx, 0, "Select key/ESL file to import");
      } else if (scan == kKeyF5) {
        g_db.update();
        g_fx.push(HpFxUpdateDb, static_cast<uint32_t>(g_db.which()), 0,
                  g_db.which() == hp::sb::DbWhich::Db ? "db" : "dbx");
      }
      return true;
    }

    case HpCmdBcd: {
      if (scan == kKeyDown && g_cursor < 2) ++g_cursor;
      else if (scan == kKeyUp && g_cursor > 0) --g_cursor;
      else if (ch == '\r' || ch == ' ' || scan == kKeyLeft || scan == kKeyRight) {
        const auto &s = g_bcd.staged();
        if (g_cursor == 0) g_bcd.set_no_integrity_checks(!s.no_integrity_checks);
        else if (g_cursor == 1) g_bcd.set_test_signing(!s.test_signing);
        else g_bcd.set_recovery_enabled(!s.recovery_enabled);
      } else if (scan == kKeyF5) {
        if (g_bcd.apply()) g_fx.push(HpFxApplyBcd, 0, 0, "\\EFI\\Microsoft\\Boot\\BCD");
      }
      return true;
    }

    case HpCmdFiles: {
      const kstd::i32 page = static_cast<kstd::i32>(g_viewport_rows > 2 ? g_viewport_rows - 2 : 8);
      if (scan == kKeyDown) g_files.move(1);
      else if (scan == kKeyUp) g_files.move(-1);
      else if (scan == kKeyPgDn) g_files.move(page);
      else if (scan == kKeyPgUp) g_files.move(-page);
      else if (ch == '\b' || ch == 0x7F || scan == kKeyLeft) {
        if (!g_files.in_volume_list()) {
          char parent_dir[96]{};
          kstd::u32 parent_vol = hp::ui::FsBrowser::kVolumeList;
          g_files.build_parent_dir(parent_dir, sizeof(parent_dir), parent_vol);
          g_fx.push(HpFxFsNavigate, parent_vol, 0, parent_dir);
        }
      } else if (ch == '\r') {
        const auto *cur = g_files.current_entry();
        if (cur != nullptr) {
          if (cur->is_volume) {
            g_fx.push(HpFxFsNavigate, cur->volume_index, 0, "\\");
          } else if (cur->is_parent) {
            char parent_dir[96]{};
            kstd::u32 parent_vol = hp::ui::FsBrowser::kVolumeList;
            g_files.build_parent_dir(parent_dir, sizeof(parent_dir), parent_vol);
            g_fx.push(HpFxFsNavigate, parent_vol, 0, parent_dir);
          } else if (cur->directory) {
            char child_dir[96]{};
            g_files.build_child_dir(*cur, child_dir, sizeof(child_dir));
            g_fx.push(HpFxFsNavigate, g_files.volume_index(), 0, child_dir);
          } else if (cur->selectable) {
            char full_spec[96]{};
            g_files.build_full_spec(*cur, full_spec, sizeof(full_spec));
            if (g_picker_for == HpCmdEsp) {
              g_esp.replace_with(static_cast<hp::sb::BootFile>(g_picker_idx), full_spec);
              g_fx.push(HpFxReplaceEsp, g_picker_idx, 0, full_spec);
              g_open = HpCmdEsp;
              g_picker_for = HpCmdNone;
            } else if (g_picker_for == HpCmdNvram) {
              g_nvram.replace_with(static_cast<hp::sb::KeyStore>(g_picker_idx), full_spec);
              g_fx.push(HpFxReplaceNvram, g_picker_idx, 0, full_spec);
              g_open = HpCmdNvram;
              g_picker_for = HpCmdNone;
            } else if (g_picker_for == HpCmdBios) {
              g_bios.select(full_spec, hp::ui::ChangeWhen::BeforeGuest);
              g_fx.push(HpFxBiosSelected, 0, 0, full_spec);
              g_open = HpCmdBios;
              g_picker_for = HpCmdNone;
            } else if (g_picker_for == HpCmdDb) {
              g_db.import_key(full_spec, "X509");
              g_fx.push(HpFxToast, 0, 0, "Imported key into db/dbx (F5 to update)");
              g_open = HpCmdDb;
              g_picker_for = HpCmdNone;
            } else {
              const uint32_t p_idx = (g_picker_for == HpCmdFiles) ? g_picker_idx : g_files.volume_index();
              g_fx.push(HpFxFsPickFile, p_idx, cur->size, full_spec);
              g_picker_for = HpCmdNone;
            }
          }
        }
      }
      return true;
    }

    case HpCmdBios:
      if (ch == '\r') {
        g_picker_for = HpCmdBios;
        g_files.open();
        g_open = HpCmdFiles;
        g_fx.push(HpFxOpenFilePicker, 0, 0, "Select BIOS image (.fd/.rom/.bin)");
      } else if (ch == 's' || ch == 'S') {
        g_fx.push(HpFxSaveConfig, 0, 0, g_bios.choice().set ? g_bios.choice().path : "(default OVMF)");
      } else if (ch == 'c' || ch == 'C' || ch == '\b' || ch == 0x7F) {
        g_bios.clear();
        g_fx.push(HpFxBiosCleared, 0, 0, "(default OVMF)");
      }
      return true;

    case HpCmdReboot:
      if (ch == 'y' || ch == 'Y' || ch == '\r') {
        g_reboot.choose(hp::ui::RebootKind::Cold);
        g_fx.push(HpFxRebootCold, 0, 0, "Cold platform reset");
      } else if (ch == 'w' || ch == 'W') {
        g_reboot.choose(hp::ui::RebootKind::Warm);
        g_fx.push(HpFxRebootWarm, 0, 0, "Warm platform reset");
      }
      return true;

    case HpCmdDisasm:
      if (ch == 'w' || ch == 'W') {
        g_disasm.toggle_watch();
      } else if (ch == '\r') {
        g_fx.push(HpFxRequestTextEdit, 0, 0, "kd>");
      }
      return true;

    default:
      return true;
  }
}

extern "C" bool HpUiFacadeSubmitHex(uint64_t value)
{
  if (g_open == HpCmdNt) return g_nt.edit_current(value);
  if (g_open == HpCmdSmram) return g_smram.edit_current(value);
  return false;
}

extern "C" bool HpUiFacadeSubmitText(const char *text)
{
  if (text == nullptr || text[0] == '\0') return false;
  if (g_open == HpCmdShell) {
    if (same(text, "clear") || same(text, "cls")) {
      g_shell.clear();
      g_shell.print("HyperProbe UEFI Shell - cleared. Type 'help' for built-in commands.");
      return true;
    }
    char line[80];
    HpSPrint(line, sizeof(line), "Shell> %s", text);
    g_shell.print(line);
    if (same(text, "help")) {
      g_shell.print("Built-in commands: help, clear, cls, ver, bios, arch, exit");
    } else if (same(text, "ver")) {
      g_shell.print("HyperProbe UEFI Shell Panel");
    } else if (same(text, "bios")) {
      HpSPrint(line, sizeof(line), "bios_image: %s", g_bios.choice().set ? g_bios.choice().path : "(default OVMF)");
      g_shell.print(line);
    } else if (same(text, "arch")) {
      HpSPrint(line, sizeof(line), "target_arch: %s", g_target_arch);
      g_shell.print(line);
    } else if (same(text, "exit")) {
      HpUiFacadeClose();
    } else {
      g_shell.print("Queued command (host/UEFI shell dispatch)");
    }
    return true;
  }
  if (g_open == HpCmdDisasm) {
    if (text[0] == 'w' && text[1] == ' ') {
      return g_disasm.add_watch(text + 2);
    }
    g_fx.push(HpFxToast, 0, 0, text);
    return true;
  }
  return false;
}

extern "C" bool HpUiFacadeTakeEffect(HP_UI_EFFECT *out)
{
  return g_fx.pop(out);
}

extern "C" void HpUiFacadeSetViewportRows(size_t rows)
{
  g_viewport_rows = rows > 0 ? rows : 1;
  g_files.set_viewport_rows(rows > 2 ? rows - 2 : 1);
}

extern "C" void HpUiFacadeSetCpuVendor(bool is_amd)
{
  g_vendor = is_amd ? hp::smram::Vendor::Amd : hp::smram::Vendor::Intel;
}

extern "C" void HpUiFacadeSetRing(int8_t ring)
{
  if (ring >= hp::ui::kRingMin && ring <= hp::ui::kRingMax) {
    g_ring = static_cast<hp::ui::Ring>(ring);
  }
}

extern "C" void HpUiFacadeSetGuestOs(uint8_t guest_os)
{
  g_disasm.set_guest(guest_os == 1 ? hp::ui::GuestOs::Linux
                   : guest_os == 2 ? hp::ui::GuestOs::Windows
                                   : hp::ui::GuestOs::Unknown);
}

extern "C" void HpUiFacadeSetTargetArch(const char *arch)
{
  if (arch != nullptr && arch[0] != '\0') copy(g_target_arch, sizeof(g_target_arch), arch);
}

extern "C" void HpUiFacadeSetSysinfo(const char *processor, uint32_t cpus, uint64_t mem_bytes,
                                     const char *bios_vendor, const char *bios_ver)
{
  hp::ui::SystemInfo info{};
  copy(info.processor, sizeof(info.processor), processor);
  info.arch = hp::ui::Arch::X86_64;
  info.cpu_count = cpus;
  info.memory_bytes = mem_bytes;
  copy(info.bios_vendor, sizeof(info.bios_vendor), bios_vendor);
  copy(info.bios_version, sizeof(info.bios_version), bios_ver);
  g_sysinfo.set(info);
}

extern "C" void HpUiFacadeClearFs(void) { g_files.clear(); }

extern "C" void HpUiFacadeSetFsLocation(uint32_t vol_idx, const char *dir_path)
{
  g_files.set_location(vol_idx, dir_path);
}

extern "C" bool HpUiFacadeAddFsEntry(const char *name, bool directory, bool selectable)
{
  return g_files.add(name, directory, selectable);
}

extern "C" bool HpUiFacadeAddFsItem(const char *name, const char *label, uint64_t size,
                                    bool directory, bool selectable, bool is_volume,
                                    bool is_parent, uint32_t vol_idx)
{
  return g_files.add(name, directory, selectable, size, is_volume, is_parent, vol_idx, label);
}

extern "C" void HpUiFacadeOpenFilePicker(HP_UI_COMMAND for_cmd, uint32_t idx)
{
  g_picker_for = for_cmd;
  g_picker_idx = idx;
  g_files.open();
  g_open = HpCmdFiles;
}

extern "C" bool HpUiFacadeLoadDbEsl(const uint8_t *blob, size_t len, bool is_dbx)
{
  g_db.open(is_dbx ? hp::sb::DbWhich::Dbx : hp::sb::DbWhich::Db);
  return g_db.load_from_esl(blob, len) > 0;
}

extern "C" bool HpUiFacadeLoadBcdHive(const uint8_t *blob, size_t len)
{
  return g_bcd.load_from_hive(blob, len);
}

extern "C" size_t HpUiFacadeRebuildBcdHive(uint8_t *buf, size_t cap)
{
  return g_bcd.rebuild(buf, cap);
}

extern "C" void HpUiFacadeSetSmramWindow(uint64_t base, uint64_t size, bool locked, uint32_t smi_count)
{
  hp::smram::Window w{};
  w.base = base;
  w.size = size;
  w.locked = locked;
  w.smi_count = smi_count;
  g_smram.set_window(w);
}

extern "C" bool HpUiFacadePickBios(const char *path, bool boot_services_up)
{
  return g_bios.select(path, boot_services_up ? hp::ui::ChangeWhen::BeforeGuest
                                              : hp::ui::ChangeWhen::AfterGuest);
}

extern "C" void HpUiFacadeClearBios(void)
{
  g_bios.clear();
}

extern "C" const char *HpUiFacadeBiosPath(void)
{
  return g_bios.choice().set ? g_bios.choice().path : "";
}

extern "C" size_t HpUiFacadeReadNt(uint64_t base,
                                   bool (*reader)(uint64_t va, void *buf, size_t len, void *ctx),
                                   void *ctx)
{
  if (g_open != HpCmdNt || reader == nullptr) return 0;
  return g_nt.read_fields(base, reader, ctx);
}

extern "C" size_t HpUiFacadeWriteNt(uint64_t base,
                                    bool (*writer)(uint64_t va, uint64_t value, size_t len, void *ctx),
                                    void *ctx)
{
  if (g_open != HpCmdNt || writer == nullptr) return 0;
  return g_nt.write_fields(base, writer, ctx);
}

extern "C" size_t HpUiFacadePlaySmram(bool (*writer)(unsigned source, uint32_t address,
                                                     uint8_t size, uint64_t value, void *ctx),
                                      void *ctx)
{
  if (g_open != HpCmdSmram || writer == nullptr) return 0;
  struct Wrap {
    bool (*fn)(unsigned, uint32_t, uint8_t, uint64_t, void *);
    void *ctx;
  };
  auto adapted = [](hp::smram::FieldSource source, kstd::u32 address, kstd::u8 size,
                    kstd::u64 value, void *p) -> bool {
    auto *w = static_cast<Wrap *>(p);
    return w->fn(static_cast<unsigned>(source), address, size, value, w->ctx);
  };
  Wrap wrap{writer, ctx};
  return g_smram.play(adapted, &wrap).fields_written;
}

extern "C" size_t HpUiFacadeLineCount(void)
{
  switch (g_open) {
    case HpCmdHelp:     return g_help.count() > g_scroll ? g_help.count() - g_scroll : 1;
    case HpCmdShell:    return g_shell.line_count() == 0 ? 1 : (g_shell.line_count() - g_shell.view_start());
    case HpCmdEsp:      return g_esp.count();
    case HpCmdNvram:    return g_nvram.count();
    case HpCmdNt:       return g_nt.current() ? g_nt.current()->field_count + 2 : 1;
    case HpCmdSmram:    return g_smram.current() ? g_smram.current()->field_count + 3 : 2;
    case HpCmdSmramMem: return 2;
    case HpCmdSysinfo:  return 5;
    case HpCmdDb:       return g_db.count() == 0 ? 1 : g_db.count();
    case HpCmdBcd:      return 3;
    case HpCmdReboot:   return 2;
    case HpCmdFiles: {
      const size_t total = g_files.count();
      const size_t off   = g_files.scroll_offset();
      const size_t vis   = total > off ? (total - off) : 0;
      return 2 + (vis == 0 ? 1 : vis);
    }
    case HpCmdBios:     return 5;
    case HpCmdDisasm:   return g_disasm.smm_commands_visible(g_ring) ? g_disasm.smm_count()
                                                                     : g_disasm.command_count() + 1;
    default:            return 0;
  }
}

extern "C" bool HpUiFacadeLine(size_t i, char *buf, size_t cap)
{
  if (buf == nullptr || cap == 0) return false;
  char line[256] = {};

  switch (g_open) {
    case HpCmdHelp: {
      const auto *t = g_help.topic(g_scroll + i);
      if (t == nullptr) return false;
      HpSPrint(line, sizeof(line), "%-6s %-15s  %s", t->key, t->title, t->body);
      copy(buf, cap, line);
      return true;
    }

    case HpCmdShell: {
      if (g_shell.line_count() == 0) {
        if (i > 0) return false;
        copy(buf, cap, "(shell ready)");
        return true;
      }
      const size_t idx = g_shell.view_start() + i;
      if (idx >= g_shell.line_count()) return false;
      copy(buf, cap, g_shell.line(idx));
      return true;
    }

    case HpCmdEsp: {
      if (i >= g_esp.count()) return false;
      const auto f = g_esp.file_at(i);
      HpSPrint(line, sizeof(line), "%s %-14s  %s", i == g_cursor ? ">" : " ",
               hp::sb::boot_file_name(f), hp::sb::boot_file_path(f));
      copy(buf, cap, line);
      return true;
    }

    case HpCmdNvram: {
      if (i >= g_nvram.count()) return false;
      const auto k = static_cast<hp::sb::KeyStore>(i);
      const auto &exp = g_nvram.exported(k);
      HpSPrint(line, sizeof(line), "%s %-6s  %s", i == g_cursor ? ">" : " ",
               hp::sb::key_store_name(k), exp.set ? exp.path : "(x: export, Enter: replace)");
      copy(buf, cap, line);
      return true;
    }

    case HpCmdNt: {
      const auto *cur = g_nt.current();
      if (cur == nullptr) { copy(buf, cap, "No NT structure selected"); return i == 0; }
      if (i == 0) {
        HpSPrint(line, sizeof(line), "Struct: %-14s  ([ / ] switch, Tab/Up/Dn select, Enter edit, x export)",
                 cur->name);
        copy(buf, cap, line);
        return true;
      }
      if (i == 1) {
        copy(buf, cap, "  Field               Offset  Size  Value");
        return true;
      }
      const size_t fi = i - 2;
      if (fi >= cur->field_count) return false;
      const auto &f = cur->fields[fi];
      const auto &v = g_nt.value(fi);
      HpSPrint(line, sizeof(line), "%s %-18s  +0x%03x  %2uB   0x%016lx%s",
               fi == g_nt.field_index() ? ">" : " ",
               f.name, (uint32_t)f.offset, (uint32_t)f.size, (uint64_t)v.value,
               v.edited ? " *" : "");
      copy(buf, cap, line);
      return true;
    }

    case HpCmdSmram: {
      const auto *cur = g_smram.current();
      const auto &w = g_smram.window();
      if (i == 0) {
        HpSPrint(line, sizeof(line), "Window: base=0x%lx size=0x%lx lock=%s SMIs=%u  Vendor=%s",
                 (uint64_t)w.base, (uint64_t)w.size, w.locked ? "YES" : "no", w.smi_count,
                 g_smram.vendor() == hp::smram::Vendor::Amd ? "AMD" : "Intel");
        copy(buf, cap, line);
        return true;
      }
      if (cur == nullptr) { copy(buf, cap, "SMRAM analyzer: no structure selected"); return i == 1; }
      if (i == 1) {
        HpSPrint(line, sizeof(line), "Struct: %-14s  ([ / ] switch, Tab/Up/Dn select, Enter edit, F5 apply)",
                 cur->name);
        copy(buf, cap, line);
        return true;
      }
      if (i == 2) {
        copy(buf, cap, "  Field           Address     Size  Staged Value");
        return true;
      }
      const size_t fi = i - 3;
      if (fi >= cur->field_count) return false;
      const auto &f = cur->fields[fi];
      HpSPrint(line, sizeof(line), "%s %-14s  0x%08x  %2uB   0x%lx%s",
               fi == g_smram.field_index() ? ">" : " ",
               f.name, (uint32_t)f.address, (uint32_t)f.size,
               (uint64_t)g_smram.staged_value(fi), g_smram.is_edited(fi) ? " *" : "");
      copy(buf, cap, line);
      return true;
    }

    case HpCmdSmramMem: {
      if (i == 0) {
        HpSPrint(line, sizeof(line), "SMRAM Range: base=0x%lx len=%u dirty=%s",
                 (uint64_t)g_smram_mem.range().base, (uint32_t)g_smram_mem.filled(),
                 g_smram_mem.dirty() ? "yes" : "no");
        copy(buf, cap, line);
        return true;
      }
      if (i == 1) {
        copy(buf, cap, "Press x to export current SMRAM range to UEFI filesystem");
        return true;
      }
      return false;
    }

    case HpCmdSysinfo: {
      const auto &s = g_sysinfo.info();
      if (i == 0) HpSPrint(line, sizeof(line), "processor  %s", s.processor[0] ? s.processor : "(unknown)");
      else if (i == 1) HpSPrint(line, sizeof(line), "arch       %s  (target_arch: %s)", hp::ui::arch_name(s.arch), g_target_arch);
      else if (i == 2) HpSPrint(line, sizeof(line), "cpus       %u", s.cpu_count);
      else if (i == 3) HpSPrint(line, sizeof(line), "memory     %lu MiB", (uint64_t)g_sysinfo.memory_mib());
      else if (i == 4) {
        if (g_bios.choice().set) {
          HpSPrint(line, sizeof(line), "bios       %s %s  (next: %s)", s.bios_vendor, s.bios_version, g_bios.choice().path);
        } else {
          HpSPrint(line, sizeof(line), "bios       %s %s", s.bios_vendor, s.bios_version);
        }
      }
      else return false;
      copy(buf, cap, line);
      return true;
    }

    case HpCmdDb: {
      if (g_db.count() == 0) {
        if (i > 0) return false;
        HpSPrint(line, sizeof(line), "%s analyzer: empty ([ / ]: db/dbx, Enter: import key, F5: update)",
                 g_db.which() == hp::sb::DbWhich::Db ? "db" : "dbx");
        copy(buf, cap, line);
        return true;
      }
      if (i >= g_db.count()) return false;
      const auto &e = g_db.entry(i);
      HpSPrint(line, sizeof(line), "[%s] %-34s  %s",
               g_db.which() == hp::sb::DbWhich::Db ? "db" : "dbx", e.owner, e.kind);
      copy(buf, cap, line);
      return true;
    }

    case HpCmdBcd: {
      const auto &s = g_bcd.staged();
      const auto &live = g_bcd.settings();
      if (i == 0) {
        HpSPrint(line, sizeof(line), "%s nointegritychecks  live=%-3s  staged=%-3s",
                 g_cursor == 0 ? ">" : " ", live.no_integrity_checks ? "on" : "off",
                 s.no_integrity_checks ? "on" : "off");
      } else if (i == 1) {
        HpSPrint(line, sizeof(line), "%s testsigning        live=%-3s  staged=%-3s",
                 g_cursor == 1 ? ">" : " ", live.test_signing ? "on" : "off",
                 s.test_signing ? "on" : "off");
      } else if (i == 2) {
        HpSPrint(line, sizeof(line), "%s recoveryenabled    live=%-3s  staged=%-3s",
                 g_cursor == 2 ? ">" : " ", live.recovery_enabled ? "on" : "off",
                 s.recovery_enabled ? "on" : "off");
      } else {
        return false;
      }
      copy(buf, cap, line);
      return true;
    }

    case HpCmdReboot:
      if (i == 0) { copy(buf, cap, "y  cold boot (full platform reset via ResetSystem)"); return true; }
      if (i == 1) { copy(buf, cap, "w  warm boot (keeps warm hardware state)"); return true; }
      return false;

    case HpCmdFiles: {
      if (i == 0) {
        const char *ctx = (g_picker_for == HpCmdBios)    ? "Pick BIOS (.fd/.rom/.bin)"
                        : (g_picker_for == HpCmdEsp)     ? "Pick ESP binary"
                        : (g_picker_for == HpCmdNvram)   ? "Pick signed .auth"
                        : (g_picker_for == HpCmdDb)      ? "Pick db/dbx key"
                                                         : "Attached UEFI Filesystems";
        if (g_files.in_volume_list()) {
          HpSPrint(line, sizeof(line), "%s (%u volume(s))  Enter: open volume",
                   ctx, (uint32_t)g_files.count());
        } else {
          HpSPrint(line, sizeof(line), "Location: fs%u:%s  (%u items · Enter: open/pick · Bksp: up)",
                   (uint32_t)g_files.volume_index(), g_files.cwd(), (uint32_t)g_files.count());
        }
        copy(buf, cap, line);
        return true;
      }
      if (i == 1) {
        copy(buf, cap, "----------------------------------------------------------------------");
        return true;
      }
      if (g_files.count() == 0) {
        if (i > 2) return false;
        copy(buf, cap, "  (empty directory / no attached UEFI volumes found)");
        return true;
      }
      const size_t idx = g_files.scroll_offset() + (i - 2);
      if (idx >= g_files.count()) return false;
      const auto &e = g_files.entry(idx);
      const char *mark = (idx == g_files.cursor()) ? ">" : " ";
      if (e.is_volume) {
        HpSPrint(line, sizeof(line), "%s [VOL] %-8s %-24s %lu MiB",
                 mark, e.name, e.label[0] ? e.label : "(no label)", (uint64_t)(e.size >> 20));
      } else if (e.is_parent) {
        HpSPrint(line, sizeof(line), "%s [ ..] %-34s %s", mark, "..",
                 e.label[0] ? e.label : "(parent directory)");
      } else if (e.directory) {
        HpSPrint(line, sizeof(line), "%s [DIR] %s\\", mark, e.name);
      } else {
        if (e.size >= (1024ull * 1024ull)) {
          HpSPrint(line, sizeof(line), "%s [FIL] %-38s %lu MiB", mark, e.name, (uint64_t)(e.size >> 20));
        } else if (e.size >= 1024ull) {
          HpSPrint(line, sizeof(line), "%s [FIL] %-38s %lu KiB", mark, e.name, (uint64_t)(e.size >> 10));
        } else {
          HpSPrint(line, sizeof(line), "%s [FIL] %-38s %lu B", mark, e.name, (uint64_t)e.size);
        }
      }
      copy(buf, cap, line);
      return true;
    }

    case HpCmdBios: {
      if (i == 0) {
        HpSPrint(line, sizeof(line), "Selected BIOS : %s",
                 g_bios.choice().set ? g_bios.choice().path : "(default OVMF)");
        copy(buf, cap, line);
        return true;
      }
      if (i == 1) {
        copy(buf, cap, "Config key    : [boot].bios_image (also reads [host].ovmf_code / --bios)");
        return true;
      }
      if (i == 2) {
        copy(buf, cap, "Timing        : recorded before guest launch; applied on next host launch.");
        return true;
      }
      if (i == 3) {
        copy(buf, cap, "Actions       : Enter=Browse UEFI FS (.fd/.rom/.bin)  s=Save  c=Default OVMF");
        return true;
      }
      if (i == 4) {
        copy(buf, cap, "Host usage    : run-qemu.sh --config hyperprobe.toml  or  --bios <path.fd>");
        return true;
      }
      return false;
    }

    case HpCmdDisasm: {
      if (g_disasm.smm_commands_visible(g_ring)) {
        const auto *c = g_disasm.smm_command_at(i);
        if (c == nullptr) return false;
        HpSPrint(line, sizeof(line), "SMM %-14s  %s", c->name, c->help);
        copy(buf, cap, line);
        return true;
      }
      if (i == 0) {
        HpSPrint(line, sizeof(line), "Watch pane: %s (%u watches)  |  Commands (%u):",
                 g_disasm.watch_visible() ? "OPEN" : "hidden (press w)",
                 (uint32_t)g_disasm.watch_count(), (uint32_t)g_disasm.command_count());
        copy(buf, cap, line);
        return true;
      }
      const auto *c = g_disasm.command(i - 1);
      if (c == nullptr) return false;
      HpSPrint(line, sizeof(line), "  %-16s  %s%s", c->name, c->help, c->windows_only ? " [NT]" : "");
      copy(buf, cap, line);
      return true;
    }

    default:
      return false;
  }
}
