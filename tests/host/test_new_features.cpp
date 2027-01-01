/**
 * @file    test_new_features.cpp
 * @brief   Gap-filling host tests for every UI and Secure Boot function
 *          added for the debugger panels.
 *
 * Covers rejection paths, bounds, wrap, and the cases the focused suites
 * do not already lock in. Every case must pass under ASan/UBSan.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"

#include "Ui/BiosSelect.hpp"
#include "Ui/DisasmView.hpp"
#include "Ui/FsBrowser.hpp"
#include "Ui/NtInspector.hpp"
#include "Ui/NtStructs.hpp"
#include "Ui/RebootMenu.hpp"
#include "Ui/ShellPanel.hpp"
#include "Ui/SmmCommands.hpp"
#include "Ui/SmramPanel.hpp"
#include "Ui/UiHelp.hpp"
#include "Ui/UiModel.hpp"
#include "Ui/WindbgCommands.hpp"
#include "Debug/SecureBootPolicy.hpp"

using namespace hp::ui;
using hp::sb::Flags;
using hp::sb::Mode;
using hp::sb::VariablePresence;

/* ------------------------------------------------------------------ rings */

TEST_CASE("every ring has a label, an index, and can break on entry") {
  Session ui;
  ui.play();
  const Ring rings[] = {Ring::MePsp, Ring::Smm, Ring::Hypervisor, Ring::Kernel,
                        Ring::Driver1, Ring::Driver2, Ring::User};
  for (kstd::usize i = 0; i < kRingCount; ++i) {
    CHECK(ring_index(rings[i]) == i);
    CHECK(ring_label(rings[i])[0] != '\0');
    ui.set_break(rings[i], true);
    CHECK(ui.should_break(rings[i]));
    CHECK(ui.enter_ring(rings[i], 0x1000 + i, "nop"));
    CHECK(ui.state() == RunState::Stopped);
    ui.play();
  }
  CHECK(ui.trace_count() == kRingCount);
}

TEST_CASE("an out-of-range tab is ignored and an unarmed ring does not stop") {
  Session ui;
  ui.select(Tab::Log);
  ui.select(Tab::Count);
  CHECK(ui.tab() == Tab::Log);
  ui.play();
  CHECK_FALSE(ui.enter_ring(Ring::User, 0x400000, "ret"));
  CHECK(ui.state() == RunState::Running);
  CHECK(ui.trace_count() == 0);
}

/* --------------------------------------------------------------- disasm */

TEST_CASE("disassembly deactivates the command panel and rejects an empty watch") {
  DisasmView view;
  view.activate();
  view.toggle_watch();
  CHECK(view.watch_visible());
  CHECK_FALSE(view.add_watch(""));
  CHECK_FALSE(view.add_watch(nullptr));
  CHECK(view.watch_count() == 0);

  view.deactivate();
  CHECK_FALSE(view.commands_visible());
  CHECK_FALSE(view.watch_visible());
  CHECK_FALSE(view.smm_commands_visible(Ring::Smm));
}

TEST_CASE("the watch pane stops at its capacity") {
  DisasmView view;
  view.activate();
  for (kstd::usize i = 0; i < 8; ++i) CHECK(view.add_watch("rax"));
  CHECK_FALSE(view.add_watch("rbx"));
  CHECK(view.watch_count() == 8);
}

/* -------------------------------------------------------------- commands */

TEST_CASE("command catalog bounds and Windows-only entries") {
  CHECK(command_at(GuestOs::Linux, 0) != nullptr);
  CHECK(std::string(command_at(GuestOs::Linux, 0)->name) == "r");
  CHECK(command_at(GuestOs::Linux, common_command_count()) == nullptr);
  CHECK(command_at(GuestOs::Windows, common_command_count()) != nullptr);
  CHECK(command_at(GuestOs::Windows, command_count_for(GuestOs::Windows)) == nullptr);
  CHECK(smm_command(0) != nullptr);
  CHECK(smm_command(smm_command_count()) == nullptr);
}

/* ------------------------------------------------------------------ help */

TEST_CASE("help toggles, show and hide, and rejects a past-the-end topic") {
  HelpPanel help;
  help.show();
  CHECK(help.visible());
  help.hide();
  CHECK_FALSE(help.visible());
  help.toggle();
  help.toggle();
  CHECK_FALSE(help.visible());
  CHECK(help.topic(help.count()) == nullptr);
  CHECK(help_topic(help_topic_count()) == nullptr);
}

TEST_CASE("help lists a topic for every panel added today") {
  const char *need[] = {"Help", "File browser", "BIOS file", "OS target", "Reboot",
                        "UEFI shell", "NT structures", "SMRAM panel", "SMM commands",
                        "Inspection", "Watch"};
  HelpPanel help;
  for (const char *title : need) {
    bool saw = false;
    for (kstd::usize i = 0; i < help.count(); ++i) {
      if (std::string(help.topic(i)->title) == title) saw = true;
    }
    CHECK(saw);
  }
}

/* ------------------------------------------------------------------ SMRAM */

namespace {
struct Tiny {
  kstd::u8 mem[8]{};
};
bool tiny_read(kstd::u64 pa, void *dst, kstd::usize len, void *ctx) {
  auto *t = static_cast<Tiny *>(ctx);
  if (pa + len > sizeof(t->mem)) return false;
  auto *o = static_cast<kstd::u8 *>(dst);
  for (kstd::usize i = 0; i < len; ++i) o[i] = t->mem[pa + i];
  return true;
}
bool tiny_write(kstd::u64, const void *, kstd::usize, void *) { return true; }
} // namespace

TEST_CASE("SMRAM rejects a null accessor, a zero length, and a poke past the end") {
  Tiny t{};
  SmramPanel panel;
  CHECK_FALSE(panel.read_range(0, 4, nullptr, &t));
  CHECK_FALSE(panel.read_range(0, 0, tiny_read, &t));
  CHECK(panel.read_range(0, 4, tiny_read, &t));
  CHECK(panel.poke(0, 0x7F));
  CHECK(panel.write_back(tiny_write, &t));
  CHECK_FALSE(panel.dirty());
  CHECK_FALSE(panel.poke(4, 1));
  CHECK_FALSE(panel.set_export_path(""));
  CHECK_FALSE(panel.set_export_path(nullptr));
  panel.hide();
  CHECK_FALSE(panel.visible());
}

/* --------------------------------------------------------------- browser */

TEST_CASE("file browser rejects an empty name and will not select a directory") {
  FsBrowser browser;
  browser.open();
  CHECK_FALSE(browser.add("", true, false));
  CHECK_FALSE(browser.add(nullptr, false, true));
  CHECK(browser.add("EFI", true, false));
  CHECK(browser.selection() == nullptr);
  browser.close();
  CHECK_FALSE(browser.exit_requested());
}

/* ------------------------------------------------------------------ BIOS */

TEST_CASE("BIOS picker rejects an empty path and a host script applies immediately") {
  BiosPicker picker;
  picker.open();
  CHECK(picker.visible());
  CHECK_FALSE(picker.select("", ChangeWhen::BeforeGuest));
  CHECK_FALSE(picker.select(nullptr, ChangeWhen::HostScript));
  CHECK(picker.select("OVMF_CODE.fd", ChangeWhen::HostScript));
  CHECK(picker.applies_now());
  CHECK(can_change_os_target(ChangeWhen::HostScript));
  CHECK(std::string(change_when_name(ChangeWhen::HostScript)) == "host script, before QEMU starts");
  picker.close();
  CHECK_FALSE(picker.visible());
}

/* ---------------------------------------------------------------- reboot */

TEST_CASE("reboot menu open clears a previous choice and close hides it") {
  RebootMenu menu;
  menu.open();
  menu.choose(RebootKind::Cold);
  menu.open();
  CHECK(menu.pending() == RebootKind::None);
  CHECK_FALSE(menu.confirmed());
  menu.close();
  CHECK_FALSE(menu.visible());
  CHECK(std::string(reboot_name(RebootKind::None)) == "none");
}

/* ------------------------------------------------------------------ shell */

TEST_CASE("shell rejects a null line, keeps output across exit, and clamps a zero view") {
  ShellPanel shell;
  shell.enter();
  CHECK_FALSE(shell.print(nullptr));
  CHECK(shell.print("kept"));
  shell.exit();
  CHECK(shell.line_count() == 1);
  shell.enter();
  shell.set_view_rows(0);
  CHECK(shell.view_rows() == 1);
  CHECK(std::string(shell.line(0)) == "kept");
}

/* -------------------------------------------------------------------- NT */

TEST_CASE("NT inspector rejects an unknown structure and wraps the field cursor") {
  NtInspector inspector;
  CHECK_FALSE(inspector.select("nope"));
  CHECK(inspector.current() == nullptr);
  CHECK(inspector.select("_PEB"));
  const kstd::usize n = inspector.current()->field_count;
  inspector.tab_prev();
  CHECK(inspector.field_index() == n - 1);
  for (kstd::usize i = 0; i < n; ++i) inspector.tab_next();
  CHECK(inspector.field_index() == n - 1);
  CHECK_FALSE(inspector.set_export_path(nullptr));
  inspector.close();
  CHECK_FALSE(inspector.visible());
}

TEST_CASE("every NT structure has at least one field and a name") {
  for (kstd::usize i = 0; i < nt_struct_count(); ++i) {
    const NtStruct *s = nt_struct(i);
    CHECK(s != nullptr);
    CHECK(s->name[0] != '\0');
    CHECK(s->field_count > 0);
    CHECK(s->fields[0].name[0] != '\0');
  }
  CHECK(nt_struct(nt_struct_count()) == nullptr);
}

/* ---------------------------------------------------------- secure boot */

TEST_CASE("every Secure Boot mode has a name and absent flags are disabled") {
  CHECK(std::string(hp::sb::mode_name(Mode::Disabled)) == "disabled");
  CHECK(std::string(hp::sb::mode_name(Mode::Setup)) == "SETUP MODE (keys can be enrolled)");
  CHECK(std::string(hp::sb::mode_name(Mode::Audit)) == "AUDIT");
  CHECK(std::string(hp::sb::mode_name(Mode::Deployed)) == "DEPLOYED");
  Flags absent;
  CHECK(hp::sb::mode_from(absent) == Mode::Disabled);
  VariablePresence none;
  CHECK_FALSE(hp::sb::tpm2_present(none));
  CHECK_FALSE(hp::sb::has_enforcing_set(none));
}
