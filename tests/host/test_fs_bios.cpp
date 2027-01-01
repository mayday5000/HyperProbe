/**
 * @file    test_fs_bios.cpp
 * @brief   Host tests for the file browser, BIOS selection policy, and
 *          the cold/warm reboot menu.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include "Ui/FsBrowser.hpp"
#include "Ui/BiosSelect.hpp"
#include "Ui/RebootMenu.hpp"
#include "Ui/UiHelp.hpp"

using hp::ui::BiosPicker;
using hp::ui::ChangeWhen;
using hp::ui::FsBrowser;
using hp::ui::HelpPanel;
using hp::ui::RebootKind;
using hp::ui::RebootMenu;

TEST_CASE("file browser lists entries and Exit closes without a selection") {
  FsBrowser browser;
  browser.open();
  CHECK(browser.visible());
  CHECK(browser.add("EFI", true, false));
  CHECK(browser.add("OVMF_CODE.fd", false, true));
  CHECK(browser.add("vmlinuz", false, true));

  browser.move(1);
  CHECK(browser.cursor() == 1);
  CHECK(browser.selection() != nullptr);
  CHECK(std::string(browser.selection()->name) == "OVMF_CODE.fd");

  browser.request_exit();
  CHECK(browser.exit_requested());
  browser.close();
  CHECK_FALSE(browser.visible());
}

TEST_CASE("BIOS path can be recorded before a guest, and only a host script applies it now") {
  BiosPicker picker;
  CHECK(hp::ui::can_record_bios(ChangeWhen::BeforeGuest));
  CHECK_FALSE(hp::ui::bios_applies_now(ChangeWhen::BeforeGuest));
  CHECK(hp::ui::bios_applies_now(ChangeWhen::HostScript));

  CHECK(picker.select("\\EFI\\OVMF_CODE.fd", ChangeWhen::BeforeGuest));
  CHECK(picker.choice().set);
  CHECK_FALSE(picker.applies_now());
  CHECK(std::string(picker.choice().path) == "\\EFI\\OVMF_CODE.fd");

  CHECK_FALSE(picker.select("\\other.fd", ChangeWhen::AfterGuest));
  CHECK(std::string(hp::ui::change_when_name(ChangeWhen::AfterGuest)) ==
        "guest running; reboot, then relaunch");
}

TEST_CASE("OS target is changeable only before the guest launches") {
  CHECK(hp::ui::can_change_os_target(ChangeWhen::BeforeGuest));
  CHECK_FALSE(hp::ui::can_change_os_target(ChangeWhen::AfterGuest));
}

TEST_CASE("reboot menu offers cold and warm") {
  RebootMenu menu;
  menu.open();
  CHECK(menu.visible());
  menu.choose(RebootKind::Cold);
  CHECK(menu.confirmed());
  CHECK(std::string(hp::ui::reboot_name(menu.pending())) == "cold boot");

  menu.choose(RebootKind::Warm);
  CHECK(std::string(hp::ui::reboot_name(menu.pending())) == "warm boot");
}

TEST_CASE("help covers the file browser, BIOS, OS target, and reboot") {
  HelpPanel help;
  bool saw_fs = false, saw_bios = false, saw_os = false, saw_reboot = false;
  for (kstd::usize i = 0; i < help.count(); ++i) {
    const auto *t = help.topic(i);
    if (std::string(t->title) == "File browser") saw_fs = true;
    if (std::string(t->title) == "BIOS file") saw_bios = true;
    if (std::string(t->title) == "OS target") saw_os = true;
    if (std::string(t->title) == "Reboot") saw_reboot = true;
  }
  CHECK(saw_fs);
  CHECK(saw_bios);
  CHECK(saw_os);
  CHECK(saw_reboot);
}
