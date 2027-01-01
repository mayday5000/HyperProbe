/**
 * @file    test_nt.cpp
 * @brief   Host tests for NT structure inspection: catalog, tab browsing,
 *          field edit, and export.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include "Ui/NtInspector.hpp"
#include "Ui/UiHelp.hpp"

using hp::ui::HelpPanel;
using hp::ui::NtInspector;

TEST_CASE("catalog covers the kernel structures used for inspection") {
  CHECK(hp::ui::nt_struct_count() >= 3);
  CHECK(hp::ui::nt_struct_by_name("_EPROCESS") != nullptr);
  CHECK(hp::ui::nt_struct_by_name("_KPCR") != nullptr);
  CHECK(hp::ui::nt_struct_by_name("_PEB") != nullptr);
  CHECK(hp::ui::nt_struct_by_name("_NOPE") == nullptr);
}

TEST_CASE("tab browses fields and edit marks the current one dirty") {
  NtInspector inspector;
  inspector.open();
  CHECK(inspector.select("_EPROCESS"));
  CHECK(std::string(inspector.current_field()->name) == "UniqueProcessId");

  inspector.tab_next();
  CHECK(std::string(inspector.current_field()->name) == "ActiveProcessLinks");

  CHECK(inspector.edit_current(0xFFFF800012340000ull));
  CHECK(inspector.value(1).edited);
  CHECK(inspector.value(1).value == 0xFFFF800012340000ull);
  CHECK(inspector.edited_count() == 1);

  inspector.tab_prev();
  CHECK(std::string(inspector.current_field()->name) == "UniqueProcessId");
}

TEST_CASE("export records a UEFI path for the current structure") {
  NtInspector inspector;
  inspector.open();
  CHECK(inspector.select("_KPCR"));
  CHECK(inspector.set_export_path("\\EFI\\HyperProbe\\kpcr.txt"));
  CHECK(inspector.export_ready());
  CHECK(std::string(inspector.export_path()) == "\\EFI\\HyperProbe\\kpcr.txt");
  CHECK_FALSE(inspector.set_export_path(""));
}

TEST_CASE("help documents the NT structure window") {
  HelpPanel help;
  bool saw = false;
  for (kstd::usize i = 0; i < help.count(); ++i) {
    if (std::string(help.topic(i)->title) == "NT structures") saw = true;
  }
  CHECK(saw);
}
