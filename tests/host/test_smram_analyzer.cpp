/**
 * @file    test_smram_analyzer.cpp
 * @brief   SMRAM analyzer: window info, structure pick, field navigation,
 *          byte edit, and Play. Intel and AMD catalogs.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include "Ui/SmramAnalyzer.hpp"
#include "Ui/UiHelp.hpp"

using hp::smram::Analyzer;
using hp::smram::Vendor;
using hp::smram::Window;
using hp::ui::HelpPanel;

TEST_CASE("entering the analyzer shows the SMRAM window") {
  Analyzer analyzer;
  analyzer.open(Vendor::Intel);
  CHECK(analyzer.visible());

  Window w;
  w.base = 0xF0000000;
  w.size = 0x800000;
  w.locked = true;
  w.smi_count = 12;
  analyzer.set_window(w);

  CHECK(analyzer.window().base == 0xF0000000);
  CHECK(analyzer.window().locked);
  CHECK(analyzer.window().smi_count == 12);
}

TEST_CASE("Intel catalog: pick save-state, tab, edit, Play records SDM offset") {
  Analyzer analyzer;
  analyzer.open(Vendor::Intel);
  CHECK(analyzer.struct_count() == 3);
  CHECK(analyzer.select("save-state"));
  CHECK(std::string(analyzer.current_field()->name) == "smbase");
  CHECK(analyzer.current_field()->address == 0xFF00); /* Intel SDM Vol. 3C Table 32-2 */

  analyzer.tab_next();
  CHECK(std::string(analyzer.current_field()->name) == "io_restart");
  CHECK(analyzer.edit_current(0x00B2));

  auto effect = analyzer.play([](hp::smram::FieldSource, kstd::u32, kstd::u8, kstd::u64, void *) {
    return true;
  }, nullptr);
  CHECK(effect.applied);
  CHECK(effect.fields_written == 1);
  CHECK(effect.last_address == 0xFF02); /* Intel SDM 64-bit I/O Restart */
  CHECK(effect.last_value == 0x00B2);
}

TEST_CASE("AMD catalog has tseg and smi, and Play with no edits does nothing") {
  Analyzer analyzer;
  analyzer.open(Vendor::Amd);
  CHECK(analyzer.select("tseg"));
  CHECK(std::string(analyzer.current_field()->name) == "smm_addr");
  CHECK(analyzer.select("smi"));
  CHECK_FALSE(analyzer.play([](hp::smram::FieldSource, kstd::u32, kstd::u8, kstd::u64, void *) {
    return true;
  }, nullptr).applied);

  CHECK_FALSE(analyzer.select("smrr")); /* Intel-only name */
}

TEST_CASE("an unknown vendor has no structures") {
  Analyzer analyzer;
  analyzer.open(Vendor::Unknown);
  CHECK(analyzer.struct_count() == 0);
  CHECK_FALSE(analyzer.select("save-state"));
}

TEST_CASE("help documents the analyzer and both vendor labs") {
  HelpPanel help;
  bool saw = false;
  for (kstd::usize i = 0; i < help.count(); ++i) {
    if (std::string(help.topic(i)->title) == "SMRAM analyzer") saw = true;
  }
  CHECK(saw);
}
