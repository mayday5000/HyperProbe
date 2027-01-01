/**
 * @file    test_facade.cpp
 * @brief   Every advertised shortcut has a command, and the façade opens
 *          the matching panel. Also locks the OOB fixes.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include <string>
#include <HyperProbe/UiFacade.h>
#include "Ui/UiModel.hpp"
#include "Ui/SmramAnalyzer.hpp"
#include "SecureBoot/DbAnalyzer.hpp"

TEST_CASE("every footer key maps to a command") {
  size_t n = 0;
  const HP_UI_KEYBIND *binds = HpUiKeybinds(&n);
  CHECK(n >= 10);
  for (size_t i = 0; i < n; ++i) {
    CHECK(binds[i].key[0] != '\0');
    CHECK(HpUiCommandFor(binds[i].key) == binds[i].command);
    CHECK(binds[i].command != HpCmdNone);
  }
  CHECK(HpUiCommandFor("nope") == HpCmdNone);
}

TEST_CASE("opening a command produces lines the UI can draw") {
  CHECK(HpUiFacadeOpen(HpCmdHelp));
  CHECK(HpUiFacadeIsOpen());
  CHECK(HpUiFacadeLineCount() > 0);
  char buf[64];
  CHECK(HpUiFacadeLine(0, buf, sizeof(buf)));
  CHECK(buf[0] != '\0');
  HpUiFacadeClose();
  CHECK_FALSE(HpUiFacadeIsOpen());
}

TEST_CASE("set_break ignores an out-of-range ring") {
  hp::ui::Session ui;
  ui.set_break(static_cast<hp::ui::Ring>(5), true);
  CHECK_FALSE(ui.should_break(static_cast<hp::ui::Ring>(5)));
}

TEST_CASE("SMRAM play writes through the writer and masks to field size") {
  hp::smram::Analyzer a;
  a.open(hp::smram::Vendor::Intel);
  CHECK(a.select("save-state"));
  a.tab_next(); /* io_restart, 2 bytes */
  CHECK(a.edit_current(0x1FFFF));
  kstd::u64 seen = 0;
  struct Ctx { kstd::u64 *seen; };
  Ctx ctx{&seen};
  auto writer = [](hp::smram::FieldSource, kstd::u32, kstd::u8, kstd::u64 value, void *p) -> bool {
    *static_cast<Ctx *>(p)->seen = value;
    return true;
  };
  auto effect = a.play(writer, &ctx);
  CHECK(effect.applied);
  CHECK(seen == 0xFFFF); /* masked to 2 bytes */
}

TEST_CASE("a failing writer is not reported as applied") {
  hp::smram::Analyzer a;
  a.open(hp::smram::Vendor::Amd);
  CHECK(a.select("tseg"));
  CHECK(a.edit_current(0xF0000000));
  auto effect = a.play([](hp::smram::FieldSource, kstd::u32, kstd::u8, kstd::u64, void *) {
    return false;
  }, nullptr);
  CHECK_FALSE(effect.applied);
  CHECK(effect.fields_failed == 1);
}

TEST_CASE("db entry past the end is empty") {
  hp::sb::DbAnalyzer db;
  db.open(hp::sb::DbWhich::Db);
  CHECK_FALSE(db.entry(5).present);
}

TEST_CASE("BCD panel lists the three integrity flags") {
  CHECK(HpUiFacadeOpen(HpCmdBcd));
  CHECK(HpUiFacadeLineCount() == 3);
  char buf[64];
  CHECK(HpUiFacadeLine(0, buf, sizeof(buf)));
  CHECK(std::string(buf).find("nointegritychecks") != std::string::npos);
  CHECK(HpUiFacadeLine(2, buf, sizeof(buf)));
  CHECK(std::string(buf).find("recoveryenabled") != std::string::npos);
  HpUiFacadeClose();
}

TEST_CASE("system info panel lists processor, arch and memory") {
  CHECK(HpUiFacadeOpen(HpCmdSysinfo));
  CHECK(HpUiFacadeLineCount() == 5);
  char buf[64];
  CHECK(HpUiFacadeLine(0, buf, sizeof(buf)));
  CHECK(std::string(buf).find("processor") != std::string::npos);
  CHECK(HpUiFacadeLine(3, buf, sizeof(buf)));
  CHECK(std::string(buf).find("memory") != std::string::npos);
  HpUiFacadeClose();
}
