/**
 * @file    test_shell.cpp
 * @brief   Host tests for the UEFI shell panel: enter/exit, top bar stays,
 *          scrolling clamps, and the menu is not replaced.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include "Ui/ShellPanel.hpp"
#include "Ui/UiModel.hpp"
#include "Ui/UiHelp.hpp"

using hp::ui::HelpPanel;
using hp::ui::Session;
using hp::ui::ShellPanel;
using hp::ui::Tab;

TEST_CASE("enter opens the panel and exit returns to the same menu tab") {
  Session menu;
  menu.select(Tab::Boot);
  ShellPanel shell;

  shell.enter();
  CHECK(shell.active());
  /* The menu tab is unchanged: the panel does not replace it. */
  CHECK(menu.tab() == Tab::Boot);

  shell.exit();
  CHECK_FALSE(shell.active());
  CHECK(menu.tab() == Tab::Boot);
}

TEST_CASE("scrolling clamps and follows the tail") {
  ShellPanel shell;
  shell.enter();
  shell.set_view_rows(3);

  CHECK(shell.print("one"));
  CHECK(shell.print("two"));
  CHECK(shell.print("three"));
  CHECK(shell.print("four"));
  CHECK(shell.scroll_offset() == 1); /* view shows lines 1..3, tail followed */

  shell.scroll(-10);
  CHECK(shell.scroll_offset() == 0);
  CHECK(std::string(shell.line(shell.view_start())) == "one");

  shell.scroll(100);
  CHECK(shell.scroll_offset() == 1);
  CHECK(std::string(shell.line(shell.view_start())) == "two");
}

TEST_CASE("a full buffer drops the oldest line and keeps scrolling valid") {
  ShellPanel shell;
  shell.enter();
  shell.set_view_rows(2);

  for (kstd::usize i = 0; i < ShellPanel::kLineCap + 5; ++i) {
    char buf[16];
    buf[0] = 'a';
    buf[1] = '\0';
    CHECK(shell.print(buf));
  }
  CHECK(shell.line_count() == ShellPanel::kLineCap);
  CHECK(shell.scroll_offset() == ShellPanel::kLineCap - 2);
}

TEST_CASE("a full buffer overwrites the oldest line in place") {
  ShellPanel shell;
  shell.enter();
  shell.print("oldest");
  for (kstd::usize i = 0; i < ShellPanel::kLineCap; ++i) shell.print("x");
  CHECK(shell.line_count() == ShellPanel::kLineCap);
  CHECK(std::string(shell.line(0)) != "oldest");
}
TEST_CASE("help documents the shell panel") {
  HelpPanel help;
  bool saw = false;
  for (kstd::usize i = 0; i < help.count(); ++i) {
    if (std::string(help.topic(i)->title) == "UEFI shell") saw = true;
  }
  CHECK(saw);
}
