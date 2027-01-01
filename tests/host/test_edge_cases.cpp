/**
 * @file    test_edge_cases.cpp
 * @brief   Edge cases for every panel option, and a synthetic Windows
 *          kernel debug session: KUSER_SHARED_DATA, ntoskrnl PE scan,
 *          EPROCESS walk, field edit, and export.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"

#include "Debug/WindowsKernelDebug.hpp"
#include "Ui/NtInspector.hpp"
#include "Ui/DisasmView.hpp"
#include "Ui/SmramPanel.hpp"
#include "Ui/ShellPanel.hpp"
#include "Ui/FsBrowser.hpp"
#include "Ui/BiosSelect.hpp"
#include "Ui/RebootMenu.hpp"
#include "Ui/UiHelp.hpp"

using namespace hp::ui;
using namespace hp::win;

/* ------------------------------------------------------- Windows kernel */

TEST_CASE("KUSER_SHARED_DATA: short, wrong major, Win10, Win11, build mask") {
  CHECK_FALSE(parse_kuser(nullptr, 3).found);
  const kstd::u32 short_buf[] = {10, 0};
  CHECK_FALSE(parse_kuser(short_buf, 2).found);

  const kstd::u32 linuxish[] = {4, 19, 0};
  CHECK_FALSE(parse_kuser(linuxish, 3).found);

  const kstd::u32 win10[] = {10, 0, 19045};
  NtVersion v10 = parse_kuser(win10, 3);
  CHECK(v10.found);
  CHECK_FALSE(is_windows_11(v10));

  const kstd::u32 win11[] = {10, 0, 22631};
  NtVersion v11 = parse_kuser(win11, 3);
  CHECK(is_windows_11(v11));

  /* Upper bits flag checked/free; only the low half is the build. */
  const kstd::u32 flagged[] = {10, 0, 0xC0000000u | 22000u};
  NtVersion vf = parse_kuser(flagged, 3);
  CHECK(vf.build == 22000);
  CHECK(is_windows_11(vf));
}

TEST_CASE("ntoskrnl scan: fault, no MZ, hostile e_lfanew, hit on the previous page") {
  kstd::u8 image[0x2000]{};
  auto read = [&](kstd::u64 va, void *dst, kstd::usize len) -> bool {
    if (va + len > sizeof(image)) return false;
    auto *o = static_cast<kstd::u8 *>(dst);
    for (kstd::usize i = 0; i < len; ++i) o[i] = image[va + i];
    return true;
  };

  CHECK_FALSE(find_kernel_base(0x1000, 2, read).found);

  image[0x1000] = 'M';
  image[0x1001] = 'Z';
  image[0x1000 + kDosELfanew] = 0x00;
  image[0x1000 + kDosELfanew + 1] = 0x10; /* 0x1000 > kPeOffsetMax (0xF00) */
  CHECK_FALSE(find_kernel_base(0x1800, 2, read).found);

  image[0x1000 + kDosELfanew] = 0x80;
  image[0x1000 + kDosELfanew + 1] = 0x00;
  image[0x1080] = 'P';
  image[0x1081] = 'E';
  PeHit hit = find_kernel_base(0x1800, 4, read);
  CHECK(hit.found);
  CHECK(hit.base == 0x1000);
}

TEST_CASE("EPROCESS walk stops on a cycle and on a missing link") {
  ProcessList list;
  CHECK_FALSE(list.add(0x1000, 4, nullptr));
  CHECK(list.add(0x1000, 4, "System"));
  CHECK(list.add(0x2000, 480, "csrss.exe"));
  CHECK(list.add(0x3000, 1024, "explorer.exe"));
  list.link_in_order();

  CHECK(list.walk(0x1000, 16) == 3);
  CHECK_FALSE(list.set_pid(9, 1));
  CHECK(list.set_pid(2, 2048));
  CHECK(list.at(2).pid == 2048);

  ProcessList broken;
  CHECK(broken.add(0x1000, 4, "System"));
  CHECK(broken.walk(0x1000, 8) == 1);
}

/* ------------------------------------------------------- inspector bugs */

TEST_CASE("switching NT structures clears the previous export path") {
  NtInspector inspector;
  CHECK(inspector.select("_EPROCESS"));
  CHECK(inspector.set_export_path("\\EFI\\HyperProbe\\eprocess.txt"));
  CHECK(inspector.export_ready());

  CHECK(inspector.select("_KPCR"));
  CHECK_FALSE(inspector.export_ready());
  CHECK(inspector.export_path()[0] == '\0');
}

TEST_CASE("an out-of-range field value is empty, not a bad reference") {
  NtInspector inspector;
  CHECK(inspector.select("_PEB"));
  const NtFieldValue &missing = inspector.value(100);
  CHECK_FALSE(missing.edited);
  CHECK(missing.value == 0);
}

/* ------------------------------------------------------------- options */

TEST_CASE("disassembly: toggle watch off, and SMM commands stay hidden when inactive") {
  DisasmView view;
  CHECK_FALSE(view.smm_commands_visible(Ring::Smm));
  view.activate();
  view.toggle_watch();
  view.toggle_watch();
  CHECK_FALSE(view.watch_visible());
  CHECK(view.commands_visible());
}

TEST_CASE("SMRAM clamps a read to the panel capacity") {
  kstd::u8 big[SmramPanel::kCap + 16]{};
  big[0] = 0xAA;
  auto read = [&](kstd::u64, void *dst, kstd::usize len) -> bool {
    auto *o = static_cast<kstd::u8 *>(dst);
    for (kstd::usize i = 0; i < len; ++i) o[i] = big[i];
    return true;
  };
  /* The panel takes a function pointer, so wrap the lambda in a static. */
  struct Wrap {
    static bool fn(kstd::u64 pa, void *dst, kstd::usize len, void *ctx) {
      return (*static_cast<decltype(read) *>(ctx))(pa, dst, len);
    }
  };
  SmramPanel panel;
  CHECK(panel.read_range(0, SmramPanel::kCap + 16, Wrap::fn, &read));
  CHECK(panel.filled() == SmramPanel::kCap);
  CHECK(panel.bytes()[0] == 0xAA);
}

TEST_CASE("shell scroll of zero and a single line stay at the top") {
  ShellPanel shell;
  shell.enter();
  shell.set_view_rows(5);
  CHECK(shell.print("only"));
  shell.scroll(0);
  CHECK(shell.scroll_offset() == 0);
  shell.scroll(-1);
  CHECK(shell.scroll_offset() == 0);
}

TEST_CASE("file browser cursor does not move on an empty list") {
  FsBrowser browser;
  browser.open();
  browser.move(1);
  browser.move(-1);
  CHECK(browser.cursor() == 0);
  CHECK(browser.selection() == nullptr);
}

TEST_CASE("BIOS path is unchanged when a later select is rejected") {
  BiosPicker picker;
  CHECK(picker.select("first.fd", ChangeWhen::BeforeGuest));
  CHECK_FALSE(picker.select("second.fd", ChangeWhen::AfterGuest));
  CHECK(std::string(picker.choice().path) == "first.fd");
}

TEST_CASE("reboot none is not a confirmed reset") {
  RebootMenu menu;
  menu.open();
  menu.choose(RebootKind::None);
  CHECK_FALSE(menu.confirmed());
}

TEST_CASE("help topic keys are non-empty") {
  HelpPanel help;
  for (kstd::usize i = 0; i < help.count(); ++i) {
    CHECK(help.topic(i)->key[0] != '\0');
    CHECK(help.topic(i)->title[0] != '\0');
    CHECK(help.topic(i)->body[0] != '\0');
  }
}
