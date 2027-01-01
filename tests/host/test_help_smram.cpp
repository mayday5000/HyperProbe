/**
 * @file    test_help_smram.cpp
 * @brief   Host tests for the help panel, SMM top-bar commands, and the
 *          SMRAM read / write / export panel.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include "Ui/UiHelp.hpp"
#include "Ui/DisasmView.hpp"
#include "Ui/SmramPanel.hpp"

using hp::ui::DisasmView;
using hp::ui::HelpPanel;
using hp::ui::Ring;
using hp::ui::SmramPanel;

namespace {

struct FakeSmram {
  kstd::u8 mem[64]{};
};

bool fake_read(kstd::u64 pa, void *dst, kstd::usize len, void *ctx)
{
  auto *sm = static_cast<FakeSmram *>(ctx);
  if (pa + len > sizeof(sm->mem)) return false;
  auto *out = static_cast<kstd::u8 *>(dst);
  for (kstd::usize i = 0; i < len; ++i) out[i] = sm->mem[pa + i];
  return true;
}

bool fake_write(kstd::u64 pa, const void *src, kstd::usize len, void *ctx)
{
  auto *sm = static_cast<FakeSmram *>(ctx);
  if (pa + len > sizeof(sm->mem)) return false;
  auto *in = static_cast<const kstd::u8 *>(src);
  for (kstd::usize i = 0; i < len; ++i) sm->mem[pa + i] = in[i];
  return true;
}

} // namespace

TEST_CASE("F1 help covers the full UI") {
  HelpPanel help;
  CHECK_FALSE(help.visible());
  help.toggle();
  CHECK(help.visible());
  CHECK(help.count() >= 10);
  CHECK(std::string(help.topic(0)->key) == "F1");

  bool saw_smram = false;
  bool saw_commands = false;
  for (kstd::usize i = 0; i < help.count(); ++i) {
    const auto *t = help.topic(i);
    if (std::string(t->title) == "SMRAM panel") saw_smram = true;
    if (std::string(t->title) == "Inspection") saw_commands = true;
  }
  CHECK(saw_smram);
  CHECK(saw_commands);
}

TEST_CASE("SMM commands appear on the top bar only in ring -2") {
  DisasmView view;
  view.activate();
  CHECK_FALSE(view.smm_commands_visible(Ring::Kernel));
  CHECK(view.smm_commands_visible(Ring::Smm));
  CHECK(view.smm_count() >= 5);
  CHECK(std::string(view.smm_command_at(0)->name) == "smbase");
  CHECK(std::string(view.smm_command_at(view.smm_count() - 1)->name) == "smram-export");
}

TEST_CASE("SMRAM panel reads, writes, and records an export path") {
  FakeSmram sm{};
  sm.mem[0] = 0x11;
  sm.mem[1] = 0x22;

  SmramPanel panel;
  CHECK(panel.read_range(0, 2, fake_read, &sm));
  CHECK(panel.filled() == 2);
  CHECK(panel.bytes()[0] == 0x11);
  CHECK_FALSE(panel.dirty());

  CHECK(panel.poke(0, 0xAB));
  CHECK(panel.dirty());
  CHECK(panel.write_back(fake_write, &sm));
  CHECK_FALSE(panel.dirty());
  CHECK(sm.mem[0] == 0xAB);

  CHECK(panel.set_export_path("\\EFI\\HyperProbe\\smram.bin"));
  CHECK(panel.export_ready());
  CHECK(std::string(panel.export_path()) == "\\EFI\\HyperProbe\\smram.bin");
}
