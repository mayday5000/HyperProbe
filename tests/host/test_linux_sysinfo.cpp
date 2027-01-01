/**
 * @file    test_linux_sysinfo.cpp
 * @brief   Synthetic Linux kernel debug, system-info panel, AMD SMM/SMRAM,
 *          and the Windows/Linux lab configs.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"

#include "Debug/LinuxKernelDebug.hpp"
#include "Ui/SystemInfo.hpp"
#include "Platform/AmdSmmFeatures.hpp"
#include "Ui/UiHelp.hpp"

using namespace hp::lx;
using namespace hp::ui;
using namespace hp::amd;

TEST_CASE("linux_banner: missing, short, and a real version string") {
  CHECK_FALSE(parse_banner(nullptr).found);
  CHECK_FALSE(parse_banner("Linux versio").found);
  CHECK_FALSE(parse_banner("FreeBSD 14.0").found);

  Banner b = parse_banner("Linux version 6.8.12 (builder@host) (gcc) ");
  CHECK(b.found);
  CHECK(b.major == 6);
  CHECK(b.minor == 8);
  CHECK(b.patch == 12);
}

TEST_CASE("KASLR slide rejects a runtime address below the link address") {
  kstd::u64 slide = 0;
  CHECK(kaslr_slide(0xffffffff83000000ull, 0xffffffff81000000ull, slide));
  CHECK(slide == 0x2000000ull);
  CHECK_FALSE(kaslr_slide(0xffffffff80000000ull, 0xffffffff81000000ull, slide));
}

TEST_CASE("task_struct walk stops on a cycle") {
  TaskList tasks;
  CHECK_FALSE(tasks.add(0x1000, 0, nullptr));
  CHECK(tasks.add(0x1000, 0, "swapper"));
  CHECK(tasks.add(0x2000, 1, "init"));
  CHECK(tasks.add(0x3000, 2, "kthreadd"));
  tasks.link_in_order();
  CHECK(tasks.walk(0x1000, 16) == 3);
  CHECK(tasks.walk(0x9999, 8) == 0);
}

TEST_CASE("system info panel shows processor, arch, memory, and BIOS") {
  SystemInfoPanel panel;
  CHECK_FALSE(panel.visible());
  panel.toggle();
  CHECK(panel.visible());

  SystemInfo info;
  const char *cpu = "AMD Ryzen 9 7950X";
  kstd::usize i = 0;
  for (; cpu[i] != '\0'; ++i) info.processor[i] = cpu[i];
  info.arch = Arch::X86_64;
  info.memory_bytes = 32ull << 30;
  const char *bios = "1.A.0";
  for (i = 0; bios[i] != '\0'; ++i) info.bios_version[i] = bios[i];
  panel.set(info);

  CHECK(panel.complete());
  CHECK(panel.memory_mib() == 32ull * 1024);
  CHECK(std::string(arch_name(panel.info().arch)) == "x86_64");
  CHECK(std::string(panel.info().processor) == "AMD Ryzen 9 7950X");
}

TEST_CASE("AMD TSeg: locked window contains its range and nothing outside") {
  SmmState smm;
  smm.valid = true;
  smm.addr = 0xF0000000;
  smm.mask = 0xFFE00000; /* lowest set bit = 2 MiB */
  smm.locked = true;
  smm.smi_count = 4;

  CHECK(tseg_size(smm.mask) == 0x200000);
  CHECK(tseg_locked(smm));
  CHECK(in_tseg(smm, 0xF0001000));
  CHECK_FALSE(in_tseg(smm, 0xF0200000));
  CHECK_FALSE(in_tseg(smm, 0xEFFFFFFF));

  smm.locked = false;
  CHECK_FALSE(tseg_locked(smm));
  smm.valid = false;
  CHECK_FALSE(in_tseg(smm, 0xF0001000));
  CHECK(kMsrSmmAddr == 0xC0010112);
  CHECK(kMsrSmmMask == 0xC0010113);
}

TEST_CASE("help documents system info and AMD SMM") {
  HelpPanel help;
  bool saw_info = false, saw_amd = false, saw_linux = false;
  for (kstd::usize i = 0; i < help.count(); ++i) {
    const auto *t = help.topic(i);
    if (std::string(t->title) == "System info") saw_info = true;
    if (std::string(t->title) == "AMD SMM") saw_amd = true;
    if (std::string(t->title) == "Linux debug") saw_linux = true;
  }
  CHECK(saw_info);
  CHECK(saw_amd);
  CHECK(saw_linux);
}
