/**
 * @file    test_ui.cpp
 * @brief   Host tests for the UI model: all rings, Play/Stop, breakpoints,
 *          disassembly mode, watch panel, and the command panel.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include "Ui/UiModel.hpp"
#include "Ui/DisasmView.hpp"
#include "Ui/Disasm.hpp"

TEST_CASE("Capstone decodes nop, ret, push, call, and branches") {
    const uint8_t nop[] = {0x90};
    const uint8_t ret[] = {0xC3};
    const uint8_t push[] = {0x50};
    const uint8_t call[] = {0xE8, 0, 0, 0, 0};
    const uint8_t jz[] = {0x74, 0};
    const uint8_t int3[] = {0xCC};
    const uint8_t rex[] = {0x48, 0x89, 0xC0};
    auto d = hp::ui::disasm_one(nop, 1);
    CHECK(d.valid);
    CHECK(d.length == 1);
    CHECK(d.mnemonic == "nop");
    CHECK(hp::ui::disasm_one(ret, 1).mnemonic == "ret");
    CHECK(hp::ui::disasm_one(push, 1).mnemonic == "push");
    CHECK(hp::ui::disasm_one(call, 5).length == 5);
    CHECK(hp::ui::disasm_one(jz, 2).mnemonic == "je");
    CHECK(hp::ui::disasm_one(int3, 1).mnemonic == "int3");
    CHECK(hp::ui::disasm_one(rex, 3).mnemonic == "mov");
    CHECK_FALSE(hp::ui::disasm_one(nullptr, 0).valid);
}

using hp::ui::DisasmView;
using hp::ui::GuestOs;
using hp::ui::Ring;
using hp::ui::RunState;
using hp::ui::Session;
using hp::ui::Tab;

TEST_CASE("legend covers every ring from -3 to 3") {
    CHECK(hp::ui::ring_label(Ring::MePsp) == std::string("Ring -3"));
    CHECK(hp::ui::ring_label(Ring::Smm) == std::string("Ring -2"));
    CHECK(hp::ui::ring_label(Ring::Hypervisor) == std::string("Ring -1"));
    CHECK(hp::ui::ring_label(Ring::Kernel) == std::string("Ring 0"));
    CHECK(hp::ui::ring_label(Ring::Driver1) == std::string("Ring 1"));
    CHECK(hp::ui::ring_label(Ring::Driver2) == std::string("Ring 2"));
    CHECK(hp::ui::ring_label(Ring::User) == std::string("Ring 3"));
    CHECK(hp::ui::kRingCount == 7);
    CHECK(hp::ui::ring_index(Ring::MePsp) == 0);
    CHECK(hp::ui::ring_index(Ring::User) == 6);
}

TEST_CASE("break on ring 0 and on ring -2 both stop at the first instruction") {
    Session ui;
    ui.play();
    ui.set_break(Ring::Kernel, true);
    ui.set_break(Ring::Smm, true);

    CHECK(ui.enter_ring(Ring::Kernel, 0xffffffff81000000ull, "push rbp"));
    CHECK(ui.state() == RunState::Stopped);
    CHECK(ui.trace_count() == 1);

    ui.play();
    CHECK(ui.enter_ring(Ring::Smm, 0x00000000a0000ull, "rsm"));
    CHECK(ui.state() == RunState::Stopped);
    CHECK(ui.trace_count() == 2);
    CHECK(std::string(ui.step(1).text) == "rsm");
}

TEST_CASE("disassembly mode shows the command panel, and Watch adds a side pane") {
    DisasmView view;
    CHECK_FALSE(view.commands_visible());
    CHECK_FALSE(view.watch_visible());

    view.activate();
    CHECK(view.commands_visible());
    CHECK_FALSE(view.watch_visible());

    view.toggle_watch();
    CHECK(view.watch_visible());
    CHECK(view.add_watch("poi(rsp)"));
    CHECK(view.watch_count() == 1);
    CHECK(std::string(view.watch(0).expression) == "poi(rsp)");
}

TEST_CASE("watch evaluate reads a bare hex address") {
    DisasmView view;
    view.activate();
    CHECK(view.add_watch("0x1000"));
    auto reader = [](kstd::u64 addr, void *buf, kstd::usize) {
        if (addr != 0x1000) return false;
        *static_cast<kstd::u64 *>(buf) = 0xABCDull;
        return true;
    };
    CHECK(view.evaluate(reader) == 1);
    CHECK(view.watch(0).valid);
    CHECK(view.watch(0).value == 0xABCDull);
}

TEST_CASE("add_step_bytes records raw bytes for the host to decode") {
    Session s;
    const kstd::u8 nop[] = {0x90};
    CHECK(s.add_step_bytes(0x1000, nop, 1));
    CHECK(s.trace_count() == 1);
    CHECK(s.step(0).length == 1);
    auto d = hp::ui::disasm_one(nop, 1);
    CHECK(d.mnemonic == "nop");
    CHECK_FALSE(s.add_step_bytes(0x1001, nullptr, 0));
}

TEST_CASE("command r fills registers through a reader") {
    DisasmView view;
    view.activate();
    kstd::u64 regs[4]{};
    auto reader = [](kstd::usize i, kstd::u64 *out) {
        *out = 0x1000 + i;
        return true;
    };
    CHECK(view.execute("r", reader, regs, 4) == 4);
    CHECK(regs[0] == 0x1000);
    CHECK(regs[3] == 0x1003);
    CHECK(view.execute("nope", reader, regs, 4) == 0);
}
TEST_CASE("command panel lists common commands, and NT commands only for Windows") {
    DisasmView linux_guest;
    linux_guest.activate();
    linux_guest.set_guest(GuestOs::Linux);
    CHECK(linux_guest.command_count() == hp::ui::common_command_count());
    CHECK(std::string(linux_guest.command(0)->name) == "r");

    DisasmView windows_guest;
    windows_guest.activate();
    windows_guest.set_guest(GuestOs::Windows);
    CHECK(windows_guest.command_count() ==
          hp::ui::common_command_count() + hp::ui::windows_command_count());
    const hp::ui::Command *nt = windows_guest.command(hp::ui::common_command_count());
    CHECK(nt != nullptr);
    CHECK(std::string(nt->name) == "!process");
    CHECK(nt->windows_only);
}
