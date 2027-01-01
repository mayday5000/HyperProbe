/**
 * @file    test_labs.cpp
 * @brief   Host tests for the lab scenarios: EFI-stub VirtOn -> GuestEarlyKernel,
 *          and the stage path a Debian or Windows guest would take.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include "Core/StageMachine.hpp"

using hp::stage::Machine;
using hp::stage::Stage;

TEST_CASE("EFI-stub kernel goes VirtOn to GuestEarlyKernel") {
    Machine machine;
    CHECK(machine.advance(Stage::VmmInit).has_value());
    CHECK(machine.advance(Stage::VirtOn).has_value());
    /* EFI-stub kernels skip GuestFirmware and GuestBootloader. */
    CHECK(machine.advance(Stage::GuestEarlyKernel).has_value());
    CHECK(machine.current() == Stage::GuestEarlyKernel);
    CHECK(machine.advance(Stage::GuestKernel).has_value());
}

TEST_CASE("a Debian or Windows EFI guest walks the bootloader stage") {
    Machine machine;
    CHECK(machine.advance(Stage::VirtOn).has_value());
    CHECK(machine.advance(Stage::GuestFirmware).has_value());
    CHECK(machine.advance(Stage::GuestBootloader).has_value());
    CHECK(machine.advance(Stage::GuestEarlyKernel).has_value());
    CHECK(machine.advance(Stage::GuestKernel).has_value());
    CHECK(machine.current() == Stage::GuestKernel);
}

TEST_CASE("a failed lab boot returns to FirmwareShell and cannot break in") {
    Machine machine;
    CHECK(machine.advance(Stage::VirtOn).has_value());
    CHECK(machine.advance(Stage::FirmwareShell).has_value());
    CHECK_FALSE(machine.advance(Stage::BreakIn).has_value());
    CHECK(machine.current() == Stage::FirmwareShell);
}
