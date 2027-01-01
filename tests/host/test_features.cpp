/**
 * @file    test_features.cpp
 * @brief   Host unit tests for the features that can run without firmware:
 *          stage machine, overwriting ring, latch, barrier, and stop token.
 *
 * Built by `make test` with AddressSanitizer and UndefinedBehaviorSanitizer.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include <kstd/kstd.hpp>
#include "Core/StageMachine.hpp"

using namespace kstd;

TEST_CASE("stage machine: legal forward path and skipped stages") {
    using hp::stage::Stage;
    hp::stage::Machine machine;

    CHECK(machine.current() == Stage::FirmwareShell);
    CHECK(machine.advance(Stage::VmmInit).has_value());
    CHECK(machine.advance(Stage::VirtOn).has_value());
    /* EFI-stub kernels may skip the bootloader stage. */
    CHECK(machine.advance(Stage::GuestEarlyKernel).has_value());
    CHECK(machine.advance(Stage::GuestKernel).has_value());
    CHECK(machine.current() == Stage::GuestKernel);
}

TEST_CASE("stage machine: illegal edges leave the state unchanged") {
    using hp::stage::Stage;
    hp::stage::Machine machine;

    CHECK_FALSE(machine.advance(Stage::BreakIn).has_value());
    CHECK(machine.current() == Stage::FirmwareShell);

    CHECK(machine.advance(Stage::GuestKernel).has_value());
    CHECK_FALSE(machine.advance(Stage::GuestBootloader).has_value());
    CHECK(machine.current() == Stage::GuestKernel);
    CHECK_FALSE(machine.advance(Stage::VirtOn).has_value());
    CHECK(machine.current() == Stage::GuestKernel);
}

TEST_CASE("stage machine: break-in remembers and restores the interrupted stage") {
    using hp::stage::Stage;
    hp::stage::Machine machine;

    CHECK(machine.advance(Stage::VmmInit).has_value());
    CHECK(machine.advance(Stage::VirtOn).has_value());
    CHECK(machine.advance(Stage::GuestBootloader).has_value());
    CHECK(machine.advance(Stage::BreakIn).has_value());
    CHECK(machine.current() == Stage::BreakIn);
    CHECK(machine.resume().has_value());
    CHECK(machine.current() == Stage::GuestBootloader);
    /* Resume outside BreakIn is a no-op success. */
    CHECK(machine.resume().has_value());
    CHECK(machine.current() == Stage::GuestBootloader);
}

TEST_CASE("stage machine: fallback to FirmwareShell after a failed launch") {
    using hp::stage::Stage;
    hp::stage::Machine machine;

    CHECK(machine.advance(Stage::VirtOn).has_value());
    CHECK(machine.advance(Stage::FirmwareShell).has_value());
    CHECK(machine.current() == Stage::FirmwareShell);
    CHECK_FALSE(machine.advance(Stage::BreakIn).has_value());
}

TEST_CASE("ring buffer: empty, fill, wrap, and dropped count") {
    ring_buffer<u32, 4> ring;

    CHECK(ring.size() == 0);
    CHECK(ring.dropped() == 0);
    CHECK(ring.total() == 0);

    ring.push(10);
    ring.push(20);
    CHECK(ring.size() == 2);
    CHECK(ring.at(0) == 10);
    CHECK(ring.at(1) == 20);

    for (u32 value = 0; value < 7; ++value) {
        ring.push(value);
    }
    /* Two earlier records plus 7 more: 9 total, capacity 4, so 5 dropped. */
    CHECK(ring.size() == 4);
    CHECK(ring.dropped() == 5);
    CHECK(ring.at(0) == 3);
    CHECK(ring.at(3) == 6);

    u32 newest[4] = {};
    CHECK(ring.copy_newest(span<u32>(newest)) == 4);
    CHECK(newest[0] == 3);
    CHECK(newest[3] == 6);
}

TEST_CASE("latch: wait returns only after every count_down") {
    Latch latch(3);

    latch.count_down();
    latch.count_down();
    latch.count_down();
    latch.wait();
    /* A second wait on an already-open latch must not hang. */
    latch.wait();
    CHECK(true);
}

TEST_CASE("stop token: request is sticky") {
    StopToken token;

    CHECK_FALSE(token.stop_requested());
    token.request_stop();
    CHECK(token.stop_requested());
    token.request_stop();
    CHECK(token.stop_requested());
}

TEST_CASE("barrier: the last arrival opens the generation") {
    /* One party: a single arrival is the last arrival and must not spin. */
    Barrier barrier(1);

    barrier.arrive_and_wait();
    barrier.arrive_and_wait();
    CHECK(true);
}
