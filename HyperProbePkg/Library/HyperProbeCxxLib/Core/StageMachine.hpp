/**
 * @file    StageMachine.hpp
 * @brief   Boot-stage state machine behind the UI header's stage strip:
 *          Firmware/Shell -> VMM init -> Virt ON -> Guest FW -> Bootloader ->
 *          Early kernel -> Kernel, with Break-in reachable from any stage
 *          after VMM init and returning to the stage it interrupted.
 *
 * Module:  HyperProbeCxxLib/Core
 * Context: any (pure logic, host-testable).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::stage {

/// Mirrors HP_HV_STAGE (Platform.h) value for value.
enum class Stage : kstd::u8 {
  FirmwareShell = 0,
  VmmInit,
  VirtOn,
  GuestFirmware,
  GuestBootloader,
  GuestEarlyKernel,
  GuestKernel,
  BreakIn,
  Count
};

/*
 * HyperProbe
 *
 *  __  __                                 ____               __
 /\ \/\ \                               /\  _`\            /\ \
 \ \ \_\ \  __  __  _____      __   _ __\ \ \L\ \_ __   ___\ \ \____     __
  \ \  _  \/\ \/\ \/\ '_`\  /'__`\/`'__\ \ ,__/\`'__\/ _`\ \ '__`\  /'__`\
   \ \ \ \ \ \ \_\ \ \ \L\ \/\  __/\ \ \/ \ \ \/\ \ \//\ \L\ \ \ \L\ \/\  __/
    \ \_\ \_\/`____ \ \ ,__/\ \____\\ \_\  \ \_\ \ \_\\ \____/\ \_,__/\ \____\
     \/_/\/_/`/___/> \ \ \/  \/____/ \/_/   \/_/  \/_/ \/___/  \/___/  \/____/
                /\___/\ \_\
                \/__/  \/_/
 */

/**
 * @brief True when a transition from one stage to another is legal.
 *
 * Rules:
 *   - Forward moves only. Stages may be skipped (an EFI-stub kernel can go
 *     VirtOn -> GuestEarlyKernel).
 *   - Any non-break stage may fall back to FirmwareShell (launch failed, or
 *     the boot target returned to HyperProbe).
 *   - BreakIn may be entered from any stage at or after VmmInit, and left
 *     back to any stage at or after VmmInit.
 *
 * @param from  Current stage.
 * @param to    Requested stage.
 * @return true if the edge is allowed.
 */
constexpr bool can_transition (Stage from, Stage to) noexcept
{
  if (from == to) return true;
  if (to == Stage::BreakIn) return from >= Stage::VmmInit && from != Stage::Count;
  if (from == Stage::BreakIn) return to >= Stage::VmmInit && to < Stage::BreakIn;
  if (to == Stage::FirmwareShell) return from != Stage::BreakIn && from != Stage::Count;
  return to > from && to < Stage::BreakIn;
}

static_assert (can_transition (Stage::VirtOn, Stage::GuestEarlyKernel));
static_assert (!can_transition (Stage::GuestKernel, Stage::GuestBootloader));
static_assert (!can_transition (Stage::FirmwareShell, Stage::BreakIn));

/** @brief Tracks the current stage and the stage a break-in interrupted. */
class Machine {
public:
  constexpr Stage current () const noexcept { return cur_; }
  /// Move to @p to. @return Status::invalid_argument for an illegal edge (state unchanged).
  constexpr kstd::Result<> advance (Stage to) noexcept
  {
    if (!can_transition (cur_, to)) return kstd::fail (kstd::Status::invalid_argument);
    if (to == Stage::BreakIn && cur_ != Stage::BreakIn) resume_ = cur_;
    cur_ = to;
    return {};
  }
  /// Leave BreakIn to the stage it interrupted.
  constexpr kstd::Result<> resume () noexcept { return cur_ == Stage::BreakIn ? advance (resume_) : kstd::Result<>{}; }

private:
  Stage cur_ = Stage::FirmwareShell;
  Stage resume_ = Stage::FirmwareShell;
};

} // namespace hp::stage
