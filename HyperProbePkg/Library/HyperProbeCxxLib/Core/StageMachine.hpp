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
 * SPDX-License-Identifier: MIT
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

/**
 * @brief  Is @p from -> @p to a legal transition?
 * Rules: forward moves only (stages may be skipped, e.g. booting an EFI-stub
 * kernel goes VirtOn -> GuestEarlyKernel); any non-break stage may fall back
 * to FirmwareShell (launch failed / boot target returned to HyperProbe); BreakIn is entered from any stage >= VmmInit
 * and left back to any stage >= VmmInit.
 */
constexpr bool can_transition (Stage from, Stage to) noexcept
{
  using enum Stage;
  if (from == to) return true;
  if (to == BreakIn) return from >= VmmInit && from != Count;
  if (from == BreakIn) return to >= VmmInit && to < BreakIn;
  if (to == FirmwareShell) return from != BreakIn && from != Count;
  return to > from && to < BreakIn;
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
