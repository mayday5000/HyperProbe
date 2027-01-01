/**
 * @file    StageMachine.cpp
 * @brief   C API for the stage machine: HpStageSet validates and applies a
 *          stage change to gHpRt (the UI header reads gHpRt.Stage).
 *
 * Module:  HyperProbeCxxLib/Core
 * Context: UEFI app now; VMX root / SVM host from phase 2 (no locks needed:
 *          only the BSP or the parked-debugger path writes the stage).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#include "StageMachine.hpp"
#include "../Runtime/HpCxxBridge.hpp"

static_assert (unsigned (hp::stage::Stage::Count) == HpStageCount, "Stage must mirror HP_HV_STAGE");

namespace {
constinit hp::stage::Machine g_machine;
}

extern "C" BOOLEAN HpStageSet (HP_HV_STAGE To)
{
  if (!g_machine.advance (hp::stage::Stage (To))) {
    HP_WARN ("stage: illegal transition %s -> %s ignored\n", HpStageName (gHpRt.Stage), HpStageName (To));
    return FALSE;
  }

  gHpRt.Stage = To;
  return TRUE;
}
