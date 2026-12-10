/** @file
  UiHeader.c - zensmu-style 4-row header, identical in every backend:

   row 0  [ HyperProbe ] <CPU brand>          [Ring pill][Backend][BS][SB][VIRT][vCPU][exits/s][OS]
   row 1  [1:Overview] 2:Boot 3:CPU ... (active tab = TEAL badge)        [R-2 ...][R-3 ...]
   row 2  stage strip: Firmware/Shell › VMM init › Virt ON › Guest FW › Bootloader › Early kernel › Kernel › Break-in
          + at break-in: guest CPL / CPU mode / paging
   row 3  bottom rule in BORDER

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Ui.h>
#include <HyperProbe/Platform.h>

/* -------------------------------------------------------------------------- */
/* UiHeader                                                                   */
/* -------------------------------------------------------------------------- */


STATIC CONST CHAR8 *mTabNames[HpTabCount] = {"Overview",     "Boot",        "CPU",      "Kernel", "Memory",
                                             "SMM/Platform", "Breakpoints", "Settings", "Log"};

/**
 * @brief Hp Ui Header Rows.
 *
 * @return
 */
UINTN HpUiHeaderRows (VOID)
{
  return 4;
}

/* Right-aligned pill row: draws badges from the right edge leftwards. */
STATIC UINTN mRx;

/**
 * @brief Pill r.
 *
 * @param Y
 * @param Label
 * @param Bg
 */
STATIC VOID PillR (UINTN Y, CONST CHAR8 *Label, UINT8 Bg)
{
/**
 * @brief Hp Str Len A.
 *
 * @param Label
 */
  UINTN w = HpStrLenA (Label) + 2;

  if (mRx < w + 24) return; /* keep the title readable on narrow screens */
  mRx -= w + 1;
  HpUiBadge (mRx, Y, Label, Bg);
}

/**
 * @brief Ui draw header.
 *
 * @param Active
 * @param Reason
 */
VOID HpUiDrawHeader (HP_UI_TAB Active, CONST CHAR8 *Reason)
{
/**
 * @brief Hp Ui Cols.
 *
 */
  UINTN cols = HpUiCols (), x, i;
  CHAR8 b[48];
  UINT8 sb = 0, setup = 0;
  UINTN sz = 1;

  HpUiFill (0, 0, cols, 4, HpColBarBg);
  /* row 0 */
  x = 1 + HpUiBadge (1, 0, "HyperProbe", HpColCyan);
  HpUiText (x + 1, 0, cols / 2, HpColFg, HpColBarBg, HP_ATTR_BOLD, "%s",
            gBs.Cpu.Brand[0] ? gBs.Cpu.Brand : gBs.Cpu.VendorStr);
  mRx = cols - 1;

  if (gHpUiTelemetry.GuestOs) PillR (0, gHpUiTelemetry.GuestOs, HpColPurple);
  if (gHpUiTelemetry.VmmActive) {
    HpSPrint (b, sizeof (b), "%lu exits/s", gHpUiTelemetry.ExitsPerSec);
    PillR (0, b, HpColTeal);
  }

  HpSPrint (b, sizeof (b), "vCPU %u/%u", gHpRt.CurrentVcpu, gHpRt.VcpuCount);
  PillR (0, b, HpColMuted);

  if (gBs.Cpu.SvmSupported)
    PillR (0, gBs.Cpu.SvmNpt ? "SVM+NPT" : "SVM no-NPT", gBs.Cpu.SvmNpt ? HpColGreen : HpColYellow);
  else if (gBs.Cpu.VmxSupported)
    PillR (0, gBs.Cpu.VmxEpt ? "VT-x+EPT" : "VT-x no-EPT", gBs.Cpu.VmxEpt ? HpColGreen : HpColYellow);
  else
    PillR (0, "NO VIRT", HpColRed);

  if (gHpRt.BootServices) {
    gHpRT->GetVariable (L"SecureBoot", &gHpGlobalVariableGuid, NULL, &sz, &sb);
    sz = 1;
    gHpRT->GetVariable (L"SetupMode", &gHpGlobalVariableGuid, NULL, &sz, &setup);
  }

  PillR (0,
         setup == 1 ? "SB:setup"
         : sb == 1  ? "SB:on"
                    : "SB:off",
         setup == 1 ? HpColOrange
         : sb == 1  ? HpColGreen
                    : HpColYellow);
  PillR (0, gHpRt.BootServices ? "BS:yes" : "BS:no", gHpRt.BootServices ? HpColGreen : HpColYellow);
  PillR (0, gHpRt.UiBackend ? gHpRt.UiBackend : "?", HpColCyan);
  PillR (0, HpRingName (gHpRt.Ring), gHpRt.Ring == HpRingUefiApp ? HpColGreen : HpColPurple); /* zensmu "ROOT" slot */

  /* row 1: tabs + Ring -2 / -3 mini badges */
  x = 1;

  for (i = 0; i < HpTabCount; i++) {
    HpSPrint (b, sizeof (b), "%u:%s", (UINT32)(i + 1), mTabNames[i]);

    if (i == (UINTN)Active)
      x += HpUiBadge (x, 1, b, HpColTeal) + 1;
    else
      x += HpUiText (x, 1, 0, HpColMuted, HpColBarBg, 0, " %s ", b) + 1;
  }

  mRx = cols - 1;

  if (gHpPlatform.QemuSmmLive)
    PillR (1, "Ring -2 (SMM) LIVE", HpColOrange);
  else if (gHpPlatform.SmiCountValid) {
    HpSPrint (b, sizeof (b), "R-2 SMIs %lu", gHpPlatform.SmiCount);
    PillR (1, b, HpColMuted);
  } else
    PillR (1, "R-2 n/a", HpColDim);
  PillR (1, gHpPlatform.CsmePresent ? (gHpPlatform.IsAmdPsp ? "R-3 PSP" : "R-3 CSME") : "R-3 none",
         gHpPlatform.CsmePresent ? HpColMuted : HpColDim);

  /* row 2: stage progress strip */
  x = 1;
  x += HpUiText (x, 2, 0, HpColMuted, HpColBarBg, 0, "stage ");

  for (i = 0; i < HpStageCount; i++) {
    UINT8 fg = i < (UINTN)gHpRt.Stage ? HpColGreen : HpColDim;

    if (i == (UINTN)gHpRt.Stage)
      x += HpUiBadge (x, 2, HpStageName ((HP_HV_STAGE)i), i == HpStageBreakIn ? HpColOrange : HpColCyan);
    else
      x += HpUiText (x, 2, 0, fg, HpColBarBg, 0, " %s ", HpStageName ((HP_HV_STAGE)i));

    if (i + 1 < HpStageCount) x += HpUiText (x, 2, 0, HpColDim, HpColBarBg, 0, "→");
  }

  if (gHpRt.GuestValid)
    HpUiText (x + 2, 2, 0, HpColFg, HpColBarBg, 0, "guest CPL%u %s%s", gHpRt.GuestCpl,
              gHpRt.GuestMode ? gHpRt.GuestMode : "?", gHpRt.GuestPaging ? "+paging" : "");
  else if (Reason && *Reason)
    HpUiText (x + 2, 2, cols > x + 3 ? cols - x - 3 : 0, HpColYellow, HpColBarBg, 0, "! %s", Reason);
  /* row 3: rule */
  for (i = 0; i < cols; i++) HpUiPutCp (i, 3, HP_G_H, HpColBorder, HpColBarBg, 0);
}

/* Footer: keycaps for the active tab (zensmu draw_footer). */
/**
 * @brief Ui draw footer.
 *
 * @param Active
 * @param Modal
 */
VOID HpUiDrawFooter (HP_UI_TAB Active, BOOLEAN Modal)
{
  UINTN y = HpUiRows () - 1, x = 1;

  HpUiFill (0, y, HpUiCols (), 1, HpColBarBg);

  if (Modal) {
    x += HpUiKeycap (x, y, "y/Enter", "Confirm");
    HpUiKeycap (x, y, "n/Esc", "Cancel");
    return;
  }

  x += HpUiKeycap (x, y, "1-9/Tab", "Tabs");
  x += HpUiKeycap (x, y, "↑↓", "Sel");

  if (Active == HpTabBoot) {
    x += HpUiKeycap (x, y, "[/]", "Section");
    x += HpUiKeycap (x, y, "←→", "Option");
    x += HpUiKeycap (x, y, "Enter", "Boot");
    x += HpUiKeycap (x, y, "d", "Dry-run");
    x += HpUiKeycap (x, y, "e", "Cmdline");
    x += HpUiKeycap (x, y, "s", "Default");
    x += HpUiKeycap (x, y, "u", "Undo");
    x += HpUiKeycap (x, y, "R", "Rollback");
  } else if (Active == HpTabSettings) {
    x += HpUiKeycap (x, y, "←→", "Step");
    x += HpUiKeycap (x, y, "a/Enter", "Dry-run+Apply");
    x += HpUiKeycap (x, y, "u", "Undo");
    x += HpUiKeycap (x, y, "R", "Rollback");
  }

  x += HpUiKeycap (x, y, "c", "Console");
  x += HpUiKeycap (x, y, "g", "Go");
  x += HpUiKeycap (x, y, "F10", "Shell");
  HpUiKeycap (x, y, "?", "Help");
}
