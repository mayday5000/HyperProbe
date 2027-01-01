/** @file
  UiHeader.c - 5-row zensmu-style header + conflict-free context footer:

   row 0  [HyperProbe] <CPU brand>   [Backend][BS][SB][VIRT][vCPU][exits/s][OS]
   row 1  1:Over 2:Boot 3:CPU ... 0:SB (active = TEAL badge)        [R-2][R-3]
   row 2  Ring -3 -2 -1 0 1 2 3 (active highlighted) | stage strip (+ SMM/Disasm bar)
   row 3  Breadcrumb: Main > <Tab> [> <Popup>]
   row 4  Horizontal divider rule

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Ui.h>
#include <HyperProbe/UiFacade.h>
#include <HyperProbe/Platform.h>

enum {
  kHeaderRows     = 5,
  kMinTitleMargin = 24,
  kRingMin        = -3,
  kRingMax        = 3
};

STATIC CONST CHAR8 *mTabNames[HpTabCount] = {
  "Overview", "Boot", "CPU", "Kernel", "Memory",
  "SMM/Platform", "Breakpoints", "Settings", "Log", "Secure Boot"
};

STATIC CONST CHAR8 *mTabShort[HpTabCount] = {
  "Over", "Boot", "CPU", "Kern", "Mem",
  "SMM", "Brk", "Cfg", "Log", "SB"
};

CONST CHAR8 *HpUiTabName (HP_UI_TAB Tab)
{
  return Tab < HpTabCount ? mTabNames[Tab] : "?";
}

UINTN HpUiHeaderRows (VOID)
{
  return kHeaderRows;
}

STATIC UINTN mRx;

STATIC VOID PillRMin (UINTN Y, CONST CHAR8 *Label, UINT8 Bg, UINTN MinX)
{
  UINTN w = HpStrLenA (Label) + 2;

  if (mRx < w + MinX + 1) return;
  mRx -= w + 1;
  HpUiBadge (mRx, Y, Label, Bg);
}

STATIC VOID PillR (UINTN Y, CONST CHAR8 *Label, UINT8 Bg)
{
  PillRMin (Y, Label, Bg, kMinTitleMargin);
}

STATIC INT32 ActiveRingNumber (VOID)
{
  if (gHpPlatform.QemuSmmLive) return -2;
  if (gHpRt.Ring == HpRingVmxRoot || gHpRt.Ring == HpRingSvmHost) {
    if (gHpRt.GuestValid) return (INT32)gHpRt.GuestCpl;
    return -1;
  }
  return 0;
}

VOID HpUiDrawHeader (HP_UI_TAB Active, CONST CHAR8 *Reason, CONST CHAR8 *SubTitle)
{
  UINTN cols = HpUiCols (), x, i;
  CHAR8 b[48];
  UINT8 sb = 0, setup = 0;
  UINTN sz = 1;
  INT32 curRing = ActiveRingNumber ();
  INT32 r;

  HpUiFill (0, 0, cols, kHeaderRows, HpColBarBg);

  /* Row 0: banner + right-aligned telemetry pills drawn first, then CPU brand clamped cleanly. */
  x   = 1 + HpUiBadge (1, 0, "HyperProbe", HpColCyan);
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

  {
    STATIC BOOLEAN cached = FALSE;
    STATIC UINT8   cachedSb = 0, cachedSetup = 0;

    if (!cached && gHpRt.BootServices && gHpRT && gHpRT->GetVariable) {
      gHpRT->GetVariable (L"SecureBoot", &gHpGlobalVariableGuid, NULL, &sz, &sb);
      sz = 1;
      gHpRT->GetVariable (L"SetupMode", &gHpGlobalVariableGuid, NULL, &sz, &setup);
      cachedSb    = sb;
      cachedSetup = setup;
      cached      = TRUE;
    }
    sb    = cachedSb;
    setup = cachedSetup;
  }

  PillR (0, setup == 1 ? "SB:setup" : (sb == 1 ? "SB:on" : "SB:off"),
         setup == 1 ? HpColOrange : (sb == 1 ? HpColGreen : HpColYellow));
  PillR (0, gHpRt.BootServices ? "BS:yes" : "BS:no", gHpRt.BootServices ? HpColGreen : HpColYellow);
  PillR (0, gHpRt.UiBackend ? gHpRt.UiBackend : "?", HpColCyan);

  if (mRx > x + 2) {
    HpUiText (x + 1, 0, mRx - x - 2, HpColFg, HpColBarBg, HP_ATTR_BOLD, "%s",
              gBs.Cpu.Brand[0] ? gBs.Cpu.Brand : gBs.Cpu.VendorStr);
  }

  /* Row 1: compact tab strip (1-9 + 0:SB) + Ring -2 / Ring -3 badges (only when room exists). */
  x = 1;
  for (i = 0; i < HpTabCount; i++) {
    UINT32 keyNum = (i == 9) ? 0 : (UINT32)(i + 1);
    CONST CHAR8 *lbl = (cols >= 130) ? mTabNames[i] : mTabShort[i];

    HpSPrint (b, sizeof (b), "%u:%s", keyNum, lbl);
    if (i == (UINTN)Active)
      x += HpUiBadge (x, 1, b, HpColTeal) + 1;
    else
      x += HpUiText (x, 1, 0, HpColMuted, HpColBarBg, 0, "%s ", b) + 1;
  }

  mRx = cols - 1;
  if (gHpPlatform.QemuSmmLive)
    PillRMin (1, "Ring -2 (SMM) LIVE", HpColOrange, x);
  else if (gHpPlatform.SmiCountValid) {
    HpSPrint (b, sizeof (b), "R-2 SMIs %lu", gHpPlatform.SmiCount);
    PillRMin (1, b, HpColMuted, x);
  } else {
    PillRMin (1, "R-2 n/a", HpColDim, x);
  }
  PillRMin (1, gHpPlatform.CsmePresent ? (gHpPlatform.IsAmdPsp ? "R-3 PSP" : "R-3 CSME") : "R-3 none",
            gHpPlatform.CsmePresent ? HpColMuted : HpColDim, x);

  /* Row 2: Full Ring legend (-3..3) + VTL 0/1 + Windows Session # + stage strip. */
  x = 1;
  x += HpUiText (x, 2, 0, HpColMuted, HpColBarBg, 0, "Ring ");
  for (r = kRingMin; r <= kRingMax; r++) {
    HpSPrint (b, sizeof (b), "%d", r);
    if (r == curRing) {
      x += HpUiBadge (x, 2, b, gHpRt.Stage == HpStageBreakIn ? HpColOrange : HpColPurple);
    } else {
      x += HpUiText (x, 2, 0, HpColDim, HpColBarBg, 0, "%d", r);
    }
    if (r < kRingMax) x += HpUiText (x, 2, 0, HpColBorder, HpColBarBg, 0, "|");
  }

  /* Next right to Ring #: VTL 0 / VTL 1 indicator. */
  x += HpUiText (x, 2, 0, HpColBorder, HpColBarBg, 0, " │ ");
  if (gHpVtlSession.VtlDetected) {
    HpSPrint (b, sizeof (b), "VTL %u", (UINT32)gHpVtlSession.CurrentVtl);
    x += HpUiBadge (x, 2, b, gHpVtlSession.CurrentVtl == 1 ? HpColOrange : HpColTeal);
  } else {
    x += HpUiText (x, 2, 0, HpColDim, HpColBarBg, 0, "VTL -");
  }

  /* Next right to VTL 0/1: Windows Session # once Session Manager runs. */
  if (gHpVtlSession.SessionDetected) {
    x += HpUiText (x, 2, 0, HpColBarBg, HpColBarBg, 0, " ");
    HpSPrint (b, sizeof (b), "Sess %u", gHpVtlSession.CurrentSessionId);
    x += HpUiBadge (x, 2, b, gHpVtlSession.CurrentSessionId == 0 ? HpColCyan : HpColPurple);
  }

  x += HpUiText (x, 2, 0, HpColBorder, HpColBarBg, 0, " │ ");
  x += HpUiBadge (x, 2, HpStageName (gHpRt.Stage),
                  gHpRt.Stage == HpStageBreakIn ? HpColOrange : HpColCyan);

  {
    UINTN rem = cols > x + 3 ? cols - x - 3 : 0;
    if (gHpPlatform.QemuSmmLive) {
      HpUiText (x + 2, 2, rem, HpColOrange, HpColBarBg, HP_ATTR_BOLD,
                "SMM: smbase smram smi-count save-state smram-read");
    } else if (HpUiFacadeActiveCommand () == HpCmdDisasm) {
      HpUiText (x + 2, 2, rem, HpColCyan, HpColBarBg, HP_ATTR_BOLD,
                "Disasm: w:Watch r:Regs t:Step g:Go");
    } else if (gHpRt.GuestValid) {
      HpUiText (x + 2, 2, rem, HpColFg, HpColBarBg, 0, "guest CPL%u %s%s", gHpRt.GuestCpl,
                gHpRt.GuestMode ? gHpRt.GuestMode : "?", gHpRt.GuestPaging ? "+paging" : "");
    } else if (Reason && *Reason) {
      HpUiText (x + 2, 2, rem, HpColYellow, HpColBarBg, 0, "! %s", Reason);
    }
  }

  /* Row 3: Breadcrumb (strictly clamped against right-side global hints). */
  {
    UINTN rightCol = cols > 48 ? (cols - 47) : cols;
    UINTN crumbMax = rightCol > 3 ? (rightCol - 3) : (cols > 2 ? cols - 2 : 0);

    if (SubTitle && *SubTitle) {
      HpUiText (1, 3, crumbMax, HpColTeal, HpColBarBg, HP_ATTR_BOLD, "Main > %s > %s", HpUiTabName (Active), SubTitle);
    } else {
      HpUiText (1, 3, crumbMax, HpColMuted, HpColBarBg, 0, "Main > %s", HpUiTabName (Active));
    }

    if (cols > 48) {
      HpUiText (rightCol, 3, 46, HpColMuted, HpColBarBg, 0,
                "F5:Play F6:Stop F4:Disasm f:FS B:BIOS i:Info");
    }
  }

  /* Row 4: Full-width bottom rule. */
  for (i = 0; i < cols; i++) HpUiPutCp (i, 4, HP_G_H, HpColBorder, HpColBarBg, 0);
}

/* Footer: context-sensitive keycaps derived from the real keymap (zero dead shortcuts). */
VOID HpUiDrawFooter (HP_UI_TAB Active, BOOLEAN Modal)
{
  UINTN cols = HpUiCols (), y = HpUiRows () - 1, x = 1;

  if (HpUiRows () < 2) return;
  HpUiFill (0, y, cols, 1, HpColBarBg);

  if (Modal) {
    x += HpUiKeycap (x, y, "y/Enter", "Confirm");
    HpUiKeycap (x, y, "n/Esc", "Cancel");
    return;
  }

  if (HpUiFacadeIsOpen ()) {
    HP_UI_COMMAND active = HpUiFacadeActiveCommand ();
    if (active == HpCmdFiles) {
      x += HpUiKeycap (x, y, "↑↓/PgUp/Dn", "Nav");
      x += HpUiKeycap (x, y, "Enter", "Open/Pick");
      x += HpUiKeycap (x, y, "Bksp", "Up");
      HpUiKeycap (x, y, "Esc", "Close");
      return;
    }
    if (active == HpCmdBios) {
      x += HpUiKeycap (x, y, "Enter", "Browse FS");
      x += HpUiKeycap (x, y, "s", "Save Config");
      x += HpUiKeycap (x, y, "c", "Default OVMF");
      HpUiKeycap (x, y, "Esc", "Close");
      return;
    }
    if (active == HpCmdHelp) {
      x += HpUiKeycap (x, y, "↑↓/PgUp/Dn", "Scroll");
      HpUiKeycap (x, y, "Esc", "Close");
      return;
    }
    if (active == HpCmdShell) {
      x += HpUiKeycap (x, y, "Enter", "Run Cmd");
      x += HpUiKeycap (x, y, "PgUp/Dn", "Scroll");
      HpUiKeycap (x, y, "Esc/F10", "Close");
      return;
    }
    if (active == HpCmdDisasm) {
      x += HpUiKeycap (x, y, "w", "Toggle Watch");
      x += HpUiKeycap (x, y, "Enter", "Cmd");
      HpUiKeycap (x, y, "Esc", "Close");
      return;
    }
    if (active == HpCmdSysinfo) {
      HpUiKeycap (x, y, "Esc", "Close");
      return;
    }
    if (active == HpCmdSmramMem) {
      x += HpUiKeycap (x, y, "x", "Export");
      HpUiKeycap (x, y, "Esc", "Close");
      return;
    }
    if (active == HpCmdNt || active == HpCmdSmram) {
      x += HpUiKeycap (x, y, "Tab/↑↓", "Field");
      x += HpUiKeycap (x, y, "[/]", "Struct");
      x += HpUiKeycap (x, y, "Enter", "Edit");
      x += HpUiKeycap (x, y, "F5", "Apply");
      if (active == HpCmdNt) x += HpUiKeycap (x, y, "x", "Export");
      HpUiKeycap (x, y, "Esc", "Close");
      return;
    }
    x += HpUiKeycap (x, y, "↑↓", "Sel");
    if (active == HpCmdDb) x += HpUiKeycap (x, y, "[/]", "db/dbx");
    x += HpUiKeycap (x, y, "Enter", active == HpCmdBcd ? "Toggle" : "Pick");
    if (active == HpCmdDb || active == HpCmdBcd) x += HpUiKeycap (x, y, "F5", "Apply");
    if (active == HpCmdEsp || active == HpCmdNvram) x += HpUiKeycap (x, y, "x", "Export");
    HpUiKeycap (x, y, "Esc", "Close");
    return;
  }

  x += HpUiKeycap (x, y, "1-0/Tab", "Tabs");
  x += HpUiKeycap (x, y, "↑↓", "Sel");

  if (Active == HpTabBoot) {
    x += HpUiKeycap (x, y, "Enter", "Boot");
    x += HpUiKeycap (x, y, "A", "Arch");
    x += HpUiKeycap (x, y, "f", "FS");
    x += HpUiKeycap (x, y, "d", "Dry");
    x += HpUiKeycap (x, y, "e", "Cmd");
    x += HpUiKeycap (x, y, "b", "Brk0");
    x += HpUiKeycap (x, y, "U", "UndoAll");
  } else if (Active == HpTabSettings) {
    x += HpUiKeycap (x, y, "←→", "Step");
    x += HpUiKeycap (x, y, "a/Enter", "Apply/Pick");
    x += HpUiKeycap (x, y, "s", "Save");
    x += HpUiKeycap (x, y, "u", "Undo");
    x += HpUiKeycap (x, y, "U", "Rollback");
  } else if (Active == HpTabSecureBoot) {
    x += HpUiKeycap (x, y, "E", "ESP");
    x += HpUiKeycap (x, y, "K", "NVRAM");
    x += HpUiKeycap (x, y, "D", "db/dbx");
    x += HpUiKeycap (x, y, "C", "BCD");
  } else if (Active == HpTabBreakpoints) {
    x += HpUiKeycap (x, y, "Enter", "Toggle");
  } else if (Active == HpTabMemory) {
    x += HpUiKeycap (x, y, "r", "Refresh");
  }

  if (x + 12 < cols) x += HpUiKeycap (x, y, "F1", "Help");
  if (x + 12 < cols) x += HpUiKeycap (x, y, "F10", "Shell");
  if (x + 12 < cols) x += HpUiKeycap (x, y, "R", "Reboot");
  if (x + 12 < cols) x += HpUiKeycap (x, y, "M", "SMRAM");
  if (x + 10 < cols) x += HpUiKeycap (x, y, "n", "NT");
  if (x + 12 < cols) HpUiKeycap (x, y, "c", "Console");
}
