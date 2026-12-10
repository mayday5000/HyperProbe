/** @file
  BreakIn.c - "Break into the guest at any time" hotkey plumbing.

  Phase 1 (UEFI, no VMM): RegisterKeyNotify on the console's
  SIMPLE_TEXT_INPUT_EX sets a flag polled by the splash/TUI/main loop.

  Phase 2+ (guest running, firmware gone) - the VMM owns detection:
    * PS/2 : intercept IN from port 0x60/0x64 and feed HpPs2DetectorFeed();
             the scancode is still delivered to the guest (or swallowed).
    * Serial: VMX-preemption-timer / SVM periodic exit polls the UART LSR
             (or traps guest COM1 reads) and feeds HpSerialDetectorFeed().
    * NMI  : QEMU "nmi" monitor command / VMware NMI / front-panel NMI button
             -> NMI exit -> unconditional break (works when the guest hangs
             with interrupts off).
    * USB  : no device emulation; use USB->PS/2 legacy emulation (most
             firmware/QEMU) or serial/NMI. xHCI snooping is a stretch goal.
    * Hypercall HP_HC_BREAK from a guest helper (CPL0-only).

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/BreakIn.h>

STATIC volatile BOOLEAN mPending;
/**
 * @brief Hp Break In Pending.
 *
 * @return
 */
BOOLEAN HpBreakInPending (VOID)
{
  return mPending;
}

/**
 * @brief Break in clear.
 *
 */
VOID HpBreakInClear (VOID)
{
  mPending = FALSE;
}

/* ---- hotkey spec parsing --------------------------------------------------- */
/**
 * @brief Hotkey parse.
 *
 * @param Spec
 * @param K
 * @return
 */
BOOLEAN HpHotkeyParse (CONST CHAR8 *Spec, HP_HOTKEY *K)
{
  CHAR8 tok[16];
  UINTN n;

  HpMemSet (K, 0, sizeof (*K));

  while (*Spec) {
    for (n = 0; *Spec && *Spec != '+' && n + 1 < sizeof (tok); Spec++) tok[n++] = *Spec;
    tok[n] = 0;

    if (*Spec == '+') Spec++;
    if (!HpStrICmpA (tok, "ctrl"))
      K->Mods |= HP_MOD_CTRL;
    else if (!HpStrICmpA (tok, "alt"))
      K->Mods |= HP_MOD_ALT;
    else if (!HpStrICmpA (tok, "shift"))
      K->Mods |= HP_MOD_SHIFT;
    else if ((tok[0] == 'f' || tok[0] == 'F') && tok[1]) {
      UINT64 f = 0;

      HpParseU64 (tok + 1, &f);

      if (f < 1 || f > 12) return FALSE;
      K->UefiScan = (UINT16)(f <= 10 ? SCAN_F1 + f - 1 : (f == 11 ? 0x15 : SCAN_F12));
      K->Ps2Make = (UINT8)(f <= 10 ? 0x3B + f - 1 : (f == 11 ? 0x57 : 0x58));
    } else if (!HpStrICmpA (tok, "pause") || !HpStrICmpA (tok, "break")) {
      K->UefiScan = 0x48;
      K->Ps2Make = 0x46;
    } /* Ctrl+Break = E0 46 */
    else if (!HpStrICmpA (tok, "sysrq")) {
      K->Ps2Make = 0x54;
    } else if (n == 1) {
      K->UefiChar = (CHAR16)tok[0];
    } else
      return FALSE;
  }

  return K->UefiScan || K->UefiChar || K->Ps2Make;
}

/* ---- PS/2 scancode set 1 detector ------------------------------------------ */
/**
 * @brief Ps2detector init.
 *
 * @param D
 * @param K
 */
VOID HpPs2DetectorInit (HP_PS2_DETECTOR *D, CONST HP_HOTKEY *K)
{
  HpMemSet (D, 0, sizeof (*D));
  D->Key = *K;
}

/**
 * @brief Ps2detector feed.
 *
 * @param D
 * @param Sc
 * @return
 */
BOOLEAN HpPs2DetectorFeed (HP_PS2_DETECTOR *D, UINT8 Sc)
{
  BOOLEAN brk = (Sc & 0x80) != 0;
  UINT8 make = Sc & 0x7F;
  UINT32 bit = 0;

  if (Sc == 0xE0) {
    D->E0 = TRUE;

    return FALSE;
  }

  if (make == 0x1D)
    bit = HP_MOD_CTRL; /* L/R Ctrl (R = E0 1D) */
  else if (make == 0x38)
    bit = HP_MOD_ALT; /* L/R Alt  (R = E0 38) */
  else if ((make == 0x2A || make == 0x36) && !D->E0)
    bit = HP_MOD_SHIFT;
  D->E0 = FALSE;

  if (bit) {
    if (brk)
      D->Mods &= ~bit;
    else
      D->Mods |= bit;

    return FALSE;
  }

  return !brk && make == D->Key.Ps2Make && (D->Mods & D->Key.Mods) == D->Key.Mods;
}

/* ---- serial escape detector ------------------------------------------------- */
/**
 * @brief Serial detector init.
 *
 * @param D
 * @param Spec
 */
VOID HpSerialDetectorInit (HP_SERIAL_DETECTOR *D, CONST CHAR8 *Spec)
{
  HpMemSet (D, 0, sizeof (*D));

  while (*Spec && D->Len < sizeof (D->Seq)) {
    if (Spec[0] == '^' && Spec[1]) {
      D->Seq[D->Len++] = (CHAR8)(Spec[1] & 0x1F);
      Spec += 2;
    } /* ^] = 0x1D */
    else
      D->Seq[D->Len++] = *Spec++;
  }
}
/**
 * @brief Hp Serial Detector Feed.
 *
 * @param D
 * @param C
 * @return
 */
BOOLEAN HpSerialDetectorFeed (HP_SERIAL_DETECTOR *D, CHAR8 C)
{
  if (!D->Len) return FALSE;
  if (C == D->Seq[D->Pos]) {
    if (++D->Pos == D->Len) {
      D->Pos = 0;

      return TRUE;
    }
  } else
    D->Pos = (C == D->Seq[0]) ? 1 : 0;

  return FALSE;
}

/* ---- phase 1: UEFI key notify ---------------------------------------------- */
/**
 * @brief On hotkey.
 *
 * @param KeyData
 * @return
 */
STATIC EFI_STATUS EFIAPI OnHotkey (EFI_KEY_DATA *KeyData)
{
  (VOID) KeyData;
  mPending = TRUE;
  return EFI_SUCCESS;
}

/**
 * @brief Break in install uefi hotkey.
 *
 * @param Cfg
 * @return
 */
EFI_STATUS HpBreakInInstallUefiHotkey (IN CONST HP_CONFIG *Cfg)
{
  EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *tx = NULL;
  EFI_KEY_DATA kd;
  HP_HOTKEY hk;
  VOID *h = NULL;
  EFI_STATUS st;
  UINT32 i;

  if (!HpHotkeyParse (Cfg->Hotkey, &hk)) {
/**
 * @brief HP WARN.
 *
 * @param '%s'\n"
 * @param Cfg->Hotkey
 */
    HP_WARN ("invalid hotkey '%s'\n", Cfg->Hotkey);
    return EFI_INVALID_PARAMETER;
  }

  st = gHpBS->HandleProtocol (gHpST->ConsoleInHandle, &gHpTextInExGuid, (VOID **)&tx);

  if (EFI_ERROR (st)) {
    HP_WARN ("console has no SimpleTextInputEx; hotkey only via serial/C key\n");
    return st;
  }
  /* Register left/right modifier variants; firmware matches shift state exactly. */
  for (i = 0; i < 4; i++) {
    HpMemSet (&kd, 0, sizeof (kd));
    kd.Key.ScanCode = hk.UefiScan;
    kd.Key.UnicodeChar = hk.UefiChar;
    kd.KeyState.KeyShiftState = EFI_SHIFT_STATE_VALID;

    if (hk.Mods & HP_MOD_CTRL)
      kd.KeyState.KeyShiftState |= (i & 1) ? EFI_RIGHT_CONTROL_PRESSED : EFI_LEFT_CONTROL_PRESSED;

    if (hk.Mods & HP_MOD_ALT) kd.KeyState.KeyShiftState |= (i & 2) ? EFI_RIGHT_ALT_PRESSED : EFI_LEFT_ALT_PRESSED;
    if (hk.Mods & HP_MOD_SHIFT) kd.KeyState.KeyShiftState |= EFI_LEFT_SHIFT_PRESSED;
    tx->RegisterKeyNotify (tx, &kd, OnHotkey, &h);
  }
/**
 * @brief HP INFO.
 *
 * @param phase
 */
  HP_INFO ("hotkey %s armed (UEFI phase)\n", Cfg->Hotkey);
  return EFI_SUCCESS;
}
