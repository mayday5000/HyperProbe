/** @file
  BreakIn.h - Hotkey break-in detectors usable from VM-exit context.
  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_BREAKIN_H_
#define HP_BREAKIN_H_
#include "HyperProbe.h"

/* Parsed hotkey: modifier mask + PS/2 set-1 make code + UEFI scan/char. */
#define HP_MOD_CTRL  HP_BIT (0)
#define HP_MOD_ALT   HP_BIT (1)
#define HP_MOD_SHIFT HP_BIT (2)
typedef struct {
  UINT32 Mods;

  UINT8 Ps2Make;   /* set-1 make code of the final key (F12 = 0x58)   */
  UINT16 UefiScan; /* SCAN_F12 ...                                    */
  CHAR16 UefiChar;
} HP_HOTKEY;

/**
  Parse a hotkey spec such as "ctrl+alt+f12".

  @param Spec       text
  @param Out        receives modifiers + key
  @return TRUE if valid
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
BOOLEAN HpHotkeyParse (CONST CHAR8 *Spec, HP_HOTKEY *Out);

/* PS/2 detector: feed every byte the guest reads from port 0x60. */
typedef struct {
  HP_HOTKEY Key;
  UINT32 Mods;
  BOOLEAN E0;
} HP_PS2_DETECTOR;

/**
  Initialise a PS/2 set-1 scancode matcher for a hotkey.

  @param D          detector state
  @param K          hotkey
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpPs2DetectorInit (HP_PS2_DETECTOR *D, CONST HP_HOTKEY *K);

/**
  Feed one scancode (snooped from port 0x60 after ExitBootServices).

  @param D          detector state
  @param Scancode   raw byte
  @return TRUE when the hotkey chord completed
  Context: VMX root/SVM host on an I/O exit, interrupts off.
**/
BOOLEAN HpPs2DetectorFeed (HP_PS2_DETECTOR *D, UINT8 Scancode); /* TRUE = break */

/* Serial escape detector ("^]^]" = two Ctrl-] within the window). */
typedef struct {
  CHAR8 Seq[8];
  UINTN Len, Pos;
} HP_SERIAL_DETECTOR;

/**
  Initialise a serial escape-sequence matcher (e.g. "^]^]").

  @param D          detector state
  @param Spec       escape spec; ^X = control character
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpSerialDetectorInit (HP_SERIAL_DETECTOR *D, CONST CHAR8 *Spec);

/**
  Feed one received serial byte.

  @param D          detector state
  @param C          byte
  @return TRUE when the escape sequence completed
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
BOOLEAN HpSerialDetectorFeed (HP_SERIAL_DETECTOR *D, CHAR8 C);

#endif
