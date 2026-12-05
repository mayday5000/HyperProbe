/** @file
  UiTheme.h - HyperProbe UI palette, glyphs and font.

  Palette = zensmu `top` TUI palette (crates/zensmu-cli/src/tui/palette.rs,
  "sleek dark high-contrast palette inspired by btop", MIT, (c) 2026 Braulio
  Oliveira - see THIRD_PARTY_NOTICES.md). RGB values are used verbatim on
  the GOP framebuffer and in 24-bit ANSI; Xterm256 / Efi16 are the nearest
  fallbacks for 256-colour serial terminals and for UEFI ConOut (16 colours).

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_UI_THEME_H_
#define HP_UI_THEME_H_
#include "HyperProbe.h"

typedef enum {
  HpColCyan = 0,   /* active highlights, selected label, keycaps, interval  */
  HpColTeal,       /* section headers "── X", active tab badge, SMU-ok      */
  HpColGreen,      /* live / OK values, ROOT-style badge, apply key          */
  HpColYellow,     /* warnings, PAUSED                                      */
  HpColOrange,     /* hot values (temps, exit storms), EXTREME              */
  HpColRed,        /* errors, REC, SB violation                            */
  HpColPurple,     /* staged values, inspector/quick-actions panel titles   */
  HpColFg,         /* normal text                                           */
  HpColMuted,      /* labels, idle tabs, hints, legend text                 */
  HpColDim,        /* separators, n/a                                       */
  HpColBorder,     /* rounded panel borders                                 */
  HpColBarBg,      /* header/footer bar + global background (dark navy)    */
  HpColRowHl,      /* selected row bar                                      */
  HpColGaugeTrack, /* empty part of gauges/bars                            */
  HpColBadgeFg,    /* text on coloured badges                              */
  HpColPopupBg,    /* modal (dry-run / confirm) background                  */
  HpColCount
} HP_UI_COLOR;

typedef struct {
  UINT8 R, G, B;
  UINT8 Xterm256;
  UINT8 Efi16;
  CONST CHAR8 *Name;
} HP_UI_RGB;
extern CONST HP_UI_RGB gHpPalette[HpColCount];

/* Cell attributes. */
#define HP_ATTR_BOLD  0x01
#define HP_ATTR_UNDER 0x02

/* Glyphs (Unicode; every backend maps the ones it cannot draw). */
#define HP_G_H      0x2500 /* ─ */
#define HP_G_V      0x2502 /* │ */
#define HP_G_TL     0x256D /* ╭ rounded (ConOut fallback ┌ 0x250C) */
#define HP_G_TR     0x256E /* ╮ (┐ 0x2510) */
#define HP_G_BR     0x256F /* ╯ (┘ 0x2518) */
#define HP_G_BL     0x2570 /* ╰ (└ 0x2514) */
#define HP_G_SEL    0x25B8 /* ▸ selection marker (ConOut fallback ► 0x25BA) */
#define HP_G_FULL   0x2588 /* █ */
#define HP_G_LIGHT  0x2591 /* ░ */
#define HP_G_DOT    0x00B7 /* · */
#define HP_G_BULLET 0x25CF /* ● */
#define HP_G_UP     0x2191
#define HP_G_DOWN   0x2193
#define HP_G_LEFT   0x2190
#define HP_G_RIGHT  0x2192

/* Bitmap font for the framebuffer backends (Ui/FontTerminus8x16.c). */
typedef struct {
  UINT16 Cp;
  UINT8 Rows[16];
} HP_FONT_GLYPH;
extern CONST HP_FONT_GLYPH gHpFont8x16[];
extern CONST UINTN gHpFont8x16Count;

/**
  Look up the 8x16 glyph for a code point (Terminus-derived table).

  @param Cp         code point
  @return 16-byte glyph, or NULL if missing (renderer draws '?')
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
CONST UINT8 *HpFontLookup (UINT16 Cp); /* NULL if missing ('?' used) */

#endif
