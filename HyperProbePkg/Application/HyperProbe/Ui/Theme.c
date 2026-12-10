/** @file
  Theme.c - palette table (zensmu `top` palette, MIT) and font lookup.
  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/UiTheme.h>

/* -------------------------------------------------------------------------- */
/* Theme                                                                      */
/* -------------------------------------------------------------------------- */


/*                     R    G    B   x256 efi16 */
CONST HP_UI_RGB gHpPalette[HpColCount] = {
    {56, 189, 248, 75, 11, "cyan"},      /* #38BDF8 */
    {45, 212, 191, 43, 3, "teal"},       /* #2DD4BF */
    {74, 222, 128, 78, 10, "green"},     /* #4ADE80 */
    {250, 204, 21, 220, 14, "yellow"},   /* #FACC15 */
    {251, 146, 60, 209, 6, "orange"},    /* #FB923C (EFI: brown, to differ from red) */
    {248, 113, 113, 203, 12, "red"},     /* #F87171 */
    {192, 132, 252, 141, 13, "purple"},  /* #C084FC */
    {226, 232, 240, 254, 15, "fg"},      /* #E2E8F0 */
    {148, 163, 184, 109, 7, "muted"},    /* #94A3B8 */
    {100, 116, 139, 66, 8, "dim"},       /* #64748B */
    {71, 85, 105, 240, 8, "border"},     /* #475569 */
    {15, 23, 42, 234, 0, "bar_bg"},      /* #0F172A */
    {30, 41, 59, 236, 1, "row_hl"},      /* #1E293B (EFI: blue bar so selection stays visible) */
    {51, 65, 85, 238, 8, "gauge_track"}, /* #334155 */
    {15, 23, 42, 234, 0, "badge_fg"},    /* #0F172A */
    {15, 23, 42, 234, 0, "popup_bg"},    /* #0F172A */
};

/**
 * @brief Hp Font Lookup.
 *
 * @param Cp
 */
CONST UINT8 *HpFontLookup (UINT16 Cp)
{
  UINTN lo = 0, hi = gHpFont8x16Count; /* table is sorted for ASCII+most; linear fallback */
  UINTN i;

  if (Cp >= 0x20 && Cp < 0x7F) return gHpFont8x16[Cp - 0x20].Rows;
  for (i = 0x7F - 0x20; i < hi; i++)
    if (gHpFont8x16[i].Cp == Cp) return gHpFont8x16[i].Rows;
  (VOID) lo;
  return NULL;
}
