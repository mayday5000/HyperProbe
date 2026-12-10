/** @file
  UiRender.c - immediate-mode cell renderer + widgets shared by all backends.
  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Ui.h>
#include <HyperProbe/Platform.h>

/* -------------------------------------------------------------------------- */
/* UiRender                                                                   */
/* -------------------------------------------------------------------------- */


STATIC HP_UI_CELL mBack[HP_UI_MAX_ROWS][HP_UI_MAX_COLS];
STATIC HP_UI_CELL mFront[HP_UI_MAX_ROWS][HP_UI_MAX_COLS];
STATIC UINTN mCols = 80, mRows = 25;
STATIC HP_UI_BACKEND *mPrimary, *mMirror;
STATIC BOOLEAN mFull = TRUE;
BOOLEAN gHpUiActive;
HP_UI_TELEMETRY gHpUiTelemetry;

/**
 * @brief Hp Ui Cols.
 *
 * @return
 */
UINTN HpUiCols (VOID)
{
  return mCols;
}

/**
 * @brief Ui rows.
 *
 * @return
 */
UINTN HpUiRows (VOID)
{
  return mRows;
}

/**
 * @brief Hp Ui Open.
 *
 * @param Ctx
 * @param Cfg
 * @return
 */
EFI_STATUS HpUiOpen (HP_UI_CONTEXT Ctx, IN CONST HP_CONFIG *Cfg)
{
  UINTN c = 0, r = 0;
  BOOLEAN wantText = Cfg && !HpStrICmpA (Cfg->UiRenderer, "text");

  mPrimary = NULL;

  if (Ctx == HpUiCtxPreBoot) {
    if (!wantText && !EFI_ERROR (gHpUiBackendGopBs.Init (&gHpUiBackendGopBs, &c, &r)))
      mPrimary = &gHpUiBackendGopBs;
    else if (!EFI_ERROR (gHpUiBackendConOut.Init (&gHpUiBackendConOut, &c, &r)))
      mPrimary = &gHpUiBackendConOut;
  } else if (!EFI_ERROR (gHpUiBackendFbRaw.Init (&gHpUiBackendFbRaw, &c, &r))) {
    mPrimary = &gHpUiBackendFbRaw;
  }

  mMirror = NULL;

  if ((Cfg && Cfg->UiSerialMirror) || !mPrimary) {
    UINTN sc = 0, sr = 0;

    if (!EFI_ERROR (gHpUiBackendSerial.Init (&gHpUiBackendSerial, &sc, &sr))) {
      if (!mPrimary) {
        mPrimary = &gHpUiBackendSerial;
        c = sc;
        r = sr;
      } else
        mMirror = &gHpUiBackendSerial;
    }
  }

  if (!mPrimary) return EFI_NOT_FOUND;
  mCols = c > HP_UI_MAX_COLS ? HP_UI_MAX_COLS : c;
  mRows = r > HP_UI_MAX_ROWS ? HP_UI_MAX_ROWS : r;
  mFull = TRUE;
  gHpUiActive = TRUE;
  gHpRt.UiBackend = mPrimary->Name;
  gHpRt.BootServices = (Ctx == HpUiCtxPreBoot);
/**
 * @brief HP INFO.
 *
 * @param %ux%u%s\n"
 * @param mPrimary->Name
 * @param (UINT32
 */
  HP_INFO ("ui: %s %ux%u%s\n", mPrimary->Name, (UINT32)mCols, (UINT32)mRows, mMirror ? " + serial mirror" : "");
  return EFI_SUCCESS;
}

/**
 * @brief Ui close.
 *
 */
VOID HpUiClose (VOID)
{
  if (mPrimary && mPrimary->Leave) mPrimary->Leave (mPrimary);
  if (mMirror && mMirror->Leave) mMirror->Leave (mMirror);
  gHpUiActive = FALSE;
}

/**
 * @brief Hp Ui Poll Key.
 *
 * @param K
 * @return
 */
BOOLEAN HpUiPollKey (HP_UI_KEY *K)
{
  HpMemSet (K, 0, sizeof (*K));

  if (mPrimary && mPrimary->PollKey && mPrimary->PollKey (mPrimary, K)) return TRUE;
  if (mMirror && mMirror->PollKey && mMirror->PollKey (mMirror, K)) return TRUE;
  return FALSE;
}

/**
 * @brief Hp Ui Invalidate.
 *
 */
VOID HpUiInvalidate (VOID)
{
  mFull = TRUE;
}

/**
 * @brief Ui begin.
 *
 */
VOID HpUiBegin (VOID)
{
  UINTN x, y;

  for (y = 0; y < mRows; y++)
    for (x = 0; x < mCols; x++) {
      mBack[y][x].Cp = ' ';
      mBack[y][x].Fg = HpColFg;
      mBack[y][x].Bg = HpColBarBg;
      mBack[y][x].Attr = 0;
    }
}

/**
 * @brief Hp Ui End.
 *
 */
VOID HpUiEnd (VOID)
{
  UINTN x, y;

  for (y = 0; y < mRows; y++)
    for (x = 0; x < mCols; x++) {
      HP_UI_CELL *b = &mBack[y][x], *f = &mFront[y][x];

      if (!mFull && b->Cp == f->Cp && b->Fg == f->Fg && b->Bg == f->Bg && b->Attr == f->Attr) continue;
      *f = *b;
      mPrimary->Draw (mPrimary, x, y, b);

      if (mMirror) mMirror->Draw (mMirror, x, y, b);
    }

  mFull = FALSE;

  if (mPrimary->Flush) mPrimary->Flush (mPrimary);
  if (mMirror && mMirror->Flush) mMirror->Flush (mMirror);
}

/**
 * @brief Hp Ui Put Cp.
 *
 * @param X
 * @param Y
 * @param Cp
 * @param Fg
 * @param Bg
 * @param Attr
 */
VOID HpUiPutCp (UINTN X, UINTN Y, CHAR16 Cp, UINT8 Fg, UINT8 Bg, UINT8 Attr)
{
  if (X >= mCols || Y >= mRows) return;
  mBack[Y][X].Cp = Cp;
  mBack[Y][X].Fg = Fg;
  mBack[Y][X].Bg = Bg;
  mBack[Y][X].Attr = Attr;
}

/* UTF-8 aware so screens can use "▸", "·", "──" literally. Returns columns used. */
/**
 * @brief Ui text.
 *
 * @param X
 * @param Y
 * @param MaxW
 * @param Fg
 * @param Bg
 * @param Attr
 * @param Fmt
 * @param ...
 * @return
 */
UINTN HpUiText (UINTN X, UINTN Y, UINTN MaxW, UINT8 Fg, UINT8 Bg, UINT8 Attr, CONST CHAR8 *Fmt, ...)
{
  CHAR8 b[320];
  HP_VA_LIST ap;
  UINTN i = 0, n = 0;

  HP_VA_START (ap, Fmt);
  HpVSPrint (b, sizeof (b), Fmt, ap);
  HP_VA_END (ap);

  if (!MaxW) MaxW = mCols;
  while (b[i] && n < MaxW) {
    UINT8 c = (UINT8)b[i];
    CHAR16 cp;

    if (c < 0x80) {
      cp = c;
      i++;
    } else if ((c & 0xE0) == 0xC0 && b[i + 1]) {
      cp = (CHAR16)(((c & 0x1F) << 6) | (b[i + 1] & 0x3F));
      i += 2;
    } else if ((c & 0xF0) == 0xE0 && b[i + 1] && b[i + 2]) {
      cp = (CHAR16)(((c & 0x0F) << 12) | ((b[i + 1] & 0x3F) << 6) | (b[i + 2] & 0x3F));
      i += 3;
    } else {
      cp = '?';
      i++;
    }

    HpUiPutCp (X + n, Y, cp, Fg, Bg, Attr);
    n++;
  }

  return n;
}

/**
 * @brief Hp Ui Fill.
 *
 * @param X
 * @param Y
 * @param W
 * @param H
 * @param Bg
 */
VOID HpUiFill (UINTN X, UINTN Y, UINTN W, UINTN H, UINT8 Bg)
{
  UINTN x, y;

  for (y = Y; y < Y + H; y++)
    for (x = X; x < X + W; x++) HpUiPutCp (x, y, ' ', HpColFg, Bg, 0);
}

/* zensmu styled_block: rounded border in BORDER, bold title in the accent colour. */
/**
 * @brief Ui panel.
 *
 * @param X
 * @param Y
 * @param W
 * @param H
 * @param Title
 * @param Accent
 */
VOID HpUiPanel (UINTN X, UINTN Y, UINTN W, UINTN H, CONST CHAR8 *Title, UINT8 Accent)
{
  UINTN i;

  if (W < 2 || H < 2) return;
  for (i = 1; i + 1 < W; i++) {
    HpUiPutCp (X + i, Y, HP_G_H, HpColBorder, HpColBarBg, 0);
    HpUiPutCp (X + i, Y + H - 1, HP_G_H, HpColBorder, HpColBarBg, 0);
  }

  for (i = 1; i + 1 < H; i++) {
    HpUiPutCp (X, Y + i, HP_G_V, HpColBorder, HpColBarBg, 0);
    HpUiPutCp (X + W - 1, Y + i, HP_G_V, HpColBorder, HpColBarBg, 0);
  }

  HpUiPutCp (X, Y, HP_G_TL, HpColBorder, HpColBarBg, 0);
  HpUiPutCp (X + W - 1, Y, HP_G_TR, HpColBorder, HpColBarBg, 0);
  HpUiPutCp (X, Y + H - 1, HP_G_BL, HpColBorder, HpColBarBg, 0);
  HpUiPutCp (X + W - 1, Y + H - 1, HP_G_BR, HpColBorder, HpColBarBg, 0);

  if (Title && *Title) HpUiText (X + 2, Y, W > 4 ? W - 4 : 0, Accent, HpColBarBg, HP_ATTR_BOLD, " %s ", Title);
}

/* zensmu badge_span: BADGE_FG bold text on a coloured background. */
/**
 * @brief Ui badge.
 *
 * @param X
 * @param Y
 * @param Label
 * @param Bg
 * @return
 */
UINTN HpUiBadge (UINTN X, UINTN Y, CONST CHAR8 *Label, UINT8 Bg)
{
  return HpUiText (X, Y, 0, HpColBadgeFg, Bg, HP_ATTR_BOLD, " %s ", Label);
}

/* Footer keycap: CYAN bold key + ":desc " in MUTED. */
/**
 * @brief Ui keycap.
 *
 * @param X
 * @param Y
 * @param Key
 * @param Desc
 * @return
 */
UINTN HpUiKeycap (UINTN X, UINTN Y, CONST CHAR8 *Key, CONST CHAR8 *Desc)
{
/**
 * @brief Hp Ui Text.
 *
 * @param X
 * @param Y
 * @param 0
 * @param HpColCyan
 * @param HpColBarBg
 * @param HP_ATTR_BOLD
 * @param "%s"
 * @param Key
 */
  UINTN n = HpUiText (X, Y, 0, HpColCyan, HpColBarBg, HP_ATTR_BOLD, "%s", Key);

  return n + HpUiText (X + n, Y, 0, HpColMuted, HpColBarBg, 0, ":%s ", Desc);
}

/**
 * @brief Ui gauge.
 *
 * @param X
 * @param Y
 * @param W
 * @param Value
 * @param Max
 * @param Fg
 */
VOID HpUiGauge (UINTN X, UINTN Y, UINTN W, UINT64 Value, UINT64 Max, UINT8 Fg)
{
  UINTN i, n = Max ? (UINTN)((Value * W + Max / 2) / Max) : 0;

  for (i = 0; i < W; i++)
    HpUiPutCp (X + i, Y, i < n ? HP_G_FULL : HP_G_LIGHT, i < n ? Fg : HpColGaugeTrack, HpColBarBg, 0);
}

/**
 * @brief Hp Ui Sparkline.
 *
 * @param X
 * @param Y
 * @param W
 * @param S
 * @param N
 * @param Max
 * @param Fg
 */
VOID HpUiSparkline (UINTN X, UINTN Y, UINTN W, CONST UINT32 *S, UINTN N, UINT32 Max, UINT8 Fg)
{
  UINTN i;

  for (i = 0; i < W; i++) {
    UINT32 v = (N >= W) ? S[N - W + i] : (i < W - N ? 0 : S[i - (W - N)]);
    UINT32 lvl = Max ? (v * 8 + Max - 1) / Max : 0;

    HpUiPutCp (X + i, Y, lvl ? (CHAR16)(0x2580 + (lvl > 8 ? 8 : lvl)) : ' ', Fg, HpColBarBg, 0); /* ▁..█ */
  }
}

/* zensmu TuneRow::SectionHeader: "── Title" TEAL bold + MUTED hint, on BAR_BG. */
/**
 * @brief Ui section row.
 *
 * @param X
 * @param Y
 * @param W
 * @param Title
 * @param Hint
 */
VOID HpUiSectionRow (UINTN X, UINTN Y, UINTN W, CONST CHAR8 *Title, CONST CHAR8 *Hint)
{
  UINTN n = HpUiText (X, Y, W, HpColTeal, HpColBarBg, HP_ATTR_BOLD, "── %s", Title);

  if (Hint && n + 2 < W) HpUiText (X + n + 2, Y, W - n - 2, HpColMuted, HpColBarBg, 0, "%s", Hint);
}
