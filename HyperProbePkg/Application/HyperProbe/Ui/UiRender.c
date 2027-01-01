/** @file
  UiRender.c - immediate-mode double-buffered cell renderer + widgets shared by
  all backends (GOP, ConOut, raw framebuffer, serial ANSI mirror).

  Rendering guarantees:
    - Double-buffered back/front cell grids; only changed runs are flushed.
    - Never writes the bottom-right cell (mCols-1, mRows-1) to avoid terminal scroll.
    - DEC 2026 synchronized output is framed inside backend BeginFrame/Flush.
    - ConOut->QueryMode is only queried when Boot Services are up AND ConOut is active.
    - Modal region save/restore supports nested popups with strict bounds clamping.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Ui.h>
#include <HyperProbe/Platform.h>

enum {
  kSaveStackCap = 4,
  kSaveMaxRows  = 32,
  kSaveMaxCols  = 100
};

typedef struct {
  HP_UI_CELL Cells[kSaveMaxRows][kSaveMaxCols];
  UINTN      X;
  UINTN      Y;
  UINTN      W;
  UINTN      H;
  BOOLEAN    Valid;
} HP_SAVED_REGION;

STATIC HP_UI_CELL       mBack[HP_UI_MAX_ROWS][HP_UI_MAX_COLS];
STATIC HP_UI_CELL       mFront[HP_UI_MAX_ROWS][HP_UI_MAX_COLS];
STATIC UINTN            mCols = 80;
STATIC UINTN            mRows = 25;
STATIC HP_UI_BACKEND   *mPrimary;
STATIC HP_UI_BACKEND   *mMirror;
STATIC BOOLEAN          mFull = TRUE;
STATIC HP_SAVED_REGION  mSaveStack[kSaveStackCap];
STATIC UINTN            mSaveDepth;

BOOLEAN         gHpUiActive;
HP_UI_TELEMETRY gHpUiTelemetry;

UINTN HpUiCols (VOID)
{
  return mCols;
}

UINTN HpUiRows (VOID)
{
  return mRows;
}

VOID HpUiAttachTestBackends (HP_UI_BACKEND *Primary, HP_UI_BACKEND *Mirror, UINTN Cols, UINTN Rows)
{
  mPrimary = Primary;
  mMirror  = Mirror;
  mCols    = Cols > HP_UI_MAX_COLS ? HP_UI_MAX_COLS : (Cols ? Cols : 80);
  mRows    = Rows > HP_UI_MAX_ROWS ? HP_UI_MAX_ROWS : (Rows ? Rows : 25);
  mFull    = TRUE;
  mSaveDepth = 0;
  gHpUiActive = (Primary != NULL);
}

EFI_STATUS HpUiOpen (HP_UI_CONTEXT Ctx, IN CONST HP_CONFIG *Cfg)
{
  UINTN   c = 0, r = 0;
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
      } else {
        mMirror = &gHpUiBackendSerial;
      }
    }
  }

  if (!mPrimary) return EFI_NOT_FOUND;

  mCols = c > HP_UI_MAX_COLS ? HP_UI_MAX_COLS : (c ? c : 80);
  mRows = r > HP_UI_MAX_ROWS ? HP_UI_MAX_ROWS : (r ? r : 25);
  mFull = TRUE;
  mSaveDepth = 0;
  gHpUiActive = TRUE;
  gHpRt.UiBackend = mPrimary->Name;
  gHpRt.BootServices = (Ctx == HpUiCtxPreBoot);
  HP_INFO ("ui: %s %ux%u%s\n", mPrimary->Name, (UINT32)mCols, (UINT32)mRows,
           mMirror ? " + serial mirror" : "");
  return EFI_SUCCESS;
}

VOID HpUiClose (VOID)
{
  if (mPrimary && mPrimary->Leave) mPrimary->Leave (mPrimary);
  if (mMirror && mMirror->Leave) mMirror->Leave (mMirror);
  mSaveDepth = 0;
  gHpUiActive = FALSE;
}

BOOLEAN HpUiPollKey (HP_UI_KEY *K)
{
  HpMemSet (K, 0, sizeof (*K));

  if (mPrimary && mPrimary->PollKey && mPrimary->PollKey (mPrimary, K)) return TRUE;
  if (mMirror && mMirror->PollKey && mMirror->PollKey (mMirror, K)) return TRUE;
  return FALSE;
}

VOID HpUiInvalidate (VOID)
{
  mFull = TRUE;
}

STATIC BOOLEAN SkipBottomRight (VOID)
{
  /* Pixel framebuffers (GOP / Raw FB) never auto-scroll on the bottom-right cell. */
  return (mPrimary != &gHpUiBackendGopBs && mPrimary != &gHpUiBackendFbRaw);
}

VOID HpUiBegin (VOID)
{
  UINTN   x, y;
  BOOLEAN skipBr = SkipBottomRight ();

  /* Query ConOut dimensions ONLY while Boot Services are active AND ConOut
     is the active primary surface (never corrupt GOP or crash after EBS). */
  if (gHpRt.BootServices && mPrimary == &gHpUiBackendConOut &&
      gHpST && gHpST->ConOut && gHpST->ConOut->Mode) {
    UINTN c = 0, r = 0;
    if (!EFI_ERROR (gHpST->ConOut->QueryMode (gHpST->ConOut, (UINTN)gHpST->ConOut->Mode->Mode, &c, &r))) {
      if (c > HP_UI_MAX_COLS) c = HP_UI_MAX_COLS;
      if (r > HP_UI_MAX_ROWS) r = HP_UI_MAX_ROWS;
      if (c > 0 && r > 0 && (c != mCols || r != mRows)) {
        mCols = c;
        mRows = r;
        mFull = TRUE;
      }
    }
  }

  for (y = 0; y < mRows; y++) {
    for (x = 0; x < mCols; x++) {
      if (skipBr && x == mCols - 1 && y == mRows - 1) continue;
      mBack[y][x].Cp   = ' ';
      mBack[y][x].Fg   = HpColFg;
      mBack[y][x].Bg   = HpColBarBg;
      mBack[y][x].Attr = 0;
    }
  }
}

STATIC VOID EmitRun (HP_UI_BACKEND *B, UINTN X, UINTN Y, CONST HP_UI_CELL *Cells, UINTN Run)
{
  UINTN i;

  if (!B || Run == 0) return;
  if (B->DrawRun) {
    B->DrawRun (B, X, Y, Cells, Run);
    return;
  }
  for (i = 0; i < Run; i++) {
    B->Draw (B, X + i, Y, &Cells[i]);
  }
}

VOID HpUiEnd (VOID)
{
  UINTN   x, y;
  BOOLEAN skipBr = SkipBottomRight ();

  if (!mPrimary) return;

  /* Frame start hook (serial backend writes DEC 2026 begin-sync inside mFrame). */
  if (mPrimary->BeginFrame) mPrimary->BeginFrame (mPrimary);
  if (mMirror && mMirror->BeginFrame) mMirror->BeginFrame (mMirror);

  for (y = 0; y < mRows; y++) {
    x = 0;
    while (x < mCols) {
      HP_UI_CELL *b = &mBack[y][x];
      HP_UI_CELL *f = &mFront[y][x];
      UINTN       run;
      UINTN       i;

      if (skipBr && x == mCols - 1 && y == mRows - 1) {
        x++;
        continue;
      }

      if (!mFull && b->Cp == f->Cp && b->Fg == f->Fg && b->Bg == f->Bg && b->Attr == f->Attr) {
        x++;
        continue;
      }

      /* Batch contiguous dirty cells with identical fg/bg/attr into a single run. */
      run = 1;
      while (x + run < mCols) {
        HP_UI_CELL *nb = &mBack[y][x + run];
        HP_UI_CELL *nf = &mFront[y][x + run];

        if (skipBr && x + run == mCols - 1 && y == mRows - 1) break;
        if (nb->Fg != b->Fg || nb->Bg != b->Bg || nb->Attr != b->Attr) break;
        if (!mFull && nb->Cp == nf->Cp && nb->Fg == nf->Fg && nb->Bg == nf->Bg && nb->Attr == nf->Attr) break;
        run++;
      }

      for (i = 0; i < run; i++) {
        mFront[y][x + i] = mBack[y][x + i];
      }

      EmitRun (mPrimary, x, y, &mBack[y][x], run);
      if (mMirror) EmitRun (mMirror, x, y, &mBack[y][x], run);
      x += run;
    }
  }

  mFull = FALSE;

  /* Flush frames (serial backend appends DEC 2026 end-sync and writes once). */
  if (mPrimary->Flush) mPrimary->Flush (mPrimary);
  if (mMirror && mMirror->Flush) mMirror->Flush (mMirror);
}

VOID HpUiSaveRegion (UINTN X, UINTN Y, UINTN W, UINTN H)
{
  HP_SAVED_REGION *slot;
  UINTN            x, y;

  if (mSaveDepth >= kSaveStackCap || X >= mCols || Y >= mRows || W == 0 || H == 0) return;

  if (W > mCols - X) W = mCols - X;
  if (H > mRows - Y) H = mRows - Y;
  if (W > kSaveMaxCols) W = kSaveMaxCols;
  if (H > kSaveMaxRows) H = kSaveMaxRows;

  slot = &mSaveStack[mSaveDepth++];
  slot->X = X;
  slot->Y = Y;
  slot->W = W;
  slot->H = H;

  for (y = 0; y < H; y++) {
    for (x = 0; x < W; x++) {
      slot->Cells[y][x] = mBack[Y + y][X + x];
    }
  }

  slot->Valid = TRUE;
}

VOID HpUiRestoreRegion (VOID)
{
  HP_SAVED_REGION *slot;
  UINTN            x, y;

  if (mSaveDepth == 0) return;
  slot = &mSaveStack[--mSaveDepth];
  if (!slot->Valid) return;

  for (y = 0; y < slot->H && (slot->Y + y) < mRows; y++) {
    for (x = 0; x < slot->W && (slot->X + x) < mCols; x++) {
      mBack[slot->Y + y][slot->X + x] = slot->Cells[y][x];
    }
  }

  slot->Valid = FALSE;
}

VOID HpUiPutCp (UINTN X, UINTN Y, CHAR16 Cp, UINT8 Fg, UINT8 Bg, UINT8 Attr)
{
  /* Skip the bottom-right cell on terminal backends to prevent terminal auto-scroll. */
  if (X >= mCols || Y >= mRows) return;
  if (SkipBottomRight () && X == mCols - 1 && Y == mRows - 1) return;
  mBack[Y][X].Cp   = Cp;
  mBack[Y][X].Fg   = Fg;
  mBack[Y][X].Bg   = Bg;
  mBack[Y][X].Attr = Attr;
}

/* UTF-8 aware text writer.
 * When MaxW == 0, clips cleanly at the right edge WITHOUT padding spaces across
 * the rest of the row (avoiding border/column overwrites). When MaxW > 0, pads
 * the remaining columns of the explicit field width so shorter strings never
 * leave ghost characters behind. */
UINTN HpUiText (UINTN X, UINTN Y, UINTN MaxW, UINT8 Fg, UINT8 Bg, UINT8 Attr, CONST CHAR8 *Fmt, ...)
{
  CHAR8      b[320];
  HP_VA_LIST ap;
  UINTN      i = 0, n = 0, written = 0;
  UINTN      limit;
  BOOLEAN    pad = (MaxW > 0);

  if (X >= mCols || Y >= mRows) return 0;

  HP_VA_START (ap, Fmt);
  HpVSPrint (b, sizeof (b), Fmt, ap);
  HP_VA_END (ap);

  limit = pad ? MaxW : (mCols - X);
  if (limit > mCols - X) limit = mCols - X;

  while (b[i] && n < limit) {
    UINT8  c = (UINT8)b[i];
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
    written++;
  }

  if (pad) {
    while (n < limit && X + n < mCols) {
      HpUiPutCp (X + n, Y, ' ', Fg, Bg, 0);
      n++;
    }
  }

  return written;
}

VOID HpUiFill (UINTN X, UINTN Y, UINTN W, UINTN H, UINT8 Bg)
{
  UINTN x, y;

  for (y = Y; y < Y + H && y < mRows; y++) {
    for (x = X; x < X + W && x < mCols; x++) {
      HpUiPutCp (x, y, ' ', HpColFg, Bg, 0);
    }
  }
}

VOID HpUiPanelBg (UINTN X, UINTN Y, UINTN W, UINTN H, CONST CHAR8 *Title, UINT8 Accent, UINT8 Bg)
{
  UINTN i;

  if (W < 2 || H < 2) return;
  for (i = 1; i + 1 < W; i++) {
    HpUiPutCp (X + i, Y, HP_G_H, HpColBorder, Bg, 0);
    HpUiPutCp (X + i, Y + H - 1, HP_G_H, HpColBorder, Bg, 0);
  }

  for (i = 1; i + 1 < H; i++) {
    HpUiPutCp (X, Y + i, HP_G_V, HpColBorder, Bg, 0);
    HpUiPutCp (X + W - 1, Y + i, HP_G_V, HpColBorder, Bg, 0);
  }

  HpUiPutCp (X, Y, HP_G_TL, HpColBorder, Bg, 0);
  HpUiPutCp (X + W - 1, Y, HP_G_TR, HpColBorder, Bg, 0);
  HpUiPutCp (X, Y + H - 1, HP_G_BL, HpColBorder, Bg, 0);
  HpUiPutCp (X + W - 1, Y + H - 1, HP_G_BR, HpColBorder, Bg, 0);

  if (Title && *Title && W > 4) {
    /* Strictly clamp title inside [X+2 .. X+W-3] so it never overwrites the right corner. */
    CHAR8 clipped[HP_UI_MAX_COLS];
    UINTN maxChars = W - 4;
    UINTN tlen     = HpStrLenA (Title);
    UINTN keep     = (tlen + 2 <= maxChars) ? tlen : (maxChars > 2 ? maxChars - 2 : 0);

    if (keep > 0 && keep + 3 <= sizeof (clipped)) {
      clipped[0] = ' ';
      HpMemCopy (clipped + 1, Title, keep);
      clipped[1 + keep] = ' ';
      clipped[2 + keep] = 0;
      HpUiText (X + 2, Y, 0, Accent, Bg, HP_ATTR_BOLD, "%s", clipped);
    }
  }
}

VOID HpUiPanel (UINTN X, UINTN Y, UINTN W, UINTN H, CONST CHAR8 *Title, UINT8 Accent)
{
  HpUiPanelBg (X, Y, W, H, Title, Accent, HpColBarBg);
}

UINTN HpUiBadge (UINTN X, UINTN Y, CONST CHAR8 *Label, UINT8 Bg)
{
  return HpUiText (X, Y, 0, HpColBadgeFg, Bg, HP_ATTR_BOLD, " %s ", Label);
}

UINTN HpUiKeycap (UINTN X, UINTN Y, CONST CHAR8 *Key, CONST CHAR8 *Desc)
{
  UINTN n = HpUiText (X, Y, 0, HpColCyan, HpColBarBg, HP_ATTR_BOLD, "%s", Key);

  return n + HpUiText (X + n, Y, 0, HpColMuted, HpColBarBg, 0, ":%s ", Desc);
}

VOID HpUiGauge (UINTN X, UINTN Y, UINTN W, UINT64 Value, UINT64 Max, UINT8 Fg)
{
  UINTN i, n = Max ? (UINTN)((Value * W + Max / 2) / Max) : 0;

  for (i = 0; i < W; i++) {
    HpUiPutCp (X + i, Y, i < n ? HP_G_FULL : HP_G_LIGHT, i < n ? Fg : HpColGaugeTrack, HpColBarBg, 0);
  }
}

VOID HpUiSparkline (UINTN X, UINTN Y, UINTN W, CONST UINT32 *S, UINTN N, UINT32 Max, UINT8 Fg)
{
  UINTN i;

  for (i = 0; i < W; i++) {
    UINT32 v = (N >= W) ? S[N - W + i] : (i < W - N ? 0 : S[i - (W - N)]);
    UINT32 lvl = Max ? (v * 8 + Max - 1) / Max : 0;

    HpUiPutCp (X + i, Y, lvl ? (CHAR16)(0x2580 + (lvl > 8 ? 8 : lvl)) : ' ', Fg, HpColBarBg, 0);
  }
}

VOID HpUiSectionRow (UINTN X, UINTN Y, UINTN W, CONST CHAR8 *Title, CONST CHAR8 *Hint)
{
  UINTN n = HpUiText (X, Y, W, HpColTeal, HpColBarBg, HP_ATTR_BOLD, "── %s", Title);

  if (Hint && n + 2 < W) {
    HpUiText (X + n + 2, Y, W - n - 2, HpColMuted, HpColBarBg, 0, "%s", Hint);
  }
}
