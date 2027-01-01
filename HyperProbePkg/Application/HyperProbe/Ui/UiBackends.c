/** @file
  UiBackends.c - the four UI backends behind HP_UI_BACKEND:

    gHpUiBackendGopBs  pre-boot, GOP framebuffer + Terminus 8x16 glyph blitter
    gHpUiBackendConOut pre-boot, UEFI ConOut (batched dirty runs, 16 colours)
    gHpUiBackendFbRaw  runtime, saved framebuffer captured before ExitBootServices
    gHpUiBackendSerial any time, VT100/ANSI 24-bit colour + DEC 2026 sync output

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Ui.h>
#include <HyperProbe/HpCpu.h>

HP_UI_FB_INFO gHpUiFb;

enum {
  kBoxTl           = 0x250C,
  kBoxTr           = 0x2510,
  kBoxBl           = 0x2514,
  kBoxBr           = 0x2518,
  kTriangleRight   = 0x25BA,
  kArrowLeft       = 0x2190,
  kArrowRight      = 0x2192,
  kArrowUp         = 0x2191,
  kArrowDown       = 0x2193,
  kBlockLo         = 0x2580,
  kBlockHi         = 0x2588,
  kBlockSplit      = 0x2585,
  kBlockHalf       = 0x2584,
  kBlockFull       = 0x2588,
  kUtf8AsciiMax    = 0x80,
  kUtf82ByteMax    = 0x800,
  kUtf82ByteLead   = 0xC0,
  kUtf83ByteLead   = 0xE0,
  kUtf8Cont        = 0x80,
  kUtf8ContMask    = 0x3F,
  kUtf8Shift6      = 6,
  kUtf8Shift12     = 12,
  kSerialFrameCap  = 65536,
  kSerialColsDef   = 120,
  kSerialRowsDef   = 36,
  kEscSpinMax      = 2000
};

/* ---------------------------------------------------------- glyph blitter */
STATIC VOID Blit (UINT32 *Fb, UINT32 Stride, BOOLEAN Bgr, UINTN X, UINTN Y, CONST HP_UI_CELL *C)
{
  CONST HP_UI_RGB *f = &gHpPalette[C->Fg % HpColCount];
  CONST HP_UI_RGB *b = &gHpPalette[C->Bg % HpColCount];
  UINT32           fg = Bgr ? ((UINT32)f->R << 16 | (UINT32)f->G << 8 | f->B)
                            : ((UINT32)f->B << 16 | (UINT32)f->G << 8 | f->R);
  UINT32           bg = Bgr ? ((UINT32)b->R << 16 | (UINT32)b->G << 8 | b->B)
                            : ((UINT32)b->B << 16 | (UINT32)b->G << 8 | b->R);
  CONST UINT8     *g = HpFontLookup (C->Cp);
  UINTN            row, col;

  if (!Fb || (X + 1) * 8 > gHpUiFb.Width || (Y + 1) * 16 > gHpUiFb.Height) return;
  if (!g) g = HpFontLookup ('?');
  for (row = 0; row < 16; row++) {
    UINT8   bits = g[row];
    UINT32 *p = Fb + (Y * 16 + row) * Stride + X * 8;

    if (C->Attr & HP_ATTR_BOLD) bits |= bits >> 1;
    if ((C->Attr & HP_ATTR_UNDER) && row == 15) bits = 0xFF;
    for (col = 0; col < 8; col++) p[col] = (bits & (0x80 >> col)) ? fg : bg;
  }
}

/* ---------------------------------------------------------- gop_bs */
STATIC EFI_GRAPHICS_OUTPUT_PROTOCOL *mGop;

STATIC EFI_STATUS GopInit (HP_UI_BACKEND *S, UINTN *Cols, UINTN *Rows)
{
  (VOID)S;
  if (EFI_ERROR (gHpBS->LocateProtocol (&gHpGopGuid, NULL, (VOID **)&mGop)) || !mGop->Mode || !mGop->Mode->Info)
    return EFI_NOT_FOUND;

  if (mGop->Mode->Info->PixelFormat > PixelBlueGreenRedReserved8BitPerColor || !mGop->Mode->FrameBufferBase)
    return EFI_UNSUPPORTED;

  gHpUiFb.Base   = mGop->Mode->FrameBufferBase;
  gHpUiFb.Size   = mGop->Mode->FrameBufferSize;
  gHpUiFb.Width  = mGop->Mode->Info->HorizontalResolution;
  gHpUiFb.Height = mGop->Mode->Info->VerticalResolution;
  gHpUiFb.Stride = mGop->Mode->Info->PixelsPerScanLine;
  gHpUiFb.Bgr    = mGop->Mode->Info->PixelFormat == PixelBlueGreenRedReserved8BitPerColor;
  *Cols = gHpUiFb.Width / 8;
  *Rows = gHpUiFb.Height / 16;
  if (gHpST && gHpST->ConOut) gHpST->ConOut->EnableCursor (gHpST->ConOut, FALSE);
  return EFI_SUCCESS;
}

STATIC VOID GopDraw (HP_UI_BACKEND *S, UINTN X, UINTN Y, CONST HP_UI_CELL *C)
{
  (VOID)S;
  Blit ((UINT32 *)(UINTN)gHpUiFb.Base, gHpUiFb.Stride, gHpUiFb.Bgr, X, Y, C);
}

STATIC BOOLEAN PollKey (HP_UI_BACKEND *S, HP_UI_KEY *K)
{
  EFI_INPUT_KEY k;

  (VOID)S;
  if (!gHpST || !gHpST->ConIn || EFI_ERROR (gHpST->ConIn->ReadKeyStroke (gHpST->ConIn, &k))) return FALSE;
  K->Scan = k.ScanCode;
  K->Ch   = k.UnicodeChar;
  return TRUE;
}

STATIC VOID GopLeave (HP_UI_BACKEND *S)
{
  (VOID)S;
  if (!gHpST || !gHpST->ConOut) return;
  gHpST->ConOut->SetAttribute (gHpST->ConOut, EFI_LIGHTGRAY);
  gHpST->ConOut->ClearScreen (gHpST->ConOut);
  gHpST->ConOut->EnableCursor (gHpST->ConOut, TRUE);
}

HP_UI_BACKEND gHpUiBackendGopBs = {
  "Firmware GOP", TRUE, GopInit, NULL, GopDraw, NULL, NULL, PollKey, GopLeave, NULL
};

/* ---------------------------------------------------------- conout */
STATIC CHAR16 ConOutGlyph (CHAR16 Cp)
{
  switch (Cp) {
    case HP_G_TL:     return kBoxTl;
    case HP_G_TR:     return kBoxTr;
    case HP_G_BL:     return kBoxBl;
    case HP_G_BR:     return kBoxBr;
    case HP_G_SEL:    return kTriangleRight;
    case HP_G_DOT:    return '.';
    case HP_G_BULLET: return '*';
    case kArrowLeft:  return '<';
    case kArrowRight: return '>';
    case kArrowUp:    return '^';
    case kArrowDown:  return 'v';
  }

  if (Cp > kBlockLo && Cp < kBlockHi) return Cp < kBlockSplit ? kBlockHalf : kBlockFull;
  return Cp;
}

STATIC EFI_STATUS ConInit (HP_UI_BACKEND *S, UINTN *Cols, UINTN *Rows)
{
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *o = gHpST->ConOut;
  UINTN                            m, best = (UINTN)o->Mode->Mode, cells = 0, c, r;

  (VOID)S;
  for (m = 0; m < (UINTN)o->Mode->MaxMode; m++) {
    if (!EFI_ERROR (o->QueryMode (o, m, &c, &r)) && c * r > cells && c <= HP_UI_MAX_COLS && r <= HP_UI_MAX_ROWS) {
      cells = c * r;
      best  = m;
    }
  }

  if ((INT32)best != o->Mode->Mode) o->SetMode (o, best);
  if (EFI_ERROR (o->QueryMode (o, (UINTN)o->Mode->Mode, Cols, Rows))) {
    *Cols = 80;
    *Rows = 25;
  }

  o->EnableCursor (o, FALSE);
  return EFI_SUCCESS;
}

STATIC VOID ConDraw (HP_UI_BACKEND *S, UINTN X, UINTN Y, CONST HP_UI_CELL *C)
{
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *o = gHpST->ConOut;
  CHAR16                           s[2];
  UINTN                            cols = HpUiCols (), rows = HpUiRows ();

  (VOID)S;
  if (X == cols - 1 && Y == rows - 1) return;
  o->SetAttribute (o, (UINTN)(gHpPalette[C->Fg % HpColCount].Efi16 |
                              ((gHpPalette[C->Bg % HpColCount].Efi16 & 7) << 4)));
  o->SetCursorPosition (o, X, Y);
  s[0] = ConOutGlyph (C->Cp);
  s[1] = 0;
  o->OutputString (o, s);
}

STATIC VOID ConDrawRun (HP_UI_BACKEND *S, UINTN X, UINTN Y, CONST HP_UI_CELL *Cells, UINTN Count)
{
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *o = gHpST->ConOut;
  CHAR16                           buf[HP_UI_MAX_COLS + 1];
  UINTN                            cols = HpUiCols (), rows = HpUiRows ();
  UINTN                            i, n = 0;

  (VOID)S;
  if (Count == 0 || Y >= rows || X >= cols) return;
  if (Count > HP_UI_MAX_COLS) Count = HP_UI_MAX_COLS;

  for (i = 0; i < Count; i++) {
    if (X + i >= cols || (X + i == cols - 1 && Y == rows - 1)) break;
    buf[n++] = ConOutGlyph (Cells[i].Cp);
  }
  if (n == 0) return;
  buf[n] = 0;

  o->SetAttribute (o, (UINTN)(gHpPalette[Cells[0].Fg % HpColCount].Efi16 |
                              ((gHpPalette[Cells[0].Bg % HpColCount].Efi16 & 7) << 4)));
  o->SetCursorPosition (o, X, Y);
  o->OutputString (o, buf);
}

HP_UI_BACKEND gHpUiBackendConOut = {
  "EFI Shell console", TRUE, ConInit, NULL, ConDraw, ConDrawRun, NULL, PollKey, GopLeave, NULL
};

/* ---------------------------------------------------------- fb_raw (runtime) */
EFI_STATUS HpUiCaptureFramebuffer (VOID)
{
  EFI_PHYSICAL_ADDRESS pa = 0;
  UINTN                c, r;

  if (EFI_ERROR (GopInit (NULL, &c, &r))) return EFI_NOT_FOUND;
  gHpUiFb.SaveSize = (UINT64)gHpUiFb.Stride * gHpUiFb.Height * 4;
  if (!EFI_ERROR (gHpBS->AllocatePages (AllocateAnyPages, EfiRuntimeServicesData,
                                        HP_PAGES (gHpUiFb.SaveSize), &pa))) {
    gHpUiFb.SaveArea = (VOID *)(UINTN)pa;
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS RawInit (HP_UI_BACKEND *S, UINTN *Cols, UINTN *Rows)
{
  (VOID)S;
  if (!gHpUiFb.Base) return EFI_NOT_FOUND;
  if (gHpUiFb.SaveArea) HpMemCopy (gHpUiFb.SaveArea, (VOID *)(UINTN)gHpUiFb.Base, (UINTN)gHpUiFb.SaveSize);
  *Cols = gHpUiFb.Width / 8;
  *Rows = gHpUiFb.Height / 16;
  return EFI_SUCCESS;
}

STATIC VOID RawLeave (HP_UI_BACKEND *S)
{
  (VOID)S;
  if (gHpUiFb.SaveArea) HpMemCopy ((VOID *)(UINTN)gHpUiFb.Base, gHpUiFb.SaveArea, (UINTN)gHpUiFb.SaveSize);
}

STATIC BOOLEAN mE0, mShift;

STATIC BOOLEAN RawPollKey (HP_UI_BACKEND *S, HP_UI_KEY *K)
{
  STATIC CONST CHAR8 Map[0x3A] = "\0\x1b"
                                 "1234567890-=\b\tqwertyuiop[]\r\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
  UINT8 sc;

  (VOID)S;
  if (!(HpIn8 (0x64) & 1) || (HpIn8 (0x64) & 0x20)) return FALSE;
  sc = HpIn8 (0x60);

  if (sc == 0xE0) { mE0 = TRUE; return FALSE; }
  if (sc == 0x2A || sc == 0x36) { mShift = TRUE; return FALSE; }
  if (sc == 0xAA || sc == 0xB6) { mShift = FALSE; return FALSE; }
  if (sc & 0x80) { mE0 = FALSE; return FALSE; }

  if (mE0) {
    mE0 = FALSE;
    switch (sc) {
      case 0x48: K->Scan = HP_KEY_UP; break;
      case 0x50: K->Scan = HP_KEY_DOWN; break;
      case 0x4B: K->Scan = HP_KEY_LEFT; break;
      case 0x4D: K->Scan = HP_KEY_RIGHT; break;
      case 0x49: K->Scan = HP_KEY_PGUP; break;
      case 0x51: K->Scan = HP_KEY_PGDN; break;
      case 0x47: K->Scan = HP_KEY_HOME; break;
      case 0x4F: K->Scan = HP_KEY_END; break;
      case 0x1C: K->Ch = '\r'; break;
      default: return FALSE;
    }
    return TRUE;
  }

  if (sc == 0x01) { K->Scan = HP_KEY_ESC; return TRUE; }
  if (sc >= 0x3B && sc <= 0x44) { K->Scan = (UINT16)(HP_KEY_F1 + (sc - 0x3B)); return TRUE; }
  if (sc == 0x57) { K->Scan = (UINT16)(HP_KEY_F1 + 10); return TRUE; } /* F11 */
  if (sc == 0x58) { K->Scan = HP_KEY_F12; return TRUE; }

  if (sc < sizeof (Map) && Map[sc]) {
    CHAR8 c = Map[sc];

    if (mShift && c >= 'a' && c <= 'z') c = (CHAR8)(c - 32);
    else if (mShift && c == '/') c = '?';
    else if (mShift && c == '[') c = '{';
    else if (mShift && c == ']') c = '}';
    K->Ch = (CHAR16)(UINT8)c;
    K->Shift = mShift;
    return TRUE;
  }

  return FALSE;
}

HP_UI_BACKEND gHpUiBackendFbRaw = {
  "Raw framebuffer", FALSE, RawInit, NULL, GopDraw, NULL, NULL, RawPollKey, RawLeave, NULL
};

/* ---------------------------------------------------------- serial ANSI */
STATIC UINTN mSx = (UINTN)-1, mSy = (UINTN)-1;
STATIC INTN  mSfg = -1, mSbg = -1, mSattr = -1;
STATIC CHAR8 mFrame[kSerialFrameCap];
STATIC UINTN mFrameLen;

STATIC VOID SerFlushRaw (VOID)
{
  UINTN i;

  for (i = 0; i < mFrameLen; i++) HpSerialPutc (mFrame[i]);
  mFrameLen = 0;
}

STATIC VOID SPuts (CONST CHAR8 *s)
{
  while (*s) {
    if (mFrameLen + 1 >= sizeof (mFrame)) SerFlushRaw ();
    mFrame[mFrameLen++] = *s++;
  }
}

STATIC VOID SPutc (CHAR8 c)
{
  if (mFrameLen + 1 >= sizeof (mFrame)) SerFlushRaw ();
  mFrame[mFrameLen++] = c;
}

STATIC VOID SerFlush (HP_UI_BACKEND *S);

STATIC VOID SerBeginFrame (HP_UI_BACKEND *S)
{
  (VOID)S;
  mFrameLen = 0;
  /* DEC mode 2026: begin synchronized update inside the frame buffer. */
  SPuts ("\x1b[?2026h");
}

STATIC EFI_STATUS SerInit (HP_UI_BACKEND *S, UINTN *Cols, UINTN *Rows)
{
  (VOID)S;
  *Cols = kSerialColsDef;
  *Rows = kSerialRowsDef;
  mFrameLen = 0;
  SPuts ("\x1b[?1049h\x1b[?25l\x1b[2J");
  SerFlushRaw ();
  mSx = mSy = (UINTN)-1;
  mSfg = mSbg = mSattr = -1;
  return EFI_SUCCESS;
}

STATIC VOID SerDraw (HP_UI_BACKEND *S, UINTN X, UINTN Y, CONST HP_UI_CELL *C)
{
  CHAR8  b[64];
  CHAR16 cp = C->Cp;

  (VOID)S;

  if (X != mSx || Y != mSy) {
    if (Y != mSy) SPuts ("\x1b[0m");
    HpSPrint (b, sizeof (b), "\x1b[%u;%uH", (UINT32)(Y + 1), (UINT32)(X + 1));
    SPuts (b);
    mSfg = mSbg = mSattr = -1;
  }

  if (C->Fg != mSfg || C->Bg != mSbg || C->Attr != mSattr) {
    CONST HP_UI_RGB *f = &gHpPalette[C->Fg % HpColCount];
    CONST HP_UI_RGB *g = &gHpPalette[C->Bg % HpColCount];

    HpSPrint (b, sizeof (b), "\x1b[%u%s;38;2;%u;%u;%u;48;2;%u;%u;%um",
              (C->Attr & HP_ATTR_BOLD) ? 1 : 22,
              (C->Attr & HP_ATTR_UNDER) ? ";4" : ";24",
              f->R, f->G, f->B, g->R, g->G, g->B);
    SPuts (b);
    mSfg   = C->Fg;
    mSbg   = C->Bg;
    mSattr = C->Attr;
  }

  if (cp < kUtf8AsciiMax) {
    SPutc ((CHAR8)cp);
  } else if (cp < kUtf82ByteMax) {
    SPutc ((CHAR8)(kUtf82ByteLead | (cp >> kUtf8Shift6)));
    SPutc ((CHAR8)(kUtf8Cont | (cp & kUtf8ContMask)));
  } else {
    SPutc ((CHAR8)(kUtf83ByteLead | (cp >> kUtf8Shift12)));
    SPutc ((CHAR8)(kUtf8Cont | ((cp >> kUtf8Shift6) & kUtf8ContMask)));
    SPutc ((CHAR8)(kUtf8Cont | (cp & kUtf8ContMask)));
  }

  mSx = X + 1;
  mSy = Y;
}

STATIC BOOLEAN SerWaitByte (CHAR8 *Out)
{
  UINTN spin;

  for (spin = 0; spin < kEscSpinMax; spin++) {
    if (HpSerialGetc (Out)) return TRUE;
    __asm__ __volatile__ ("pause");
  }
  return FALSE;
}

STATIC BOOLEAN SerPollKey (HP_UI_BACKEND *S, HP_UI_KEY *K)
{
  CHAR8 c = 0, d = 0, e = 0;

  (VOID)S;
  if (!HpSerialGetc (&c)) return FALSE;
  if (c != 0x1B) {
    K->Ch = (CHAR16)(UINT8)(c == '\n' ? '\r' : c);
    return TRUE;
  }

  if (!SerWaitByte (&d) || (d != '[' && d != 'O')) {
    K->Scan = HP_KEY_ESC;
    return TRUE;
  }

  if (!SerWaitByte (&e)) {
    K->Scan = HP_KEY_ESC;
    return TRUE;
  }

  /* SS3 / CSI single-letter codes (arrows, Home/End, F1..F4, Shift-Tab). */
  switch (e) {
    case 'A': K->Scan = HP_KEY_UP; return TRUE;
    case 'B': K->Scan = HP_KEY_DOWN; return TRUE;
    case 'C': K->Scan = HP_KEY_RIGHT; return TRUE;
    case 'D': K->Scan = HP_KEY_LEFT; return TRUE;
    case 'H': K->Scan = HP_KEY_HOME; return TRUE;
    case 'F': K->Scan = HP_KEY_END; return TRUE;
    case 'P': K->Scan = HP_KEY_F1; return TRUE;
    case 'Q': K->Scan = (UINT16)(HP_KEY_F1 + 1); return TRUE; /* F2 */
    case 'R': K->Scan = (UINT16)(HP_KEY_F1 + 2); return TRUE; /* F3 */
    case 'S': K->Scan = HP_KEY_F4; return TRUE;
    case 'Z': K->Ch = '\t'; K->Shift = TRUE; return TRUE;
    default: break;
  }

  /* CSI numeric tilde sequences: \x1b[<num>~ (Home/End/PgUp/PgDn/F5..F12). */
  if (d == '[' && e >= '0' && e <= '9') {
    UINT32 num = (UINT32)(e - '0');
    CHAR8  nxt = 0;

    while (SerWaitByte (&nxt)) {
      if (nxt >= '0' && nxt <= '9') {
        num = num * 10u + (UINT32)(nxt - '0');
      } else if (nxt == ';') {
        /* Drain optional modifier parameter until '~' or final byte. */
        while (SerWaitByte (&nxt) && nxt != '~' && !(nxt >= '@' && nxt <= '~')) {
        }
        break;
      } else {
        break;
      }
    }

    switch (num) {
      case 1:  K->Scan = HP_KEY_HOME; return TRUE;
      case 4:  K->Scan = HP_KEY_END; return TRUE;
      case 5:  K->Scan = HP_KEY_PGUP; return TRUE;
      case 6:  K->Scan = HP_KEY_PGDN; return TRUE;
      case 15: K->Scan = HP_KEY_F5; return TRUE;
      case 17: K->Scan = HP_KEY_F6; return TRUE;
      case 18: K->Scan = (UINT16)(HP_KEY_F1 + 6); return TRUE; /* F7 */
      case 19: K->Scan = (UINT16)(HP_KEY_F1 + 7); return TRUE; /* F8 */
      case 20: K->Scan = (UINT16)(HP_KEY_F1 + 8); return TRUE; /* F9 */
      case 21: K->Scan = HP_KEY_F10; return TRUE;
      case 24: K->Scan = HP_KEY_F12; return TRUE;
      default: break;
    }
  }

  K->Scan = HP_KEY_ESC;
  return TRUE;
}

STATIC VOID SerLeave (HP_UI_BACKEND *S)
{
  (VOID)S;
  mFrameLen = 0;
  SPuts ("\x1b[0m\x1b[?25h\x1b[?1049l");
  SerFlushRaw ();
  mSfg = mSbg = mSattr = -1;
}

STATIC VOID SerFlush (HP_UI_BACKEND *S)
{
  (VOID)S;
  SPuts ("\x1b[0m\x1b[?2026l");
  SerFlushRaw ();
  mSfg = mSbg = mSattr = -1;
}

HP_UI_BACKEND gHpUiBackendSerial = {
  "Serial mirror", FALSE, SerInit, SerBeginFrame, SerDraw, NULL, SerFlush, SerPollKey, SerLeave, NULL
};
