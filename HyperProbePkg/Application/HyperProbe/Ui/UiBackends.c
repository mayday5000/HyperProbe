/** @file
  UiBackends.c - the four UI backends behind HP_UI_BACKEND.

    ui_backend_gop_bs  pre-boot, GOP framebuffer + Terminus 8x16 glyph blitter
    ui_backend_conout  pre-boot, UEFI ConOut (EFI shell console / serial-only firmware)
    ui_backend_fb_raw  runtime, framebuffer captured before ExitBootServices, no BS
    ui_backend_serial  any time, VT100/ANSI on the debug UART (24-bit colour)

  All four draw the same cell grid, so the look is identical everywhere; the
  only differences are colour depth (ConOut: 16 colours) and glyph fallbacks.

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Ui.h>
#include <HyperProbe/HpCpu.h>

HP_UI_FB_INFO gHpUiFb;

/* ---------------------------------------------------------- glyph blitter */
STATIC VOID Blit (UINT32 *Fb, UINT32 Stride, BOOLEAN Bgr, UINTN X, UINTN Y, CONST HP_UI_CELL *C)
{
  CONST HP_UI_RGB *f = &gHpPalette[C->Fg % HpColCount], *b = &gHpPalette[C->Bg % HpColCount];
  UINT32 fg = Bgr ? ((UINT32)f->R << 16 | (UINT32)f->G << 8 | f->B) : ((UINT32)f->B << 16 | (UINT32)f->G << 8 | f->R);
  UINT32 bg = Bgr ? ((UINT32)b->R << 16 | (UINT32)b->G << 8 | b->B) : ((UINT32)b->B << 16 | (UINT32)b->G << 8 | b->R);
  CONST UINT8 *g = HpFontLookup (C->Cp);
  UINTN row, col;

  if (!g) g = HpFontLookup ('?');
  for (row = 0; row < 16; row++) {
    UINT8 bits = g[row];
    UINT32 *p = Fb + (Y * 16 + row) * Stride + X * 8;

    if (C->Attr & HP_ATTR_BOLD) bits |= bits >> 1; /* fake bold, Terminus-like */
    for (col = 0; col < 8; col++) p[col] = (bits & (0x80 >> col)) ? fg : bg;
  }
}

/* ---------------------------------------------------------- gop_bs */
STATIC EFI_GRAPHICS_OUTPUT_PROTOCOL *mGop;
/**
 * @brief Gop Init.
 *
 * @param S
 * @param Cols
 * @param Rows
 * @return
 */
STATIC EFI_STATUS GopInit (HP_UI_BACKEND *S, UINTN *Cols, UINTN *Rows)
{
  if (EFI_ERROR (gHpBS->LocateProtocol (&gHpGopGuid, NULL, (VOID **)&mGop)) || !mGop->Mode || !mGop->Mode->Info)
    return EFI_NOT_FOUND;

  if (mGop->Mode->Info->PixelFormat > PixelBlueGreenRedReserved8BitPerColor || !mGop->Mode->FrameBufferBase)
    return EFI_UNSUPPORTED;
  gHpUiFb.Base = mGop->Mode->FrameBufferBase;
  gHpUiFb.Size = mGop->Mode->FrameBufferSize;
  gHpUiFb.Width = mGop->Mode->Info->HorizontalResolution;
  gHpUiFb.Height = mGop->Mode->Info->VerticalResolution;
  gHpUiFb.Stride = mGop->Mode->Info->PixelsPerScanLine;
  gHpUiFb.Bgr = mGop->Mode->Info->PixelFormat == PixelBlueGreenRedReserved8BitPerColor;
  *Cols = gHpUiFb.Width / 8;
  *Rows = gHpUiFb.Height / 16;
  gHpST->ConOut->EnableCursor (gHpST->ConOut, FALSE);
  (VOID) S;
  return EFI_SUCCESS;
}
/**
 * @brief Gop Draw.
 *
 * @param S
 * @param X
 * @param Y
 * @param C
 */
STATIC VOID GopDraw (HP_UI_BACKEND *S, UINTN X, UINTN Y, CONST HP_UI_CELL *C)
{
  (VOID) S;
  Blit ((UINT32 *)(UINTN)gHpUiFb.Base, gHpUiFb.Stride, gHpUiFb.Bgr, X, Y, C);
}

/**
 * @brief Poll key.
 *
 * @param S
 * @param K
 * @return
 */
STATIC BOOLEAN PollKey (HP_UI_BACKEND *S, HP_UI_KEY *K)
{
  EFI_INPUT_KEY k;

  (VOID) S;

  if (EFI_ERROR (gHpST->ConIn->ReadKeyStroke (gHpST->ConIn, &k))) return FALSE;
  K->Scan = k.ScanCode;
  K->Ch = k.UnicodeChar;

  return TRUE;
}
/**
 * @brief Gop Leave.
 *
 * @param S
 */
STATIC VOID GopLeave (HP_UI_BACKEND *S)
{
  (VOID) S;
  gHpST->ConOut->SetAttribute (gHpST->ConOut, EFI_LIGHTGRAY);
  gHpST->ConOut->ClearScreen (gHpST->ConOut); /* hand the screen back to ConOut */
  gHpST->ConOut->EnableCursor (gHpST->ConOut, TRUE);
}

HP_UI_BACKEND gHpUiBackendGopBs = {"Firmware GOP", TRUE, GopInit, GopDraw, NULL, PollKey, GopLeave, NULL};


/* File-local code points and UTF-8 encoding constants. */
enum {
    kBoxTl            = 0x250C,   /* ┌ */
    kBoxTr            = 0x2510,   /* ┐ */
    kBoxBl            = 0x2514,   /* └ */
    kBoxBr            = 0x2518,   /* ┘ */
    kTriangleRight    = 0x25BA,   /* ► */
    kArrowLeft        = 0x2190,
    kArrowRight       = 0x2192,
    kArrowUp          = 0x2191,
    kArrowDown        = 0x2193,
    kBlockLo          = 0x2580,   /* just below the light-shade range */
    kBlockHi          = 0x2588,   /* just above ▇ */
    kBlockSplit       = 0x2585,   /* below this -> half block */
    kBlockHalf        = 0x2584,   /* ▄ */
    kBlockFull        = 0x2588,   /* █ */
    kUtf8AsciiMax     = 0x80,
    kUtf82ByteMax     = 0x800,
    kUtf82ByteLead    = 0xC0,
    kUtf83ByteLead    = 0xE0,
    kUtf8Cont         = 0x80,
    kUtf8ContMask     = 0x3F,
    kUtf8Shift6       = 6,
    kUtf8Shift12      = 12
};

/* ---------------------------------------------------------- conout */
/**
 * @brief Con out glyph.
 *
 * @param (Cp
 * @return
 */
STATIC CHAR16 ConOutGlyph (CHAR16 Cp)
{
  switch (Cp) { /* EDK2 GraphicsConsole/terminal only know a Laff subset */
    case HP_G_TL: return kBoxTl;
    case HP_G_TR: return kBoxTr;
    case HP_G_BL: return kBoxBl;
    case HP_G_BR: return kBoxBr;
    case HP_G_SEL: return kTriangleRight;
    case HP_G_DOT: return '.';
    case HP_G_BULLET: return '*';
    case kArrowLeft: return '<';
    case kArrowRight: return '>';
    case kArrowUp: return '^';
    case kArrowDown: return 'v';
  }

  if (Cp > kBlockLo && Cp < kBlockHi) return Cp < kBlockSplit ? kBlockHalf : kBlockFull;
  return Cp;
}
/**
 * @brief Con Init.
 *
 * @param S
 * @param Cols
 * @param Rows
 * @return
 */
STATIC EFI_STATUS ConInit (HP_UI_BACKEND *S, UINTN *Cols, UINTN *Rows)
{
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *o = gHpST->ConOut;
  UINTN m, best = (UINTN)o->Mode->Mode, cells = 0, c, r;

  for (m = 0; m < (UINTN)o->Mode->MaxMode; m++)
    if (!EFI_ERROR (o->QueryMode (o, m, &c, &r)) && c * r > cells && c <= HP_UI_MAX_COLS && r <= HP_UI_MAX_ROWS) {
      cells = c * r;
      best = m;
    }

  if ((INT32)best != o->Mode->Mode) o->SetMode (o, best);
  if (EFI_ERROR (o->QueryMode (o, (UINTN)o->Mode->Mode, Cols, Rows))) {
    *Cols = 80;
    *Rows = 25;
  }

  o->EnableCursor (o, FALSE);
  (VOID) S;
  return EFI_SUCCESS;
}
/**
 * @brief Con Draw.
 *
 * @param S
 * @param X
 * @param Y
 * @param C
 */
STATIC VOID ConDraw (HP_UI_BACKEND *S, UINTN X, UINTN Y, CONST HP_UI_CELL *C)
{
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *o = gHpST->ConOut;
  CHAR16 s[2];
  UINTN cols = HpUiCols (), rows = HpUiRows ();

  (VOID) S;

  if (X == cols - 1 && Y == rows - 1) return; /* writing here scrolls the console */
  o->SetAttribute (o,
                   (UINTN)(gHpPalette[C->Fg % HpColCount].Efi16 | ((gHpPalette[C->Bg % HpColCount].Efi16 & 7) << 4)));
  o->SetCursorPosition (o, X, Y);
  s[0] = ConOutGlyph (C->Cp);
  s[1] = 0;
  o->OutputString (o, s);
}

HP_UI_BACKEND gHpUiBackendConOut = {"EFI Shell console", TRUE, ConInit, ConDraw, NULL, PollKey, GopLeave, NULL};

/* ---------------------------------------------------------- fb_raw (runtime) */
/**
 * @brief Ui capture framebuffer.
 *
 * @return
 */
EFI_STATUS HpUiCaptureFramebuffer (VOID)
{
  EFI_PHYSICAL_ADDRESS pa = 0;
  UINTN c, r;

  if (EFI_ERROR (GopInit (NULL, &c, &r))) return EFI_NOT_FOUND;
  gHpUiFb.SaveSize = (UINT64)gHpUiFb.Stride * gHpUiFb.Height * 4;
  /* Runtime-type memory so it survives ExitBootServices and the OS never reuses it. */
  if (!EFI_ERROR (gHpBS->AllocatePages (AllocateAnyPages, EfiRuntimeServicesData, HP_PAGES (gHpUiFb.SaveSize), &pa)))
    gHpUiFb.SaveArea = (VOID *)(UINTN)pa;
  return EFI_SUCCESS;
}
/**
 * @brief Raw Init.
 *
 * @param S
 * @param Cols
 * @param Rows
 * @return
 */
STATIC EFI_STATUS RawInit (HP_UI_BACKEND *S, UINTN *Cols, UINTN *Rows)
{
  (VOID) S;

  if (!gHpUiFb.Base) return EFI_NOT_FOUND;
  /* Phase 2: re-validate (guest DRM driver may have changed mode/base: read the
   * BAR / GOP-equivalent registers or fall back to serial-only), map the BAR
   * through host page tables, and pause scanout tearing by drawing once.      */
  if (gHpUiFb.SaveArea) HpMemCopy (gHpUiFb.SaveArea, (VOID *)(UINTN)gHpUiFb.Base, (UINTN)gHpUiFb.SaveSize);
  *Cols = gHpUiFb.Width / 8;
  *Rows = gHpUiFb.Height / 16;
  return EFI_SUCCESS;
}
/**
 * @brief Raw Leave.
 *
 * @param S
 */
STATIC VOID RawLeave (HP_UI_BACKEND *S)
{
  (VOID) S;

  if (gHpUiFb.SaveArea) HpMemCopy ((VOID *)(UINTN)gHpUiFb.Base, gHpUiFb.SaveArea, (UINTN)gHpUiFb.SaveSize);
}
/* PS/2 set-1 polling while the guest is frozen (we own 0x60/0x64 then). */
STATIC BOOLEAN mE0, mShift;

/**
 * @brief Raw poll key.
 *
 * @param S
 * @param K
 * @return
 */
STATIC BOOLEAN RawPollKey (HP_UI_BACKEND *S, HP_UI_KEY *K)
{
  STATIC CONST CHAR8 Map[0x3A] = "\0\x1b"
                                 "1234567890-=\b\tqwertyuiop[]\r\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
  UINT8 sc;

  (VOID) S;

  if (!(HpIn8 (0x64) & 1) || (HpIn8 (0x64) & 0x20)) return FALSE; /* no data / mouse byte */
  sc = HpIn8 (0x60);

  if (sc == 0xE0) {
    mE0 = TRUE;
    return FALSE;
  }

  if (sc == 0x2A || sc == 0x36) {
    mShift = TRUE;
    return FALSE;
  }

  if (sc == 0xAA || sc == 0xB6) {
    mShift = FALSE;
    return FALSE;
  }

  if (sc & 0x80) {
    mE0 = FALSE;
    return FALSE;
  } /* break codes */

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

  if (sc == 0x01) {
    K->Scan = HP_KEY_ESC;

    return TRUE;
  }

  if (sc >= 0x3B && sc <= 0x44) {
    K->Scan = (UINT16)(HP_KEY_F1 + (sc - 0x3B));

    return TRUE;
  }

  if (sc < sizeof (Map) && Map[sc]) {
    CHAR8 c = Map[sc];

    if (mShift && c >= 'a' && c <= 'z')
      c = (CHAR8)(c - 32);
    else if (mShift && c == '/')
      c = '?';
    else if (mShift && c == '[')
      c = '{';
    K->Ch = (CHAR16)(UINT8)c;
    K->Shift = mShift;

    return TRUE;
  }

  return FALSE;
}

HP_UI_BACKEND gHpUiBackendFbRaw = {"Raw framebuffer", FALSE, RawInit, GopDraw, NULL, RawPollKey, RawLeave, NULL};

/* ---------------------------------------------------------- serial ANSI */
STATIC UINTN mSx = (UINTN)-1, mSy = (UINTN)-1;
STATIC INTN mSfg = -1, mSbg = -1, mSattr = -1;
/**
 * @brief SPuts.
 *
 * @param s
 */
STATIC VOID SPuts (CONST CHAR8 *s)
{
  while (*s) HpSerialPutc (*s++);
}

/**
 * @brief Ser init.
 *
 * @param S
 * @param Cols
 * @param Rows
 * @return
 */
STATIC EFI_STATUS SerInit (HP_UI_BACKEND *S, UINTN *Cols, UINTN *Rows)
{
  (VOID) S;
  *Cols = 120;
  *Rows = 36;                            /* phase 2: query with ESC[18t / config */
  SPuts ("\x1b[?1049h\x1b[?25l\x1b[2J"); /* alt screen, hide cursor, clear */
  mSx = mSy = (UINTN)-1;
  mSfg = mSbg = mSattr = -1;
  return EFI_SUCCESS;
}
/**
 * @brief Ser Draw.
 *
 * @param S
 * @param X
 * @param Y
 * @param C
 */
STATIC VOID SerDraw (HP_UI_BACKEND *S, UINTN X, UINTN Y, CONST HP_UI_CELL *C)
{
  CHAR8 b[64];
  CHAR16 cp = C->Cp;

  (VOID) S;

  if (X != mSx || Y != mSy) {
    HpSPrint (b, sizeof (b), "\x1b[%u;%uH", (UINT32)(Y + 1), (UINT32)(X + 1));
    SPuts (b);
  }

  if (C->Fg != mSfg || C->Bg != mSbg || C->Attr != mSattr) {
    CONST HP_UI_RGB *f = &gHpPalette[C->Fg % HpColCount], *g = &gHpPalette[C->Bg % HpColCount];

    HpSPrint (b, sizeof (b), "\x1b[%u;38;2;%u;%u;%u;48;2;%u;%u;%um", (C->Attr & HP_ATTR_BOLD) ? 1 : 22, f->R, f->G,
              f->B, g->R, g->G, g->B);
    SPuts (b);
    mSfg = C->Fg;
    mSbg = C->Bg;
    mSattr = C->Attr;
  }

  /* Encode the code point as UTF-8. */
  if (cp < kUtf8AsciiMax) {
    HpSerialPutc((CHAR8)cp);
  } else if (cp < kUtf82ByteMax) {
    HpSerialPutc((CHAR8)(kUtf82ByteLead | (cp >> kUtf8Shift6)));
    HpSerialPutc((CHAR8)(kUtf8Cont | (cp & kUtf8ContMask)));
  } else {
    HpSerialPutc((CHAR8)(kUtf83ByteLead | (cp >> kUtf8Shift12)));
    HpSerialPutc((CHAR8)(kUtf8Cont | ((cp >> kUtf8Shift6) & kUtf8ContMask)));
    HpSerialPutc((CHAR8)(kUtf8Cont | (cp & kUtf8ContMask)));
  }

  mSx = X + 1;
  mSy = Y;
}
/**
 * @brief Ser Poll Key.
 *
 * @param S
 * @param K
 * @return
 */
STATIC BOOLEAN SerPollKey (HP_UI_BACKEND *S, HP_UI_KEY *K)
{
  CHAR8 c, d, e;
  UINTN spin;

  (VOID) S;

  if (!HpSerialGetc (&c)) return FALSE;
  if (c != 0x1B) {
    K->Ch = (CHAR16)(UINT8)(c == '\n' ? '\r' : c);

    return TRUE;
  }
  /* Short window for the rest of an ESC sequence (VT100 arrows: ESC [ A). */
  for (spin = 0; spin < 2000 && !HpSerialGetc (&d); spin++) __asm__ __volatile__ ("pause");
  if (spin == 2000) {
    K->Scan = HP_KEY_ESC;

    return TRUE;
  }

  if (d != '[' && d != 'O') {
    K->Scan = HP_KEY_ESC;

    return TRUE;
  }

  for (spin = 0; spin < 2000 && !HpSerialGetc (&e); spin++);
  switch (e) {
    case 'A': K->Scan = HP_KEY_UP; break;
    case 'B': K->Scan = HP_KEY_DOWN; break;
    case 'C': K->Scan = HP_KEY_RIGHT; break;
    case 'D': K->Scan = HP_KEY_LEFT; break;
    case 'H': K->Scan = HP_KEY_HOME; break;
    case 'F': K->Scan = HP_KEY_END; break;
    case 'P': K->Scan = HP_KEY_F1; break;
    case 'Z':
      K->Ch = '\t';
      K->Shift = TRUE;

      break;
    case '5':
    case '6':
      HpSerialGetc (&c);
      K->Scan = e == '5' ? HP_KEY_PGUP : HP_KEY_PGDN;

      break;
    default: K->Scan = HP_KEY_ESC; break;
  }

  return TRUE;
}
/**
 * @brief Ser Leave.
 *
 * @param S
 */
STATIC VOID SerLeave (HP_UI_BACKEND *S)
{
  (VOID) S;
  SPuts ("\x1b[0m\x1b[?25h\x1b[?1049l");
}

HP_UI_BACKEND gHpUiBackendSerial = {"Serial mirror", FALSE, SerInit, SerDraw, NULL, SerPollKey, SerLeave, NULL};
