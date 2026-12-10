/** @file
  Log.c - Formatted output to ConOut, a raw 16550 UART, QEMU debugcon (0xE9)
  and an in-memory ring. The serial/debugcon/ring sinks keep working after
  ExitBootServices and from VM-exit context (no firmware calls on that path).

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>

#define RING_SIZE (64 * 1024)
STATIC CHAR8 mRing[RING_SIZE];
STATIC UINTN mRingHead;
STATIC BOOLEAN mRingWrapped;
STATIC UINT64 mSinks = HP_SINK_CONOUT;
STATIC UINT16 mSerial;
STATIC HP_LOG_LEVEL mLevel = HpLogInfo;

/* ---- sinks --------------------------------------------------------------- */
STATIC VOID SerialInit (UINT16 Port)
{
  if (!Port) return;
  HpOut8 (Port + 1, 0x00); /* IER: no interrupts       */
  HpOut8 (Port + 3, 0x80); /* LCR: DLAB                */
  HpOut8 (Port + 0, 0x01); /* DLL: 115200              */
  HpOut8 (Port + 1, 0x00); /* DLM                      */
  HpOut8 (Port + 3, 0x03); /* 8N1                      */
  HpOut8 (Port + 2, 0xC7); /* FIFO on, clear, 14-byte  */
  HpOut8 (Port + 4, 0x03); /* DTR | RTS (no OUT2/IRQ)  */
}
/**
 * @brief Hp Serial Putc.
 *
 * @param C
 */
VOID HpSerialPutc (CHAR8 C)
{
  UINT32 spin = 100000;

  if (!mSerial) return;
  while (!(HpIn8 (mSerial + 5) & 0x20) && --spin) HpPause ();
  HpOut8 (mSerial, (UINT8)C);
}

/**
 * @brief Serial getc.
 *
 * @param C
 * @return
 */
BOOLEAN HpSerialGetc (CHAR8 *C)
{
  if (!mSerial || !(HpIn8 (mSerial + 5) & 0x01)) return FALSE;
  *C = (CHAR8)HpIn8 (mSerial);
  return TRUE;
}
/**
 * @brief Ring Put.
 *
 * @param C
 */
STATIC VOID RingPut (CHAR8 C)
{
  mRing[mRingHead++] = C;

  if (mRingHead == RING_SIZE) {
    mRingHead = 0;
    mRingWrapped = TRUE;
  }
}
/**
 * @brief Con Out Write.
 *
 * @param S
 * @param Len
 */
STATIC VOID ConOutWrite (CONST CHAR8 *S, UINTN Len)
{
  CHAR16 buf[130];
  UINTN n = 0, i;

  if (!gHpST || !gHpST->ConOut) return;
  for (i = 0; i < Len; i++) {
    if (S[i] == '\n') buf[n++] = L'\r';
    buf[n++] = (CHAR16)(UINT8)S[i];

    if (n >= 126) {
      buf[n] = 0;
      gHpST->ConOut->OutputString (gHpST->ConOut, buf);
      n = 0;
    }
  }

  if (n) {
    buf[n] = 0;
    gHpST->ConOut->OutputString (gHpST->ConOut, buf);
  }
}
/**
 * @brief Emit Raw.
 *
 * @param Sinks
 * @param S
 * @param Len
 */
STATIC VOID EmitRaw (UINT64 Sinks, CONST CHAR8 *S, UINTN Len)
{
  UINTN i;

  if (Sinks & HP_SINK_CONOUT) ConOutWrite (S, Len);
  for (i = 0; i < Len; i++) {
    if (Sinks & HP_SINK_SERIAL) {
      if (S[i] == '\n') HpSerialPutc ('\r');
      HpSerialPutc (S[i]);
    }

    if (Sinks & HP_SINK_DEBUGCON) HpOut8 (0xE9, (UINT8)S[i]);
    if (Sinks & HP_SINK_MEMRING) RingPut (S[i]);
  }
}

/**
 * @brief Hp Log Init.
 *
 * @param Sinks
 * @param SerialPort
 * @param Level
 */
VOID HpLogInit (UINT64 Sinks, UINT16 SerialPort, HP_LOG_LEVEL Level)
{
  mSinks = Sinks;
  mLevel = Level;
  mSerial = SerialPort;

  if (Sinks & HP_SINK_SERIAL)
    SerialInit (SerialPort);
  else
    mSerial = 0;
}

/* ---- formatter ----------------------------------------------------------- */
typedef struct {
  CHAR8 *Buf;
  UINTN Size;
  UINTN Pos;
} OUTBUF;
/**
 * @brief Put.
 *
 * @param O
 * @param C
 */
STATIC VOID Put (OUTBUF *O, CHAR8 C)
{
  if (O->Pos + 1 < O->Size) O->Buf[O->Pos] = C;
  O->Pos++;
}

/**
 * @brief Put num.
 *
 * @param O
 * @param V
 * @param Base
 * @param Neg
 * @param Width
 * @param Zero
 * @param Upper
 * @param Left
 */
STATIC VOID PutNum (OUTBUF *O, UINT64 V, UINT32 Base, BOOLEAN Neg, UINTN Width, BOOLEAN Zero, BOOLEAN Upper,
                    BOOLEAN Left)
{
  CHAR8 tmp[24];
  UINTN n = 0, len;
  CONST CHAR8 *dig = Upper ? "0123456789ABCDEF" : "0123456789abcdef";

  do {
    tmp[n++] = dig[V % Base];
    V /= Base;
  } while (V);
  len = n + (Neg ? 1 : 0);

  if (Neg && Zero) Put (O, '-');
  if (!Left)
    while (len < Width) {
      Put (O, Zero ? '0' : ' ');
      Width--;
    }

  if (Neg && !Zero) Put (O, '-');
  while (n) Put (O, tmp[--n]);
  if (Left)
    while (len < Width) {
      Put (O, ' ');
      Width--;
    }
}

/**
 * @brief VFormat.
 *
 * @param Buf
 * @param Size
 * @param F
 * @param Ap
 * @return
 */
STATIC UINTN VFormat (CHAR8 *Buf, UINTN Size, CONST CHAR8 *F, HP_VA_LIST Ap)
{
  OUTBUF o;

  o.Buf = Buf;
  o.Size = Size;
  o.Pos = 0;

  for (; *F; F++) {
    BOOLEAN zero = FALSE, left = FALSE, upper = FALSE;
    UINTN width = 0, lng = 0;

    if (*F != '%') {
      Put (&o, *F);
      continue;
    }

    F++;

    if (*F == '-') {
      left = TRUE;
      F++;
    }

    if (*F == '0') {
      zero = TRUE;
      F++;
    }

    while (*F >= '0' && *F <= '9') {
      width = width * 10 + (UINTN)(*F - '0');
      F++;
    }

    while (*F == 'l') {
      lng++;
      F++;
    }

    switch (*F) {
      case 'd':
      case 'i': {
        INT64 v = lng ? HP_VA_ARG (Ap, INT64) : (INT64)HP_VA_ARG (Ap, INT32);

        PutNum (&o, (UINT64)(v < 0 ? -v : v), 10, v < 0, width, zero, FALSE, left);
        break;
      }

      case 'u':
        PutNum (&o, lng ? HP_VA_ARG (Ap, UINT64) : HP_VA_ARG (Ap, UINT32), 10, FALSE, width, zero, FALSE, left);
        break;
      case 'X': upper = TRUE; /* fallthrough */
      case 'x':
        PutNum (&o, lng ? HP_VA_ARG (Ap, UINT64) : HP_VA_ARG (Ap, UINT32), 16, FALSE, width, zero, upper, left);
        break;
      case 'p':
        Put (&o, '0');
        Put (&o, 'x');
        PutNum (&o, (UINT64)(UINTN)HP_VA_ARG (Ap, VOID *), 16, FALSE, 16, TRUE, FALSE, FALSE);
        break;
      case 'c': Put (&o, (CHAR8)HP_VA_ARG (Ap, INT32)); break;
      case 's': {
        UINTN len = 0, i;

        if (lng) { /* %ls = CHAR16*  */
          CONST CHAR16 *w = HP_VA_ARG (Ap, CONST CHAR16 *);

          if (!w) w = L"(null)";
          len = HpStrLenW (w);

          if (!left)
            for (i = len; i < width; i++) Put (&o, ' ');
          for (i = 0; i < len; i++) Put (&o, w[i] < 0x80 ? (CHAR8)w[i] : '?');
        } else {
          CONST CHAR8 *a = HP_VA_ARG (Ap, CONST CHAR8 *);

          if (!a) a = "(null)";
          len = HpStrLenA (a);

          if (!left)
            for (i = len; i < width; i++) Put (&o, ' ');
          for (i = 0; i < len; i++) Put (&o, a[i]);
        }

        if (left)
          for (i = len; i < width; i++) Put (&o, ' ');
        break;
      }

      case '%': Put (&o, '%'); break;
      case 0: F--; break;
      default:
        Put (&o, '%');
        Put (&o, *F);
        break;
    }
  }

  if (Size) Buf[o.Pos < Size ? o.Pos : Size - 1] = 0;
  return o.Pos;
}

/**
 * @brief Hp VSPrint.
 *
 * @param Buf
 * @param Size
 * @param Fmt
 * @param Ap
 * @return
 */
UINTN HpVSPrint (CHAR8 *Buf, UINTN Size, CONST CHAR8 *Fmt, HP_VA_LIST Ap)
{
  return VFormat (Buf, Size, Fmt, Ap);
}

/**
 * @brief Sprint.
 *
 * @param Buf
 * @param Size
 * @param Fmt
 * @param ...
 * @return
 */
UINTN HpSPrint (CHAR8 *Buf, UINTN Size, CONST CHAR8 *Fmt, ...)
{
  HP_VA_LIST ap;
  UINTN n;
/**
 * @brief HP VA START.
 *
 * @param ap
 * @param Fmt
 */
  HP_VA_START (ap, Fmt);
  n = VFormat (Buf, Size, Fmt, ap);
  HP_VA_END (ap);
  return n;
}

/**
 * @brief Print.
 *
 * @param Fmt
 * @param ...
 */
VOID HpPrint (CONST CHAR8 *Fmt, ...)
{
  CHAR8 buf[512];
  HP_VA_LIST ap;
  UINTN n;
/**
 * @brief HP VA START.
 *
 * @param ap
 * @param Fmt
 */
  HP_VA_START (ap, Fmt);
  n = VFormat (buf, sizeof (buf), Fmt, ap);
  HP_VA_END (ap);

  if (n >= sizeof (buf)) n = sizeof (buf) - 1;
  /* The console always gets user-facing output; the ring keeps a transcript. */
  EmitRaw ((mSinks | HP_SINK_CONOUT) & ~(UINT64)HP_SINK_DEBUGCON, buf, n);
}

/**
 * @brief Hp Log.
 *
 * @param Level
 * @param Fmt
 * @param ...
 */
VOID HpLog (HP_LOG_LEVEL Level, CONST CHAR8 *Fmt, ...)
{
  STATIC CONST CHAR8 *Tag[] = {"ERR ", "WARN", "INFO", "DBG ", "TRC "};
  CHAR8 buf[512];
  HP_VA_LIST ap;
  UINTN n;

  if (Level > mLevel) return;
  n = 0;
  buf[n++] = '[';
  HpMemCopy (buf + n, "hp ", 3);
  n += 3;
  HpMemCopy (buf + n, Tag[Level], 4);
  n += 4;
  buf[n++] = ']';
  buf[n++] = ' ';
/**
 * @brief HP VA START.
 *
 * @param ap
 * @param Fmt
 */
  HP_VA_START (ap, Fmt);
  n += VFormat (buf + n, sizeof (buf) - n, Fmt, ap);
  HP_VA_END (ap);

  if (n >= sizeof (buf)) n = sizeof (buf) - 1;
  EmitRaw (mSinks, buf, n);
}

/**
 * @brief Log dump ring.
 *
 */
VOID HpLogDumpRing (VOID)
{
  if (mRingWrapped) EmitRaw (HP_SINK_CONOUT | (mSinks & HP_SINK_SERIAL), mRing + mRingHead, RING_SIZE - mRingHead);
  EmitRaw (HP_SINK_CONOUT | (mSinks & HP_SINK_SERIAL), mRing, mRingHead);
}

/* Linearised copy of the newest bytes of the memory ring (UI Log tab). */
/**
 * @brief Log ring copy.
 *
 * @param Out
 * @param Size
 * @return
 */
UINTN HpLogRingCopy (CHAR8 *Out, UINTN Size)
{
  UINTN total = mRingWrapped ? RING_SIZE : mRingHead, n = total < Size ? total : Size, i;
  UINTN start = (mRingHead + RING_SIZE - n) % RING_SIZE;

  for (i = 0; i < n; i++) Out[i] = mRing[(start + i) % RING_SIZE];
  return n;
}
