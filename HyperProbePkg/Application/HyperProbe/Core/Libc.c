/** @file
  Libc.c - Freestanding string/memory helpers (no CRT, no EDK2 BaseLib needed).
  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>

/* -------------------------------------------------------------------------- */
/* Libc                                                                       */
/* -------------------------------------------------------------------------- */
VOID HpMemCopy (VOID *Dst, CONST VOID *Src, UINTN Len)
{
  UINT8 *d = (UINT8 *)Dst;
  CONST UINT8 *s = (CONST UINT8 *)Src;

  if (d == s || Len == 0) return;
  if (d < s) {
    while (Len--) *d++ = *s++;
  } else {
    d += Len;
    s += Len;

    while (Len--) *--d = *--s;
  }
}
/**
 * @brief Hp Mem Set.
 *
 * @param Dst
 * @param Val
 * @param Len
 */
VOID HpMemSet (VOID *Dst, UINT8 Val, UINTN Len)
{
  UINT8 *d = (UINT8 *)Dst;

  while (Len--) *d++ = Val;
}

/**
 * @brief Mem cmp.
 *
 * @param A
 * @param B
 * @param Len
 * @return
 */
INTN HpMemCmp (CONST VOID *A, CONST VOID *B, UINTN Len)
{
  CONST UINT8 *a = (CONST UINT8 *)A, *b = (CONST UINT8 *)B;

  for (; Len; Len--, a++, b++)
    if (*a != *b) return (INTN)*a - (INTN)*b;
  return 0;
}
/**
 * @brief Hp Str Len A.
 *
 * @param S
 * @return
 */
UINTN HpStrLenA (CONST CHAR8 *S)
{
  UINTN n = 0;

  while (S && S[n]) n++;
  return n;
}

/**
 * @brief Str len w.
 *
 * @param S
 * @return
 */
UINTN HpStrLenW (CONST CHAR16 *S)
{
  UINTN n = 0;

  while (S && S[n]) n++;
  return n;
}
/**
 * @brief Lower A.
 *
 * @param c
 * @return
 */
STATIC CHAR8 LowerA (CHAR8 c)
{
  return (c >= 'A' && c <= 'Z') ? (CHAR8)(c + 32) : c;
}

/**
 * @brief Lower w.
 *
 * @param c
 * @return
 */
STATIC CHAR16 LowerW (CHAR16 c)
{
  return (c >= L'A' && c <= L'Z') ? (CHAR16)(c + 32) : c;
}
/**
 * @brief Hp Str Cmp A.
 *
 * @param A
 * @param B
 * @return
 */
INTN HpStrCmpA (CONST CHAR8 *A, CONST CHAR8 *B)
{
  while (*A && *A == *B) {
    A++;
    B++;
  }

  return (INTN)(UINT8)*A - (INTN)(UINT8)*B;
}
/**
 * @brief Hp Str NCmp A.
 *
 * @param A
 * @param B
 * @param N
 * @return
 */
INTN HpStrNCmpA (CONST CHAR8 *A, CONST CHAR8 *B, UINTN N)
{
  for (; N; N--, A++, B++) {
    if (*A != *B || !*A) return (INTN)(UINT8)*A - (INTN)(UINT8)*B;
  }

  return 0;
}

/**
 * @brief Str icmp a.
 *
 * @param A
 * @param A)
 * @return
 */
INTN HpStrICmpA (CONST CHAR8 *A, CONST CHAR8 *B)
{
  while (*A && LowerA (*A) == LowerA (*B)) {
    A++;
    B++;
  }

  return (INTN)LowerA (*A) - (INTN)LowerA (*B);
}
/**
 * @brief Hp Str ICmp W.
 *
 * @param A
 * @param B
 * @return
 */
INTN HpStrICmpW (CONST CHAR16 *A, CONST CHAR16 *B)
{
  while (*A && LowerW (*A) == LowerW (*B)) {
    A++;
    B++;
  }

  return (INTN)LowerW (*A) - (INTN)LowerW (*B);
}
/**
 * @brief Hp Str Cpy A.
 *
 * @param Dst
 * @param DstSize
 * @param Src
 */
VOID HpStrCpyA (CHAR8 *Dst, UINTN DstSize, CONST CHAR8 *Src)
{
  UINTN i = 0;

  if (!DstSize) return;
  for (; Src && Src[i] && i + 1 < DstSize; i++) Dst[i] = Src[i];
  Dst[i] = 0;
}

/**
 * @brief Str cpy w.
 *
 * @param Dst
 * @param DstChars
 * @param Src
 */
VOID HpStrCpyW (CHAR16 *Dst, UINTN DstChars, CONST CHAR16 *Src)
{
  UINTN i = 0;

  if (!DstChars) return;
  for (; Src && Src[i] && i + 1 < DstChars; i++) Dst[i] = Src[i];
  Dst[i] = 0;
}
/**
 * @brief Hp Ascii To Wide.
 *
 * @param Dst
 * @param DstChars
 * @param Src
 */
VOID HpAsciiToWide (CHAR16 *Dst, UINTN DstChars, CONST CHAR8 *Src)
{
  UINTN i = 0;

  if (!DstChars) return;
  for (; Src && Src[i] && i + 1 < DstChars; i++) Dst[i] = (CHAR16)(UINT8)Src[i];
  Dst[i] = 0;
}

/**
 * @brief Wide to ascii.
 *
 * @param Dst
 * @param DstSize
 * @param Src
 */
VOID HpWideToAscii (CHAR8 *Dst, UINTN DstSize, CONST CHAR16 *Src)
{
  UINTN i = 0;

  if (!DstSize) return;
  for (; Src && Src[i] && i + 1 < DstSize; i++) Dst[i] = (Src[i] < 0x80) ? (CHAR8)Src[i] : '?';
  Dst[i] = 0;
}
/**
 * @brief Hp Str Str A.
 *
 * @param H
 * @param N
 */
CONST CHAR8 *HpStrStrA (CONST CHAR8 *H, CONST CHAR8 *N)
{
  UINTN n = HpStrLenA (N);

  if (!H) return NULL;
  for (; *H; H++)
    if (!HpStrNCmpA (H, N, n)) return H;
  return n ? NULL : H;
}
/**
 * @brief Hp Ends With IW.
 *
 * @param S
 * @param Suffix
 * @return
 */
BOOLEAN HpEndsWithIW (CONST CHAR16 *S, CONST CHAR16 *Suffix)
{
  UINTN a = HpStrLenW (S), b = HpStrLenW (Suffix);

  return (a >= b) && HpStrICmpW (S + a - b, Suffix) == 0;
}

/**
 * @brief Parse u64.
 *
 * @param S
 * @param Out
 * @return
 */
BOOLEAN HpParseU64 (CONST CHAR8 *S, UINT64 *Out)
{
  UINT64 v = 0;
  UINT32 base = 10;
  BOOLEAN any = FALSE;

  while (*S == ' ' || *S == '\t') S++;
  if (S[0] == '0' && (S[1] == 'x' || S[1] == 'X')) {
    base = 16;
    S += 2;
  }

  for (;; S++) {
    UINT32 d;

    if (*S >= '0' && *S <= '9')
      d = (UINT32)(*S - '0');
    else if (base == 16 && LowerA (*S) >= 'a' && LowerA (*S) <= 'f')
      d = (UINT32)(LowerA (*S) - 'a' + 10);
    else if (*S == '_' || *S == '`')
      continue; /* 0xffff`ffff ok */
    else
      break;
    v = v * base + d;
    any = TRUE;
  }

  *Out = v;
  return any;
}
/**
 * @brief Hp Alloc.
 *
 * @param Size
 */
VOID *HpAlloc (UINTN Size)
{
  VOID *p = NULL;

  return EFI_ERROR (gHpBS->AllocatePool (EfiLoaderData, Size, &p)) ? NULL : p;
}

VOID *HpAllocZero (UINTN Size)
{
  VOID *p = HpAlloc (Size);

  if (p) HpMemSet (p, 0, Size);
  return p;
}
/**
 * @brief Hp Free.
 *
 * @param P
 */
VOID HpFree (VOID *P)
{
  if (P) gHpBS->FreePool (P);
}

VOID *HpAllocPages (UINTN Pages)
{
  EFI_PHYSICAL_ADDRESS a = 0;

  return EFI_ERROR (gHpBS->AllocatePages (AllocateAnyPages, EfiBootServicesData, Pages, &a)) ? NULL : (VOID *)(UINTN)a;
}
/**
 * @brief Hp Alloc Pages Below4G.
 *
 * @param Pages
 */
VOID *HpAllocPagesBelow4G (UINTN Pages)
{
  EFI_PHYSICAL_ADDRESS a = 0xFFFFFFFFULL; /* AllocateMaxAddress: highest acceptable address (UEFI 2.10 7.2) */
  return EFI_ERROR (gHpBS->AllocatePages (AllocateMaxAddress, EfiBootServicesData, Pages, &a)) ? NULL
                                                                                               : (VOID *)(UINTN)a;
}

/**
 * @brief Free pages.
 *
 * @param P
 * @param Pages
 */
VOID HpFreePages (VOID *P, UINTN Pages)
{
  if (P) gHpBS->FreePages ((EFI_PHYSICAL_ADDRESS)(UINTN)P, Pages);
}
/**
 * @brief Hp Guid Eq.
 *
 * @param A
 * @param B
 * @return
 */
BOOLEAN HpGuidEq (CONST EFI_GUID *A, CONST EFI_GUID *B)
{
  return HpMemCmp (A, B, sizeof (EFI_GUID)) == 0;
}

#ifdef HYPERPROBE_STANDALONE
/* The compiler may emit calls to these for struct copies / zero-inits. */
VOID *memcpy (VOID *d, CONST VOID *s, UINTN n)
{
  HpMemCopy (d, s, n);
  return d;
}
/**
 * @brief Memmove.
 *
 * @param d
 * @param s
 * @param n
 */
VOID *memmove (VOID *d, CONST VOID *s, UINTN n)
{
  HpMemCopy (d, s, n);
  return d;
}

VOID *memset (VOID *d, int c, UINTN n)
{
  HpMemSet (d, (UINT8)c, n);
  return d;
}

/**
 * @brief Memcmp.
 *
 * @param a
 * @param b
 * @param n
 * @return
 */
int memcmp (CONST VOID *a, CONST VOID *b, UINTN n)
{
  return (int)HpMemCmp (a, b, n);
}
#endif
