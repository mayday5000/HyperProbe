/** @file
  HpBase.h - Build-environment abstraction for HyperProbe.

  Two build flavours share one source tree:
    * EDK2 (HyperProbePkg.dsc, GCC5 / CLANGPDB / VS2019) - the reference build.
    * Standalone (top-level Makefile, gcc + GNU ld i386pep) - zero-dependency
      quick build used for CI/smoke tests and on machines without an EDK2 tree.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_BASE_H_
#define HP_BASE_H_

#ifdef HYPERPROBE_STANDALONE
#include "HpUefiCompat.h"
#else
#include <Uefi.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/SimpleFileSystem.h>
#include <Protocol/SimpleTextInEx.h>
#include <Protocol/RamDisk.h>
#include <Protocol/GraphicsOutput.h>
#include <Guid/FileInfo.h>
#include <Guid/FileSystemInfo.h>
#include <Library/BaseLib.h>
#endif

/* Varargs without a libc. */
#if defined(_MSC_VER)
#define HP_VA_LIST        VA_LIST
#define HP_VA_START(a, b) VA_START (a, b)
#define HP_VA_ARG(a, t)   VA_ARG (a, t)
#define HP_VA_END(a)      VA_END (a)
#else
#define HP_VA_LIST        __builtin_va_list
#define HP_VA_START(a, b) __builtin_va_start (a, b)
#define HP_VA_ARG(a, t)   __builtin_va_arg (a, t)
#define HP_VA_END(a)      __builtin_va_end (a)
#endif

#define HP_VERSION_STR    "0.1.0-dev"
#define HP_ARRAY_SIZE(a)  (sizeof (a) / sizeof ((a)[0]))
#define HP_ALIGN_UP(v, a) (((v) + ((a) - 1)) & ~((UINT64)(a) - 1))
#define HP_PAGES(sz)      (((sz) + 0xFFF) >> 12)
#define HP_BIT(n)         (1ULL << (n))

/* Firmware tables, captured once in HpMain(). */
extern EFI_HANDLE gHpImage;
extern EFI_SYSTEM_TABLE *gHpST;
extern EFI_BOOT_SERVICES *gHpBS;
extern EFI_RUNTIME_SERVICES *gHpRT;

/* GUIDs (defined in Core/Guids.c so no EDK2 GUID library is required). */
extern EFI_GUID gHpLoadedImageGuid;
extern EFI_GUID gHpSimpleFsGuid;
extern EFI_GUID gHpFileInfoGuid;
extern EFI_GUID gHpFsInfoGuid;
extern EFI_GUID gHpDevicePathGuid;
extern EFI_GUID gHpTextInExGuid;
extern EFI_GUID gHpRamDiskGuid;
extern EFI_GUID gHpVirtualCdGuid;
extern EFI_GUID gHpGlobalVariableGuid;
extern EFI_GUID gHpImageSecurityDbGuid;
extern EFI_GUID gHpShimLockGuid;
extern EFI_GUID gHpTcg2ProtocolGuid;
extern EFI_GUID gHpTcg2FinalEventsGuid;
extern EFI_GUID gHpGopGuid;
extern EFI_GUID gHpSmbios3TableGuid;
extern EFI_GUID gHpSmbiosTableGuid;
extern EFI_GUID gHpAcpi20TableGuid;

extern EFI_GUID gHpHyperProbeVarGuid; /* our own NV variables (boot counter, staged settings) */

/* Tiny freestanding helpers (Core/Libc.c). */
/**
  memmove semantics (overlap-safe).

  @param Dst        destination
  @param Src        source
  @param Len        bytes
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpMemCopy (VOID *Dst, CONST VOID *Src, UINTN Len);

/**
  Fill memory with a byte.

  @param Dst        destination
  @param Val        byte value
  @param Len        bytes
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpMemSet (VOID *Dst, UINT8 Val, UINTN Len);

/**
  Compare memory.

  @param A          first buffer
  @param B          second buffer
  @param Len        bytes
  @return <0, 0, >0 like memcmp
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
INTN HpMemCmp (CONST VOID *A, CONST VOID *B, UINTN Len);

/**
  Length of a CHAR8 string.

  @param S          string
  @return characters before the NUL
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINTN HpStrLenA (CONST CHAR8 *S);

/**
  Length of a CHAR16 string.

  @param S          string
  @return characters before the NUL
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINTN HpStrLenW (CONST CHAR16 *S);

/**
  Compare CHAR8 strings.

  @param A          first
  @param B          second
  @return <0, 0, >0
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
INTN HpStrCmpA (CONST CHAR8 *A, CONST CHAR8 *B);

/**
  Compare at most N CHAR8 characters.

  @param A          first
  @param B          second
  @param N          maximum characters
  @return <0, 0, >0
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
INTN HpStrNCmpA (CONST CHAR8 *A, CONST CHAR8 *B, UINTN N);

/**
  ASCII case-insensitive compare of CHAR8 strings.

  @param A          first
  @param B          second
  @return <0, 0, >0
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
INTN HpStrICmpA (CONST CHAR8 *A, CONST CHAR8 *B);

/**
  ASCII case-insensitive compare of CHAR16 strings.

  @param A          first
  @param B          second
  @return <0, 0, >0
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
INTN HpStrICmpW (CONST CHAR16 *A, CONST CHAR16 *B);

/**
  Bounded copy; always NUL-terminates (truncates).

  @param Dst        destination
  @param DstSize    capacity in bytes
  @param Src        source
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpStrCpyA (CHAR8 *Dst, UINTN DstSize, CONST CHAR8 *Src);

/**
  Bounded copy; always NUL-terminates (truncates).

  @param Dst        destination
  @param DstChars   capacity in CHAR16
  @param Src        source
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpStrCpyW (CHAR16 *Dst, UINTN DstChars, CONST CHAR16 *Src);

/**
  Widen ASCII to UCS-2.

  @param Dst        destination
  @param DstChars   capacity in CHAR16
  @param Src        source
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpAsciiToWide (CHAR16 *Dst, UINTN DstChars, CONST CHAR8 *Src);

/**
  Narrow UCS-2 to ASCII ('?' for non-ASCII).

  @param Dst        destination
  @param DstSize    capacity in bytes
  @param Src        source
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpWideToAscii (CHAR8 *Dst, UINTN DstSize, CONST CHAR16 *Src);

/**
  Find a substring.

  @param H          haystack
  @param N          needle
  @return pointer into H, or NULL
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
CONST CHAR8 *HpStrStrA (CONST CHAR8 *H, CONST CHAR8 *N);

/**
  Case-insensitive suffix test (e.g. ".efi").

  @param S          string
  @param Suffix     suffix
  @return TRUE if S ends with Suffix
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
BOOLEAN HpEndsWithIW (CONST CHAR16 *S, CONST CHAR16 *Suffix);

/**
  Parse a decimal or 0x-hex unsigned integer (overflow-checked).

  @param S          text
  @param Out        receives the value
  @return TRUE on success
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
BOOLEAN HpParseU64 (CONST CHAR8 *S, UINT64 *Out);

/**
  Allocate pool memory (EfiLoaderData; runtime pool once the VMM is resident, phase 2).

  @param Size       bytes
  @return pointer or NULL
  Context: UEFI app, boot services available.
**/
VOID *HpAlloc (UINTN Size);

/**
  Allocate zeroed pool memory.

  @param Size       bytes
  @return pointer or NULL
  Context: UEFI app, boot services available.
**/
VOID *HpAllocZero (UINTN Size);

/**
  Free memory from HpAlloc/HpAllocZero (NULL is ignored).

  @param P          pointer
  Context: UEFI app, boot services available.
**/
VOID HpFree (VOID *P);
/** Allocate @p Pages 4 KiB pages (EfiBootServicesData). @return NULL on failure. Context: boot services only. */
/**
  Allocate 4 KiB-aligned pages (VMXON/VMCS/VMCB, EPT/NPT tables).

  @param Pages      number of pages
  @return pointer or NULL
  Context: UEFI app, boot services available.
**/
VOID *HpAllocPages (UINTN Pages);
/** Allocate 4 KiB-aligned persistent runtime pages (EfiRuntimeServicesData, host-private for SLAT cloaking). */
VOID *HpAllocRuntimePages (UINTN Pages);
/** Allocate 4 KiB-aligned persistent runtime pages shared with guest (excluded from SLAT cloaking, e.g. fallback GDT/TSS). */
VOID *HpAllocSharedRuntimePages (UINTN Pages);
/** Same, constrained below 4 GiB (DMA buffers, AP trampoline data). */
VOID *HpAllocPagesBelow4G (UINTN Pages);
/** Free pages from HpAllocPages*. */
VOID HpFreePages (VOID *P, UINTN Pages);

/** Recorded persistent runtime page span (used for SLAT 4 KiB host cloaking). */
typedef struct {
  UINT64  BasePa;
  UINT64  Pages;
  BOOLEAN HostPrivate;
} HP_RUNTIME_SPAN;

UINTN HpRuntimeSpanCount (VOID);
BOOLEAN HpRuntimeSpanGet (UINTN Index, HP_RUNTIME_SPAN *Out);

/** Persistent Ring -1 panic / exception crash record (survives warm/runtime inspection). */
#define HP_CRASH_MAGIC 0x52435048U /* 'HPCR' */
typedef struct {
  UINT32 Magic;
  UINT32 CpuIndex;
  UINT64 Vector;
  UINT64 ErrorCode;
  UINT64 Rip;
  UINT64 Rsp;
  UINT64 Cr2;
  UINT64 Cr3;
  UINT64 LastExitReason;
  CHAR8  Message[128];
} HP_CRASH_RECORD;

VOID HpCrashRecordWrite (UINT32 CpuIndex, UINT64 Vector, UINT64 ErrorCode, UINT64 Rip, UINT64 Rsp,
                         UINT64 Cr2, UINT64 Cr3, UINT64 LastExit, CONST CHAR8 *Msg);
CONST HP_CRASH_RECORD *HpCrashRecordGet (VOID);

/**
  Compare two GUIDs.

  @param A          first
  @param B          second
  @return TRUE if equal
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
BOOLEAN HpGuidEq (CONST EFI_GUID *A, CONST EFI_GUID *B);

#endif /* HP_BASE_H_ */
