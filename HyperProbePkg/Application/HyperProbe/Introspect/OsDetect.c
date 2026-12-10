/** @file
  OsDetect.c - Guest OS family / version / boot-stage detection.
  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/OsDetect.h>

/* -------------------------------------------------------------------------- */
/* OsDetect                                                                   */
/* -------------------------------------------------------------------------- */
CONST CHAR8 *HpOsStageName (HP_BOOT_STAGE S)
{
  STATIC CONST CHAR8 *N[] = {"unknown", "real-mode", "firmware", "bootloader", "early-kernel", "kernel", "user-mode"};

  return (S <= HpStageUserMode) ? N[S] : "?";
}

/* Heuristic only; refined later with symbol ranges (e.g. RIP in _text.._etext). */
/* Canonical high-half sign-extension check (bits 63:47 all 1). */
#define HP_CANONICAL_HIGH_SHIFT   47u
#define HP_CANONICAL_HIGH_ONES    0x1FFFFu
#define HP_EFER_LMA_BIT           10u
#define HP_4G_BOUNDARY            0x100000000ULL
#define HP_CPL_USER               3u

/**
 * @brief Classify the guest boot stage from control-register heuristics.
 *
 * High-half RIP with LMA means the kernel has taken over; a low RIP with
 * paging still on is firmware or an early loader.
 *
 * @param S  Guest state snapshot.
 * @return Best-effort stage.
 */
HP_BOOT_STAGE HpOsDetectStage(CONST HP_GUEST_STATE *S)
{
    BOOLEAN paging = ((S->Cr0 & CR0_PG) != 0);
    BOOLEAN longMode = ((S->Efer & HP_BIT(HP_EFER_LMA_BIT)) != 0);
    BOOLEAN highRip = ((S->Rip >> HP_CANONICAL_HIGH_SHIFT) == HP_CANONICAL_HIGH_ONES);
    BOOLEAN highLstar = ((S->Lstar >> HP_CANONICAL_HIGH_SHIFT) == HP_CANONICAL_HIGH_ONES);

    if ((S->Cr0 & 1) == 0) {
        return HpStageRealMode;
    }
    if (S->Cpl == HP_CPL_USER) {
        return HpStageUserMode;
    }
    if (paging && longMode && highRip) {
        return highLstar ? HpStageKernel : HpStageEarlyKernel;
    }
    if (paging && longMode && S->Rip < HP_4G_BOUNDARY) {
        /* Identity-mapped low RIP: UEFI or a boot loader. */
        return S->Lstar ? HpStageEarlyKernel : HpStageFirmware;
    }
    return paging ? HpStageBootloader : HpStageEarlyKernel;
}

/**
 * @brief Find.
 *
 * @param Buf
 * @param Len
 * @param Pat
 * @param Off
 * @return
 */
STATIC BOOLEAN Find (CONST UINT8 *Buf, UINTN Len, CONST CHAR8 *Pat, UINTN *Off)
{
  UINTN pl = HpStrLenA (Pat), i;

  for (i = 0; i + pl <= Len; i++)
    if (Buf[i] == (UINT8)Pat[0] && HpMemCmp (Buf + i, Pat, pl) == 0) {
      *Off = i;
      return TRUE;
    }

  return FALSE;
}

/**
 * @brief Hp Os Detect Scan.
 *
 * @param M
 * @param PaLo
 * @param PaHi
 * @param I
 */
VOID HpOsDetectScan (HP_MEM_ACCESSOR *M, UINT64 PaLo, UINT64 PaHi, OUT HP_OS_INFO *I)
{
  STATIC UINT8 page[4096 + 256];
  UINT64 pa;

  HpMemSet (I, 0, sizeof (*I));

  for (pa = PaLo & ~0xFFFULL; pa < PaHi; pa += 4096) {
    UINTN off, k;

    if (!M->ReadPhys (M, pa, page, sizeof (page))) continue;
    if (!I->BannerPa && Find (page, 4096, "Linux version ", &off)) {
      CONST UINT8 *s = page + off + 14;

      for (k = 0; k + 1 < sizeof (I->Release) && s[k] > ' ' && off + 14 + k < sizeof (page); k++)
        I->Release[k] = (CHAR8)s[k];
      I->Release[k] = 0;

      for (k = 0; k + 1 < sizeof (I->Banner) && page[off + k] && page[off + k] != '\n' && off + k < sizeof (page); k++)
        I->Banner[k] = (CHAR8)page[off + k];
      I->Banner[k] = 0;

      if (I->Release[0] >= '2' && I->Release[0] <= '9') {
        I->BannerPa = pa + off;
        I->Family = HpOsLinux;
      }
    }

    if (!I->RsdsPa && Find (page, 4096, "RSDS", &off) && off + 24 + 16 < sizeof (page)) {
      CONST CHAR8 *name = (CONST CHAR8 *)page + off + 24;

      if (!HpStrNCmpA (name, "ntkrnlmp.pdb", 12) || !HpStrNCmpA (name, "ntoskrnl.pdb", 12) ||
          !HpStrNCmpA (name, "ntkrpamp.pdb", 12)) {
        I->RsdsPa = pa + off;
        I->Family = I->Family ? I->Family : HpOsWindows;

        HpMemCopy (I->PdbGuid, page + off + 4, 16);
        HpMemCopy (&I->PdbAge, page + off + 20, 4);
        HpStrCpyA (I->PdbName, sizeof (I->PdbName), name);
      }

      if (!HpStrNCmpA (name, "securekernel.pdb", 16)) I->VbsHint = TRUE;
    }

    if (!I->BtfFound && page[0] == 0x9F && page[1] == 0xEB && page[2] == 1) { /* BTF magic 0xEB9F, v1 */
      I->BtfFound = TRUE;
      I->BtfPa = pa;
    }
  }
}

/**
 * @brief Hp Os Info Print.
 *
 * @param I
 */
VOID HpOsInfoPrint (CONST HP_OS_INFO *I)
{
  UINTN i;

  HpPrint ("OS family : %s   stage: %s\n",
           I->Family == HpOsLinux     ? "Linux"
           : I->Family == HpOsWindows ? "Windows"
                                      : "unknown",
           HpOsStageName (I->Stage));

  if (I->BannerPa) HpPrint ("  banner @%lx: %s\n  release: %s\n", I->BannerPa, I->Banner, I->Release);
  if (I->BtfFound) HpPrint ("  BTF blob candidate @%lx (struct offsets without per-version tables)\n", I->BtfPa);
  if (I->RsdsPa) {
    HpPrint ("  %s  age %u  GUID ", I->PdbName, I->PdbAge);

    for (i = 0; i < 16; i++) HpPrint ("%02x", I->PdbGuid[i]);
    HpPrint ("  @%lx\n  symsrv key: %s/<GUID-as-symsrv><age>/%s\n", I->RsdsPa, I->PdbName, I->PdbName);
  }

  if (I->VbsHint) HpPrint ("  securekernel.exe seen: VBS/HVCI likely enabled\n");
  if (!I->BannerPa && !I->RsdsPa) HpPrint ("  no kernel signature in the scanned range\n");
}
