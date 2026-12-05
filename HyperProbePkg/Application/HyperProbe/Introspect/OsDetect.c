/** @file
  OsDetect.c - Guest OS family / version / boot-stage detection.
  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/OsDetect.h>

CONST CHAR8 *HpOsStageName (HP_BOOT_STAGE S)
{
  STATIC CONST CHAR8 *N[] = {"unknown", "real-mode", "firmware", "bootloader", "early-kernel", "kernel", "user-mode"};
  return (S <= HpStageUserMode) ? N[S] : "?";
}

/* Heuristic only; refined later with symbol ranges (e.g. RIP in _text.._etext). */
HP_BOOT_STAGE HpOsDetectStage (CONST HP_GUEST_STATE *S)
{
  BOOLEAN pg = (S->Cr0 & CR0_PG) != 0, lma = (S->Efer & HP_BIT (10)) != 0;
  BOOLEAN highRip = (S->Rip >> 47) == 0x1FFFF;
  if (!(S->Cr0 & 1)) return HpStageRealMode;
  if (S->Cpl == 3) return HpStageUserMode;
  if (pg && lma && highRip) return (S->Lstar >> 47) == 0x1FFFF ? HpStageKernel : HpStageEarlyKernel;
  if (pg && lma && S->Rip < 0x100000000ULL)
    return S->Lstar ? HpStageEarlyKernel : HpStageFirmware; /* UEFI / loader: identity */
  return pg ? HpStageBootloader : HpStageEarlyKernel;
}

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
