/** @file
  WinIntrospect.c - Windows kernel identification (phase-4 groundwork).
  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/WinIntrospect.h>

STATIC BOOLEAN ReadVa (HP_MEM_ACCESSOR *M, UINT64 Cr3, CONST HP_PAGING_MODE *Mode, UINT64 Va, VOID *Buf, UINTN Len)
{
  HP_WALK w;
  if ((Va & 0xFFF) + Len > 0x1000) return FALSE;
  if (!HpPageWalk (M, Cr3, Mode, Va, &w) || !w.Present) return FALSE;
  return M->ReadPhys (M, w.Pa, Buf, Len);
}

EFI_STATUS HpNtReadKuser (HP_MEM_ACCESSOR *M, UINT64 Cr3, CONST HP_PAGING_MODE *Mode, HP_NT_CTX *Nt)
{
  UINT32 build = 0;
  if (!ReadVa (M, Cr3, Mode, HP_NT_KUSER_SHARED_DATA_VA + HP_NT_KUSER_NT_MAJOR, &Nt->NtMajor, 4) ||
      !ReadVa (M, Cr3, Mode, HP_NT_KUSER_SHARED_DATA_VA + HP_NT_KUSER_NT_MINOR, &Nt->NtMinor, 4) ||
      !ReadVa (M, Cr3, Mode, HP_NT_KUSER_SHARED_DATA_VA + HP_NT_KUSER_NT_BUILD, &build, 4))
    return EFI_NOT_FOUND;
  Nt->NtBuild = build & 0xFFFF; /* upper bits flag checked/free build */
  if (Nt->NtMajor != 10) return EFI_NOT_FOUND;
  HpPrint ("Windows NT %u.%u build %u (%s)\n", Nt->NtMajor, Nt->NtMinor, Nt->NtBuild,
           Nt->NtBuild >= 22000 ? "Windows 11" : "Windows 10");
  return EFI_SUCCESS;
}

EFI_STATUS HpNtFindKernelBase (HP_MEM_ACCESSOR *M, UINT64 Cr3, CONST HP_PAGING_MODE *Mode, UINT64 AddrInside,
                               HP_NT_CTX *Nt)
{
  UINT64 va = AddrInside & ~0xFFFULL;
  UINTN i;
  for (i = 0; i < 0x4000; i++, va -= 0x1000) { /* up to 64 MiB back */
    UINT8 hdr[0x40];
    UINT32 peOff, sig;
    if (!ReadVa (M, Cr3, Mode, va, hdr, sizeof (hdr)) || hdr[0] != 'M' || hdr[1] != 'Z') continue;
    peOff = *(UINT32 *)&hdr[0x3C];
    if (peOff > 0xF00 || !ReadVa (M, Cr3, Mode, va + peOff, &sig, 4) || sig != 0x00004550) continue;
    Nt->NtosBase = va;
    HpPrint ("ntoskrnl candidate at %016lx\n", va);
    return EFI_SUCCESS;
  }
  return EFI_NOT_FOUND;
}
