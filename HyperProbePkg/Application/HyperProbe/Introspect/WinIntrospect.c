/** @file
  WinIntrospect.c - Windows kernel identification (phase-4 groundwork).

  Reads KUSER_SHARED_DATA for the NT version and walks backward from a
  kernel address looking for the ntoskrnl PE header.

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/WinIntrospect.h>

/* -------------------------------------------------------------------------- */
/* Constants                                                                  */
/* -------------------------------------------------------------------------- */

/* File-local constants. */
enum {
    kPageSize            = 0x1000,
    kPageOffsetMask      = 0xFFF,
    kKernelSearchPages   = 0x4000,     /* 64 MiB back from a kernel address */
    kDosMagic0           = 'M',
    kDosMagic1           = 'Z',
    kDosELfanewOffset    = 0x3C,
    kPeSignature         = 0x00004550, /* 'PE\0\0' */
    kPeOffsetMax         = 0xF00,
    kDosHeaderBytes      = 0x40,
    kNtMajor10           = 10,
    kWin11Build          = 22000,
    kNtBuildMask         = 0xFFFF
};

/* -------------------------------------------------------------------------- */
/* Virtual read                                                               */
/* -------------------------------------------------------------------------- */
/**
 * @brief Nt read va.
 *
 * @param mem
 * @param cr3
 * @param mode
 * @param va
 * @param buffer
 * @param length
 * @return
 */
STATIC BOOLEAN NtReadVa(HP_MEM_ACCESSOR *mem,
                          UINT64 cr3,
                          CONST HP_PAGING_MODE *mode,
                          UINT64 va,
                          VOID *buffer,
                          UINTN length)
{
    HP_WALK walk;

    if ((va & kPageOffsetMask) + length > kPageSize) {
        return FALSE;
    }
    if (!HpPageWalk(mem, cr3, mode, va, &walk) || !walk.Present) {
        return FALSE;
    }
    return mem->ReadPhys(mem, walk.Pa, buffer, length);
}

/* -------------------------------------------------------------------------- */
/* KUSER_SHARED_DATA                                                          */
/* -------------------------------------------------------------------------- */
/**
 * @brief Nt read kuser.
 *
 * @param mem
 * @param cr3
 * @param mode
 * @param nt
 * @return
 */
EFI_STATUS HpNtReadKuser(HP_MEM_ACCESSOR *mem,
                         UINT64 cr3,
                         CONST HP_PAGING_MODE *mode,
                         HP_NT_CTX *nt)
{
    UINT32 build = 0;

    if (!NtReadVa(mem, cr3, mode, HP_NT_KUSER_SHARED_DATA_VA + HP_NT_KUSER_NT_MAJOR, &nt->NtMajor, 4) ||
        !NtReadVa(mem, cr3, mode, HP_NT_KUSER_SHARED_DATA_VA + HP_NT_KUSER_NT_MINOR, &nt->NtMinor, 4) ||
        !NtReadVa(mem, cr3, mode, HP_NT_KUSER_SHARED_DATA_VA + HP_NT_KUSER_NT_BUILD, &build, 4)) {
        return EFI_NOT_FOUND;
    }

    /* Upper bits flag checked/free; the build number is the low half. */
    nt->NtBuild = build & kNtBuildMask;

    if (nt->NtMajor != kNtMajor10) {
        return EFI_NOT_FOUND;
    }

    HpPrint("Windows NT %u.%u build %u (%s)\n",
            nt->NtMajor, nt->NtMinor, nt->NtBuild,
            (nt->NtBuild >= kWin11Build) ? "Windows 11" : "Windows 10");
    return EFI_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* ntoskrnl base                                                              */
/* -------------------------------------------------------------------------- */
/**
 * @brief Nt find kernel base.
 *
 * @param mem
 * @param cr3
 * @param mode
 * @param addrInside
 * @param nt
 * @return
 */
EFI_STATUS HpNtFindKernelBase(HP_MEM_ACCESSOR *mem,
                              UINT64 cr3,
                              CONST HP_PAGING_MODE *mode,
                              UINT64 addrInside,
                              HP_NT_CTX *nt)
{
    UINT64 va = addrInside & ~(UINT64)kPageOffsetMask;
    UINTN page;

    for (page = 0; page < kKernelSearchPages; page++, va -= kPageSize) {
        UINT8 header[kDosHeaderBytes];
        UINT32 peOffset;
        UINT32 signature;

        if (!NtReadVa(mem, cr3, mode, va, header, sizeof(header))) {
            continue;
        }
        if (header[0] != kDosMagic0 || header[1] != kDosMagic1) {
            continue;
        }

        peOffset = *(UINT32 *)&header[kDosELfanewOffset];
        if (peOffset > kPeOffsetMax) {
            continue;
        }
        if (!NtReadVa(mem, cr3, mode, va + peOffset, &signature, sizeof(signature))) {
            continue;
        }
        if (signature != kPeSignature) {
            continue;
        }

        nt->NtosBase = va;
        HpPrint("ntoskrnl candidate at %016lx\n", va);
        return EFI_SUCCESS;
    }

    return EFI_NOT_FOUND;
}
