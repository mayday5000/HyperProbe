/** @file
  WinIntrospect.c - Windows kernel identification (phase-4 groundwork).

  Reads KUSER_SHARED_DATA for the NT version and walks backward from a
  kernel address looking for the ntoskrnl PE header.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/WinIntrospect.h>
#include <HyperProbe/Vmm.h>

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

EFI_STATUS HpNtListProcesses(HP_MEM_ACCESSOR *mem,
                             UINT64 cr3,
                             CONST HP_PAGING_MODE *mode,
                             CONST HP_NT_CTX *nt,
                             UINTN maxProcs)
{
    UINT64 head;
    UINT64 flink = 0;
    UINTN  count = 0;
    UINTN  limit = (maxProcs == 0 || maxProcs > 1024) ? 256 : maxProcs;

    if (!mem || !mode || !nt || nt->PsActiveProcessHead == 0 || nt->EprocActiveLinks == 0) {
        return EFI_NOT_READY;
    }

    head = nt->PsActiveProcessHead;
    if (!NtReadVa(mem, cr3, mode, head, &flink, sizeof(flink)) || flink == 0) {
        return EFI_NOT_FOUND;
    }

    HpPrint("  %-8s %-5s %-18s %-16s %s\n", "PID", "Sess", "EPROCESS", "ImageFileName", "Token");
    while (flink != 0 && flink != head && count < limit) {
        UINT64 eproc   = flink - nt->EprocActiveLinks;
        UINT64 pid     = 0;
        UINT64 token   = 0;
        UINT64 dtb     = 0;
        UINT64 sessPtr = 0;
        UINT32 sessId  = 0;
        BOOLEAN hasSess = FALSE;
        CHAR8  name[16];
        UINT64 next    = 0;
        UINT32 dtbOff  = nt->EprocDtb ? nt->EprocDtb : 0x028u;
        UINT32 sesOff  = nt->EprocSession ? nt->EprocSession : 0x558u;
        UINT32 sidOff  = nt->MmSessionIdOffset ? nt->MmSessionIdOffset : 0x008u;

        HpMemSet(name, 0, sizeof(name));
        if (nt->EprocPid) {
            NtReadVa(mem, cr3, mode, eproc + nt->EprocPid, &pid, sizeof(pid));
        }
        if (nt->EprocImageName) {
            NtReadVa(mem, cr3, mode, eproc + nt->EprocImageName, name, 15);
            name[15] = '\0';
        }
        if (nt->EprocToken) {
            NtReadVa(mem, cr3, mode, eproc + nt->EprocToken, &token, sizeof(token));
            token &= ~0xFULL; /* clear EX_FAST_REF refcount low 4 bits */
        }
        NtReadVa(mem, cr3, mode, eproc + dtbOff, &dtb, sizeof(dtb));
        if (NtReadVa(mem, cr3, mode, eproc + sesOff, &sessPtr, sizeof(sessPtr)) && sessPtr != 0) {
            if (NtReadVa(mem, cr3, mode, sessPtr + sidOff, &sessId, sizeof(sessId))) {
                hasSess = TRUE;
                if (dtb != 0) {
                    HpVtlRegisterWindowsProcess(dtb, sessId, pid, name);
                }
            }
        }

        if (hasSess) {
            HpPrint("  %-8lu %-5u %016lx   %-16s %016lx\n", pid, sessId, eproc, name[0] ? name : "?", token);
        } else {
            HpPrint("  %-8lu %-5s %016lx   %-16s %016lx\n", pid, "-", eproc, name[0] ? name : "?", token);
        }
        count++;

        if (!NtReadVa(mem, cr3, mode, flink, &next, sizeof(next)) || next == flink) {
            break; /* unreadable or self-cycle */
        }
        flink = next;
    }
    return EFI_SUCCESS;
}

STATIC BOOLEAN IsKernelPtr(UINT64 va)
{
    return va >= 0xFFFF800000000000ULL;
}

EFI_STATUS HpNtResolveCurrentSession(HP_MEM_ACCESSOR *mem,
                                     UINT64 cr3,
                                     CONST HP_PAGING_MODE *mode,
                                     UINT64 gsBase,
                                     OUT UINT64 *outDtb,
                                     OUT UINT32 *outSessionId,
                                     OUT UINT64 *outPid,
                                     OUT CHAR8 *outName16)
{
    /* Win10/11 2004-24H2 architectural offsets (zero PDB required). */
    enum {
        kKpcrCurrentThreadOff   = 0x188,
        kKthreadApcProcessOff1  = 0x0B8, /* KTHREAD.ApcState.Process (Win10/11 1903-23H2) */
        kKthreadApcProcessOff2  = 0x220, /* KTHREAD.Process fallback */
        kEprocDtbOff            = 0x028,
        kEprocPidOff            = 0x440,
        kEprocSessionOff        = 0x558,
        kEprocImageNameOff      = 0x5A8,
        kMmSessionIdOff         = 0x008
    };

    UINT64 thread = 0;
    UINT64 eproc  = 0;
    UINT64 dtb    = 0;
    UINT64 pid    = 0;
    UINT64 sess   = 0;
    UINT32 sid    = 0;
    CHAR8  name[16];

    if (!mem || !mode || !IsKernelPtr(gsBase)) {
        return EFI_INVALID_PARAMETER;
    }

    /* 1. KPCR.Prcb.CurrentThread (GS_BASE + 0x188). */
    if (!NtReadVa(mem, cr3, mode, gsBase + kKpcrCurrentThreadOff, &thread, sizeof(thread)) ||
        !IsKernelPtr(thread)) {
        return EFI_NOT_FOUND;
    }

    /* 2. KTHREAD.ApcState.Process -> EPROCESS*. */
    if (!NtReadVa(mem, cr3, mode, thread + kKthreadApcProcessOff1, &eproc, sizeof(eproc)) ||
        !IsKernelPtr(eproc)) {
        if (!NtReadVa(mem, cr3, mode, thread + kKthreadApcProcessOff2, &eproc, sizeof(eproc)) ||
            !IsKernelPtr(eproc)) {
            return EFI_NOT_FOUND;
        }
    }

    /* 3. EPROCESS.DirectoryTableBase (PCID masked), PID, ImageFileName, and Session*. */
    if (!NtReadVa(mem, cr3, mode, eproc + kEprocDtbOff, &dtb, sizeof(dtb))) {
        return EFI_NOT_FOUND;
    }
    dtb &= ~0xFFFULL;
    if (dtb == 0) {
        dtb = cr3 & ~0xFFFULL;
    }

    NtReadVa(mem, cr3, mode, eproc + kEprocPidOff, &pid, sizeof(pid));
    HpMemSet(name, 0, sizeof(name));
    NtReadVa(mem, cr3, mode, eproc + kEprocImageNameOff, name, 15);
    name[15] = '\0';

    if (!NtReadVa(mem, cr3, mode, eproc + kEprocSessionOff, &sess, sizeof(sess)) ||
        !IsKernelPtr(sess)) {
        return EFI_NOT_FOUND;
    }

    /* 4. _MM_SESSION_SPACE.SessionId (ULONG at +0x008). */
    if (!NtReadVa(mem, cr3, mode, sess + kMmSessionIdOff, &sid, sizeof(sid))) {
        return EFI_NOT_FOUND;
    }

    HpVtlRegisterWindowsProcess(dtb, sid, pid, name);
    if (outDtb)       *outDtb = dtb;
    if (outSessionId) *outSessionId = sid;
    if (outPid)       *outPid = pid;
    if (outName16)    HpStrCpyA(outName16, 16, name);
    return EFI_SUCCESS;
}
