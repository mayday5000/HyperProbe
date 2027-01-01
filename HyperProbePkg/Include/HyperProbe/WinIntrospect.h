/** @file
  WinIntrospect.h - Windows 10/11 kernel introspection (phase 4).

  Locating ntoskrnl: IDT[0]/IDT[14] handler or MSR_LSTAR (KiSystemCall64 /
  KiSystemCall64Shadow) -> scan backwards on 4 KiB boundaries for "MZ" + PE
  header -> CodeView RSDS (PDB name/GUID/age) -> symbols from the Microsoft
  symbol server (host side, cached offline: tools/hyperprobe_tools/profile.py).
  Version from KUSER_SHARED_DATA at the fixed VA 0xFFFFF78000000000
  (NtMajorVersion @0x26C, NtMinorVersion @0x270, NtBuildNumber @0x260).

  PatchGuard/KPP: never patch kernel code or critical structures from the
  hypervisor - use EPT/NPT views and read-only inspection. VBS/HVCI: when the
  Secure Kernel is active, VTL1 memory is protected by Hyper-V; HyperProbe
  must then be the root of the nested stack or report "VBS active" only.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_WIN_INTROSPECT_H_
#define HP_WIN_INTROSPECT_H_
#include "MemView.h"

#define HP_NT_KUSER_SHARED_DATA_VA 0xFFFFF78000000000ULL
#define HP_NT_KUSER_NT_BUILD       0x260
#define HP_NT_KUSER_NT_MAJOR       0x26C
#define HP_NT_KUSER_NT_MINOR       0x270

typedef struct {
  UINT32 NtMajor, NtMinor, NtBuild;
  UINT64 NtosBase;
  /* From PDB (profile): */
  UINT64 PsLoadedModuleList, PsActiveProcessHead;
  UINT32 EprocActiveLinks, EprocPid, EprocToken, EprocImageName;
  UINT32 EprocDtb, EprocSession, MmSessionIdOffset;
} HP_NT_CTX;

/**
  Read KUSER_SHARED_DATA (0xFFFFF78000000000) for NT version/build.

  @param M          memory accessor
  @param Cr3        kernel CR3
  @param Mode       paging mode
  @param Nt         receives the fields
  @return EFI_SUCCESS or EFI_NOT_FOUND
  Context: break-in.
**/
EFI_STATUS HpNtReadKuser (HP_MEM_ACCESSOR *M, UINT64 Cr3, CONST HP_PAGING_MODE *Mode, HP_NT_CTX *Nt);

/**
  Scan backwards from an address inside ntoskrnl for its PE header; reads the RSDS PDB identity.

  @param M          memory accessor
  @param Cr3        kernel CR3
  @param Mode       paging mode
  @param AddrInside e.g. the guest LSTAR
  @param Nt         receives base, size and PDB GUID/age
  @return EFI_SUCCESS or EFI_NOT_FOUND
  Context: break-in.
**/
EFI_STATUS HpNtFindKernelBase (HP_MEM_ACCESSOR *M, UINT64 Cr3, CONST HP_PAGING_MODE *Mode, UINT64 AddrInside,
                               HP_NT_CTX *Nt);

/**
  Walk PsActiveProcessHead circular list (cycle-guarded) and print PID/ImageFileName/Token.
**/
EFI_STATUS HpNtListProcesses (HP_MEM_ACCESSOR *M, UINT64 Cr3, CONST HP_PAGING_MODE *Mode,
                              CONST HP_NT_CTX *Nt, UINTN MaxProcs);

/**
  Zero-PDB current process & SessionId resolution via KPCR (GS_BASE at CPL 0):
    KPCR + 0x188 (CurrentThread) -> KTHREAD.ApcState.Process (+0xB8 / +0x220)
    -> EPROCESS.DirectoryTableBase (+0x28), UniqueProcessId (+0x440),
       ImageFileName (+0x5A8), Session (+0x558) -> _MM_SESSION_SPACE.SessionId (+0x08).
  Automatically registers the PCID-masked CR3 -> SessionId in HyperProbe's O(1) hash map.
**/
EFI_STATUS HpNtResolveCurrentSession (HP_MEM_ACCESSOR *M, UINT64 Cr3, CONST HP_PAGING_MODE *Mode,
                                      UINT64 GsBase, OUT UINT64 *OutDtb OPTIONAL,
                                      OUT UINT32 *OutSessionId OPTIONAL, OUT UINT64 *OutPid OPTIONAL,
                                      OUT CHAR8 *OutName16 OPTIONAL);

#endif
