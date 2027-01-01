/** @file
  LinuxIntrospect.h - Out-of-band Linux kernel introspection from the VMM.

  Offsets come from a per-kernel "profile" (JSON produced offline from
  vmlinux BTF / pahole by tools/hyperprobe_tools/profile.py) plus symbol
  addresses from System.map or a kallsyms scan; KASLR slide is recovered at
  runtime from MSR_LSTAR (entry_SYSCALL_64) and the IDT.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_LINUX_INTROSPECT_H_
#define HP_LINUX_INTROSPECT_H_
#include "MemView.h"
#include "Vmm.h"

typedef struct {
  CHAR8 Release[64]; /* "6.8.0-49-generic"             */
  /* Unrandomised symbol addresses (System.map / kallsyms, KASLR slide = 0). */
  UINT64 SymEntrySyscall64;    /* entry_SYSCALL_64                */
  UINT64 SymInitTask;          /* init_task                       */
  UINT64 SymSysCallTable;      /* sys_call_table                  */
  UINT64 SymModules;           /* modules (list_head)             */
  UINT64 SymSelinuxState;      /* selinux_state / selinux_enforcing */
  UINT64 SymKernelLockdown;    /* kernel_locked_down              */
  UINT64 SymSecurityHookHeads; /* security_hook_heads / static calls */
  UINT64 SymLinuxBanner;       /* linux_banner                    */
  UINT64 SymKprobeTable;       /* kprobe_table                    */
  /* Structure offsets (BTF). */
  UINT32 TaskTasks, TaskPid, TaskTgid, TaskComm, TaskCred, TaskRealCred, TaskMm, TaskSeccomp;
  UINT32 CredUid, CredEuid, CredCapEff, CredCapPrm, CredSecurity;
  UINT32 ModuleList, ModuleName, ModuleCoreBase, ModuleCoreSize;
  UINT32 MmPgd;
} HP_LINUX_PROFILE;

typedef struct {
  HP_MEM_ACCESSOR *Mem;

  UINT64 Cr3; /* kernel CR3 captured at break-in  */
  HP_PAGING_MODE Mode;
  HP_LINUX_PROFILE Prof;
  BOOLEAN ProfileLoaded;
  INT64 KaslrSlide;
  BOOLEAN SlideKnown;
} HP_LINUX_CTX;

/**
  Load a versioned Linux profile (JSON from tools/hyperprobe_tools profile).

  @param L          context
  @param Json       profile text
  @param Len        length
  @return EFI_SUCCESS or EFI_INVALID_PARAMETER
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
EFI_STATUS HpLxLoadProfile (HP_LINUX_CTX *L, CONST CHAR8 *Json, UINTN Len);

/**
  Compute the KASLR slide from IA32_LSTAR versus entry_SYSCALL_64.

  @param L          context (profile loaded)
  @param Lstar      guest IA32_LSTAR
  @return EFI_SUCCESS or EFI_NOT_READY (no profile)
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
EFI_STATUS HpLxComputeSlide (HP_LINUX_CTX *L, UINT64 Lstar);

/**
  Read guest-virtual memory through the captured kernel CR3.

  @param L          context
  @param Va         guest virtual address
  @param Buf        destination
  @param Len        bytes
  @return TRUE if fully mapped and read
  Context: break-in (VMX root/SVM host).
**/
BOOLEAN HpLxReadVirt (HP_LINUX_CTX *L, UINT64 Va, VOID *Buf, UINTN Len);

/**
  Report CR0.WP, CR4.SMEP/SMAP/UMIP/CET, EFER.NXE anomalies.

  @param S          guest state
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpLxCheckControlRegs (CONST HP_GUEST_STATE *S);

/**
  Walk init_task.tasks and print pid/comm/cred.

  @param L          context
  @param Max        maximum tasks to print
  @return EFI_SUCCESS or EFI_NOT_READY
  Context: break-in.
**/
EFI_STATUS HpLxListTasks (HP_LINUX_CTX *L, UINTN Max);

/**
  Print the struct cred (uids, capabilities, LSM blob) of one task.

  @param L          context
  @param Pid        process id
  @return EFI_SUCCESS or EFI_NOT_FOUND
  Context: break-in.
**/
EFI_STATUS HpLxShowCred (HP_LINUX_CTX *L, UINT32 Pid);

/**
  Walk the modules list and print name/base/size.

  @param L          context
  @return EFI_SUCCESS or EFI_NOT_READY
  Context: break-in.
**/
EFI_STATUS HpLxListModules (HP_LINUX_CTX *L);

/**
  Flag sys_call_table entries pointing outside the kernel text.

  @param L          context
  @param Count      entries to check
  @return EFI_SUCCESS or EFI_NOT_READY
  Context: break-in.
**/
EFI_STATUS HpLxCheckSyscallTable (HP_LINUX_CTX *L, UINTN Count);

/**
  Print SELinux enforcing, lockdown level and LSM hook state.

  @param L          context
  @return EFI_SUCCESS or EFI_NOT_READY
  Context: break-in.
**/
EFI_STATUS HpLxShowLsmState (HP_LINUX_CTX *L);

#endif /* HP_LINUX_INTROSPECT_H_ */
