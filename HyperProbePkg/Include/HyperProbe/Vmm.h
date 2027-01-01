/** @file
  Vmm.h - C view of the VMM: shared data layouts and the small C API the UEFI
  glue calls. The VMM core itself is C++ (Library/HyperProbeCxxLib/Vmm):
  VT-x and SVM backends are CRTP classes checked by the ArchBackend concept,
  so the exit path has no indirect calls. See docs/DESIGN.md section 4 and
  docs/CODING.md for the asm -> C -> C++ layering.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_VMM_H_
#define HP_VMM_H_
#include "HyperProbe.h"

/**
  Guest general-purpose registers as saved by the asm exit stubs
  (VmxAsm.nasm / SvmAsm.nasm). Field order IS the stack layout: do not reorder.
  Rsp is a placeholder: the real guest RSP lives in the VMCS (0x681C) / VMCB (0x5D8).
**/
typedef struct {
  UINT64 Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi;
  UINT64 R8, R9, R10, R11, R12, R13, R14, R15;
} HP_GPRS;

/** Normalised guest state snapshot, filled lazily by the backend's read_state(). */
typedef struct {
  HP_GPRS Gpr;
  UINT64 Rip, Rflags;
  UINT64 Cr0, Cr2, Cr3, Cr4, Efer, Xcr0;
  UINT64 Dr7;
  UINT64 GdtrBase, IdtrBase;
  UINT16 GdtrLimit, IdtrLimit;
  UINT16 Cs, Ss, Ds, Es, Fs, Gs, Tr, Ldtr;
  UINT64 FsBase, GsBase, KernelGsBase;
  UINT64 Lstar, Star, Fmask, SysenterEip;

  UINT8 Cpl; /**< from SS.DPL (VMX) / VMCB CPL byte (SVM) */
} HP_GUEST_STATE;

/** Vendor-neutral exit reasons (VMX basic exit reason / SVM EXITCODE are mapped onto these). */
typedef enum {
  HP_EXIT_UNKNOWN = 0,
  HP_EXIT_CPUID,
  HP_EXIT_MSR_READ,
  HP_EXIT_MSR_WRITE,
  HP_EXIT_CR_ACCESS,
  HP_EXIT_IO,
  HP_EXIT_HYPERCALL,
  HP_EXIT_EXCEPTION,
  HP_EXIT_NMI,
  HP_EXIT_EXT_INTERRUPT,
  HP_EXIT_NPF, /**< EPT violation/misconfig, #NPF */
  HP_EXIT_XSETBV,
  HP_EXIT_INIT,
  HP_EXIT_SIPI,
  HP_EXIT_HLT,
  HP_EXIT_PREEMPT_TIMER, /**< VMX preemption timer / SVM poll */
  HP_EXIT_MTF,           /**< single-step (VMX MTF / SVM TF+#DB) */
  HP_EXIT_TRIPLE_FAULT,
  HP_EXIT_VMINSTR,
  HP_EXIT_INVALID_STATE,
  HP_EXIT_MAX
} HP_EXIT_REASON;

/** Decoded exit information handed from the backend to the core dispatcher. */
typedef struct {
  HP_EXIT_REASON Reason;

  UINT64 NativeCode;   /**< VMX basic exit reason / SVM EXITCODE   */
  UINT64 Qual1, Qual2; /**< exit qualification / EXITINFO1,2        */
  UINT64 GuestPhys, GuestLinear;

  UINT8 InstrLen; /**< 0 if the backend must decode (no NRIPS) */
  UINT8 Vector;   /**< exception / interrupt vector            */
  UINT32 ErrorCode;
  UINT16 Port;
  UINT8 IoSize;

  BOOLEAN IoIn, IoString, IoRep; /**< I/O exits */
} HP_EXIT_INFO;

/**
  Probe which backend would be used.
  @param  Cpu   CPU capabilities from HpCpuProbe().
  @param  Want  [vmm].backend from the config.
  @return Backend display name ("Intel VT-x" / "AMD SVM"), or NULL when no
          usable VT-x+EPT+UG / SVM+NPT is available. Context: UEFI app.
**/
CONST CHAR8 *HpVmmSelectBackend (CONST HP_CPU_INFO *Cpu, HP_VMM_BACKEND Want);

/**
  Start the hypervisor on all CPUs and return as the guest.
  @retval EFI_SUCCESS      running virtualised (phase 2+).
  @retval EFI_UNSUPPORTED  no backend, or phase-1 build (VMLAUNCH/VMRUN not wired yet).
  Context: UEFI app, BSP, boot services available.
**/
EFI_STATUS HpVmmStart (HP_CONFIG *Cfg, CONST HP_CPU_INFO *Cpu);

/** Print backend availability and nested-virtualisation hints to the log. */
VOID HpVmmReportCapabilities (CONST HP_CPU_INFO *Cpu);

/**
  Hypercall ABI (guest helper / bscli): RAX = HP_HC_MAGIC | function via
  VMCALL / VMMCALL. Rejected with #UD unless guest CPL == 0 and the function
  is enabled (lesson from the llm.asm review: no ring-3 VMMCALL surface).
**/
#define HP_HC_MAGIC      0x42530000ULL /* 'BS' */
#define HP_HC_PING       (HP_HC_MAGIC | 0x01)
#define HP_HC_BREAK      (HP_HC_MAGIC | 0x02) /**< break into the debugger      */
#define HP_HC_LOG        (HP_HC_MAGIC | 0x03) /**< RCX=GVA, RDX=len (bounded)   */
#define HP_HC_MARK_EVENT (HP_HC_MAGIC | 0x04) /**< boot milestone marker        */
#define HP_HC_DEVIRT     (HP_HC_MAGIC | 0xFF) /**< cleanly devirtualize vCPU    */

#define HP_EVENT_BOOT_OK 0x424F4F54ULL /* 'BOOT' - clears crash rollback counter */

/** Return whether the guest requested a live VMM self-test / devirt cleanly. */
UINTN HpVmmRunLiveSelfTest (VOID);
/** Issue a hypercall using the active CPU vendor instruction (VMMCALL / VMCALL). */
UINT64 HpVmmHypercall (UINT64 Fn, UINT64 Arg1, UINT64 Arg2);
/** Translate a guest physical address through the active SLAT (EPT/NPT) tables. */
BOOLEAN HpSlatTranslateGpa (UINT64 Gpa, UINT64 *OutHpa);
/** Active frozen guest register snapshot during Ring -1 break-in (valid when gHpRt.GuestValid). */
extern HP_GUEST_STATE gHpGuestState;

/** VTL 0/1 & Windows Session # control API (VmmCore.cpp). */
VOID HpVtlApplyConfig (CONST HP_CONFIG *Cfg);
VOID HpVtlSetBreakpoint (INT32 Vtl, BOOLEAN On);
VOID HpSessionSetBreakpoint (UINT32 SessionId, BOOLEAN On);
VOID HpSessionSetAnyBreakpoint (BOOLEAN On);
BOOLEAN HpVtlRegisterWindowsProcess (UINT64 Cr3, UINT32 SessionId, UINT64 Pid, CONST CHAR8 *ImageName);
VOID HpVtlPrintStatus (VOID);

/* VMware backdoor (Vmm/Vmware/VmwareBackdoor.c), opt-in via [vmm].vmware_backdoor. */
#define VMWARE_BDOOR_MAGIC   0x564D5868u /* 'VMXh' */
#define VMWARE_BDOOR_PORT    0x5658
#define VMWARE_BDOOR_HB_PORT 0x5659
/**
  Emulate one VMware backdoor IN on port 0x5658.
  @param G          guest GPRs (EAX magic, ECX command); updated in place.
  @param Cpl        guest CPL; user-mode access only if @p AllowUser.
  @return TRUE if handled. Context: VMX root / SVM host, interrupts off.
**/
BOOLEAN HpVmwareBackdoorHandle (HP_GPRS *G, UINT8 Cpl, BOOLEAN AllowUser);
/** Fill CPUID 0x40000000.. leaves with the VMware signature when [vmm].vmware_cpuid is on. */
BOOLEAN HpVmwareCpuidLeaf (UINT32 Leaf, UINT32 *A, UINT32 *B, UINT32 *C, UINT32 *D);

#endif /* HP_VMM_H_ */
