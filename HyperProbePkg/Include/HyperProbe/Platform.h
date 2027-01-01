/** @file
  Platform.h - privilege-ring context, hypervisor stage, SMM (Ring -2) and
  CSME/PSP (Ring -3) status shown in the UI header and the SMM/Platform tab.

  Honest limits (docs/SMM.md): SMM is *above* the hypervisor. On real hardware
  HyperProbe can only observe SMIs from outside (I/O 0xB2 trap, SMI counters,
  TSC gaps, AMD SVM SMI intercept) and audit SMRAM locks; it never executes in
  SMM. Under QEMU (q35,smm=on) the QEMU backend (gdbstub + QMP/HMP, optional
  TCG plugin) gives full SMM introspection. Ring -3 (Intel CSME / AMD PSP) is
  never an execution context for us: only a platform status panel.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_PLATFORM_H_
#define HP_PLATFORM_H_
#include "HyperProbe.h"

/* Where HyperProbe itself runs right now. After the guest is launched the
 * hypervisor is no longer a UEFI app: it is a resident host in VMX root / SVM
 * host mode, entered only on VM exits.                                       */
typedef enum { HpRingUefiApp = 0, HpRingVmxRoot, HpRingSvmHost } HP_RING_CTX;

typedef enum {
  HpStageFirmwareShell = 0,
  HpStageVmmInit,
  HpStageVirtOn,
  HpStageGuestFirmware,
  HpStageGuestBootloader,
  HpStageGuestEarlyKernel,
  HpStageGuestKernel,
  HpStageBreakIn,
  HpStageCount
} HP_HV_STAGE;

typedef struct {
  /* Ring -2 */
  BOOLEAN SmiCountValid;

  UINT64 SmiCount; /* Intel MSR_SMI_COUNT (0x34)          */
  BOOLEAN SmrrValid;

  UINT64 SmrrBase, SmrrMask; /* IA32_SMRR_PHYSBASE/MASK 0x1F2/0x1F3 */
  BOOLEAN AmdSmmValid;
  UINT64 AmdSmmAddr, AmdSmmMask;

  BOOLEAN AmdSmmLock; /* C001_0112/0113, HWCR[0] */
  UINT8 LastSwSmi;

  UINT64 LastSmiRip, LastSmiTsc, LastSmiDurationTsc, SwSmiCount; /* from 0xB2 trap */
  BOOLEAN QemuSmmLive;

  UINT32 QemuSmmVcpuMask; /* QEMU backend: vCPUs currently in SMM */
  BOOLEAN WsmtPresent;

  UINT32 WsmtFlags; /* ACPI WSMT protection flags           */
  /* Ring -3 */
  BOOLEAN CsmePresent;
  BOOLEAN IsAmdPsp;
  UINT8 Bus, Dev, Fn;
  UINT16 DeviceId;

  UINT32 Hfsts[6]; /* Intel HFSTS1..6 (PCI cfg 40/48/60/64/68/6C) */
  BOOLEAN ManufacturingMode;

  CHAR8 FwVersion[24];    /* via HECI/MKHI (phase 4)              */
  CHAR8 BootGuardPsb[48]; /* Boot Guard / AMD PSB summary         */
} HP_PLATFORM_STATUS;

typedef struct {
  HP_RING_CTX Ring;
  HP_HV_STAGE Stage;

  CONST CHAR8 *UiBackend; /* "Firmware GOP" | "EFI Shell console" | ... */
  BOOLEAN BootServices;
  UINT32 VcpuCount, CurrentVcpu;
  /* guest view at break-in */
  BOOLEAN GuestValid;
  UINT8 GuestCpl;

  CONST CHAR8 *GuestMode; /* real | protected | long | compat */
  BOOLEAN GuestPaging;
} HP_RUNTIME_CTX;

extern HP_PLATFORM_STATUS gHpPlatform;
extern HP_RUNTIME_CTX gHpRt;

/** Live VTL 0/1 (VSM) & Windows Session Manager tracking snapshot (v118). */
typedef struct {
  BOOLEAN VtlDetected;
  UINT8   CurrentVtl;       /* 0 = VTL 0 (Normal), 1 = VTL 1 (Secure Kernel) */
  UINT8   VsmMode;          /* 0 = off, 1 = Nested L0, 2 = Bare-Metal L1 */
  BOOLEAN WindowsDetected;
  BOOLEAN SessionDetected;  /* TRUE once Windows Session Manager (smss/winlogon/...) runs */
  UINT32  CurrentSessionId; /* 0 = Session 0 (Services), 1+ = Interactive User Session */
  CHAR8   SessionProcess[16];
  UINT64  VtlEnterCount;
  UINT64  VtlReturnCount;
  UINT64  VtlImplicitReturnCount;
  UINT64  SessionSwitchCount;
  UINT64  Session0To1Count;
  /* L0 Nested VT-x / SVM shadow tracking (v119) */
  BOOLEAN NestedActive;
  BOOLEAN InL2Guest;
  UINT64  Vtl0SlatRoot;     /* Intel VTL0_EPTP or AMD VTL0_nCR3 */
  UINT64  Vtl1SlatRoot;     /* Intel VTL1_EPTP or AMD VTL1_nCR3 */
  UINT32  Vtl0Asid;         /* AMD VMCB12 VTL 0 ASID */
  UINT32  Vtl1Asid;         /* AMD VMCB12 VTL 1 ASID */
  UINT64  ReflectedHypercalls;
  /* Armed VTL / Session breakpoints */
  BOOLEAN BreakVtl0;
  BOOLEAN BreakVtl1;
  BOOLEAN BreakSession0;
  BOOLEAN BreakSessionCustom;
  BOOLEAN BreakSessionAny;
  UINT32  BreakSessionId;
} HP_VTL_SESSION_CTX;

extern HP_VTL_SESSION_CTX gHpVtlSession;

/**
  Name of HyperProbe's current execution context (UEFI app / VMX root / SVM host).

  @param R          context
  @return static string
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
CONST CHAR8 *HpRingName (HP_RING_CTX R);

/**
  Name of a hypervisor stage for the UI stage strip.

  @param S          stage
  @return static string
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
CONST CHAR8 *HpStageName (HP_HV_STAGE S);
/**
  Validate and apply a boot-stage change (C++ state machine, Core/StageMachine.hpp).
  @return FALSE (and no change) for an illegal transition, which is logged.
**/
BOOLEAN HpStageSet (HP_HV_STAGE To);

/**
  Read PCI configuration space through CF8/CFC.

  @param Bus        bus
  @param Dev        device
  @param Fn         function
  @param Off        dword-aligned offset (< 0x100)
  @return the value (0xFFFFFFFF if absent)
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINT32 HpPciRead32 (UINT8 Bus, UINT8 Dev, UINT8 Fn, UINT16 Off);

/**
  Fill gHpPlatform: SMRR/SMM_ADDR/MASK, SMI count, WSMT, CSME HFSTS / AMD PSP presence.

  @param Cpu        probed CPU info
  Context: UEFI app, boot services available.
**/
VOID HpPlatformProbe (IN CONST HP_CPU_INFO *Cpu);

/**
  Print the Ring -2 / Ring -3 platform summary.
  Context: UEFI app, boot services available.
**/
VOID HpPlatformPrint (VOID);

/**
  Decode HFSTS1 current-state field (Intel CSME).

  @param Hfsts1     HFSTS1 value
  @return static string
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
CONST CHAR8 *HpCsmeStateName (UINT32 Hfsts1);

/* [break] rules (Debug/BreakPolicy.c) */
typedef enum { HpRingSel3 = 0, HpRingSel0, HpRingSelM1, HpRingSelM2, HpRingSelM3, HpRingSelCount } HP_RING_SEL;

typedef struct {
  HP_RING_SEL Ring;
  BOOLEAN Enabled;

  CHAR8 Spec[64];         /* as written in the config                    */
  CHAR8 Kind[24];         /* parsed verb: kernel-entry, symbol, exit, ...  */
  CHAR8 Arg[40];          /* parsed argument (name, list, smi number)     */
  CONST CHAR8 *Mechanism; /* how the VMM implements it                    */
  BOOLEAN NeedsQemu;
} HP_BREAK_RULE;

/**
  Parse the [break] section into one rule per ring selector (C++, Debug/BreakPolicy.cpp).

  @param Cfg        configuration
  @param Rules      output array of HpRingSelCount entries
  @return number of rules written
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINTN HpBreakRulesParse (IN CONST HP_CONFIG *Cfg, OUT HP_BREAK_RULE *Rules); /* returns count (5) */

/**
  Name of a [break] ring selector ("ring3" ... "ring_3").

  @param R          selector
  @return static string
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
CONST CHAR8 *HpRingSelName (HP_RING_SEL R);

#endif
