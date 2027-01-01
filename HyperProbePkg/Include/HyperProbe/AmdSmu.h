/** @file
  AmdSmu.h - AMD platform module: SMN access, SMU (MP1/RSMU) mailboxes, PM table.

  Ideas and hardware facts (SMN index/data in the root complex config space,
  per-codename mailbox SMN addresses, PM table commands/versions/sizes,
  bounded mailbox polling) were learned from brauliobo/ryzen_smu (GPL-2.0,
  reference only - no code copied; see THIRD_PARTY_NOTICES.md). HyperProbe's
  implementation is original and carries the project's own licence.

  Safety contract (DESIGN.md "Platform telemetry (AMD SMU)"):
    * read-only by default: only allowlisted *query* messages are ever sent
      (GetSmuVersion, GetPmTableVersion, GetPmTableBase, TransferTableToDram);
    * every poll is bounded (HP_SMU_POLL_MAX iterations, ~50 us each);
    * in Ring -1 the VMM never blocks a guest vCPU on the SMU: telemetry is
      sampled from a host-only context between exits and gives up instead of
      waiting; if the guest owns the mailbox (busy RSP == 0) we skip the sample;
    * any write-type message is behind the UI's dry-run/apply modal and the
      [platform].smu_writes = true config switch (off by default).

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_AMD_SMU_H_
#define HP_AMD_SMU_H_
#include "HyperProbe.h"

typedef enum {
  HpAmdUnknown = 0,
  HpAmdZen1,
  HpAmdRavenRidge,
  HpAmdPicasso,
  HpAmdMatisse,
  HpAmdRenoir,
  HpAmdCezanne,
  HpAmdVermeer,
  HpAmdRembrandt,
  HpAmdRaphael,
  HpAmdPhoenix,
  HpAmdHawkPoint,
  HpAmdGraniteRidge,
  HpAmdStrixPoint,
  HpAmdKrackanPoint,
  HpAmdStrixHalo,
  HpAmdShimadaPeak,
  HpAmdCodenameCount
} HP_AMD_CODENAME;

typedef struct {
  UINT32 Cmd, Rsp, Args;
} HP_SMU_MAILBOX;

typedef struct {
  BOOLEAN Present; /* AMD family >= 17h, root complex found        */
  UINT32 Family, Model, Stepping, PkgType;
  HP_AMD_CODENAME Codename;
  CONST CHAR8 *CodenameStr;

  HP_SMU_MAILBOX Rsmu, Mp1; /* SMN addresses (0 = unknown -> never used)     */
  UINT8 PmBaseCmd, PmVerCmd, PmXferCmd;
  UINT32 PmXferArg;

  UINT32 SmuVersion; /* e.g. 0x5D5500 -> 93.85.0                       */
  UINT32 PmVersion;  /* e.g. 0x5D0009                                  */
  UINT32 PmSize;     /* bytes (0 = unknown version -> not read)       */
  UINT64 PmBase;     /* DRAM physical address of the PM table         */
  UINT32 LastStatus; /* last mailbox response                          */
  BOOLEAN Safe;      /* bare metal + known codename + allowlist        */
} HP_AMD_SMU;

/* Guest-access recorder: what the OS asks the SMU (Ring -1 traps, phase 3). */
typedef struct {
  UINT64 Tsc;
  UINT32 SmnAddr, Value;
  BOOLEAN Write;
  UINT8 Vcpu;
  UINT8 Kind;
} HP_SMN_TRACE;
#define HP_SMN_TRACE_MAX 64
#define HP_SMU_POLL_MAX  20000

extern HP_AMD_SMU gHpAmd;
extern HP_SMN_TRACE gHpSmnTrace[HP_SMN_TRACE_MAX];
extern UINTN gHpSmnTraceHead;

/**
  Read an AMD SMN register through the host bridge index/data pair (PCI 0:0.0 offsets 0xC4/0xC8).

  @param Addr       SMN address
  @param Val        receives the value
  @return EFI_SUCCESS, or EFI_UNSUPPORTED when not on a supported AMD host
  Context: UEFI app; on bare metal only (never from a guest-visible path).
**/
EFI_STATUS HpAmdSmnRead (UINT32 Addr, UINT32 *Val);

/**
  Write an AMD SMN register; restricted to the SMU mailbox registers.

  @param Addr       SMN address (must be a known mailbox register)
  @param Val        value
  @return EFI_SUCCESS, EFI_ACCESS_DENIED for any other address
  Context: UEFI app; bare metal only.
**/
EFI_STATUS HpAmdSmnWrite (UINT32 Addr, UINT32 Val); /* used only for mailbox regs */

/**
  Identify the AMD codename, SMU mailboxes and PM table layout (ryzen_smu ideas, re-implemented).

  @param Cpu        probed CPU info
  Context: UEFI app, boot services available.
**/
VOID HpAmdDetect (IN CONST HP_CPU_INFO *Cpu);

/**
  Send an allowlisted read-only SMU mailbox message (version, PM table base/version/transfer).

  @param Msg        message id
  @param Args       in/out argument registers
  @param Mp1        TRUE for the MP1 mailbox, FALSE for RSMU
  @return EFI_SUCCESS, EFI_ACCESS_DENIED (not allowlisted / [platform] smu off), EFI_TIMEOUT
  Context: UEFI app; bare metal only.
**/
EFI_STATUS HpAmdSmuQuery (UINT8 Msg, IN OUT UINT32 Args[6], BOOLEAN Mp1); /* allowlisted only */

/**
  Ask the SMU to transfer the PM table to DRAM and validate its version/size.
  @return EFI_SUCCESS or the mailbox error
  Context: UEFI app; bare metal only.
**/
EFI_STATUS HpAmdPmTableRefresh (VOID); /* transfer + validate       */

/**
  Read one 32-bit float from the PM table copy.

  @param Offset     byte offset (bounds-checked against PmSize)
  @param Bits       receives the raw IEEE-754 bits
  @return TRUE on success
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
BOOLEAN HpAmdPmTableFloat (UINT32 Offset, UINT32 *Bits); /* raw IEEE754 bits          */

/**
  Print the AMD platform/SMU summary.
  Context: UEFI app, boot services available.
**/
VOID HpAmdPrint (VOID);
/* Ring -1: called by the I/O-exit (0xCF8/0xCFC) and ECAM EPT/NPT handlers. */
/**
  Record a guest SMN index/data access seen by a Ring -1 trap.

  @param Vcpu       vCPU index
  @param PciAddr    SMN address written to 0xC4
  @param Value      data value
  @param Write      TRUE for a write
  Context: VMX root/SVM host, interrupts off (phase 3).
**/
VOID HpAmdSmnTrapRecord (UINT8 Vcpu, UINT32 PciAddr, UINT32 Value, BOOLEAN Write);

#endif
