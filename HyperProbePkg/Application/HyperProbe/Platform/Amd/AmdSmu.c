/** @file
  AmdSmu.c - codename detection, mailbox table, bounded allowlisted queries,
  and PM table discovery.

  Strix Point (Ryzen AI 300, family 1Ah model 24h) and Krackan Point
  (model 60h) are the primary targets. SMN addresses and message IDs are
  hardware facts; PM-table message IDs are filled only where verified.
  A zero means that mailbox or command is not used for that codename.

  SPDX-License-Identifier: GPL-3.0-only
**/
#include <HyperProbe/AmdSmu.h>
#include <HyperProbe/Platform.h>
#include <HyperProbe/HpCpu.h>

/* -------------------------------------------------------------------------- */
/* File-local constants                                                       */
/* -------------------------------------------------------------------------- */

enum {
    /* CPUID leaf 1: family / model / stepping layout (Intel SDM, AMD APM). */
    kFamilyBaseShift   = 8,
    kFamilyBaseMask    = 0xF,
    kFamilyExtShift    = 20,
    kFamilyExtMask     = 0xFF,
    kModelBaseShift    = 4,
    kModelBaseMask     = 0xF,
    kModelExtShift     = 12,
    kModelExtMask      = 0xF0,
    kSteppingMask      = 0xF,
    kPkgTypeShift      = 28,

    /* First family that has an SMU we know how to talk to. */
    kAmdFamilyZenMin   = 0x17,

    /* AMD vendor ID in the root-complex config space. */
    kAmdVendorId       = 0x1022,
    kVendorIdMask      = 0xFFFF,

    /* RSMU mailbox for Matisse / Vermeer / Raphael / Granite Ridge. */
    kRsmuCmdDesktop    = 0x3B10524,
    kRsmuRspDesktop    = 0x3B10570,
    kRsmuArgsDesktop   = 0x3B10A40,
    kMp1CmdDesktop     = 0x3B10530,
    kMp1RspDesktop     = 0x3B1057C,
    kMp1ArgsDesktop    = 0x3B109C4,

    /* RSMU mailbox for Renoir through Strix Halo. */
    kRsmuCmdApus       = 0x3B10A20,
    kRsmuRspApus       = 0x3B10A80,
    kRsmuArgsApus      = 0x3B10A88,

    /* MP1 mailbox variants. */
    kMp1CmdApus        = 0x3B10528,
    kMp1RspApus        = 0x3B10564,
    kMp1RspApusNew     = 0x3B10578,
    kMp1ArgsApus       = 0x3B10998,
    kMp1CmdStrix       = 0x3B10928,
    kMp1RspStrix       = 0x3B10978,

    /* Shimada Peak. */
    kRsmuCmdShimada    = 0x3B10924,
    kRsmuRspShimada    = 0x3B10970,
    kRsmuArgsShimada   = 0x3B10A40,

    /* PM-table message IDs (verified codenames only). */
    kPmBaseCmd         = 0x66,
    kPmVerCmd          = 0x06,
    kPmXferCmd         = 0x65,
    kPmXferArg         = 3,
    kPmBaseCmdShimada  = 0x04,
    kPmVerCmdShimada   = 0x05,
    kPmXferCmdShimada  = 0x03,

    /* GetSmuVersion message. */
    kMsgGetSmuVersion  = 0x02,

    /* Mailbox protocol. */
    kMailboxArgCount   = 6,
    kMailboxArgStride  = 4,
    kMailboxOk         = 1,

    /* PM table sizes confirmed on hardware. */
    kPmSizeStrix       = 0xD54,
    kPmVerStrix8       = 0x5D0008,
    kPmVerStrix9       = 0x5D0009,
    kPmVerStrixB       = 0x5D000B,
    kPmVerKrackan5     = 0x650005,
    kPmVerKrackan7     = 0x650007,
    kPmVerKrackan8     = 0x650008,

    /* Version print masks. */
    kVersionByteMask   = 0xFF,
    kVersionMajorShift = 16,
    kVersionMinorShift = 8,
    kPmBaseHighShift   = 32,
    kPmFloatBytes      = 4
};

/* -------------------------------------------------------------------------- */
/* Codename table                                                             */
/* -------------------------------------------------------------------------- */

typedef struct {
    HP_AMD_CODENAME Codename;
    CONST CHAR8    *Name;
    HP_SMU_MAILBOX  Rsmu;
    HP_SMU_MAILBOX  Mp1;
    UINT8           PmBaseCmd;
    UINT8           PmVerCmd;
    UINT8           PmXferCmd;
    UINT32          PmXferArg;
} CodenameInfo;

HP_AMD_SMU gHpAmd;

/* Zero PM fields mean the PM table is not used for that codename yet. */
STATIC CONST CodenameInfo kCodenameInfo[] = {
    { HpAmdMatisse, "Matisse",
      { kRsmuCmdDesktop, kRsmuRspDesktop, kRsmuArgsDesktop },
      { kMp1CmdDesktop, kMp1RspDesktop, kMp1ArgsDesktop },
      0, 0, 0, 0 },
    { HpAmdVermeer, "Vermeer",
      { kRsmuCmdDesktop, kRsmuRspDesktop, kRsmuArgsDesktop },
      { kMp1CmdDesktop, kMp1RspDesktop, kMp1ArgsDesktop },
      0, 0, 0, 0 },
    { HpAmdRaphael, "Raphael",
      { kRsmuCmdDesktop, kRsmuRspDesktop, kRsmuArgsDesktop },
      { kMp1CmdDesktop, kMp1RspDesktop, kMp1ArgsDesktop },
      0, 0, 0, 0 },
    { HpAmdGraniteRidge, "Granite Ridge",
      { kRsmuCmdDesktop, kRsmuRspDesktop, kRsmuArgsDesktop },
      { kMp1CmdDesktop, kMp1RspDesktop, kMp1ArgsDesktop },
      0, 0, 0, 0 },
    { HpAmdRenoir, "Renoir",
      { kRsmuCmdApus, kRsmuRspApus, kRsmuArgsApus },
      { kMp1CmdApus, kMp1RspApus, kMp1ArgsApus },
      kPmBaseCmd, kPmVerCmd, kPmXferCmd, kPmXferArg },
    { HpAmdCezanne, "Cezanne",
      { kRsmuCmdApus, kRsmuRspApus, kRsmuArgsApus },
      { kMp1CmdApus, kMp1RspApus, kMp1ArgsApus },
      kPmBaseCmd, kPmVerCmd, kPmXferCmd, 0 },
    { HpAmdRembrandt, "Rembrandt",
      { kRsmuCmdApus, kRsmuRspApus, kRsmuArgsApus },
      { kMp1CmdApus, kMp1RspApusNew, kMp1ArgsApus },
      kPmBaseCmd, kPmVerCmd, kPmXferCmd, kPmXferArg },
    { HpAmdPhoenix, "Phoenix",
      { kRsmuCmdApus, kRsmuRspApus, kRsmuArgsApus },
      { kMp1CmdApus, kMp1RspApusNew, kMp1ArgsApus },
      kPmBaseCmd, kPmVerCmd, kPmXferCmd, kPmXferArg },
    { HpAmdHawkPoint, "Hawk Point",
      { kRsmuCmdApus, kRsmuRspApus, kRsmuArgsApus },
      { kMp1CmdApus, kMp1RspApusNew, kMp1ArgsApus },
      kPmBaseCmd, kPmVerCmd, kPmXferCmd, kPmXferArg },
    { HpAmdStrixPoint, "Strix Point",
      { kRsmuCmdApus, kRsmuRspApus, kRsmuArgsApus },
      { kMp1CmdStrix, kMp1RspStrix, kMp1ArgsApus },
      kPmBaseCmd, kPmVerCmd, kPmXferCmd, kPmXferArg },
    { HpAmdKrackanPoint, "Krackan Point",
      { kRsmuCmdApus, kRsmuRspApus, kRsmuArgsApus },
      { kMp1CmdStrix, kMp1RspStrix, kMp1ArgsApus },
      kPmBaseCmd, kPmVerCmd, kPmXferCmd, kPmXferArg },
    { HpAmdStrixHalo, "Strix Halo",
      { kRsmuCmdApus, kRsmuRspApus, kRsmuArgsApus },
      { kMp1CmdStrix, kMp1RspStrix, kMp1ArgsApus },
      kPmBaseCmd, kPmVerCmd, kPmXferCmd, kPmXferArg },
    { HpAmdShimadaPeak, "Shimada Peak",
      { kRsmuCmdShimada, kRsmuRspShimada, kRsmuArgsShimada },
      { 0, 0, 0 },
      kPmBaseCmdShimada, kPmVerCmdShimada, kPmXferCmdShimada, 0 },
};

/* -------------------------------------------------------------------------- */
/* PM table sizes                                                             */
/* -------------------------------------------------------------------------- */

typedef struct {
    UINT32 Version;
    UINT32 Size;
} PmTableSize;

/* Versions confirmed on hardware. Anything else stays size 0 and is not read. */
STATIC CONST PmTableSize kPmTableSizes[] = {
    { kPmVerStrix8,   kPmSizeStrix },   /* Strix Point */
    { kPmVerStrix9,   kPmSizeStrix },
    { kPmVerStrixB,   kPmSizeStrix },
    { kPmVerKrackan5, kPmSizeStrix },   /* Krackan / Gorgon */
    { kPmVerKrackan7, kPmSizeStrix },
    { kPmVerKrackan8, kPmSizeStrix },
};

/* -------------------------------------------------------------------------- */
/* Codename from CPUID                                                        */
/* -------------------------------------------------------------------------- */
/**
 * @brief Map AMD CPUID family/model numbers to a known Ryzen/EPYC codename.
 *
 * @param family  CPUID effective family.
 * @param model   CPUID effective model.
 * @return Matching HP_AMD_CODENAME, or HpAmdUnknown.
 */
STATIC HP_AMD_CODENAME CodenameFromCpuid(UINT32 family, UINT32 model)
{
    if (family == 0x17) {
        if (model == 0x71) return HpAmdMatisse;
        if (model == 0x60) return HpAmdRenoir;
        if (model == 0x11) return HpAmdRavenRidge;
        if (model == 0x18) return HpAmdPicasso;
        if (model <= 0x08) return HpAmdZen1;
    } else if (family == 0x19) {
        if (model == 0x21 || model == 0x20) return HpAmdVermeer;
        if (model == 0x50) return HpAmdCezanne;
        if (model == 0x40 || model == 0x44) return HpAmdRembrandt;
        if (model == 0x61) return HpAmdRaphael;
        if (model == 0x74 || model == 0x78) return HpAmdPhoenix;
        if (model == 0x75 || model == 0x7C) return HpAmdHawkPoint;
    } else if (family == 0x1A) {
        if (model == 0x24) return HpAmdStrixPoint;    /* Ryzen AI 9 HX 370 / 365 */
        if (model == 0x60) return HpAmdKrackanPoint;  /* Ryzen AI 7 350, Gorgon Point */
        if (model == 0x70) return HpAmdStrixHalo;
        if (model == 0x44 || model == 0x47) return HpAmdGraniteRidge;
        if (model == 0x08) return HpAmdShimadaPeak;
    }

    return HpAmdUnknown;
}

/* -------------------------------------------------------------------------- */
/* Mailbox                                                                    */
/* -------------------------------------------------------------------------- */
/**
 * @brief Run one bounded SMU mailbox transaction.
 *
 * @param mailbox  MMIO/SMN addresses of the SMU command/response/argument registers.
 * @param message  SMU message opcode.
 * @param args     In/out array of kMailboxArgCount 32-bit arguments.
 * @return EFI_SUCCESS on SMU OK response, or an error status.
 */
STATIC EFI_STATUS RunMailbox(CONST HP_SMU_MAILBOX *mailbox, UINT8 message, UINT32 args[kMailboxArgCount])
{
    UINT32 response = 0;
    UINT32 poll;
    UINT32 argIndex;

    if (mailbox->Cmd == 0 || mailbox->Rsp == 0 || mailbox->Args == 0) {
        return EFI_UNSUPPORTED;
    }

    /* Wait until the response register is non-zero (box is free). */
    for (poll = 0; poll < HP_SMU_POLL_MAX; poll++) {
        if (EFI_ERROR(HpAmdSmnRead(mailbox->Rsp, &response))) {
            return EFI_DEVICE_ERROR;
        }
        if (response != 0) {
            break;
        }
        HpPause();
    }
    if (response == 0) {
        return EFI_NOT_READY;   /* someone else's command is in flight */
    }

    /* Clear the response, write the arguments, then post the message. */
    HpAmdSmnWrite(mailbox->Rsp, 0);
    for (argIndex = 0; argIndex < kMailboxArgCount; argIndex++) {
        HpAmdSmnWrite(mailbox->Args + argIndex * kMailboxArgStride, args[argIndex]);
    }
    HpAmdSmnWrite(mailbox->Cmd, message);

    /* Wait for the SMU to write a non-zero response. */
    response = 0;
    for (poll = 0; poll < HP_SMU_POLL_MAX; poll++) {
        HpAmdSmnRead(mailbox->Rsp, &response);
        if (response != 0) {
            break;
        }
        HpPause();
    }

    gHpAmd.LastStatus = response;
    if (response != kMailboxOk) {
        return (response != 0) ? EFI_PROTOCOL_ERROR : EFI_TIMEOUT;
    }

    /* Read the argument slots back. */
    for (argIndex = 0; argIndex < kMailboxArgCount; argIndex++) {
        HpAmdSmnRead(mailbox->Args + argIndex * kMailboxArgStride, &args[argIndex]);
    }
    return EFI_SUCCESS;
}

/**
 * @brief Send an allowlisted query to the SMU.
 *
 * Only GetSmuVersion, GetPmTableVersion, GetPmTableBase, and TransferTable
 * are permitted. Anything else is rejected.
 *
 * @param message  Message ID.
 * @param args     Six argument slots.
 * @param useMp1   TRUE to use the MP1 mailbox, FALSE for RSMU.
 * @return EFI_SUCCESS, EFI_ACCESS_DENIED, or a mailbox error.
 */
EFI_STATUS HpAmdSmuQuery(UINT8 message, IN OUT UINT32 args[kMailboxArgCount], BOOLEAN useMp1)
{
    if (!gHpAmd.Safe) {
        return EFI_ACCESS_DENIED;
    }
    if (message != kMsgGetSmuVersion &&
        message != gHpAmd.PmVerCmd &&
        message != gHpAmd.PmBaseCmd &&
        message != gHpAmd.PmXferCmd) {
        return EFI_ACCESS_DENIED;
    }
    return RunMailbox(useMp1 ? &gHpAmd.Mp1 : &gHpAmd.Rsmu, message, args);
}

/* -------------------------------------------------------------------------- */
/* Detection                                                                  */
/* -------------------------------------------------------------------------- */
/**
 * @brief Detect the AMD codename and query the SMU if safe.
 */
VOID HpAmdDetect(IN CONST HP_CPU_INFO *cpu)
{
    UINT32 eax = 0;
    UINT32 ebx = 0;
    UINT32 ecx = 0;
    UINT32 edx = 0;
    UINT32 index;
    UINT32 args[kMailboxArgCount];

    HpMemSet(&gHpAmd, 0, sizeof(gHpAmd));
    gHpAmd.CodenameStr = "n/a";

    if (cpu->Vendor != HpCpuAmd) {
        return;
    }

    /* CPUID leaf 1: extended family and model. */
    HpCpuid(1, 0, &eax, &ebx, &ecx, &edx);
    gHpAmd.Family = ((eax >> kFamilyBaseShift) & kFamilyBaseMask) +
                    ((eax >> kFamilyExtShift) & kFamilyExtMask);
    gHpAmd.Model = ((eax >> kModelExtShift) & kModelExtMask) |
                   ((eax >> kModelBaseShift) & kModelBaseMask);
    gHpAmd.Stepping = eax & kSteppingMask;

    /* CPUID leaf 0x80000001: package type is EBX[31:28]. */
    HpCpuid(0x80000001, 0, &eax, &ebx, &ecx, &edx);
    gHpAmd.PkgType = ebx >> kPkgTypeShift;

    if (gHpAmd.Family < kAmdFamilyZenMin) {
        return;
    }

    gHpAmd.Codename = CodenameFromCpuid(gHpAmd.Family, gHpAmd.Model);
    gHpAmd.CodenameStr = "unknown";

    /* No AMD root complex means we are in a VM. */
    if ((HpPciRead32(0, 0, 0, 0) & kVendorIdMask) != kAmdVendorId) {
        return;
    }
    gHpAmd.Present = TRUE;

    /* Copy mailbox addresses and PM commands for this codename. */
    for (index = 0; index < HP_ARRAY_SIZE(kCodenameInfo); index++) {
        if (kCodenameInfo[index].Codename != gHpAmd.Codename) {
            continue;
        }
        gHpAmd.CodenameStr = kCodenameInfo[index].Name;
        gHpAmd.Rsmu = kCodenameInfo[index].Rsmu;
        gHpAmd.Mp1 = kCodenameInfo[index].Mp1;
        gHpAmd.PmBaseCmd = kCodenameInfo[index].PmBaseCmd;
        gHpAmd.PmVerCmd = kCodenameInfo[index].PmVerCmd;
        gHpAmd.PmXferCmd = kCodenameInfo[index].PmXferCmd;
        gHpAmd.PmXferArg = kCodenameInfo[index].PmXferArg;
    }

    /* Never touch the SMU in a VM or for an unknown part. */
    gHpAmd.Safe = (gHpAmd.Rsmu.Cmd != 0) &&
                  !cpu->HypervisorPresent &&
                  HpStrICmpA(gBs.Config.PlatSmu, "off");
    if (!gHpAmd.Safe) {
        return;
    }

    /* Query the SMU version. */
    HpMemSet(args, 0, sizeof(args));
    args[0] = 1;
    if (!EFI_ERROR(HpAmdSmuQuery(kMsgGetSmuVersion, args, FALSE))) {
        gHpAmd.SmuVersion = args[0];
    }

    /* Query the PM table version and look up its size. */
    HpMemSet(args, 0, sizeof(args));
    if (!EFI_ERROR(HpAmdSmuQuery(gHpAmd.PmVerCmd, args, FALSE))) {
        gHpAmd.PmVersion = args[0];
    }
    for (index = 0; index < HP_ARRAY_SIZE(kPmTableSizes); index++) {
        if (kPmTableSizes[index].Version == gHpAmd.PmVersion) {
            gHpAmd.PmSize = kPmTableSizes[index].Size;
        }
    }

    /* Ask for the PM table base if we know the size. */
    if (gHpAmd.PmSize != 0) {
        HpMemSet(args, 0, sizeof(args));
        args[0] = 1;
        args[1] = 1;
        if (!EFI_ERROR(HpAmdSmuQuery(gHpAmd.PmBaseCmd, args, FALSE))) {
            gHpAmd.PmBase = args[0] | ((UINT64)args[1] << kPmBaseHighShift);
        }
    }
}

/* -------------------------------------------------------------------------- */
/* PM table                                                                   */
/* -------------------------------------------------------------------------- */
/**
 * @brief Amd pm table refresh.
 */
EFI_STATUS HpAmdPmTableRefresh(VOID)
{
    UINT32 args[kMailboxArgCount] = { 0 };

    if (gHpAmd.PmBase == 0 || gHpAmd.PmSize == 0) {
        return EFI_NOT_READY;
    }
    args[0] = gHpAmd.PmXferArg;
    return HpAmdSmuQuery(gHpAmd.PmXferCmd, args, FALSE);
}

/**
 * @brief Read one 32-bit PM table slot as raw bits.
 *
 * @param offset  Byte offset into the table.
 * @param bits    Receives the raw 32-bit value.
 * @return TRUE if the slot was in range.
 */
BOOLEAN HpAmdPmTableFloat(UINT32 offset, UINT32 *bits)
{
    if (gHpAmd.PmBase == 0 || bits == NULL ||
        offset > gHpAmd.PmSize || (gHpAmd.PmSize - offset) < kPmFloatBytes) {
        return FALSE;
    }
    /* Identity-mapped pre-boot; host map in Ring -1. */
    *bits = *(volatile UINT32 *)(UINTN)(gHpAmd.PmBase + offset);
    return TRUE;
}

/**
 * @brief Print the detected codename, SMU version, and PM table location.
 */
VOID HpAmdPrint(VOID)
{
    if (gHpAmd.Family == 0) {
        return;
    }

    HpPrint("AMD SMU  : fam %xh model %xh -> %s%s",
            gHpAmd.Family, gHpAmd.Model, gHpAmd.CodenameStr,
            gHpAmd.Present ? "" : " (no AMD root complex - VM?)");

    if (gHpAmd.SmuVersion != 0) {
        HpPrint("  SMU %u.%u.%u",
                (gHpAmd.SmuVersion >> kVersionMajorShift) & kVersionByteMask,
                (gHpAmd.SmuVersion >> kVersionMinorShift) & kVersionByteMask,
                gHpAmd.SmuVersion & kVersionByteMask);
    }
    if (gHpAmd.PmVersion != 0) {
        HpPrint("  PM table v%06x size %x @ %lx",
                gHpAmd.PmVersion, gHpAmd.PmSize, gHpAmd.PmBase);
    }
    HpPrint("%s\n", gHpAmd.Safe ? "" : "  [SMU access disabled]");
}
