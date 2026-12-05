/** @file
  AmdSmu.c - codename detection, mailbox table, bounded allowlisted queries,
  PM table discovery. Strix Point (Ryzen AI 300, Radeon 880M/890M, family 1Ah
  model 24h) and Krackan Point (model 60h) are the primary targets.

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/AmdSmu.h>
#include <HyperProbe/Platform.h>
#include <HyperProbe/HpCpu.h>

HP_AMD_SMU gHpAmd;

typedef struct {
  HP_AMD_CODENAME C;
  CONST CHAR8 *Name;
  HP_SMU_MAILBOX Rsmu, Mp1;
  UINT8 PmBase, PmVer, PmXfer;
  UINT32 XferArg;
} CODENAME_INFO;

/* SMN addresses / message IDs: hardware facts as documented by ryzen_smu (checked
   2026-12-03, commit 1e5ed51) - re-typed, not copied. PM-table message IDs are
   filled only where verified; 0 = PM table not used for that codename yet. */
STATIC CONST CODENAME_INFO mInfo[] = {
    {HpAmdMatisse, "Matisse", {0x3B10524, 0x3B10570, 0x3B10A40}, {0x3B10530, 0x3B1057C, 0x3B109C4}, 0, 0, 0, 0},
    {HpAmdVermeer, "Vermeer", {0x3B10524, 0x3B10570, 0x3B10A40}, {0x3B10530, 0x3B1057C, 0x3B109C4}, 0, 0, 0, 0},
    {HpAmdRaphael, "Raphael", {0x3B10524, 0x3B10570, 0x3B10A40}, {0x3B10530, 0x3B1057C, 0x3B109C4}, 0, 0, 0, 0},
    {HpAmdGraniteRidge,
     "Granite Ridge",
     {0x3B10524, 0x3B10570, 0x3B10A40},
     {0x3B10530, 0x3B1057C, 0x3B109C4},
     0,
     0,
     0,
     0},
    {HpAmdRenoir, "Renoir", {0x3B10A20, 0x3B10A80, 0x3B10A88}, {0x3B10528, 0x3B10564, 0x3B10998}, 0x66, 0x06, 0x65, 3},
    {HpAmdCezanne,
     "Cezanne",
     {0x3B10A20, 0x3B10A80, 0x3B10A88},
     {0x3B10528, 0x3B10564, 0x3B10998},
     0x66,
     0x06,
     0x65,
     0},
    {HpAmdRembrandt,
     "Rembrandt",
     {0x3B10A20, 0x3B10A80, 0x3B10A88},
     {0x3B10528, 0x3B10578, 0x3B10998},
     0x66,
     0x06,
     0x65,
     3},
    {HpAmdPhoenix,
     "Phoenix",
     {0x3B10A20, 0x3B10A80, 0x3B10A88},
     {0x3B10528, 0x3B10578, 0x3B10998},
     0x66,
     0x06,
     0x65,
     3},
    {HpAmdHawkPoint,
     "Hawk Point",
     {0x3B10A20, 0x3B10A80, 0x3B10A88},
     {0x3B10528, 0x3B10578, 0x3B10998},
     0x66,
     0x06,
     0x65,
     3},
    {HpAmdStrixPoint,
     "Strix Point",
     {0x3B10A20, 0x3B10A80, 0x3B10A88},
     {0x3B10928, 0x3B10978, 0x3B10998},
     0x66,
     0x06,
     0x65,
     3},
    {HpAmdKrackanPoint,
     "Krackan Point",
     {0x3B10A20, 0x3B10A80, 0x3B10A88},
     {0x3B10928, 0x3B10978, 0x3B10998},
     0x66,
     0x06,
     0x65,
     3},
    {HpAmdStrixHalo,
     "Strix Halo",
     {0x3B10A20, 0x3B10A80, 0x3B10A88},
     {0x3B10928, 0x3B10978, 0x3B10998},
     0x66,
     0x06,
     0x65,
     3},
    {HpAmdShimadaPeak, "Shimada Peak", {0x3B10924, 0x3B10970, 0x3B10A40}, {0, 0, 0}, 0x04, 0x05, 0x03, 0},
};

/* PM table sizes for versions confirmed on hardware (others: size 0 -> not read). */
typedef struct {
  UINT32 Ver, Size;
} PM_SIZE;
STATIC CONST PM_SIZE mPmSizes[] = {
    {0x5D0008, 0xD54}, {0x5D0009, 0xD54}, {0x5D000B, 0xD54}, /* Strix Point        */
    {0x650005, 0xD54}, {0x650007, 0xD54}, {0x650008, 0xD54}, /* Krackan / Gorgon   */
};

STATIC HP_AMD_CODENAME FromCpuid (UINT32 Fam, UINT32 Model)
{
  if (Fam == 0x17) {
    if (Model == 0x71) return HpAmdMatisse;
    if (Model == 0x60) return HpAmdRenoir;
    if (Model == 0x11) return HpAmdRavenRidge;
    if (Model == 0x18) return HpAmdPicasso;
    if (Model <= 0x08) return HpAmdZen1;
  } else if (Fam == 0x19) {
    if (Model == 0x21 || Model == 0x20) return HpAmdVermeer;
    if (Model == 0x50) return HpAmdCezanne;
    if (Model == 0x40 || Model == 0x44) return HpAmdRembrandt;
    if (Model == 0x61) return HpAmdRaphael;
    if (Model == 0x74 || Model == 0x78) return HpAmdPhoenix;
    if (Model == 0x75 || Model == 0x7C) return HpAmdHawkPoint;
  } else if (Fam == 0x1A) {
    if (Model == 0x24) return HpAmdStrixPoint;   /* Ryzen AI 9 HX 370 / 365, Radeon 890M/880M */
    if (Model == 0x60) return HpAmdKrackanPoint; /* Ryzen AI 7 350, Gorgon Point             */
    if (Model == 0x70) return HpAmdStrixHalo;
    if (Model == 0x44 || Model == 0x47) return HpAmdGraniteRidge; /* incl. Fire Range          */
    if (Model == 0x08) return HpAmdShimadaPeak;
  }
  return HpAmdUnknown;
}

/* Bounded mailbox transaction. Never loops forever, never retries a busy box. */
STATIC EFI_STATUS Mailbox (CONST HP_SMU_MAILBOX *Mb, UINT8 Msg, UINT32 Args[6])
{
  UINT32 rsp = 0, i, n;
  if (!Mb->Cmd || !Mb->Rsp || !Mb->Args) return EFI_UNSUPPORTED;
  for (n = 0; n < HP_SMU_POLL_MAX; n++) {
    if (EFI_ERROR (HpAmdSmnRead (Mb->Rsp, &rsp))) return EFI_DEVICE_ERROR;
    if (rsp) break;
    HpPause ();
  }
  if (!rsp) return EFI_NOT_READY; /* someone else's command in flight */
  HpAmdSmnWrite (Mb->Rsp, 0);
  for (i = 0; i < 6; i++) HpAmdSmnWrite (Mb->Args + i * 4, Args[i]);
  HpAmdSmnWrite (Mb->Cmd, Msg);
  for (n = 0, rsp = 0; n < HP_SMU_POLL_MAX; n++) {
    HpAmdSmnRead (Mb->Rsp, &rsp);
    if (rsp) break;
    HpPause ();
  }
  gHpAmd.LastStatus = rsp;
  if (rsp != 1) return rsp ? EFI_PROTOCOL_ERROR : EFI_TIMEOUT; /* 1 = OK, 0xFF fail, 0xFE unknown cmd, 0xFD prereq */
  for (i = 0; i < 6; i++) HpAmdSmnRead (Mb->Args + i * 4, &Args[i]);
  return EFI_SUCCESS;
}

EFI_STATUS HpAmdSmuQuery (UINT8 Msg, IN OUT UINT32 Args[6], BOOLEAN Mp1)
{
  /* allowlist: only read-type queries */
  if (!gHpAmd.Safe) return EFI_ACCESS_DENIED;
  if (Msg != 0x02 && Msg != gHpAmd.PmVerCmd && Msg != gHpAmd.PmBaseCmd && Msg != gHpAmd.PmXferCmd)
    return EFI_ACCESS_DENIED;
  return Mailbox (Mp1 ? &gHpAmd.Mp1 : &gHpAmd.Rsmu, Msg, Args);
}

VOID HpAmdDetect (IN CONST HP_CPU_INFO *Cpu)
{
  UINT32 a, b, c, d, i, args[6];
  HpMemSet (&gHpAmd, 0, sizeof (gHpAmd));
  gHpAmd.CodenameStr = "n/a";
  if (Cpu->Vendor != HpCpuAmd) return;
  HpCpuid (1, 0, &a, &b, &c, &d);
  gHpAmd.Family = ((a >> 8) & 0xF) + ((a >> 20) & 0xFF);
  gHpAmd.Model = ((a >> 12) & 0xF0) | ((a >> 4) & 0xF);
  gHpAmd.Stepping = a & 0xF;
  HpCpuid (0x80000001, 0, &a, &b, &c, &d);
  gHpAmd.PkgType = b >> 28;
  if (gHpAmd.Family < 0x17) return;
  gHpAmd.Codename = FromCpuid (gHpAmd.Family, gHpAmd.Model);
  gHpAmd.CodenameStr = "unknown";
  if ((HpPciRead32 (0, 0, 0, 0) & 0xFFFF) != 0x1022) return; /* no AMD root complex (VM) */
  gHpAmd.Present = TRUE;
  for (i = 0; i < HP_ARRAY_SIZE (mInfo); i++)
    if (mInfo[i].C == gHpAmd.Codename) {
      gHpAmd.CodenameStr = mInfo[i].Name;
      gHpAmd.Rsmu = mInfo[i].Rsmu;
      gHpAmd.Mp1 = mInfo[i].Mp1;
      gHpAmd.PmBaseCmd = mInfo[i].PmBase;
      gHpAmd.PmVerCmd = mInfo[i].PmVer;
      gHpAmd.PmXferCmd = mInfo[i].PmXfer;
      gHpAmd.PmXferArg = mInfo[i].XferArg;
    }
  /* Never touch the SMU nested in a VM (the "root complex" is emulated) or for unknown parts. */
  gHpAmd.Safe = gHpAmd.Rsmu.Cmd != 0 && !Cpu->HypervisorPresent && HpStrICmpA (gBs.Config.PlatSmu, "off");
  if (!gHpAmd.Safe) return;
  HpMemSet (args, 0, sizeof (args));
  args[0] = 1;
  if (!EFI_ERROR (HpAmdSmuQuery (0x02, args, FALSE))) gHpAmd.SmuVersion = args[0];
  HpMemSet (args, 0, sizeof (args));
  if (!EFI_ERROR (HpAmdSmuQuery (gHpAmd.PmVerCmd, args, FALSE))) gHpAmd.PmVersion = args[0];
  for (i = 0; i < HP_ARRAY_SIZE (mPmSizes); i++)
    if (mPmSizes[i].Ver == gHpAmd.PmVersion) gHpAmd.PmSize = mPmSizes[i].Size;
  if (gHpAmd.PmSize) {
    HpMemSet (args, 0, sizeof (args));
    args[0] = args[1] = 1;
    if (!EFI_ERROR (HpAmdSmuQuery (gHpAmd.PmBaseCmd, args, FALSE))) gHpAmd.PmBase = args[0] | ((UINT64)args[1] << 32);
  }
}

EFI_STATUS HpAmdPmTableRefresh (VOID)
{
  UINT32 args[6] = {0};
  if (!gHpAmd.PmBase || !gHpAmd.PmSize) return EFI_NOT_READY;
  args[0] = gHpAmd.PmXferArg;
  return HpAmdSmuQuery (gHpAmd.PmXferCmd, args, FALSE); /* 0xFD right after boot: retry later, never spin */
}

BOOLEAN HpAmdPmTableFloat (UINT32 Offset, UINT32 *Bits)
{
  if (!gHpAmd.PmBase || Offset + 4 > gHpAmd.PmSize) return FALSE;
  *Bits = *(volatile UINT32 *)(UINTN)(gHpAmd.PmBase + Offset); /* identity-mapped pre-boot; host map in Ring -1 */
  return TRUE;
}

VOID HpAmdPrint (VOID)
{
  if (!gHpAmd.Family) return;
  HpPrint ("AMD SMU  : fam %xh model %xh -> %s%s", gHpAmd.Family, gHpAmd.Model, gHpAmd.CodenameStr,
           gHpAmd.Present ? "" : " (no AMD root complex - VM?)");
  if (gHpAmd.SmuVersion)
    HpPrint ("  SMU %u.%u.%u", (gHpAmd.SmuVersion >> 16) & 0xFF, (gHpAmd.SmuVersion >> 8) & 0xFF,
             gHpAmd.SmuVersion & 0xFF);
  if (gHpAmd.PmVersion) HpPrint ("  PM table v%06x size %x @ %lx", gHpAmd.PmVersion, gHpAmd.PmSize, gHpAmd.PmBase);
  HpPrint ("%s\n", gHpAmd.Safe ? "" : "  [SMU access disabled]");
}
