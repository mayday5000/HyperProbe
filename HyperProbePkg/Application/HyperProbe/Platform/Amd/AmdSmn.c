/** @file
  AmdSmn.c - System Management Network access and the guest-access recorder.

  SMN is reached through an index/data pair in the root complex (00:00.0)
  config space. ryzen_smu uses 0xC4/0xC8 (the "SMU" index pair). Other tools
  use 0x60/0x64 (NB_SMN_INDEX_0/DATA_0, used by Linux amd_nb) or 0xB8/0xBC;
  all reach the same SMN space through different index registers, and an OS
  may be using any of them concurrently - which is why HyperProbe (a) owns the
  pair only while the guest is paused or before launch and (b) restores the
  index register it found.

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/AmdSmu.h>
#include <HyperProbe/Platform.h>
#include <HyperProbe/HpCpu.h>

#define SMN_INDEX 0xC4
#define SMN_DATA  0xC8

HP_SMN_TRACE gHpSmnTrace[HP_SMN_TRACE_MAX];
UINTN gHpSmnTraceHead;

STATIC VOID PciWrite32 (UINT8 Bus, UINT8 Dev, UINT8 Fn, UINT16 Off, UINT32 V)
{
  HpOut32 (0xCF8, 0x80000000u | ((UINT32)Bus << 16) | ((UINT32)Dev << 11) | ((UINT32)Fn << 8) | (Off & 0xFC));
  HpOut32 (0xCFC, V);
}

EFI_STATUS HpAmdSmnRead (UINT32 Addr, UINT32 *Val)
{
  UINT32 saved;
  if (!gHpAmd.Present) return EFI_UNSUPPORTED;
  saved = HpPciRead32 (0, 0, 0, SMN_INDEX);
  PciWrite32 (0, 0, 0, SMN_INDEX, Addr);
  *Val = HpPciRead32 (0, 0, 0, SMN_DATA);
  PciWrite32 (0, 0, 0, SMN_INDEX, saved); /* leave the pair as we found it */
  return EFI_SUCCESS;
}

EFI_STATUS HpAmdSmnWrite (UINT32 Addr, UINT32 Val)
{
  UINT32 saved;
  if (!gHpAmd.Present) return EFI_UNSUPPORTED;
  saved = HpPciRead32 (0, 0, 0, SMN_INDEX);
  PciWrite32 (0, 0, 0, SMN_INDEX, Addr);
  PciWrite32 (0, 0, 0, SMN_DATA, Val);
  PciWrite32 (0, 0, 0, SMN_INDEX, saved);
  return EFI_SUCCESS;
}

/* Guest traps: CF8 holds the BDF/offset, the VMM decodes index writes to
   00:00.0 {0x60,0xB8,0xC4} and remembers the SMN address per index pair, then
   records the data access. Kind: 0 = plain SMN, 1 = RSMU/MP1 mailbox register. */
VOID HpAmdSmnTrapRecord (UINT8 Vcpu, UINT32 PciAddr, UINT32 Value, BOOLEAN Write)
{
  STATIC UINT32 idx[3];
  UINT32 off = PciAddr & 0xFC, bdf = (PciAddr >> 8) & 0xFFFF;
  INTN slot = -1;
  HP_SMN_TRACE *t;
  if (bdf != 0) return; /* only 00:00.0 */
  if (off == 0x60 || off == 0x64)
    slot = 0;
  else if (off == 0xB8 || off == 0xBC)
    slot = 1;
  else if (off == 0xC4 || off == 0xC8)
    slot = 2;
  if (slot < 0) return;
  if (off == 0x60 || off == 0xB8 || off == 0xC4) {
    if (Write) idx[slot] = Value;
    return;
  }
  t = &gHpSmnTrace[gHpSmnTraceHead++ % HP_SMN_TRACE_MAX];
  t->SmnAddr = idx[slot];
  t->Value = Value;
  t->Write = Write;
  t->Vcpu = Vcpu;
  t->Tsc = 0;
  t->Kind = (idx[slot] == gHpAmd.Rsmu.Cmd || idx[slot] == gHpAmd.Rsmu.Rsp || idx[slot] == gHpAmd.Mp1.Cmd ||
             idx[slot] == gHpAmd.Mp1.Rsp || (idx[slot] >= gHpAmd.Rsmu.Args && idx[slot] < gHpAmd.Rsmu.Args + 24))
                ? 1
                : 0;
}
