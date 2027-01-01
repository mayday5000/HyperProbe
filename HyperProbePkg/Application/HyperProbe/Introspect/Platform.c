/** @file
  Platform.c - ring/stage bookkeeping, SMM protection audit (Ring -2) and
  CSME/PSP status (Ring -3). Reads are restricted to registers that exist on
  the detected vendor; unsafe MSRs are protected via HpSafeRdmsr (static
  __hp_extable host IDT fix-up).

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Platform.h>
#include <HyperProbe/HpCpu.h>
#include <HyperProbe/AmdSmu.h>

/* -------------------------------------------------------------------------- */
/* Platform                                                                   */
/* -------------------------------------------------------------------------- */


HP_PLATFORM_STATUS gHpPlatform;
HP_RUNTIME_CTX gHpRt = {HpRingUefiApp, HpStageFirmwareShell, "Firmware GOP", TRUE, 1, 0, FALSE, 0, NULL, FALSE};
HP_VTL_SESSION_CTX gHpVtlSession;

/**
 * @brief Hp Ring Name.
 */
CONST CHAR8 *HpRingName (HP_RING_CTX R)
{
  switch (R) {
    case HpRingVmxRoot: return "VMX root (Ring -1)";
    case HpRingSvmHost: return "SVM host (Ring -1)";
    default: return "UEFI app (Ring 0)";
  }
}

/**
 * @brief Hp Stage Name.
 */
CONST CHAR8 *HpStageName (HP_HV_STAGE S)
{
  STATIC CONST CHAR8 *N[] = {"Firmware/Shell", "VMM init",     "Virt ON", "Guest FW",
                             "Bootloader",     "Early kernel", "Kernel",  "Break-in"};
  return (UINTN)S < HP_ARRAY_SIZE (N) ? N[S] : "?";
}

/* PCI configuration mechanism #1 and related platform constants. */
enum {
    kPciConfigEnable   = 0x80000000,
    kPciBusShift       = 16,
    kPciDevShift       = 11,
    kPciFnShift        = 8,
    kPciRegAlignMask   = 0xFC,
    kPciConfigAddress  = 0xCF8,
    kPciConfigData     = 0xCFC,
    kPciVendorIntel    = 0x8086,
    kPciVendorAmd      = 0x1022,
    kPciVendorInvalid  = 0xFFFF,
    kPciVendorMask     = 0xFFFF,
    kHeciDevice        = 0x16,
    kPciClassSmbus     = 0x1080,
    kMsrSmiCount       = 0x34,
    kMsrMtrrCap        = 0xFE,
    kMsrAmdHwcr        = 0xC0010015,
    kMsrAmdSmmAddr     = 0xC0010112,
    kMsrAmdSmmMask     = 0xC0010113,
    kHfstsCount        = 6
};

/**
 * @brief Read a 32-bit PCI configuration register (mechanism #1).
 *
 * @param Bus  Bus number.
 * @param Dev  Device number.
 * @param Fn   Function number.
 * @param Off  Register offset (aligned down to 4 bytes).
 * @return Register value.
 */
UINT32 HpPciRead32(UINT8 Bus, UINT8 Dev, UINT8 Fn, UINT16 Off)
{
    UINT32 addr = kPciConfigEnable |
                  ((UINT32)Bus << kPciBusShift) |
                  ((UINT32)Dev << kPciDevShift) |
                  ((UINT32)Fn << kPciFnShift) |
                  (Off & kPciRegAlignMask);

    HpOut32(kPciConfigAddress, addr);
    return HpIn32(kPciConfigData);
}

/**
 * @brief Hp Csme State Name.
 */
CONST CHAR8 *HpCsmeStateName (UINT32 H1)
{
  STATIC CONST CHAR8 *Cws[] = {"Reset",  "Initializing", "Recovery",   "Test",       "Disabled",
                               "Normal", "Wait",         "Transition", "Invalid CPU"};
  UINT32 cws = H1 & 0xF;

  return cws < HP_ARRAY_SIZE (Cws) ? Cws[cws] : "Unknown";
}

/**
 * @brief Probe Csme.
 */
STATIC VOID ProbeCsme (VOID)
{
  UINT8 dev, fn;
  /* Intel: HECI1 is bus 0, device kHeciDevice, function 0 on PCH platforms. */
  UINT32 id = HpPciRead32 (0, kHeciDevice, 0, 0);

  if ((id & kPciVendorMask) == kPciVendorIntel) {
    STATIC CONST UINT16 Off[6] = {0x40, 0x48, 0x60, 0x64, 0x68, 0x6C};
    UINTN i;

    gHpPlatform.CsmePresent = TRUE;
    gHpPlatform.Dev = kHeciDevice;
    gHpPlatform.DeviceId = (UINT16)(id >> 16);

    for (i = 0; i < 6; i++) gHpPlatform.Hfsts[i] = HpPciRead32 (0, kHeciDevice, 0, Off[i]);
    gHpPlatform.ManufacturingMode = (gHpPlatform.Hfsts[0] >> 4) & 1;
    {
      UINT64 bg = 0;
      if (HpSafeRdmsr (MSR_IA32_BOOT_GUARD_SACM, &bg)) {
        HpSPrint (gHpPlatform.BootGuardPsb, sizeof (gHpPlatform.BootGuardPsb),
                  "Boot Guard SACM=0x%lx (%s)", bg, (bg & 1ULL) ? "NEM/active" : "off");
      } else {
        HpStrCpyA (gHpPlatform.BootGuardPsb, sizeof (gHpPlatform.BootGuardPsb),
                   "Boot Guard: MSR 0x13A #GP (absent/VM)");
      }
    }
    return;
  }
  /* AMD: PSP/CCP is an "encryption controller" (class 10h/80h) function on bus 0. */
  for (dev = 0; dev < 32; dev++)
    for (fn = 0; fn < 8; fn++) {
      UINT32 v = HpPciRead32 (0, dev, fn, 0), cls;

      if ((v & kPciVendorMask) != kPciVendorAmd) {
        if (fn == 0 && (v & kPciVendorMask) == kPciVendorInvalid) break;
        continue;
      }

      cls = HpPciRead32 (0, dev, fn, 8) >> 16;

      if (cls == kPciClassSmbus) {
        gHpPlatform.CsmePresent = TRUE;
        gHpPlatform.IsAmdPsp = TRUE;
        gHpPlatform.Dev = dev;
        gHpPlatform.Fn = fn;
        gHpPlatform.DeviceId = (UINT16)(v >> 16);
        HpStrCpyA (gHpPlatform.BootGuardPsb, sizeof (gHpPlatform.BootGuardPsb),
                   "PSB fuses: via PSP mailbox/SMN (phase 4)");
        return;
      }
    }
}

/**
 * @brief Hp Platform Probe.
 */
VOID HpPlatformProbe (IN CONST HP_CPU_INFO *Cpu)
{
  HpMemSet (&gHpPlatform, 0, sizeof (gHpPlatform));

  if (Cpu->Vendor == HpCpuIntel) {
    UINT32 a, b, c, d;
    UINT64 val = 0;

    if (HpSafeRdmsr (kMsrSmiCount, &val)) {
      gHpPlatform.SmiCount      = val;
      gHpPlatform.SmiCountValid = TRUE;
    }
    HpCpuid (1, 0, &a, &b, &c, &d);

    if ((d & HP_BIT (12)) && HpSafeRdmsr (kMsrMtrrCap, &val) && (val & HP_BIT (11))) {
      UINT64 smrr_base = 0, smrr_mask = 0;
      if (HpSafeRdmsr (MSR_IA32_SMRR_PHYSBASE, &smrr_base) &&
          HpSafeRdmsr (MSR_IA32_SMRR_PHYSMASK, &smrr_mask) && (smrr_mask & HP_BIT (11))) {
        gHpPlatform.SmrrBase  = smrr_base & 0xFFFFF000ULL;
        gHpPlatform.SmrrMask  = smrr_mask & 0xFFFFF000ULL;
        gHpPlatform.SmrrValid = TRUE;
      }
    }
  } else if (Cpu->Vendor == HpCpuAmd) {
    UINT64 hwcr = 0, smm_addr = 0, smm_mask = 0;
    if (HpSafeRdmsr (kMsrAmdHwcr, &hwcr)) {
      gHpPlatform.AmdSmmLock = (hwcr & 1) != 0; /* HWCR.SMMLOCK */
    }
    if (HpSafeRdmsr (kMsrAmdSmmAddr, &smm_addr) && HpSafeRdmsr (kMsrAmdSmmMask, &smm_mask)) {
      gHpPlatform.AmdSmmAddr  = smm_addr;
      gHpPlatform.AmdSmmMask  = smm_mask;
      gHpPlatform.AmdSmmValid = (smm_addr != 0);
    }
  }

  ProbeCsme ();
  HpAmdDetect (Cpu); /* SMU telemetry + PSP via SMN */
}

/**
 * @brief Hp Platform Print.
 */
VOID HpPlatformPrint (VOID)
{
  HP_PLATFORM_STATUS *p = &gHpPlatform;

  HpPrint ("Ring -2 (SMM): ");

  if (p->SmiCountValid) HpPrint ("SMI count %lu  ", p->SmiCount);
  if (p->AmdSmmValid) HpPrint ("TSEG %lx mask %lx  ", p->AmdSmmAddr, p->AmdSmmMask);
  HpPrint ("SMMLOCK %s\n", p->AmdSmmLock ? "set" : "n/a or clear");
  HpPrint ("Ring -3      : %s", p->CsmePresent ? (p->IsAmdPsp ? "AMD PSP" : "Intel CSME/HECI") : "not present (VM?)");

  if (p->CsmePresent && !p->IsAmdPsp)
    HpPrint ("  HFSTS1=%08x state=%s mfg=%u err=%u", p->Hfsts[0], HpCsmeStateName (p->Hfsts[0]), p->ManufacturingMode,
             (p->Hfsts[0] >> 12) & 0xF);
  HpPrint ("\n");
  HpAmdPrint ();
}
