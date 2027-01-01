/** @file
  OsDetect.h - Guest OS family/version and boot-stage detection.

  Order of evidence (cheapest first):
    1. Boot stage from vCPU state (real mode / UEFI identity map / bootloader /
       early kernel / full kernel) - no memory reads at all.
    2. Kernel identity: Linux "Linux version ..." banner; Windows ntoskrnl PE
       CodeView (RSDS) record -> PDB name + GUID + age (symbol server key);
       KUSER_SHARED_DATA (NtMajor/MinorVersion, NtBuildNumber) once paging is on.
    3. Structure layout: Linux BTF (.BTF section in memory, /sys/kernel/btf/vmlinux
       content) or Windows PDB, falling back to versioned profile JSON.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_OSDETECT_H_
#define HP_OSDETECT_H_
#include "MemView.h"
#include "Vmm.h"

typedef enum { HpOsUnknown = 0, HpOsLinux, HpOsWindows, HpOsUefiOnly } HP_OS_FAMILY;

typedef enum {
  HpStageUnknown = 0,
  HpStageRealMode,
  HpStageFirmware,
  HpStageBootloader,
  HpStageEarlyKernel, /* decompressor / startup_64 / winload->ntoskrnl handoff */
  HpStageKernel,      /* paging on, kernel half active, syscalls set up        */
  HpStageUserMode
} HP_BOOT_STAGE;

typedef struct {
  HP_OS_FAMILY Family;
  HP_BOOT_STAGE Stage;

  CHAR8 Release[96]; /* "6.8.0-49-generic" / "10.0.26100"     */
  CHAR8 Banner[160];
  UINT64 BannerPa;
  /* Windows */
  CHAR8 PdbName[32]; /* ntkrnlmp.pdb                          */
  UINT8 PdbGuid[16];
  UINT32 PdbAge;
  UINT64 RsdsPa;
  UINT32 NtMajor, NtMinor, NtBuild;

  BOOLEAN VbsHint; /* securekernel.exe / Hv#1 seen         */
  /* Linux */
  BOOLEAN BtfFound;
  UINT64 BtfPa;
} HP_OS_INFO;

/**
  Classify the guest boot stage from its register state (mode, CR3, LSTAR, RIP range).

  @param S          guest state
  @return boot stage
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
HP_BOOT_STAGE HpOsDetectStage (CONST HP_GUEST_STATE *S);

/**
  Scan physical memory for OS signatures (Linux banner, NT kernel PE) and version.

  @param M          memory accessor
  @param PaLo       start
  @param PaHi       end (exclusive)
  @param Info       receives what was found
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpOsDetectScan (HP_MEM_ACCESSOR *M, UINT64 PaLo, UINT64 PaHi, OUT HP_OS_INFO *Info);

/**
  Print detected OS info.

  @param Info       detection result
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpOsInfoPrint (CONST HP_OS_INFO *Info);

/**
  Name of a boot stage.

  @param S          stage
  @return static string
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
CONST CHAR8 *HpOsStageName (HP_BOOT_STAGE S);

#endif
