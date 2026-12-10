/** @file
  DebugConsole.c - The "hp>" inspector console.

  Phase 1: runs in UEFI before any guest exists and inspects the *host*
  (firmware) context: CPU/VT caps, control registers, MSRs, UEFI memory map,
  page tables, raw memory, Secure Boot state. Same commands, same output
  format, are reused in phase 2 against a frozen guest vCPU (HP_GUEST_STATE +
  EPT/NPT accessor) when the break-in hotkey fires.

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>
#include <HyperProbe/MemView.h>
#include <HyperProbe/Vmm.h>
#include <HyperProbe/OsDetect.h>
#include <HyperProbe/Ui.h>
#include <HyperProbe/Platform.h>
#include <HyperProbe/AmdSmu.h>

#define MAX_ARGS 6

/**
 * @brief Split.
 *
 * @param Line
 * @param Argv
 * @return
 */
STATIC UINTN Split (CHAR8 *Line, CHAR8 **Argv)
{
  UINTN n = 0;

  while (*Line && n < MAX_ARGS) {
    while (*Line == ' ') *Line++ = 0;
    if (!*Line) break;
    Argv[n++] = Line;

    while (*Line && *Line != ' ') Line++;
  }

  return n;
}

/**
 * @brief Arg.
 *
 * @param Argc
 * @param Argv
 * @param I
 * @param Def
 * @return
 */
STATIC UINT64 Arg (UINTN Argc, CHAR8 **Argv, UINTN I, UINT64 Def)
{
  UINT64 v = Def;

  if (I < Argc) HpParseU64 (Argv[I], &v);
  return v;
}

/**
 * @brief Host paging mode.
 *
 * @param M
 */
STATIC VOID HostPagingMode (HP_PAGING_MODE *M)
{
  M->La57 = (HpReadCr4 () & CR4_LA57) != 0;
  M->Nxe = (HpRdmsr (MSR_IA32_EFER) & EFER_NXE) != 0;
  M->Wp = (HpReadCr0 () & CR0_WP) != 0;
}

/**
 * @brief Cmd cr.
 *
 */
STATIC VOID CmdCr (VOID)
{
  UINT64 cr0 = HpReadCr0 (), cr4 = HpReadCr4 (), efer = HpRdmsr (MSR_IA32_EFER);

  HpPrint ("CR0  %016lx  PG=%u WP=%u\n", cr0, !!(cr0 & CR0_PG), !!(cr0 & CR0_WP));
  HpPrint ("CR2  %016lx\n", HpReadCr2 ());
  HpPrint ("CR3  %016lx\n", HpReadCr3 ());
  HpPrint ("CR4  %016lx  PAE=%u VMXE=%u SMEP=%u SMAP=%u PKE=%u CET=%u LA57=%u UMIP=%u\n", cr4, !!(cr4 & CR4_PAE),
           !!(cr4 & CR4_VMXE), !!(cr4 & CR4_SMEP), !!(cr4 & CR4_SMAP), !!(cr4 & CR4_PKE), !!(cr4 & CR4_CET),
           !!(cr4 & CR4_LA57), !!(cr4 & CR4_UMIP));
  HpPrint ("EFER %016lx  LME=%u NXE=%u SVME=%u\n", efer, !!(efer & EFER_LME), !!(efer & EFER_NXE),
           !!(efer & EFER_SVME));
}

/**
 * @brief True when an MSR is known to be safe to read from the console.
 *
 * The allow-list covers architectural MSRs that do not fault on a normal
 * boot CPU, plus the VMX capability range on Intel and the SVM control
 * MSRs on AMD. Anything else requires the explicit "msr!" override.
 *
 * @param msr  MSR index to test.
 * @return TRUE if the index is on the safe list.
 */
STATIC BOOLEAN IsSafeMsr(UINT32 msr)
{
    /* Architectural MSRs that are safe to read on both vendors. */
    STATIC CONST UINT32 kSafeMsrs[] = {
        MSR_IA32_TSC,
        MSR_IA32_APIC_BASE,
        MSR_IA32_FEATURE_CONTROL,
        MSR_IA32_MTRRCAP,
        MSR_IA32_PAT,
        MSR_IA32_MTRR_DEF_TYPE,
        MSR_IA32_EFER,
        MSR_IA32_STAR,
        MSR_IA32_LSTAR,
        MSR_IA32_FMASK,
        MSR_IA32_FS_BASE,
        MSR_IA32_GS_BASE,
        MSR_IA32_KERNEL_GS_BASE,
        MSR_IA32_SYSENTER_CS,
        MSR_IA32_SYSENTER_ESP,
        MSR_IA32_SYSENTER_EIP
    };
    UINTN i;

    for (i = 0; i < HP_ARRAY_SIZE(kSafeMsrs); i++) {
        if (kSafeMsrs[i] == msr) {
            return TRUE;
        }
    }

    /* Intel VMX capability MSRs (0x480-0x491) when VMX is present. */
    if (gBs.Cpu.Vendor == HpCpuIntel &&
        gBs.Cpu.VmxSupported &&
        msr >= MSR_IA32_VMX_FIRST &&
        msr <= MSR_IA32_VMX_LAST) {
        return TRUE;
    }

    /* AMD SVM control MSRs. */
    if (gBs.Cpu.Vendor == HpCpuAmd &&
        (msr == MSR_AMD_VM_CR || msr == MSR_AMD_VM_HSAVE_PA)) {
        return TRUE;
    }

    return FALSE;
}

/**
 * @brief Help.
 *
 */
STATIC VOID Help (VOID)
{
  HpPrint ("HyperProbe console (%s context)\n", gBs.VmmActive ? "GUEST" : "HOST/UEFI");
  HpPrint ("  cpu                      CPU, VT-x/SVM capabilities\n");
  HpPrint ("  vmm                      VMM backend selection / status\n");
  HpPrint ("  cr                       control registers, EFER\n");
  HpPrint ("  msr <idx> | msr! <idx>   read MSR (msr! skips the safe list)\n");
  HpPrint ("  x <addr> [len]           hexdump physical memory\n");
  HpPrint ("  v2p <va> [cr3]           page-table walk with permissions\n");
  HpPrint ("  ptmap [kernel|<lo> <hi>] [cr3]  coalesced VA map (perms + backing)\n");
  HpPrint ("  memmap                   UEFI memory map\n");
  HpPrint ("  os [<lo> <hi>]           guest OS detection scan (banner/PE/KUSER)\n");
  HpPrint ("  sb [-v]                  Secure Boot / MOK / SBAT / TPM audit\n");
  HpPrint ("  cfg | targets            show configuration / targets\n");
  HpPrint ("  log                      dump in-memory log ring\n");
  HpPrint ("  ui [tab]                 open the zensmu-style UI (1..9 / boot / smm / break)\n");
  HpPrint ("  smm                      Ring -2 audit + Ring -3 CSME/PSP + AMD SMU status\n");
  HpPrint ("  break                    [break] rules per ring and how they are armed\n");
  HpPrint ("  lspci                    bus 0 devices (CF8/CFC)\n");
  HpPrint ("  boot [target]            boot configured target (or picker)\n");
  HpPrint ("  g                        resume guest (phase 2)\n");
  HpPrint ("  exit                     return to the UEFI shell\n");
  HpPrint ("  reset                    cold reset\n");
  HpPrint ("  linux: lx-tasks lx-cred <pid> lx-mods lx-syscalls lx-lsm   (phase 3, guest)\n");
  HpPrint ("  win:   nt-procs nt-mods nt-token <pid> nt-cb                 (phase 4, guest)\n");
}

/**
 * @brief Debug console.
 *
 * @param Cfg
 * @param Reason
 * @return
 */
HP_CONSOLE_RESULT HpDebugConsole (IN HP_CONFIG *Cfg, IN CONST CHAR8 *Reason)
{
  CHAR8 line[160];
  CHAR8 *argv[MAX_ARGS];
  UINTN argc;
  HP_PAGING_MODE mode;

  HpPrint ("\n*** HyperProbe break-in (%s) - 'help' for commands ***\n", Reason);

  for (;;) {
    HpReadLine (line, sizeof (line), "hp> ");
    argc = Split (line, argv);

    if (!argc) continue;
    if (!HpStrCmpA (argv[0], "help") || !HpStrCmpA (argv[0], "?"))
      Help ();
    else if (!HpStrCmpA (argv[0], "cpu"))
      HpCpuPrint (&gBs.Cpu);
    else if (!HpStrCmpA (argv[0], "vmm"))
      HpVmmReportCapabilities (&gBs.Cpu);
    else if (!HpStrCmpA (argv[0], "cr"))
      CmdCr ();
    else if (!HpStrCmpA (argv[0], "msr") || !HpStrCmpA (argv[0], "msr!")) {
      UINT32 m = (UINT32)Arg (argc, argv, 1, 0);

      if (argc < 2)
        HpPrint ("usage: msr <index>\n");
      else if (argv[0][3] != '!' && !IsSafeMsr(m))
        HpPrint ("MSR 0x%x not on the safe list (may #GP and hang firmware); use msr!\n", m);
      else
        HpPrint ("MSR[0x%x] = %016lx\n", m, HpRdmsr (m));
    } else if (!HpStrCmpA (argv[0], "x")) {
      if (argc < 2)
        HpPrint ("usage: x <addr> [len]\n");
      else {
        UINT64 a = Arg (argc, argv, 1, 0);

        HpHexDump (&gHpHostIdentityAccessor, a, (UINTN)Arg (argc, argv, 2, 128), a);
      }
    } else if (!HpStrCmpA (argv[0], "v2p")) {
      HP_WALK w;

      if (argc < 2) {
        HpPrint ("usage: v2p <va> [cr3]\n");
        continue;
      }

      HostPagingMode (&mode);
      HpPageWalk (&gHpHostIdentityAccessor, Arg (argc, argv, 2, HpReadCr3 ()), &mode, Arg (argc, argv, 1, 0), &w);
      HpPageWalkPrint (&w);
    } else if (!HpStrCmpA (argv[0], "ptmap")) {
      HostPagingMode (&mode);

      if (argc >= 2 && !HpStrCmpA (argv[1], "kernel"))
        HpPageMapDump (&gHpHostIdentityAccessor, Arg (argc, argv, 2, HpReadCr3 ()), &mode, 0, 0, TRUE);
      else
        HpPageMapDump (&gHpHostIdentityAccessor, Arg (argc, argv, 3, HpReadCr3 ()), &mode, Arg (argc, argv, 1, 0),
                       Arg (argc, argv, 2, ~0ULL), FALSE);
    } else if (!HpStrCmpA (argv[0], "memmap"))
      HpUefiMemMapDump ();
    else if (!HpStrCmpA (argv[0], "os")) {
      HP_OS_INFO os;

      HpOsDetectScan (&gHpHostIdentityAccessor, Arg (argc, argv, 1, 0x100000), Arg (argc, argv, 2, 0x10000000), &os);
      HpOsInfoPrint (&os);
    } else if (!HpStrCmpA (argv[0], "sb"))
      HpSecureBootAudit (argc > 1 && !HpStrCmpA (argv[1], "-v"));
    else if (!HpStrCmpA (argv[0], "cfg") || !HpStrCmpA (argv[0], "targets"))
      HpConfigPrint (Cfg);
    else if (!HpStrCmpA (argv[0], "log"))
      HpLogDumpRing ();
    else if (!HpStrCmpA (argv[0], "smm"))
      HpPlatformPrint ();
    else if (!HpStrCmpA (argv[0], "break")) {
      HP_BREAK_RULE r[HpRingSelCount];
      UINTN i, n = HpBreakRulesParse (Cfg, r);

      for (i = 0; i < n; i++) HpPrint ("  %-8s %-36s %s\n", HpRingSelName (r[i].Ring), r[i].Spec, r[i].Mechanism);
    } else if (!HpStrCmpA (argv[0], "lspci")) {
      UINT8 d, f;

      for (d = 0; d < 32; d++)
        for (f = 0; f < 8; f++) {
          UINT32 id = HpPciRead32 (0, d, f, 0);

          if ((id & 0xFFFF) == 0xFFFF) {
            if (!f) break;
            continue;
          }

          HpPrint ("  00:%02x.%u %04x:%04x class %06x\n", d, f, id & 0xFFFF, id >> 16, HpPciRead32 (0, d, f, 8) >> 8);

          if (!f && !(HpPciRead32 (0, d, 0, 0xC) & 0x800000)) break; /* single-function */
        }
    } else if (!HpStrCmpA (argv[0], "ui")) {
      EFI_HANDLE v = NULL;
      CHAR16 p[HP_PATH_MAX];
      HP_TARGET *t = NULL;
      HP_UI_TAB tab = HpTabOverview;

      if (argc > 1) {
        if (argv[1][0] >= '1' && argv[1][0] <= '9')
          tab = (HP_UI_TAB)(argv[1][0] - '1');
        else if (!HpStrCmpA (argv[1], "boot"))
          tab = HpTabBoot;
        else if (!HpStrCmpA (argv[1], "smm"))
          tab = HpTabSmm;
        else if (!HpStrCmpA (argv[1], "break"))
          tab = HpTabBreakpoints;
      }

      if (HpUiRun (Cfg, gBs.VmmActive ? HpUiCtxRuntime : HpUiCtxPreBoot, Reason, tab, &v, p, HP_PATH_MAX, &t) ==
              HpUiResultBoot &&
          v) {
        HpPrint ("boot %ls\n", p);
        HpBootTarget (v, p, t, Cfg);
      }
    } else if (!HpStrCmpA (argv[0], "boot")) {
      if (argc > 1) {
        HpStrCpyA (Cfg->DefaultTarget, sizeof (Cfg->DefaultTarget), argv[1]);
        Cfg->ShowTui = FALSE;
      }

      return HpConsoleBoot;
    } else if (!HpStrCmpA (argv[0], "g")) {
      if (gBs.VmmActive) return HpConsoleResume;
      HpPrint ("no guest running yet; use 'boot'\n");
    } else if (!HpStrCmpA (argv[0], "exit") || !HpStrCmpA (argv[0], "shell"))
      return HpConsoleExitToShell;
    else if (!HpStrCmpA (argv[0], "reset"))
      gHpRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
    else if (!HpStrNCmpA (argv[0], "lx-", 3) || !HpStrNCmpA (argv[0], "nt-", 3))
      HpPrint ("%s: needs a running guest + OS profile (phase 3/4)\n", argv[0]);
    else
      HpPrint ("unknown command '%s' (try help)\n", argv[0]);
  }
}
