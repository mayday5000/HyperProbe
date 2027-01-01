/** @file
  DebugConsole.c - The "hp>" inspector console.

  Phase 1: runs in UEFI before any guest exists and inspects the *host*
  (firmware) context: CPU/VT caps, control registers, MSRs, UEFI memory map,
  page tables, raw memory, Secure Boot state. Same commands, same output
  format, are reused in phase 2 against a frozen guest vCPU (HP_GUEST_STATE +
  EPT/NPT accessor) when the break-in hotkey fires.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>
#include <HyperProbe/MemView.h>
#include <HyperProbe/Vmm.h>
#include <HyperProbe/OsDetect.h>
#include <HyperProbe/LinuxIntrospect.h>
#include <HyperProbe/WinIntrospect.h>
#include <HyperProbe/Ui.h>
#include <HyperProbe/Platform.h>
#include <HyperProbe/AmdSmu.h>

enum { MAX_ARGS = 6 };

/**
 * @brief Split.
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
 */
STATIC UINT64 Arg (UINTN Argc, CHAR8 **Argv, UINTN I, UINT64 Def)
{
  UINT64 v = Def;

  if (I < Argc) HpParseU64 (Argv[I], &v);
  return v;
}

/**
 * @brief Host paging mode.
 */
STATIC VOID ActivePagingMode (HP_PAGING_MODE *M)
{
  if (gHpRt.GuestValid) {
    M->La57 = (gHpGuestState.Cr4 & CR4_LA57) != 0;
    M->Nxe  = (gHpGuestState.Efer & EFER_NXE) != 0;
    M->Wp   = (gHpGuestState.Cr0 & CR0_WP) != 0;
  } else {
    M->La57 = (HpReadCr4 () & CR4_LA57) != 0;
    M->Nxe  = (HpRdmsr (MSR_IA32_EFER) & EFER_NXE) != 0;
    M->Wp   = (HpReadCr0 () & CR0_WP) != 0;
  }
}

STATIC UINT64 ActiveCr3 (VOID)
{
  return gHpRt.GuestValid ? gHpGuestState.Cr3 : HpReadCr3 ();
}

STATIC VOID CmdRegs (VOID)
{
  if (!gHpRt.GuestValid) {
    HpPrint ("no frozen guest (host context); use 'cr' for control registers\n");
    return;
  }
  const HP_GPRS *g = &gHpGuestState.Gpr;
  HpPrint ("RIP=%016lx RFL=%016lx CPL=%u\n", gHpGuestState.Rip, gHpGuestState.Rflags, gHpGuestState.Cpl);
  HpPrint ("RAX=%016lx RBX=%016lx RCX=%016lx RDX=%016lx\n", g->Rax, g->Rbx, g->Rcx, g->Rdx);
  HpPrint ("RSI=%016lx RDI=%016lx RBP=%016lx RSP=%016lx\n", g->Rsi, g->Rdi, g->Rbp, g->Rsp);
  HpPrint ("R8 =%016lx R9 =%016lx R10=%016lx R11=%016lx\n", g->R8, g->R9, g->R10, g->R11);
  HpPrint ("R12=%016lx R13=%016lx R14=%016lx R15=%016lx\n", g->R12, g->R13, g->R14, g->R15);
}

STATIC VOID CmdCr (VOID)
{
  UINT64 cr0  = gHpRt.GuestValid ? gHpGuestState.Cr0 : HpReadCr0 ();
  UINT64 cr2  = gHpRt.GuestValid ? gHpGuestState.Cr2 : HpReadCr2 ();
  UINT64 cr3  = ActiveCr3 ();
  UINT64 cr4  = gHpRt.GuestValid ? gHpGuestState.Cr4 : HpReadCr4 ();
  UINT64 efer = gHpRt.GuestValid ? gHpGuestState.Efer : HpRdmsr (MSR_IA32_EFER);

  HpPrint ("CR0  %016lx  PG=%u WP=%u\n", cr0, !!(cr0 & CR0_PG), !!(cr0 & CR0_WP));
  HpPrint ("CR2  %016lx\n", cr2);
  HpPrint ("CR3  %016lx\n", cr3);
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
  HpPrint ("  arch [x86_64|aarch64|..] show or set [boot].target_arch\n");
  HpPrint ("  file [fsN:\\path|clear]   show, set, or clear [boot].target_file\n");
  HpPrint ("  bios [path.fd|clear]     show, set, or clear [boot].bios_image\n");
  HpPrint ("  save [path]              persist active config to hyperprobe.toml\n");
  HpPrint ("  log                      dump in-memory log ring\n");
  HpPrint ("  ui [tab]                 open UI (1..9, 0/sb, boot, smm, break, cfg, log)\n");
  HpPrint ("  smm                      Ring -2 audit + Ring -3 CSME/PSP + AMD SMU status\n");
  HpPrint ("  break                    [break] rules per ring, VTL 0/1, and Windows Session #\n");
  HpPrint ("  vtl                      show VTL 0/1 & Windows Session # tracking status\n");
  HpPrint ("  bp-vtl <0|1|any|off>     arm/clear VTL 0 or VTL 1 transition breakpoint\n");
  HpPrint ("  bp-session <0|N|any|off> arm/clear Windows Session 0 or Session # breakpoint\n");
  HpPrint ("  lspci                    bus 0 devices (CF8/CFC)\n");
  HpPrint ("  boot [target]            boot configured target (or picker)\n");
  HpPrint ("  r | g | t | devirt       guest regs / continue / single-step / clean devirt\n");
  HpPrint ("  exit                     return to the UEFI shell\n");
  HpPrint ("  reset                    cold reset\n");
  HpPrint ("  linux: lx-tasks lx-cred <pid> lx-mods lx-syscalls lx-lsm   (frozen guest)\n");
  HpPrint ("  win:   nt-kuser nt-procs                                   (frozen guest)\n");
}

/**
 * @brief Debug console.
 */
HP_CONSOLE_RESULT HpDebugConsole (IN HP_CONFIG *Cfg, IN CONST CHAR8 *Reason)
{
  CHAR8 line[160];
  CHAR8 *argv[MAX_ARGS];
  UINTN argc;
  HP_PAGING_MODE mode;
  HP_MEM_ACCESSOR guestAcc;
  HP_MEM_ACCESSOR *mem;

  HpGuestMemAccessorInit (&guestAcc);
  mem = gHpRt.GuestValid ? &guestAcc : &gHpHostIdentityAccessor;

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
    else if (!HpStrCmpA (argv[0], "r"))
      CmdRegs ();
    else if (!HpStrCmpA (argv[0], "cr"))
      CmdCr ();
    else if (!HpStrCmpA (argv[0], "msr") || !HpStrCmpA (argv[0], "msr!")) {
      UINT32 m = (UINT32)Arg (argc, argv, 1, 0);
      UINT64 val = 0;

      if (argc < 2)
        HpPrint ("usage: msr <index>\n");
      else if (argv[0][3] != '!' && !IsSafeMsr(m))
        HpPrint ("MSR 0x%x not on the safe list; use msr! (protected by safe-rdmsr)\n", m);
      else if (HpSafeRdmsr (m, &val))
        HpPrint ("MSR[0x%x] = %016lx\n", m, val);
      else
        HpPrint ("MSR[0x%x] = <#GP>\n", m);
    } else if (!HpStrCmpA (argv[0], "x")) {
      if (argc < 2)
        HpPrint ("usage: x <addr> [len]\n");
      else {
        UINT64 a = Arg (argc, argv, 1, 0);

        HpHexDump (mem, a, (UINTN)Arg (argc, argv, 2, 128), a);
      }
    } else if (!HpStrCmpA (argv[0], "v2p")) {
      HP_WALK w;

      if (argc < 2) {
        HpPrint ("usage: v2p <va> [cr3]\n");
        continue;
      }

      ActivePagingMode (&mode);
      HpPageWalk (mem, Arg (argc, argv, 2, ActiveCr3 ()), &mode, Arg (argc, argv, 1, 0), &w);
      HpPageWalkPrint (&w);
    } else if (!HpStrCmpA (argv[0], "ptmap")) {
      ActivePagingMode (&mode);

      if (argc >= 2 && !HpStrCmpA (argv[1], "kernel"))
        HpPageMapDump (mem, Arg (argc, argv, 2, ActiveCr3 ()), &mode, 0, 0, TRUE);
      else
        HpPageMapDump (mem, Arg (argc, argv, 3, ActiveCr3 ()), &mode, Arg (argc, argv, 1, 0),
                       Arg (argc, argv, 2, ~0ULL), FALSE);
    } else if (!HpStrCmpA (argv[0], "memmap"))
      HpUefiMemMapDump ();
    else if (!HpStrCmpA (argv[0], "os")) {
      HP_OS_INFO os;

      HpOsDetectScan (mem, Arg (argc, argv, 1, 0x100000), Arg (argc, argv, 2, 0x10000000), &os);
      HpOsInfoPrint (&os);
    } else if (!HpStrCmpA (argv[0], "sb"))
      HpSecureBootAudit (argc > 1 && !HpStrCmpA (argv[1], "-v"));
    else if (!HpStrCmpA (argv[0], "cfg") || !HpStrCmpA (argv[0], "targets"))
      HpConfigPrint (Cfg);
    else if (!HpStrCmpA (argv[0], "arch")) {
      if (argc < 2) {
        HpPrint ("target_arch = %s\n", Cfg->TargetArch[0] ? Cfg->TargetArch : "x86_64");
      } else if (!HpStrICmpA (argv[1], "x86_64") || !HpStrICmpA (argv[1], "x64") ||
                 !HpStrICmpA (argv[1], "aarch64") || !HpStrICmpA (argv[1], "arm64") ||
                 !HpStrICmpA (argv[1], "riscv64") || !HpStrICmpA (argv[1], "riscv32") ||
                 !HpStrICmpA (argv[1], "armv7")) {
        HpStrCpyA (Cfg->TargetArch, sizeof (Cfg->TargetArch), argv[1]);
        if (Cfg->TargetFile[0]) HpConfigParse ("", 0, Cfg);
        HpPrint ("target_arch set to %s (run 'save' to persist)\n", Cfg->TargetArch);
      } else {
        HpPrint ("unknown arch '%s' (expected x86_64|aarch64|riscv64|riscv32|armv7)\n", argv[1]);
      }
    } else if (!HpStrCmpA (argv[0], "file")) {
      if (argc < 2) {
        HpPrint ("target_file = '%ls'\n", Cfg->TargetFile[0] ? Cfg->TargetFile : L"(none)");
      } else if (!HpStrICmpA (argv[1], "clear") || !HpStrICmpA (argv[1], "none")) {
        HpConfigClearTargetFile (Cfg);
        HpPrint ("target_file cleared\n");
      } else {
        HpAsciiToWide (Cfg->TargetFile, HP_PATH_MAX, argv[1]);
        HpConfigParse ("", 0, Cfg);
        HpPrint ("target_file set to '%ls' (run 'save' to persist)\n", Cfg->TargetFile);
      }
    } else if (!HpStrCmpA (argv[0], "bios")) {
      if (argc < 2) {
        HpPrint ("bios_image  = '%ls' (host fallback: '%ls')\n",
                 Cfg->BiosImage[0] ? Cfg->BiosImage : L"(default OVMF)",
                 Cfg->HostOvmfCode[0] ? Cfg->HostOvmfCode : L"(auto)");
      } else if (!HpStrICmpA (argv[1], "clear") || !HpStrICmpA (argv[1], "default")) {
        Cfg->BiosImage[0] = 0;
        HpPrint ("bios_image reset to default OVMF\n");
      } else {
        HpAsciiToWide (Cfg->BiosImage, HP_PATH_MAX, argv[1]);
        HpPrint ("bios_image set to '%ls' (run 'save' to persist for next host launch)\n", Cfg->BiosImage);
      }
    } else if (!HpStrCmpA (argv[0], "save")) {
      if (!gHpRt.BootServices || !gBs.BootDevice) {
        HpPrint ("save requires UEFI Boot Services (pre-ExitBootServices)\n");
      } else {
        CHAR16     dstW[HP_PATH_MAX];
        EFI_HANDLE dstVol = gBs.BootDevice;
        EFI_STATUS st;

        if (argc > 1) {
          CHAR16 specW[HP_PATH_MAX];
          HpAsciiToWide (specW, HP_ARRAY_SIZE (specW), argv[1]);
          st = HpResolvePath (specW, &dstVol, dstW, HP_PATH_MAX);
        } else {
          HpStrCpyW (dstW, HP_PATH_MAX,
                     Cfg->SourcePath[0] ? Cfg->SourcePath : L"\\EFI\\HyperProbe\\hyperprobe.toml");
          st = EFI_SUCCESS;
        }
        if (!EFI_ERROR (st)) st = HpConfigSave (Cfg, dstVol, dstW);
        HpPrint ("save %ls: %s (0x%lx)\n", dstW, EFI_ERROR (st) ? "FAILED" : "OK", (UINT64)st);
      }
    } else if (!HpStrCmpA (argv[0], "log"))
      HpLogDumpRing ();
    else if (!HpStrCmpA (argv[0], "smm"))
      HpPlatformPrint ();
    else if (!HpStrCmpA (argv[0], "break")) {
      HP_BREAK_RULE r[HpRingSelCount];
      UINTN i, n = HpBreakRulesParse (Cfg, r);

      for (i = 0; i < n; i++) HpPrint ("  %-8s %-36s %s\n", HpRingSelName (r[i].Ring), r[i].Spec, r[i].Mechanism);
      HpVtlPrintStatus ();
    } else if (!HpStrCmpA (argv[0], "vtl")) {
      HpVtlPrintStatus ();
    } else if (!HpStrCmpA (argv[0], "bp-vtl")) {
      if (argc < 2)
        HpPrint ("usage: bp-vtl <0|1|any|off>\n");
      else if (!HpStrICmpA (argv[1], "off"))
        HpVtlSetBreakpoint (-1, FALSE);
      else if (!HpStrICmpA (argv[1], "any"))
        HpVtlSetBreakpoint (-1, TRUE);
      else if (!HpStrCmpA (argv[1], "0"))
        HpVtlSetBreakpoint (0, TRUE);
      else if (!HpStrCmpA (argv[1], "1"))
        HpVtlSetBreakpoint (1, TRUE);
      else
        HpPrint ("invalid VTL '%s' (expected 0, 1, any, or off)\n", argv[1]);
      HpVtlPrintStatus ();
    } else if (!HpStrCmpA (argv[0], "bp-session")) {
      if (argc < 2)
        HpPrint ("usage: bp-session <0|1|N|any|off>\n");
      else if (!HpStrICmpA (argv[1], "off")) {
        HpSessionSetBreakpoint (0, FALSE);
        HpSessionSetBreakpoint (gHpVtlSession.BreakSessionId ? gHpVtlSession.BreakSessionId : 1, FALSE);
        HpSessionSetAnyBreakpoint (FALSE);
      } else if (!HpStrICmpA (argv[1], "any")) {
        HpSessionSetAnyBreakpoint (TRUE);
      } else {
        UINT64 sid = 0;
        if (HpParseU64 (argv[1], &sid) && sid <= 65535ULL)
          HpSessionSetBreakpoint ((UINT32)sid, TRUE);
        else
          HpPrint ("invalid Session ID '%s'\n", argv[1]);
      }
      HpVtlPrintStatus ();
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
        else if (argv[1][0] == '0' || !HpStrICmpA (argv[1], "sb"))
          tab = HpTabSecureBoot;
        else if (!HpStrICmpA (argv[1], "boot"))
          tab = HpTabBoot;
        else if (!HpStrICmpA (argv[1], "cpu"))
          tab = HpTabCpu;
        else if (!HpStrICmpA (argv[1], "kern") || !HpStrICmpA (argv[1], "kernel"))
          tab = HpTabKernel;
        else if (!HpStrICmpA (argv[1], "mem") || !HpStrICmpA (argv[1], "memory"))
          tab = HpTabMemory;
        else if (!HpStrICmpA (argv[1], "smm"))
          tab = HpTabSmm;
        else if (!HpStrICmpA (argv[1], "break") || !HpStrICmpA (argv[1], "brk"))
          tab = HpTabBreakpoints;
        else if (!HpStrICmpA (argv[1], "cfg") || !HpStrICmpA (argv[1], "settings"))
          tab = HpTabSettings;
        else if (!HpStrICmpA (argv[1], "log"))
          tab = HpTabLog;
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
      if (gBs.VmmActive || gHpRt.GuestValid) return HpConsoleResume;
      HpPrint ("no guest running yet; use 'boot'\n");
    } else if (!HpStrCmpA (argv[0], "t")) {
      if (gHpRt.GuestValid) return HpConsoleSingleStep;
      HpPrint ("single-step requires a frozen guest\n");
    } else if (!HpStrCmpA (argv[0], "devirt")) {
      if (gHpRt.GuestValid) return HpConsoleDevirt;
      HpPrint ("devirt requires an active VMM guest\n");
    } else if (!HpStrCmpA (argv[0], "exit") || !HpStrCmpA (argv[0], "shell"))
      return HpConsoleExitToShell;
    else if (!HpStrCmpA (argv[0], "reset"))
      gHpRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
    else if (!HpStrNCmpA (argv[0], "lx-", 3)) {
      if (!gHpRt.GuestValid) {
        HpPrint ("%s: break into a running Linux guest first\n", argv[0]);
      } else {
        HP_LINUX_CTX lx;
        HpMemSet (&lx, 0, sizeof (lx));
        lx.Mem = mem;
        lx.Cr3 = ActiveCr3 ();
        ActivePagingMode (&lx.Mode);
        HpLxCheckControlRegs (&gHpGuestState);
        if (!HpStrCmpA (argv[0], "lx-tasks")) HpLxListTasks (&lx, (UINTN)Arg (argc, argv, 1, 64));
        else if (!HpStrCmpA (argv[0], "lx-cred")) HpLxShowCred (&lx, (UINT32)Arg (argc, argv, 1, 1));
        else if (!HpStrCmpA (argv[0], "lx-mods")) HpLxListModules (&lx);
        else if (!HpStrCmpA (argv[0], "lx-syscalls")) HpLxCheckSyscallTable (&lx, (UINTN)Arg (argc, argv, 1, 64));
        else if (!HpStrCmpA (argv[0], "lx-lsm")) HpLxShowLsmState (&lx);
      }
    } else if (!HpStrNCmpA (argv[0], "nt-", 3)) {
      if (!gHpRt.GuestValid) {
        HpPrint ("%s: break into a running Windows guest first\n", argv[0]);
      } else {
        HP_NT_CTX nt;
        HpMemSet (&nt, 0, sizeof (nt));
        ActivePagingMode (&mode);
        if (EFI_ERROR (HpNtReadKuser (mem, ActiveCr3 (), &mode, &nt))) {
          HpPrint ("KUSER_SHARED_DATA not found in guest CR3 %016lx\n", ActiveCr3 ());
        } else {
          if (gHpGuestState.Lstar != 0) HpNtFindKernelBase (mem, ActiveCr3 (), &mode, gHpGuestState.Lstar, &nt);
          if (!HpStrCmpA (argv[0], "nt-procs")) HpNtListProcesses (mem, ActiveCr3 (), &mode, &nt, 64);
        }
      }
    } else
      HpPrint ("unknown command '%s' (try help)\n", argv[0]);
  }
}
