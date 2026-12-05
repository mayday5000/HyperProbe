/** @file
  HyperProbeMain.c - UEFI application entry point.

  Usage (UEFI shell):
    HyperProbe.efi [-c <cfg>] [--boot <target>] [--tui] [--console] [--no-vmm]
                  [--cpu] [--sb]

  Phase-1 flow: banner -> CPU/VT probe -> config -> Secure Boot audit ->
  hotkey -> target selection (config or TUI) -> [VMM start: phase 2] ->
  boot target -> if it returns, drop into the hp> console. "exit" in the
  console returns to the UEFI shell.

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>
#include <HyperProbe/Vmm.h>
#include <HyperProbe/Ui.h>
#include <HyperProbe/Platform.h>

EFI_HANDLE gHpImage;
EFI_SYSTEM_TABLE *gHpST;
EFI_BOOT_SERVICES *gHpBS;
EFI_RUNTIME_SERVICES *gHpRT;
HP_GLOBAL gBs;

typedef struct {
  CHAR16 ConfigPath[HP_PATH_MAX];
  CHAR8 BootName[32];
  BOOLEAN ForceTui, Console, NoVmm, CpuOnly, SbOnly;
} HP_ARGS;

STATIC VOID ParseArgs (HP_ARGS *A)
{
  EFI_LOADED_IMAGE_PROTOCOL *li = NULL;
  CHAR16 *s, *end;
  CHAR16 tok[HP_PATH_MAX];
  UINTN n;
  BOOLEAN first = TRUE;
  HpMemSet (A, 0, sizeof (*A));
  if (EFI_ERROR (gHpBS->HandleProtocol (gHpImage, &gHpLoadedImageGuid, (VOID **)&li)) || !li->LoadOptions) return;
  s = (CHAR16 *)li->LoadOptions;
  end = s + li->LoadOptionsSize / sizeof (CHAR16);
  while (s < end && *s) {
    while (s < end && (*s == L' ' || *s == L'\t')) s++;
    for (n = 0; s < end && *s && *s != L' ' && *s != L'\t' && n + 1 < HP_PATH_MAX; s++) tok[n++] = *s;
    tok[n] = 0;
    if (!n) break;
    if (first) {
      first = FALSE;
      if (HpEndsWithIW (tok, L".efi") || HpStrICmpW (tok, L"HyperProbe") == 0) continue;
    }
    if (!HpStrICmpW (tok, L"-c") || !HpStrICmpW (tok, L"--config") || !HpStrICmpW (tok, L"--boot")) {
      BOOLEAN isBoot = !HpStrICmpW (tok, L"--boot");
      while (s < end && *s == L' ') s++;
      for (n = 0; s < end && *s && *s != L' ' && n + 1 < HP_PATH_MAX; s++) tok[n++] = *s;
      tok[n] = 0;
      if (isBoot)
        HpWideToAscii (A->BootName, sizeof (A->BootName), tok);
      else
        HpStrCpyW (A->ConfigPath, HP_PATH_MAX, tok);
    } else if (!HpStrICmpW (tok, L"--tui"))
      A->ForceTui = TRUE;
    else if (!HpStrICmpW (tok, L"--console"))
      A->Console = TRUE;
    else if (!HpStrICmpW (tok, L"--no-vmm"))
      A->NoVmm = TRUE;
    else if (!HpStrICmpW (tok, L"--cpu"))
      A->CpuOnly = TRUE;
    else if (!HpStrICmpW (tok, L"--sb"))
      A->SbOnly = TRUE;
    else
      HP_WARN ("ignoring unknown argument '%ls'\n", tok);
  }
}

STATIC VOID Banner (VOID)
{
  HpPrint ("\n");
  HpPrint ("  ____              _   ____                       \n");
  HpPrint (" | __ )  ___   ___ | |_/ ___|  ___ ___  _ __   ___ \n");
  HpPrint (" |  _ \\ / _ \\ / _ \\| __\\___ \\ / __/ _ \\| '_ \\ / _ \\\n");
  HpPrint (" | |_) | (_) | (_) | |_ ___) | (_| (_) | |_) |  __/\n");
  HpPrint (" |____/ \\___/ \\___/ \\__|____/ \\___\\___/| .__/ \\___|\n");
  HpPrint ("   boot & kernel introspection VMM      |_|  v%s\n\n", HP_VERSION_STR);
}

EFI_STATUS EFIAPI UefiMain (IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable)
{
  HP_ARGS args;
  EFI_STATUS st;
  HP_TARGET *tgt = NULL;
  EFI_HANDLE vol = NULL;
  CHAR16 path[HP_PATH_MAX];
  BOOLEAN interrupted = FALSE;
  CONST CHAR8 *why;
  BOOLEAN skipDefault;
  HP_BOOT_DECISION dec;
  HP_BREAK_RULE rules[HpRingSelCount];

  gHpImage = ImageHandle;
  gHpST = SystemTable;
  gHpBS = SystemTable->BootServices;
  gHpRT = SystemTable->RuntimeServices;
  HpMemSet (&gBs, 0, sizeof (gBs));
  gHpBS->SetWatchdogTimer (0, 0, 0, NULL); /* we may sit in the console */
  HpLogInit (HP_SINK_CONOUT | HP_SINK_DEBUGCON | HP_SINK_MEMRING, 0, HpLogInfo);

  Banner ();
  ParseArgs (&args);
  HpGetBootVolume (&gBs.BootDevice, gBs.ImageDir, HP_PATH_MAX);
  HpPrint ("firmware : %ls rev 0x%x, UEFI %u.%u\n", gHpST->FirmwareVendor, gHpST->FirmwareRevision,
           gHpST->Hdr.Revision >> 16, (gHpST->Hdr.Revision & 0xFFFF) / 10);
  HpPrint ("image    : %ls\n", gBs.ImageDir);
  {
    EFI_LOADED_IMAGE_PROTOCOL *li = NULL; /* for gdb: hp-load <base> (tools/gdb/hyperprobe.gdb) */
    if (!EFI_ERROR (gHpBS->HandleProtocol (gHpImage, &gHpLoadedImageGuid, (VOID **)&li)) && li)
      HP_INFO ("image base %lx size %lx\n", (UINT64)(UINTN)li->ImageBase, li->ImageSize);
  }

  HpCpuProbe (&gBs.Cpu);
  HpCpuPrint (&gBs.Cpu);
  if (args.CpuOnly) {
    HpVmmReportCapabilities (&gBs.Cpu);
    return EFI_SUCCESS;
  }

  HpConfigDefaults (&gBs.Config);
  st = HpConfigLoad (&gBs.Config, args.ConfigPath[0] ? args.ConfigPath : NULL);
  if (EFI_ERROR (st)) HpPrint ("config   : no hyperprobe.toml found (%lx) - TUI picker will be used\n", st);
  HpLogInit (gBs.Config.LogSinks, gBs.Config.SerialPort, gBs.Config.LogLevel);
  HpConfigPrint (&gBs.Config);
  if (args.ForceTui) gBs.Config.ShowTui = TRUE;
  if (args.NoVmm) gBs.Config.Backend = HpVmmOff;

  if (gBs.Config.SbAudit || args.SbOnly) HpSecureBootAudit (args.SbOnly);
  if (args.SbOnly) return EFI_SUCCESS;

  HpBreakInInstallUefiHotkey (&gBs.Config);
  HpPlatformProbe (&gBs.Cpu);
  HpPlatformPrint ();
  HpBreakRulesParse (&gBs.Config, rules);
  HpBootPolicyEvaluate (&gBs.Config, &gBs.Cpu, &dec);
  why = "user request";
  skipDefault = FALSE;
  HpPrint ("\nHYPERPROBE: READY\n"); /* smoke-test marker */
  HP_INFO ("HYPERPROBE: READY cpu=%s vmx=%u svm=%u\n", gBs.Cpu.VendorStr, gBs.Cpu.VmxSupported, gBs.Cpu.SvmSupported);
  if (gBs.Config.SelfTest) {
    /* CI path: report and leave QEMU through isa-debug-exit (no-op on hardware: port 0xF4 is unused). */
    UINTN failed = HpSelfTest ();
    HpPrint ("HYPERPROBE: SELFTEST %s (%u failed)\n", failed ? "FAIL" : "PASS", (UINT32)failed);
    HpOut8 (HP_QEMU_DEBUG_EXIT_PORT, failed ? 1 : 0); /* QEMU exit code 1 = pass, 3 = fail */
  }

  for (;;) {
    if (args.Console || HpBreakInPending ()) {
      HP_CONSOLE_RESULT r;
      HpBreakInClear ();
      args.Console = FALSE;
      r = HpDebugConsole (&gBs.Config, why);
      why = "user request";
      if (r == HpConsoleExitToShell) return EFI_SUCCESS;
    }

    /* 1) --boot <name>, 2) policy-approved default (splash + timeout), 3) zensmu UI. */
    tgt = args.BootName[0] ? HpConfigFindTarget (&gBs.Config, args.BootName)
                           : ((skipDefault || dec.ShowUi) ? NULL : dec.Target);
    args.BootName[0] = 0;
    vol = NULL;
    if (tgt && !gBs.Config.ShowTui) {
      CONST CHAR16 *spec = tgt->Path[0] ? tgt->Path : tgt->Kernel;
      st = HpTuiSplash (&gBs.Cpu, &gBs.Config, gBs.Config.TimeoutSec, &interrupted);
      if (st == EFI_ABORTED) return EFI_SUCCESS; /* Esc: back to shell */
      if (interrupted || HpBreakInPending ()) {
        args.Console = TRUE;
        continue;
      }
      if (st == EFI_NOT_READY) { /* user chose [B]rowse */
      } else if (EFI_ERROR (HpResolvePath (spec, &vol, path, HP_PATH_MAX))) {
        HP_ERR ("cannot resolve target path %ls\n", spec);
        vol = NULL;
      }
    }
    if (!vol && gBs.Config.UiMode == HpUiNever && !args.ForceTui) {
      st = HpTuiPickTarget (&vol, path, HP_PATH_MAX); /* legacy text picker */
      if (st == EFI_ABORTED) return EFI_SUCCESS;
      if (st == EFI_NOT_READY) {
        args.Console = gBs.WantConsole;
        gBs.WantConsole = FALSE;
        continue;
      }
      if (EFI_ERROR (st)) {
        args.Console = TRUE;
        continue;
      }
      tgt = NULL;
    } else if (!vol) {
      HP_UI_RESULT ur =
          HpUiRun (&gBs.Config, HpUiCtxPreBoot, skipDefault ? why : dec.Text, HpTabBoot, &vol, path, HP_PATH_MAX, &tgt);
      dec.ShowUi = TRUE; /* stay in the UI after a failed boot */
      if (ur == HpUiResultShell) return EFI_SUCCESS;
      if (ur != HpUiResultBoot || !vol) {
        args.Console = TRUE;
        continue;
      }
      HpBreakRulesParse (&gBs.Config, rules); /* staged break options may have changed */
    }

    /* [break] ring_1 = "vmm-launch": stop before the first VMLAUNCH/VMRUN. Pre-launch the
       UI still has boot services; in phase 2 this becomes a VMX-root/SVM-host break. */
    if (gBs.Config.Backend != HpVmmOff && rules[HpRingSelM1].Enabled &&
        !HpStrCmpA (rules[HpRingSelM1].Kind, "vmm-launch")) {
      EFI_HANDLE v2 = vol;
      HP_TARGET *t2 = tgt;
      HpStageSet (HpStageVmmInit);
      if (HpUiRun (&gBs.Config, HpUiCtxPreBoot, "break: ring -1 vmm-launch (before first VMLAUNCH/VMRUN)",
                   HpTabBreakpoints, &v2, path, HP_PATH_MAX, &t2) == HpUiResultShell)
        return EFI_SUCCESS;
    }

    if (gBs.Config.Backend != HpVmmOff) {
      HpStageSet (HpStageVmmInit);
      st = HpVmmStart (&gBs.Config, &gBs.Cpu);
      if (!EFI_ERROR (st)) {
        HpStageSet (HpStageVirtOn);
        gHpRt.Ring = gBs.Cpu.SvmSupported ? HpRingSvmHost : HpRingVmxRoot;
      }
      if (EFI_ERROR (st)) HP_WARN ("VMM not started (%lx): booting target WITHOUT virtualization\n", st);
    }

    HpBootCounterBegin (); /* cleared by the guest-side success hook */
    HpStageSet (HpStageGuestBootloader);
    st = HpBootTarget (vol, path, tgt, &gBs.Config);
    HpStageSet (HpStageFirmwareShell);
    HP_ERR ("boot of %ls returned %lx\n", path, st);
    args.Console = TRUE; /* fall into console */
    why = "boot failed";
    skipDefault = TRUE; /* don't loop on a bad default */
  }
}
