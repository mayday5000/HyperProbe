/**
 * @file    HyperProbeMain.c
 * @brief   UEFI application entry point for HyperProbe.
 *
 * Startup flow:
 *   disable watchdog -> init log -> banner -> parse args -> boot volume ->
 *   CPU probe -> config load -> Secure Boot audit -> hotkey + platform probe ->
 *   boot policy -> HYPERPROBE: READY (+ optional SelfTest / isa-debug-exit) ->
 *   debug console / --boot / splash / UI -> optional VMM start -> boot target.
 *
 * Command-line options (UEFI shell LoadOptions):
 *   HyperProbe.efi [-c|--config <path>] [--boot <target>] [--arch <arch>]
 *                  [--file <fsN:\path>] [--bios <path.fd>] [--tui] [--console]
 *                  [--no-vmm] [--cpu] [--sb] [--selftest-vmm]
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */

#include <HyperProbe/HyperProbe.h>
#include <HyperProbe/Vmm.h>
#include <HyperProbe/Ui.h>
#include <HyperProbe/Platform.h>

EFI_HANDLE            gHpImage;
EFI_SYSTEM_TABLE     *gHpST;
EFI_BOOT_SERVICES    *gHpBS;
EFI_RUNTIME_SERVICES *gHpRT;
HP_GLOBAL             gBs;

/**
 * @brief Parsed command-line arguments.
 */
typedef struct {
    CHAR16  ConfigPath[HP_PATH_MAX];
    CHAR8   BootName[32];
    CHAR8   TargetArch[16];
    CHAR16  TargetFile[HP_PATH_MAX];
    CHAR16  BiosImage[HP_PATH_MAX];
    BOOLEAN ForceTui;
    BOOLEAN Console;
    BOOLEAN NoVmm;
    BOOLEAN CpuOnly;
    BOOLEAN SbOnly;
    BOOLEAN SelfTestVmm;
} HP_ARGS;

/* Minimal PI Spec 1.7 §13.4 EFI_MP_SERVICES_PROTOCOL prefix for pre-boot CPU count query. */
typedef struct _HP_MAIN_MP_SERVICES HP_MAIN_MP_SERVICES;
struct _HP_MAIN_MP_SERVICES {
    EFI_STATUS (EFIAPI *GetNumberOfProcessors)(HP_MAIN_MP_SERVICES *This, UINTN *NumProcs, UINTN *NumEnabled);
};

STATIC EFI_GUID gHpMainMpServicesGuid = {
    0x3FDDA605u, 0xA76Eu, 0x4F46u, {0xAD, 0x29, 0x12, 0xF4, 0x53, 0x1B, 0x3D, 0x08}
};

STATIC UINT32 QueryEnabledCpuCount(VOID)
{
    HP_MAIN_MP_SERVICES *mp = NULL;
    UINTN total = 1, enabled = 1;

    if (gHpBS == NULL || !gHpRt.BootServices) {
        return 1;
    }

    if (!EFI_ERROR(gHpBS->LocateProtocol(&gHpMainMpServicesGuid, NULL, (VOID **)&mp)) && mp != NULL) {
        if (!EFI_ERROR(mp->GetNumberOfProcessors(mp, &total, &enabled)) && enabled > 0) {
            return (UINT32)enabled;
        }
    }

    return 1;
}

STATIC EFI_EVENT gExitBootServicesEvent = NULL;

STATIC VOID EFIAPI OnExitBootServices(IN EFI_EVENT Event, IN VOID *Context)
{
    (VOID)Event;
    (VOID)Context;
    gHpRt.BootServices = FALSE;
    gHpUiActive        = FALSE;
}

/**
 * @brief Skip whitespace in a wide-string command line.
 *
 * @param s    Current position.
 * @param end  One-past-the-end pointer.
 * @return New position after whitespace.
 */
STATIC CHAR16 *SkipWhitespace(CHAR16 *s, CHAR16 *end)
{
    while (s < end && (*s == L' ' || *s == L'\t')) {
        s++;
    }

    return s;
}

/**
 * @brief Extract the next whitespace-delimited token.
 *
 * @param s        Current position (updated on return).
 * @param end      One-past-the-end pointer.
 * @param tok      Output buffer (NUL-terminated).
 * @param tokSize  Size of the output buffer in characters.
 * @return Number of characters written (excluding NUL), or 0 if none.
 */
STATIC UINTN ExtractToken(CHAR16 **s, CHAR16 *end, CHAR16 *tok, UINTN tokSize)
{
    UINTN n = 0;
    CHAR16 *p;

    if (s == NULL || *s == NULL || tok == NULL || tokSize == 0) {
        return 0;
    }

    p = SkipWhitespace(*s, end);

    while (p < end && *p != L'\0' && *p != L' ' && *p != L'\t' && n + 1 < tokSize) {
        tok[n++] = *p++;
    }

    tok[n] = L'\0';
    *s = p;
    return n;
}

/**
 * @brief Parse LoadOptions into the argument structure.
 *
 * Handles the common UEFI shell convention where the first token is the
 * image name. Unknown options produce a warning but do not abort.
 *
 * @param args  Output argument structure (zeroed by the caller).
 */
STATIC VOID ParseArguments(HP_ARGS *args)
{
    EFI_LOADED_IMAGE_PROTOCOL *loadedImage = NULL;
    CHAR16 *cursor;
    CHAR16 *end;
    CHAR16  token[HP_PATH_MAX];
    UINTN   len;
    BOOLEAN firstToken = TRUE;

    if (args == NULL) {
        return;
    }

    HpMemSet(args, 0, sizeof(*args));

    if (EFI_ERROR(gHpBS->HandleProtocol(gHpImage,
                                        &gHpLoadedImageGuid,
                                        (VOID **)&loadedImage)) ||
        loadedImage->LoadOptions == NULL) {
        return;
    }

    cursor = (CHAR16 *)loadedImage->LoadOptions;
    end = cursor + (loadedImage->LoadOptionsSize / sizeof(CHAR16));

    while (cursor < end && *cursor != L'\0') {
        len = ExtractToken(&cursor, end, token, HP_PATH_MAX);

        if (len == 0) {
            break;
        }

        /* Skip the image name that the shell usually places first. */
        if (firstToken) {
            firstToken = FALSE;

            if (HpEndsWithIW(token, L".efi") ||
                HpStrICmpW(token, L"HyperProbe") == 0) {
                continue;
            }
        }

        if (HpStrICmpW(token, L"-c") == 0 ||
            HpStrICmpW(token, L"--config") == 0 ||
            HpStrICmpW(token, L"--boot") == 0 ||
            HpStrICmpW(token, L"--arch") == 0 ||
            HpStrICmpW(token, L"--file") == 0 ||
            HpStrICmpW(token, L"--bios") == 0) {
            BOOLEAN isBoot = (HpStrICmpW(token, L"--boot") == 0);
            BOOLEAN isArch = (HpStrICmpW(token, L"--arch") == 0);
            BOOLEAN isFile = (HpStrICmpW(token, L"--file") == 0);
            BOOLEAN isBios = (HpStrICmpW(token, L"--bios") == 0);

            len = ExtractToken(&cursor, end, token, HP_PATH_MAX);

            if (len == 0) {
                continue;
            }

            if (isBoot) {
                HpWideToAscii(args->BootName, sizeof(args->BootName), token);
            } else if (isArch) {
                HpWideToAscii(args->TargetArch, sizeof(args->TargetArch), token);
            } else if (isFile) {
                HpStrCpyW(args->TargetFile, HP_PATH_MAX, token);
            } else if (isBios) {
                HpStrCpyW(args->BiosImage, HP_PATH_MAX, token);
            } else {
                HpStrCpyW(args->ConfigPath, HP_PATH_MAX, token);
            }
        } else if (HpStrICmpW(token, L"--tui") == 0) {
            args->ForceTui = TRUE;
        } else if (HpStrICmpW(token, L"--console") == 0) {
            args->Console = TRUE;
        } else if (HpStrICmpW(token, L"--no-vmm") == 0) {
            args->NoVmm = TRUE;
        } else if (HpStrICmpW(token, L"--cpu") == 0) {
            args->CpuOnly = TRUE;
        } else if (HpStrICmpW(token, L"--sb") == 0) {
            args->SbOnly = TRUE;
        } else if (HpStrICmpW(token, L"--selftest-vmm") == 0) {
            args->SelfTestVmm = TRUE;
        } else {
            HP_WARN("ignoring unknown argument '%ls'\n", token);
        }
    }
}

/**
 * @brief Print the HyperProbe banner.
 */
STATIC VOID PrintBanner(VOID)
{
    HpPrint("  _  _                    ___         _         \n");
    HpPrint(" | || |_  _ _ __  ___ _ _| _ \\_ _ ___| |__  ___ \n");
    HpPrint(" | __ | || | '_ \\/ -_) '_|  _/ '_/ _ \\ '_ \\/ -_)\n");
    HpPrint(" |_||_|\\_, | .__/\\___|_| |_| |_| \\___/_.__/\\___|\n");
    HpPrint("       |__/|_|                                  \n");
    HpPrint("\n");
}

/**
 * @brief UEFI application entry point.
 *
 * @param ImageHandle  Image handle for this application.
 * @param SystemTable  Pointer to the EFI System Table.
 * @return EFI_SUCCESS on clean exit, or an error status.
 */
EFI_STATUS
EFIAPI
UefiMain(IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable)
{
    HP_ARGS          args;
    EFI_STATUS       status;
    HP_TARGET       *target = NULL;
    EFI_HANDLE       volume = NULL;
    CHAR16           path[HP_PATH_MAX];
    BOOLEAN          interrupted = FALSE;
    CONST CHAR8     *why = "user request";
    BOOLEAN          skipDefault = FALSE;
    HP_BOOT_DECISION decision;
    HP_BREAK_RULE    rules[HpRingSelCount];

    gHpImage = ImageHandle;
    gHpST    = SystemTable;
    gHpBS    = SystemTable->BootServices;
    gHpRT    = SystemTable->RuntimeServices;

    HpMemSet(&gBs, 0, sizeof(gBs));
    HpMemSet(&decision, 0, sizeof(decision));
    HpMemSet(rules, 0, sizeof(rules));

    /* Disable the 5-minute UEFI watchdog and register ExitBootServices transition hook. */
    gHpBS->SetWatchdogTimer(0, 0, 0, NULL);
    if (gHpBS->CreateEvent != NULL) {
        gHpBS->CreateEvent(EVT_SIGNAL_EXIT_BOOT_SERVICES,
                           TPL_NOTIFY,
                           OnExitBootServices,
                           NULL,
                           &gExitBootServicesEvent);
    }
    HpLogInit(HP_SINK_CONOUT | HP_SINK_DEBUGCON | HP_SINK_MEMRING, 0, HpLogInfo);

    PrintBanner();
    ParseArguments(&args);

    HpGetBootVolume(&gBs.BootDevice, gBs.ImageDir, HP_PATH_MAX);
    HpConnectAllControllers();
    HpPrint("firmware : %ls rev 0x%x, UEFI %u.%u\n",
            gHpST->FirmwareVendor,
            gHpST->FirmwareRevision,
            gHpST->Hdr.Revision >> 16,
            (gHpST->Hdr.Revision & 0xFFFF) / 10);
    HpPrint("image    : %ls\n", gBs.ImageDir);

    /* Log loaded image base for GDB symbol loading (tools/gdb/hyperprobe.gdb). */
    {
        EFI_LOADED_IMAGE_PROTOCOL *li = NULL;

        if (!EFI_ERROR(gHpBS->HandleProtocol(gHpImage, &gHpLoadedImageGuid, (VOID **)&li)) && li != NULL) {
            HP_INFO("image base %lx size %lx\n", (UINT64)(UINTN)li->ImageBase, li->ImageSize);
        }
    }

    /* CPU and virtualization feature probe + real SMP processor count. */
    HpCpuProbe(&gBs.Cpu);
    gHpRt.VcpuCount = QueryEnabledCpuCount();
    HpCpuPrint(&gBs.Cpu);

    if (args.CpuOnly) {
        HpVmmReportCapabilities(&gBs.Cpu);
        return EFI_SUCCESS;
    }

    /* Configuration: defaults first, then load hyperprobe.toml. */
    HpConfigDefaults(&gBs.Config);
    status = HpConfigLoad(&gBs.Config, args.ConfigPath[0] != L'\0' ? args.ConfigPath : NULL);

    if (EFI_ERROR(status)) {
        HpPrint("config   : no hyperprobe.toml found (%lx) - UI/TUI picker will be used\n", status);
    }

    if (args.TargetArch[0] != '\0') {
        HpStrCpyA(gBs.Config.TargetArch, sizeof(gBs.Config.TargetArch), args.TargetArch);
    }

    if (args.TargetFile[0] != L'\0') {
        HpStrCpyW(gBs.Config.TargetFile, HP_PATH_MAX, args.TargetFile);
        HpConfigParse("", 0, &gBs.Config); /* synthesize/update attached target */
    }

    if (args.BiosImage[0] != L'\0') {
        HpStrCpyW(gBs.Config.BiosImage, HP_PATH_MAX, args.BiosImage);
    }

    HpLogInit(gBs.Config.LogSinks, gBs.Config.SerialPort, gBs.Config.LogLevel);
    HpConfigPrint(&gBs.Config);

    if (args.ForceTui) {
        gBs.Config.ShowTui = TRUE;
    }

    if (args.NoVmm) {
        gBs.Config.Backend = HpVmmOff;
    }

    /* Secure Boot audit. */
    if (gBs.Config.SbAudit || args.SbOnly) {
        HpSecureBootAudit(args.SbOnly);
    }

    if (args.SbOnly) {
        return EFI_SUCCESS;
    }

    /* Install pre-boot break-in hotkey, probe SMM/CSME/AMD SMU, evaluate boot policy. */
    HpBreakInInstallUefiHotkey(&gBs.Config);
    HpPlatformProbe(&gBs.Cpu);
    HpPlatformPrint();
    HpBreakRulesParse(&gBs.Config, rules);
    HpVtlApplyConfig(&gBs.Config);
    HpBootPolicyEvaluate(&gBs.Config, &gBs.Cpu, &decision);

    /* Smoke-test marker and optional built-in self test (CI via isa-debug-exit). */
    HpPrint("\nHYPERPROBE: READY\n");
    HP_INFO("HYPERPROBE: READY cpu=%s vmx=%u svm=%u\n",
            gBs.Cpu.VendorStr,
            gBs.Cpu.VmxSupported,
            gBs.Cpu.SvmSupported);

    if (gBs.Config.SelfTest || gBs.Config.SelfTestVmm || args.SelfTestVmm) {
        UINTN failed = HpSelfTest();

        HpPrint("HYPERPROBE: SELFTEST %s (%u failed)\n", failed ? "FAIL" : "PASS", (UINT32)failed);
        if (gBs.Config.SelfTestVmm || args.SelfTestVmm) {
            UINTN vmmFailed = HpVmmRunLiveSelfTest();
            HpPrint("HYPERPROBE: VMM_SELFTEST %s (%u failed)\n", vmmFailed ? "FAIL" : "PASS", (UINT32)vmmFailed);
            failed += vmmFailed;
        }
        HpOut8(HP_QEMU_DEBUG_EXIT_PORT, failed ? 1 : 0);
    }

    /* Main boot / UI / console loop. */
    for (;;) {
        if (args.Console || HpBreakInPending()) {
            HP_CONSOLE_RESULT cr;

            HpBreakInClear();
            args.Console = FALSE;
            cr = HpDebugConsole(&gBs.Config, why);
            why = "user request";

            if (cr == HpConsoleExitToShell) {
                return EFI_SUCCESS;
            }
        }

        volume = NULL;
        path[0] = L'\0';

        /* 1) Explicit --boot <name>, 2) policy-approved default, 3) UI/TUI picker. */
        target = args.BootName[0] != L'\0'
                     ? HpConfigFindTarget(&gBs.Config, args.BootName)
                     : ((skipDefault || decision.ShowUi) ? NULL : decision.Target);
        args.BootName[0] = '\0';

        if (target != NULL && !gBs.Config.ShowTui) {
            CONST CHAR16 *spec = target->Path[0] != L'\0' ? target->Path : target->Kernel;

            status = HpTuiSplash(&gBs.Cpu, &gBs.Config, gBs.Config.TimeoutSec, &interrupted);

            if (status == EFI_ABORTED) {
                return EFI_SUCCESS;
            }

            if (interrupted || HpBreakInPending()) {
                args.Console = TRUE;
                continue;
            }

            if (status != EFI_NOT_READY &&
                EFI_ERROR(HpResolvePath(spec, &volume, path, HP_PATH_MAX))) {
                HP_ERR("cannot resolve target path %ls\n", spec);
                volume = NULL;
            }
        }

        if (volume == NULL && gBs.Config.UiMode == HpUiNever && !args.ForceTui) {
            status = HpTuiPickTarget(&volume, path, HP_PATH_MAX);

            if (status == EFI_ABORTED) {
                return EFI_SUCCESS;
            }

            if (status == EFI_NOT_READY) {
                args.Console = gBs.WantConsole;
                gBs.WantConsole = FALSE;
                continue;
            }

            if (EFI_ERROR(status)) {
                args.Console = TRUE;
                continue;
            }

            target = NULL;
        } else if (volume == NULL) {
            HP_UI_RESULT uiResult = HpUiRun(&gBs.Config,
                                            HpUiCtxPreBoot,
                                            skipDefault ? why : decision.Text,
                                            HpTabBoot,
                                            &volume,
                                            path,
                                            HP_PATH_MAX,
                                            &target);
            decision.ShowUi = TRUE;

            if (uiResult == HpUiResultShell) {
                return EFI_SUCCESS;
            }

            if (uiResult != HpUiResultBoot || volume == NULL) {
                args.Console = TRUE;
                continue;
            }

            HpBreakRulesParse(&gBs.Config, rules);
        }

        /* Optional pre-launch break: [break] ring_1 = "vmm-launch". */
        if (gBs.Config.Backend != HpVmmOff &&
            rules[HpRingSelM1].Enabled &&
            HpStrCmpA(rules[HpRingSelM1].Kind, "vmm-launch") == 0) {
            EFI_HANDLE v2 = volume;
            HP_TARGET *t2 = target;

            HpStageSet(HpStageVmmInit);

            if (HpUiRun(&gBs.Config,
                        HpUiCtxPreBoot,
                        "break: ring -1 vmm-launch (before first VMLAUNCH/VMRUN)",
                        HpTabBreakpoints,
                        &v2,
                        path,
                        HP_PATH_MAX,
                        &t2) == HpUiResultShell) {
                return EFI_SUCCESS;
            }
        }

        /* Capture GOP framebuffer before guest ExitBootServices so runtime break-in UI works. */
        HpUiCaptureFramebuffer();

        /* Start the hypervisor if enabled. */
        if (gBs.Config.Backend != HpVmmOff) {
            HpStageSet(HpStageVmmInit);
            status = HpVmmStart(&gBs.Config, &gBs.Cpu);

            if (!EFI_ERROR(status)) {
                CONST CHAR8 *sel = HpVmmSelectBackend(&gBs.Cpu, gBs.Config.Backend);
                HpStageSet(HpStageVirtOn);
                gHpRt.Ring = (sel != NULL && HpStrICmpA(sel, "SVM") == 0) ? HpRingSvmHost : HpRingVmxRoot;
                gBs.VmmActive = TRUE;
            } else {
                HP_WARN("VMM not started (%lx): booting target WITHOUT virtualization\n", status);
            }
        }

        HpBootCounterBegin();
        HpStageSet((target != NULL && target->Kind == HpKindKernel)
                       ? HpStageGuestEarlyKernel
                       : HpStageGuestBootloader);
        status = HpBootTarget(volume, path, target, &gBs.Config);
        HpStageSet(HpStageFirmwareShell);
        HP_ERR("boot of %ls returned %lx\n", path, status);

        args.Console = TRUE;
        why = "boot failed";
        skipDefault = TRUE;
    }
}
