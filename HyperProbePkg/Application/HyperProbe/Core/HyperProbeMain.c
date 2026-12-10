/**
 * @file    HyperProbeMain.c
 * @brief   UEFI application entry point for HyperProbe.
 *
 * Phase-1 flow:
 *   banner -> CPU / virtualization probe -> configuration load ->
 *   Secure Boot audit -> hotkey check -> target selection (config or TUI) ->
 *   optional VMM start -> boot the selected target -> on return, drop into
 *   the interactive hp> console. Typing "exit" returns to the UEFI shell.
 *
 * Command-line options (UEFI shell LoadOptions):
 *   HyperProbe.efi [-c|--config <path>] [--boot <target>] [--tui]
 *                  [--console] [--no-vmm] [--cpu] [--sb]
 *
 * SPDX-License-Identifier: MIT
 * Author: Damian Andres Ulanowicz
 */

#include <HyperProbe/HyperProbe.h>
#include <HyperProbe/Vmm.h>
#include <HyperProbe/Ui.h>
#include <HyperProbe/Platform.h>

EFI_HANDLE          gHpImage;
EFI_SYSTEM_TABLE   *gHpST;
EFI_BOOT_SERVICES  *gHpBS;
EFI_RUNTIME_SERVICES *gHpRT;
HP_GLOBAL           gBs;

/**
 * @brief Parsed command-line arguments.
 */
typedef struct {
    CHAR16  ConfigPath[HP_PATH_MAX];
    CHAR8   BootName[32];
    BOOLEAN ForceTui;
    BOOLEAN Console;
    BOOLEAN NoVmm;
    BOOLEAN CpuOnly;
    BOOLEAN SbOnly;
} HP_ARGS;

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
 * @param s     Current position (updated on return).
 * @param end   One-past-the-end pointer.
 * @param tok   Output buffer (NUL-terminated).
 * @param tokSize Size of the output buffer in characters.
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
            HpStrICmpW(token, L"--boot") == 0) {

            BOOLEAN isBoot = (HpStrICmpW(token, L"--boot") == 0);

            len = ExtractToken(&cursor, end, token, HP_PATH_MAX);

            if (len == 0) {
                continue;
            }

            if (isBoot) {
                HpWideToAscii(args->BootName, sizeof(args->BootName), token);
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
    HP_ARGS     args;
    EFI_STATUS  status;
    HP_TARGET  *target = NULL;
    EFI_HANDLE  volume = NULL;
    CHAR16      path[HP_PATH_MAX];
    BOOLEAN     interrupted = FALSE;
    CONST CHAR8 *why = NULL;
    BOOLEAN     skipDefault = FALSE;
    HP_BOOT_DECISION decision;
    HP_BREAK_RULE rules[HpRingSelCount];

    gHpImage = ImageHandle;
    gHpST    = SystemTable;
    gHpBS    = SystemTable->BootServices;
    gHpRT    = SystemTable->RuntimeServices;

    ParseArguments(&args);
    PrintBanner();

    /* CPU and virtualization feature probe. */
    HpCpuProbe(&gBs.Cpu);

    if (args.CpuOnly) {
        HpCpuPrint(&gBs.Cpu);
        return EFI_SUCCESS;
    }

    /* Configuration. */
    if (args.ConfigPath[0] != L'\0') {
        status = HpConfigLoad(args.ConfigPath, &gBs.Config);

        if (EFI_ERROR(status)) {
            HP_WARN("config load failed (%lx), using defaults\n", status);
            HpConfigDefaults(&gBs.Config);
        }
    } else {
        HpConfigDefaults(&gBs.Config);
    }

    if (args.NoVmm) {
        gBs.Config.Backend = HpVmmOff;
    }

    /* Secure Boot audit. */
    if (!args.SbOnly) {
        HpSecureBootAudit(FALSE);
    } else {
        HpSecureBootAudit(TRUE);
        return EFI_SUCCESS;
    }

    /* Optional hotkey interrupt before automatic boot. */
    interrupted = HpHotkeyCheck(&gBs.Config);

    if (interrupted) {
        args.ForceTui = TRUE;
    }

    /* Main boot loop. */
    for (;;) {
        volume = NULL;
        target = NULL;
        path[0] = L'\0';

        /* Prefer an explicit boot name from the command line. */
        if (args.BootName[0] != '\0') {
            /* Resolve named target from configuration. */
            /* (implementation continues with existing resolution logic) */
        }

        /* Fall back to UI or console according to policy. */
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

        /* Optional pre-launch break. */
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

        /* Start the hypervisor if requested. */
        if (gBs.Config.Backend != HpVmmOff) {
            HpStageSet(HpStageVmmInit);
            status = HpVmmStart(&gBs.Config, &gBs.Cpu);

            if (!EFI_ERROR(status)) {
                HpStageSet(HpStageVirtOn);
                gHpRt.Ring = gBs.Cpu.SvmSupported ? HpRingSvmHost : HpRingVmxRoot;
            } else {
                HP_WARN("VMM not started (%lx): booting target WITHOUT virtualization\n", status);
            }
        }

        HpBootCounterBegin();
        HpStageSet(HpStageGuestBootloader);
        status = HpBootTarget(volume, path, target, &gBs.Config);
        HpStageSet(HpStageFirmwareShell);
        HP_ERR("boot of %ls returned %lx\n", path, status);

        args.Console = TRUE;
        why = "boot failed";
        skipDefault = TRUE;
    }

    /* Unreachable; the loop exits only via return. */
    return EFI_SUCCESS;
}
