/** @file
  BootPolicy.c - decide between auto-boot and the menu UI ([ui].mode).

    always : always show the boot menu (targets + hardware overview).
    auto   : boot the configured target after [boot].timeout (splash); the
             UI is forced when something is wrong (see HP_UI_WHY).
    never  : never show it proactively - only when nothing can be booted.

  Forced reasons (checked in this order): menu key held at startup, crash
  loop (boot counter), CPU without usable virtualization (while a backend is
  requested), no default target, file missing, file invalid (magic check),
  Secure Boot on + unsigned EFI target. Secure Boot verification failures
  at LoadImage time come back to HyperProbeMain, which re-enters the UI.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Parsers.h>
#include <HyperProbe/Ui.h>
#include <HyperProbe/Vmm.h>

/* -------------------------------------------------------------------------- */
/* BootPolicy                                                                 */
/* -------------------------------------------------------------------------- */

STATIC CONST CHAR16 kBootCountVar[] = L"HyperProbeBootCount";

enum {
  VAR_NV_BS_RT = (0x1 | 0x2 | 0x4)
};

/**
 * @brief Hp Ui Why Name.
 */
CONST CHAR8 *HpUiWhyName (HP_UI_WHY W)
{
  STATIC CONST CHAR8 *N[] = {"none",
                             "ui.mode=always",
                             "no OS configured",
                             "configured file missing",
                             "configured file invalid",
                             "Secure Boot check",
                             "CPU lacks VT-x/SVM",
                             "previous boot did not finish",
                             "menu key held",
                             "break-in",
                             "command line"};
  return (UINTN)W < HP_ARRAY_SIZE (N) ? N[W] : "?";
}

/**
 * @brief Hp Boot Counter Get.
 */
UINT32 HpBootCounterGet (VOID)
{
  UINT32 v = 0;
  UINTN sz = sizeof (v);

  if (!gHpRT || !gHpRT->GetVariable) return 0;
  if (EFI_ERROR (gHpRT->GetVariable ((CHAR16 *)kBootCountVar, &gHpHyperProbeVarGuid, NULL, &sz, &v))) return 0;
  return v;
}
/* Written only when a target is launched (bounded NV-flash wear). The guest  *
 * clears it once it is up: hypercall HP_HC_MARK_EVENT "boot-ok" (phase 2) or  *
 * from Linux userspace: printf '\x07\0\0\0\0\0\0\0' > /sys/firmware/efi/efivars/ *
 *   HyperProbeBootCount-42530002-6a1d-4f3b-9e27-51c08b3d7410 (see docs/UI.md). */
/**
 * @brief Boot counter begin.
 */
VOID HpBootCounterBegin (VOID)
{
  UINT32 v = HpBootCounterGet () + 1;

  if (!gHpRT || !gHpRT->SetVariable) return;
  gHpRT->SetVariable ((CHAR16 *)kBootCountVar, &gHpHyperProbeVarGuid, VAR_NV_BS_RT, sizeof (v), &v);
}

/**
 * @brief Boot counter clear.
 */
VOID HpBootCounterClear (VOID)
{
  UINT32 v = 0;

  if (!gHpRT || !gHpRT->SetVariable) return;
  if (HpBootCounterGet ()) gHpRT->SetVariable ((CHAR16 *)kBootCountVar, &gHpHyperProbeVarGuid, VAR_NV_BS_RT, sizeof (v), &v);
}

/**
 * @brief Menu Key Held.
 */
STATIC BOOLEAN MenuKeyHeld (CONST CHAR8 *Spec)
{
  EFI_INPUT_KEY k;
  UINTN i;

  UINT16 want = 0x0C; /* F2 */

  if (!gHpST || !gHpST->ConIn || !gHpBS || !HpStrICmpA (Spec, "off")) return FALSE;
  if (!HpStrICmpA (Spec, "esc"))
    want = 0x17;
  else if (!HpStrICmpA (Spec, "f12"))
    want = 0x16;
  else if (!HpStrICmpA (Spec, "f10"))
    want = 0x14;
  else if (!HpStrICmpA (Spec, "any"))
    want = 0xFFFF;

  for (i = 0; i < 30; i++) { /* ~300 ms window */
    while (!EFI_ERROR (gHpST->ConIn->ReadKeyStroke (gHpST->ConIn, &k)))
      if (want == 0xFFFF || k.ScanCode == want || (want == 0x0C && (k.UnicodeChar == 'm' || k.UnicodeChar == 'M')))
        return TRUE;
    gHpBS->Stall (10000);
  }

  return FALSE;
}

/**
 * @brief Hp Boot Validate Target.
 */
HP_UI_WHY HpBootValidateTarget (HP_TARGET *T, CHAR8 *Why, UINTN WhySize)
{
  STATIC UINT8 head[0x8800];
  EFI_HANDLE vol;
  CHAR16 path[HP_PATH_MAX];
  UINT64 size = 0;
  UINTN n = sizeof (head);
  EFI_STATUS st;
  CONST CHAR16 *spec = T->Path[0] ? T->Path : T->Kernel;

  if (!T->NativeBootable) {
    HpSPrint (Why, WhySize, "target '%s' (%s) needs the host tooling", T->Name, HpTargetKindName (T->Kind));
    return HpUiWhyTargetInvalid;
  }

  if (EFI_ERROR (HpResolvePath (spec, &vol, path, HP_PATH_MAX))) {
    HpSPrint (Why, WhySize, "cannot resolve %ls", spec);
    return HpUiWhyTargetMissing;
  }

  HpMemSet (head, 0, sizeof (head));
  st = HpFileProbe (vol, path, &size, head, &n);

  if (EFI_ERROR (st)) {
    HpSPrint (Why, WhySize, "%ls: not found (%lx)", path, st);
    return HpUiWhyTargetMissing;
  }

  if (T->Kind == HpKindIso && (n < 0x8006 || HpMemCmp (head + 0x8001, "CD001", 5))) {
    HpSPrint (Why, WhySize, "%ls is not an ISO 9660 image", path);
    return HpUiWhyTargetInvalid;
  }

  if ((T->Kind == HpKindEfi || T->Kind == HpKindKernel) && (n < 0x40 || head[0] != 'M' || head[1] != 'Z')) {
    HpSPrint (Why, WhySize, "%ls is not a PE/EFI image%s", path,
              T->Kind == HpKindKernel ? " (kernel needs CONFIG_EFI_STUB)" : "");

    return HpUiWhyTargetInvalid;
  }

  if (T->Kind == HpKindEfi && n >= 0x40) {
    HP_PE_INFO pe;
    UINT8      sb = 0;
    UINTN      sz = 1;

    if (gHpRT && gHpRT->GetVariable) {
      gHpRT->GetVariable (L"SecureBoot", &gHpGlobalVariableGuid, NULL, &sz, &sb);
    }

    /* Bounds-checked PE/COFF inspection avoids any 32-bit lfanew overflow. */
    if (sb == 1 && HpPeInspect (head, n, &pe) && !pe.Signed) {
      HpSPrint (Why, WhySize, "Secure Boot is on but %ls is unsigned", path);
      return HpUiWhySecureBoot;
    }
  }

  return HpUiWhyNone;
}

/**
 * @brief Decide whether to show the boot menu or boot straight into the target.
 *
 * Checks, in order: menu hotkey, config that always shows the UI, crash-loop
 * threshold, missing virtualization, missing target, then target validation.
 * Secure Boot failures are ignored when the UI is set to never.
 *
 * @param config    Parsed HyperProbe configuration.
 * @param cpu       Probed CPU info (virtualization features).
 * @param decision  Receives the chosen target, the reason, and the UI flag.
 */
VOID HpBootPolicyEvaluate(IN HP_CONFIG *config,
                          IN CONST HP_CPU_INFO *cpu,
                          OUT HP_BOOT_DECISION *decision)
{
    HP_UI_WHY reason = HpUiWhyNone;

    HpMemSet(decision, 0, sizeof(*decision));
    decision->BootCount = HpBootCounterGet();
    decision->Target = HpConfigDefaultNativeTarget(config);

    /* Named default overrides the first native target. */
    if (config->DefaultTarget[0] != '\0' && decision->Target == NULL) {
        decision->Target = HpConfigFindTarget(config, config->DefaultTarget);
    }

    if (config->UiMode != HpUiNever && MenuKeyHeld(config->UiMenuKey)) {
        reason = HpUiWhyHotkey;
        HpSPrint(decision->Text, sizeof(decision->Text),
                 "%s pressed at startup", config->UiMenuKey);
    } else if (config->UiMode == HpUiAlways) {
        reason = HpUiWhyConfigAlways;
        HpStrCpyA(decision->Text, sizeof(decision->Text),
                  "boot menu requested by config");
    } else if (config->UiMode != HpUiNever &&
               config->UiCrashThreshold != 0 &&
               decision->BootCount >= config->UiCrashThreshold) {
        reason = HpUiWhyCrashLoop;
        HpSPrint(decision->Text, sizeof(decision->Text),
                 "%u boots did not report success", decision->BootCount);
    } else if (config->UiMode != HpUiNever &&
               config->Backend != HpVmmOff &&
               !HpVmmSelectBackend(cpu, config->Backend)) {
        reason = HpUiWhyNoVirtualization;
        HpStrCpyA(decision->Text, sizeof(decision->Text),
                  "no usable VT-x+EPT / SVM+NPT (enable it in firmware or VMware vhv)");
    } else if (decision->Target == NULL) {
        reason = HpUiWhyNoTarget;
        HpStrCpyA(decision->Text, sizeof(decision->Text),
                  config->Loaded ? "no [boot].default target" : "no hyperprobe.toml found");
    } else {
        reason = HpBootValidateTarget(decision->Target, decision->Text, sizeof(decision->Text));

        /* UI is off: let firmware policy handle a Secure Boot rejection. */
        if (config->UiMode == HpUiNever && reason == HpUiWhySecureBoot) {
            reason = HpUiWhyNone;
        }
    }

    decision->Why = reason;
    decision->ShowUi = (reason != HpUiWhyNone);

    if (decision->ShowUi) {
        HP_INFO("ui forced: %s - %s\n", HpUiWhyName(reason), decision->Text);
    }
}
