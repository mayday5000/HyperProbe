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

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Ui.h>
#include <HyperProbe/Vmm.h>

#define HP_BOOTCOUNT_VAR L"HyperProbeBootCount"
#define VAR_NV_BS_RT     (0x1 | 0x2 | 0x4)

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

UINT32 HpBootCounterGet (VOID)
{
  UINT32 v = 0;
  UINTN sz = sizeof (v);
  if (EFI_ERROR (gHpRT->GetVariable (HP_BOOTCOUNT_VAR, &gHpHyperProbeVarGuid, NULL, &sz, &v))) return 0;
  return v;
}
/* Written only when a target is launched (bounded NV-flash wear). The guest  *
 * clears it once it is up: hypercall HP_HC_MARK_EVENT "boot-ok" (phase 2) or  *
 * from Linux userspace: printf '\x07\0\0\0\0\0\0\0' > /sys/firmware/efi/efivars/ *
 *   HyperProbeBootCount-42530002-6a1d-4f3b-9e27-51c08b3d7410 (see docs/UI.md). */
VOID HpBootCounterBegin (VOID)
{
  UINT32 v = HpBootCounterGet () + 1;
  gHpRT->SetVariable (HP_BOOTCOUNT_VAR, &gHpHyperProbeVarGuid, VAR_NV_BS_RT, sizeof (v), &v);
}
VOID HpBootCounterClear (VOID)
{
  UINT32 v = 0;
  if (HpBootCounterGet ()) gHpRT->SetVariable (HP_BOOTCOUNT_VAR, &gHpHyperProbeVarGuid, VAR_NV_BS_RT, sizeof (v), &v);
}

STATIC BOOLEAN MenuKeyHeld (CONST CHAR8 *Spec)
{
  EFI_INPUT_KEY k;
  UINTN i;
  UINT16 want = 0x0C; /* F2 */
  if (!HpStrICmpA (Spec, "off")) return FALSE;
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
  if (T->Kind == HpKindEfi && n >= 0x200) {
    UINT8 sb = 0;
    UINTN sz = 1;
    UINT32 lfanew = *(UINT32 *)(head + 0x3C);
    gHpRT->GetVariable (L"SecureBoot", &gHpGlobalVariableGuid, NULL, &sz, &sb);
    if (sb == 1 && lfanew + 24 + 112 + 4 * 8 + 8 <= n) {
      UINT32 *certDir = (UINT32 *)(head + lfanew + 24 + 112 + 4 * 8); /* PE32+ data dir 4 */
      if (certDir[0] == 0 || certDir[1] == 0) {
        HpSPrint (Why, WhySize, "Secure Boot is on but %ls is unsigned", path);
        return HpUiWhySecureBoot;
      }
    }
  }
  return HpUiWhyNone;
}

VOID HpBootPolicyEvaluate (IN HP_CONFIG *Cfg, IN CONST HP_CPU_INFO *Cpu, OUT HP_BOOT_DECISION *D)
{
  HP_UI_WHY why = HpUiWhyNone;
  HpMemSet (D, 0, sizeof (*D));
  D->BootCount = HpBootCounterGet ();
  D->Target = HpConfigDefaultNativeTarget (Cfg);
  if (Cfg->DefaultTarget[0] && !D->Target) D->Target = HpConfigFindTarget (Cfg, Cfg->DefaultTarget);

  if (Cfg->UiMode != HpUiNever && MenuKeyHeld (Cfg->UiMenuKey)) {
    why = HpUiWhyHotkey;
    HpSPrint (D->Text, sizeof (D->Text), "%s pressed at startup", Cfg->UiMenuKey);
  } else if (Cfg->UiMode == HpUiAlways) {
    why = HpUiWhyConfigAlways;
    HpStrCpyA (D->Text, sizeof (D->Text), "boot menu requested by config");
  } else if (Cfg->UiMode != HpUiNever && Cfg->UiCrashThreshold && D->BootCount >= Cfg->UiCrashThreshold) {
    why = HpUiWhyCrashLoop;
    HpSPrint (D->Text, sizeof (D->Text), "%u boots did not report success", D->BootCount);
  } else if (Cfg->UiMode != HpUiNever && Cfg->Backend != HpVmmOff && !HpVmmSelectBackend (Cpu, Cfg->Backend)) {
    why = HpUiWhyNoVirtualization;
    HpStrCpyA (D->Text, sizeof (D->Text), "no usable VT-x+EPT / SVM+NPT (enable it in firmware or VMware vhv)");
  } else if (!D->Target) {
    why = HpUiWhyNoTarget;
    HpStrCpyA (D->Text, sizeof (D->Text), Cfg->Loaded ? "no [boot].default target" : "no hyperprobe.toml found");
  } else {
    why = HpBootValidateTarget (D->Target, D->Text, sizeof (D->Text));
    if (Cfg->UiMode == HpUiNever && why == HpUiWhySecureBoot) why = HpUiWhyNone; /* let firmware decide */
  }
  D->Why = why;
  D->ShowUi = why != HpUiWhyNone;
  if (D->ShowUi) HP_INFO ("ui forced: %s - %s\n", HpUiWhyName (why), D->Text);
}
