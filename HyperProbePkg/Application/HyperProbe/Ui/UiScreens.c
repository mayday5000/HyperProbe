/** @file
  UiScreens.c - the tabbed zensmu-style UI (HpUiRun).

   1 Overview      CPU / virtualization / firmware / Secure Boot / boot decision / exits sparkline
   2 Boot          target picker mirroring zensmu "Interactive SMU Controls":
                   sectioned list (Configured targets | Volumes/ESP | ISO files | EFI loaders |
                   Kernels/FIT/U-Boot | Recent), columns Name | Detected | Staged, ▸ cursor,
                   ←/→ staged VMM backend, b staged ring0 break, [/] section jump;
                   right column: Selected Target / Boot Persistence / Safety & Quick Actions
   3 CPU           CPUID virtualization features, CR0/CR4/EFER/LSTAR
   4 Kernel        Linux/Windows introspection (live at break-in, phase 3)
   5 Memory        UEFI memory map + hexdump of the selected range
   6 SMM/Platform  Ring -2 audit + QEMU SMM panel (per-vCPU SMM flag, SMRAM dump, handlers,
                   step) + Ring -3 CSME/PSP status
   7 Breakpoints   [break] rules per ring and how each is armed
   8 Settings      Live | Staged with dry-run modal, apply, undo, rollback
   9 Log           memory-ring log tail

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Parsers.h>
#include <HyperProbe/Ui.h>
#include <HyperProbe/Platform.h>
#include <HyperProbe/HpCpu.h>
#include <HyperProbe/Vmm.h>
#include <HyperProbe/AmdSmu.h>

/* ------------------------------------------------------------------ boot list */
typedef enum { SecConfigured = 0, SecVolumes, SecIso, SecEfi, SecKernels, SecRecent, SecCount } BOOT_SEC;

STATIC CONST CHAR8 *mSecName[SecCount] = {"Configured targets", "Volumes / ESP",          "ISO files",
                                          "EFI loaders",        "Kernels / FIT / U-Boot", "Recent"};
#define MAX_ENTRIES 96
typedef struct {
  BOOT_SEC Sec;
  CHAR8 Name[40];
  CHAR8 Detected[40];
  EFI_HANDLE Vol;
  CHAR16 Path[HP_PATH_MAX];
  UINT64 Size;
  HP_TARGET *Target;

  UINT8 StagedVmm;   /* HP_VMM_BACKEND */
  UINT8 StagedBreak; /* index into mBreak0 */
  BOOLEAN Heading;
} BOOT_ENTRY;
STATIC BOOT_ENTRY mEnt[MAX_ENTRIES];
STATIC UINTN mEntCount;
STATIC CONST CHAR8 *mVmmName[] = {"off", "auto", "vmx", "svm"};
STATIC CONST CHAR8 *mBreak0[] = {"cfg", "off", "kernel-entry", "start_kernel", "first-exception"};

/**
 * @brief W2A.
 *
 * @param D
 * @param N
 * @param S
 */
STATIC VOID W2A (CHAR8 *D, UINTN N, CONST CHAR16 *S)
{
  UINTN i = 0;

  while (S[i] && i + 1 < N) {
    D[i] = S[i] < 0x80 ? (CHAR8)S[i] : '?';

    i++;
  }

  D[i] = 0;
}

STATIC BOOT_ENTRY *Add (BOOT_SEC Sec)
{
  BOOT_ENTRY *e;

  if (mEntCount >= MAX_ENTRIES) return NULL;
  e = &mEnt[mEntCount++];
  HpMemSet (e, 0, sizeof (*e));
  e->Sec = Sec;
  e->StagedVmm = (UINT8)gBs.Config.Backend;
  return e;
}

/**
 * @brief Scan Dir.
 *
 * @param Vol
 * @param Dir
 * @param VolLabel
 */
STATIC VOID ScanDir (EFI_HANDLE Vol, CONST CHAR16 *Dir, CONST CHAR16 *VolLabel)
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs;
  EFI_FILE_PROTOCOL *root = NULL, *d = NULL;
  UINT8 buf[sizeof (EFI_FILE_INFO) + 512];

  if (EFI_ERROR (gHpBS->HandleProtocol (Vol, &gHpSimpleFsGuid, (VOID **)&fs)) || EFI_ERROR (fs->OpenVolume (fs, &root)))
    return;

  if (EFI_ERROR (root->Open (root, &d, (CHAR16 *)Dir, EFI_FILE_MODE_READ, 0))) {
    root->Close (root);
    return;
  }

  for (;;) {
/**
 * @brief Sizeof.
 *
 * @param buf
 */
    UINTN sz = sizeof (buf), l;
    EFI_FILE_INFO *fi = (EFI_FILE_INFO *)buf;
    BOOT_SEC sec;
    BOOT_ENTRY *e;
    CONST CHAR16 *n;

    if (EFI_ERROR (d->Read (d, &sz, buf)) || sz == 0) break;
    if (fi->Attribute & EFI_FILE_DIRECTORY) continue;
    n = fi->FileName;

    if (HpEndsWithIW (n, L".iso"))
      sec = SecIso;
    else if (HpEndsWithIW (n, L".efi"))
      sec = SecEfi;
    else if (HpEndsWithIW (n, L".itb") || HpEndsWithIW (n, L".fit") || HpEndsWithIW (n, L".dtb") ||
             (n[0] == L'b' && n[1] == L'z') || (n[0] == L'v' && n[1] == L'm' && n[2] == L'l') ||
             (n[0] == L'u' && n[1] == L'-' && n[2] == L'b'))
      sec = SecKernels;
    else
      continue;

    if (!(e = Add (sec))) break;
    W2A (e->Name, sizeof (e->Name), n);
    e->Vol = Vol;
    e->Size = fi->FileSize;
    HpStrCpyW (e->Path, HP_PATH_MAX, Dir);
    l = HpStrLenW (e->Path);

    if (l > 1 && l + 1 < HP_PATH_MAX) e->Path[l++] = L'\\';
    HpStrCpyW (e->Path + l, HP_PATH_MAX - l, n);
    (VOID) VolLabel;
  }

  d->Close (d);
  root->Close (root);
}

/**
 * @brief Sniff.
 *
 * @param E
 */
STATIC VOID Sniff (BOOT_ENTRY *E)
{
  STATIC UINT8 head[0x8800];
  UINTN n = sizeof (head);
  UINT64 sz = 0;
  HP_PE_INFO pe;

  if (!E->Vol || !E->Path[0]) return;
  HpMemSet (head, 0, sizeof (head));

  if (EFI_ERROR (HpFileProbe (E->Vol, E->Path, &sz, head, &n))) {
    HpStrCpyA (E->Detected, sizeof (E->Detected), "missing");
    return;
  }

  E->Size = sz;

  if (n > 0x8006 && !HpMemCmp (head + 0x8001, "CD001", 5)) {
    CHAR8 vid[33];
    UINTN i;

    HpMemCopy (vid, head + 0x8028, 32);
    vid[32] = 0;

    for (i = 31; i > 0 && vid[i] == ' '; i--) vid[i] = 0;
    HpSPrint (E->Detected, sizeof (E->Detected), "ISO9660 %s", vid);
  } else if (HpPeInspect (head, n, &pe)) { /* bounds-checked C++ parser (Parsers.h) */
    HpSPrint (E->Detected, sizeof (E->Detected), "%s %s%s%s", pe.LinuxEfiStub ? "Linux EFI stub" : "PE/EFI",
              HpPeMachineName (pe.Machine), pe.Signed ? " signed" : " unsigned", pe.HasSbat ? " sbat" : "");
  } else if (n > 4 && head[0] == 0xD0 && head[1] == 0x0D && head[2] == 0xFE && head[3] == 0xED) {
    HpStrCpyA (E->Detected, sizeof (E->Detected), "FDT/FIT (host tooling)");
  } else
    HpStrCpyA (E->Detected, sizeof (E->Detected), "unknown");
}

/**
 * @brief Build Boot List.
 *
 * @param Cfg
 */
STATIC VOID BuildBootList (HP_CONFIG *Cfg)
{
  STATIC HP_VOLUME vols[HP_MAX_VOLUMES];
  UINTN nv, i, s;
  BOOT_ENTRY *e;
  STATIC BOOT_ENTRY tmp[MAX_ENTRIES];
  UINTN nt = 0;

  mEntCount = 0;

  for (i = 0; i < Cfg->TargetCount; i++) {
    HP_TARGET *t = &Cfg->Targets[i];

    if (!(e = Add (SecConfigured))) break;
    HpStrCpyA (e->Name, sizeof (e->Name), t->Name);
    e->Target = t;

    if (!t->NativeBootable)
      HpSPrint (e->Detected, sizeof (e->Detected), "%s %s (host)", HpTargetKindName (t->Kind), t->Arch);
    else if (!EFI_ERROR (HpResolvePath (t->Path[0] ? t->Path : t->Kernel, &e->Vol, e->Path, HP_PATH_MAX)))
      Sniff (e);
    else
      HpStrCpyA (e->Detected, sizeof (e->Detected), "unresolved");
  }

  nv = gHpBS ? HpEnumerateVolumes (vols, HP_MAX_VOLUMES) : 0;

  for (i = 0; i < nv; i++) {
    if (!(e = Add (SecVolumes))) break;
    W2A (e->Name, sizeof (e->Name), vols[i].Label[0] ? vols[i].Label : L"(no label)");
    HpSPrint (e->Detected, sizeof (e->Detected), "%lu MiB%s", vols[i].SizeBytes >> 20,
              vols[i].IsBootVolume ? " boot" : "");
    e->Vol = vols[i].Handle;
    HpStrCpyW (e->Path, HP_PATH_MAX, L"\\");
  }

  for (i = 0; i < nv; i++) {
    ScanDir (vols[i].Handle, L"\\", vols[i].Label);
    ScanDir (vols[i].Handle, L"\\images", vols[i].Label);
    ScanDir (vols[i].Handle, L"\\EFI\\BOOT", vols[i].Label);
  }
  /* stable sort by section, insert "── Section" headings */
  for (s = 0; s < SecCount; s++) {
    BOOLEAN any = FALSE;

    for (i = 0; i < mEntCount && nt + 2 < MAX_ENTRIES; i++)
      if (mEnt[i].Sec == s) {
        if (!any) {
          HpMemSet (&tmp[nt], 0, sizeof (tmp[nt]));
          tmp[nt].Sec = (BOOT_SEC)s;
          tmp[nt].Heading = TRUE;
          nt++;
          any = TRUE;
        }

        tmp[nt] = mEnt[i];

        if (s >= SecIso && s <= SecKernels) Sniff (&tmp[nt]);
        nt++;
      }

    if (s == SecRecent && nt + 2 < MAX_ENTRIES) { /* phase 2: NV var HyperProbeRecent */
      HpMemSet (&tmp[nt], 0, sizeof (tmp[nt]));
      tmp[nt].Sec = SecRecent;
      tmp[nt].Heading = TRUE;
      nt++;
      HpMemSet (&tmp[nt], 0, sizeof (tmp[nt]));
      tmp[nt].Sec = SecRecent;
      HpStrCpyA (tmp[nt].Name, 40, "(none recorded yet)");
      nt++;
    }
  }

  HpMemCopy (mEnt, tmp, nt * sizeof (BOOT_ENTRY));
  mEntCount = nt;
}

/* ------------------------------------------------------------------ state */
typedef struct {
  CONST CHAR8 *Key;
  CONST CHAR8 **Choices;
  UINTN NChoices;
  UINTN Live, Staged;
} SETTING;
STATIC CONST CHAR8 *cUiMode[] = {"auto", "always", "never"};
STATIC CONST CHAR8 *cVmm[] = {"off", "auto", "vmx", "svm"};
STATIC CONST CHAR8 *cTmo[] = {"0", "3", "5", "10", "30"};
STATIC CONST CHAR8 *cR3[] = {"off", "first-user-process"};
STATIC CONST CHAR8 *cR0[] = {"off", "kernel-entry", "start_kernel", "first-exception"};
STATIC CONST CHAR8 *cRm1[] = {"off", "vmm-launch", "exit:\"cpuid,msr,ept-violation\""};
STATIC CONST CHAR8 *cRm2[] = {"off", "sw-smi", "smm-entry"};
STATIC CONST CHAR8 *cRm3[] = {"off", "me-psp-access"};
STATIC CONST CHAR8 *cLvl[] = {"error", "warn", "info", "debug", "trace"};

STATIC SETTING mSet[] = {
    {"ui.mode", cUiMode, 3},   {"vmm.backend", cVmm, 4},  {"boot.timeout", cTmo, 5},
    {"break.ring3", cR3, 2},   {"break.ring0", cR0, 4},   {"break.ring_1", cRm1, 3},
    {"break.ring_2", cRm2, 3}, {"break.ring_3", cRm3, 2}, {"debug.log_level", cLvl, 5},
};
#define NSET HP_ARRAY_SIZE (mSet)
STATIC HP_CONFIG mSnapshot; /* rollback point = config when the UI opened */
/**
 * @brief Find choice.
 *
 * @param C
 * @param N
 * @param V
 * @return
 */
STATIC UINTN FindChoice (CONST CHAR8 **C, UINTN N, CONST CHAR8 *V)
{
  UINTN i;

  for (i = 0; i < N; i++)
    if (!HpStrICmpA (C[i], V)) return i;
  return 0;
}

/**
 * @brief Load settings.
 *
 * @param C
 */
STATIC VOID LoadSettings (CONST HP_CONFIG *C)
{
  CHAR8 t[8];
  UINTN i;

  HpSPrint (t, sizeof (t), "%u", C->TimeoutSec);
  mSet[0].Live = C->UiMode == HpUiAlways ? 1 : C->UiMode == HpUiNever ? 2 : 0;
  mSet[1].Live = (UINTN)C->Backend;
  mSet[2].Live = FindChoice (cTmo, 5, t);
  mSet[3].Live = FindChoice (cR3, 2, C->BreakRing3);
  mSet[4].Live = FindChoice (cR0, 4, C->BreakRing0);
  mSet[5].Live = !HpStrICmpA (C->BreakRingM1, "off") ? 0 : !HpStrICmpA (C->BreakRingM1, "vmm-launch") ? 1 : 2;
  mSet[6].Live = FindChoice (cRm2, 3, C->BreakRingM2);
  mSet[7].Live = FindChoice (cRm3, 2, C->BreakRingM3);
  mSet[8].Live = (UINTN)C->LogLevel;

  for (i = 0; i < NSET; i++) mSet[i].Staged = mSet[i].Live;
}
/**
 * @brief Apply Settings.
 *
 * @param C
 */
STATIC VOID ApplySettings (HP_CONFIG *C)
{
  C->UiMode = mSet[0].Staged == 1 ? HpUiAlways : mSet[0].Staged == 2 ? HpUiNever : HpUiAuto;
  C->Backend = (HP_VMM_BACKEND)mSet[1].Staged;
  {
    UINT64 v = 0;

    HpParseU64 (cTmo[mSet[2].Staged], &v);
    C->TimeoutSec = (UINT32)v;
  }

  HpStrCpyA (C->BreakRing3, sizeof (C->BreakRing3), cR3[mSet[3].Staged]);
  HpStrCpyA (C->BreakRing0, sizeof (C->BreakRing0), cR0[mSet[4].Staged]);

  if (mSet[5].Staged != 2 || mSet[5].Live != 2)
    HpStrCpyA (C->BreakRingM1, sizeof (C->BreakRingM1), cRm1[mSet[5].Staged]);

  if (!(mSet[6].Staged == 0 && mSet[6].Live == 0 && HpStrICmpA (C->BreakRingM2, "off")))
    HpStrCpyA (C->BreakRingM2, sizeof (C->BreakRingM2), cRm2[mSet[6].Staged]);
  HpStrCpyA (C->BreakRingM3, sizeof (C->BreakRingM3), cRm3[mSet[7].Staged]);
  C->LogLevel = (HP_LOG_LEVEL)mSet[8].Staged;

  LoadSettings (C);
}

/* ------------------------------------------------------------------ widgets */
/**
 * @brief Kv.
 *
 * @param X
 * @param Y
 * @param W
 * @param K
 * @param Fg
 * @param V
 */
STATIC VOID Kv (UINTN X, UINTN Y, UINTN W, CONST CHAR8 *K, UINT8 Fg, CONST CHAR8 *V)
{
  HpUiText (X, Y, 14, HpColMuted, HpColBarBg, 0, "%s", K);
  HpUiText (X + 14, Y, W > 14 ? W - 14 : 0, Fg, HpColBarBg, 0, "%s", V);
}

/**
 * @brief Modal.
 *
 * @param Title
 * @param Lines
 * @param N
 * @param Accent
 */
STATIC VOID Modal (CONST CHAR8 *Title, CONST CHAR8 **Lines, UINTN N, UINT8 Accent)
{
  UINTN w = 64, h = N + 4, x = (HpUiCols () - w) / 2, y = (HpUiRows () - h) / 2, i;

  HpUiFill (x, y, w, h, HpColPopupBg);
  HpUiPanel (x, y, w, h, Title, Accent);

  for (i = 0; i < N; i++) HpUiText (x + 2, y + 2 + i, w - 4, HpColFg, HpColPopupBg, 0, "%s", Lines[i]);
}

/* ------------------------------------------------------------------ tabs */
/**
 * @brief Tab overview.
 *
 * @param Y0
 * @param H
 * @param Reason
 */
STATIC VOID TabOverview (UINTN Y0, UINTN H, CONST CHAR8 *Reason)
{
  UINTN cols = HpUiCols (), w = cols / 2 - 1, y;
  CHAR8 b[96];
  CONST HP_CPU_INFO *c = &gBs.Cpu;

  if (gHpAmd.PmBase && gHpRt.BootServices) HpAmdPmTableRefresh (); /* bounded; 0xFD -> skip */
  HpUiPanel (0, Y0, w, 9, "Processor & Virtualization", HpColCyan);
  y = Y0 + 1;
  Kv (2, y++, w - 3, "vendor", HpColFg, c->VendorStr);
  Kv (2, y++, w - 3, "brand", HpColFg, c->Brand);
  HpSPrint (b, sizeof (b), "%s%s%s%s", c->VmxSupported ? "VT-x " : "", c->VmxEpt ? "EPT " : "",
            c->VmxUnrestricted ? "UG " : "", c->VmxVpid ? "VPID" : "");
  Kv (2, y++, w - 3, "intel", c->VmxSupported ? HpColGreen : HpColDim,
      c->VmxSupported ? b : (c->VmxLockedOff ? "VMX locked off in firmware" : "n/a"));
  HpSPrint (b, sizeof (b), "%s%s%s%s", c->SvmSupported ? "SVM " : "", c->SvmNpt ? "NPT " : "",
            c->SvmNrips ? "NRIPS " : "", c->SvmVgif ? "vGIF" : "");
  Kv (2, y++, w - 3, "amd", c->SvmSupported ? HpColGreen : HpColDim,
      c->SvmSupported ? b : (c->SvmDisabledByBios ? "SVM disabled by BIOS" : "n/a"));
  Kv (2, y++, w - 3, "nested under", c->HypervisorPresent ? HpColYellow : HpColDim,
      c->HypervisorPresent ? c->HypervisorVendor : "bare metal");
  HpSPrint (b, sizeof (b), "%s", HpVmmSelectBackend (c, gBs.Config.Backend) ? "ready" : "unavailable");
  Kv (2, y++, w - 3, "vmm backend", HpVmmSelectBackend (c, gBs.Config.Backend) ? HpColGreen : HpColRed, b);

  HpUiPanel (w + 1, Y0, cols - w - 1, 9, "Firmware & Boot", HpColCyan);
  y = Y0 + 1;

  if (gHpST) {
    HpSPrint (b, sizeof (b), "%ls rev 0x%x", gHpST->FirmwareVendor, gHpST->FirmwareRevision);
    Kv (w + 3, y++, cols - w - 5, "firmware", HpColFg, b);
  }

  Kv (w + 3, y++, cols - w - 5, "config", gBs.Config.Loaded ? HpColGreen : HpColYellow,
      gBs.Config.Loaded ? "hyperprobe.toml loaded" : "none (defaults)");
  Kv (w + 3, y++, cols - w - 5, "default", HpColFg, gBs.Config.DefaultTarget[0] ? gBs.Config.DefaultTarget : "-");
  HpSPrint (b, sizeof (b), "%u (threshold %u)", HpBootCounterGet (), gBs.Config.UiCrashThreshold);
  Kv (w + 3, y++, cols - w - 5, "unfinished", HpColFg, b);
  Kv (w + 3, y++, cols - w - 5, "ui reason", Reason && *Reason ? HpColYellow : HpColDim,
      Reason && *Reason ? Reason : "-");

  y = Y0 + 9;

  if (H > 18) { /* Platform telemetry (AMD SMU) */
    UINTN i, x;

    HpUiPanel (0, y, cols, 5, "Platform telemetry (AMD SMU)", HpColTeal);
    HpSPrint (b, sizeof (b), "fam %xh model %xh  %s%s", gHpAmd.Family, gHpAmd.Model, gHpAmd.CodenameStr,
              gHpAmd.Family && !gHpAmd.Present ? "  (emulated root complex: SMU not touched)" : "");
    Kv (2, y + 1, cols / 2, "codename", gHpAmd.Safe ? HpColGreen : HpColDim, gHpAmd.Family ? b : "not an AMD CPU");
    HpSPrint (b, sizeof (b), "%u.%u.%u", (gHpAmd.SmuVersion >> 16) & 0xFF, (gHpAmd.SmuVersion >> 8) & 0xFF,
              gHpAmd.SmuVersion & 0xFF);
    Kv (cols / 2, y + 1, cols / 2 - 2, "SMU firmware", gHpAmd.SmuVersion ? HpColGreen : HpColDim,
        gHpAmd.SmuVersion ? b : "n/a");
    HpSPrint (b, sizeof (b), "v%06x  %u bytes @ %lx", gHpAmd.PmVersion, gHpAmd.PmSize, gHpAmd.PmBase);
    Kv (2, y + 2, cols - 4, "PM table", gHpAmd.PmBase ? HpColGreen : HpColDim,
        gHpAmd.PmVersion ? b : "n/a (unknown version or SMU access off)");
    x = 2 + HpUiText (2, y + 3, 14, HpColMuted, HpColBarBg, 0, "raw[0..7]") + 5;

    for (i = 0; i < 8 && gHpAmd.PmBase; i++) {
      UINT32 v;

      if (HpAmdPmTableFloat ((UINT32)(i * 4), &v)) x += HpUiText (x, y + 3, 0, HpColFg, HpColBarBg, 0, "%08x ", v);
    }

    if (!gHpAmd.PmBase)
      HpUiText (x, y + 3, 0, HpColDim, HpColBarBg, 0,
                "field map: profiles/pmtable/<version>.json (clocks, temps, power, voltages)");
    y += 5;
  }

  if (H > 12) {
    HpUiPanel (0, y, cols, 4, "Telemetry - VM exits/s", HpColTeal);

    if (gHpUiTelemetry.VmmActive)
      HpUiSparkline (2, y + 1, cols - 4, gHpUiTelemetry.ExitHistory, HP_UI_HISTORY, 0, HpColGreen);
    else
      HpUiText (2, y + 1, cols - 4, HpColDim, HpColBarBg, 0,
                "VMM not running - telemetry starts after Virtualization ON");
  }
}

/**
 * @brief Tab Boot.
 *
 * @param Y0
 * @param H
 * @param Sel
 * @param Top
 */
STATIC VOID TabBoot (UINTN Y0, UINTN H, UINTN Sel, UINTN *Top)
{
  UINTN cols = HpUiCols (), lw = cols * 3 / 5, rw = cols - lw, rows = H - 3, i, y;
  BOOT_ENTRY *e = Sel < mEntCount ? &mEnt[Sel] : NULL;
  CHAR8 b[128];

  HpUiPanel (0, Y0, lw, H, "Boot Targets", HpColCyan);
  HpUiText (3, Y0 + 1, 0, HpColMuted, HpColBarBg, HP_ATTR_UNDER, "%-26s %-26s %s", "Name", "Detected", "Staged");

  if (Sel < *Top) *Top = Sel;
  if (Sel >= *Top + rows) *Top = Sel - rows + 1;
  for (i = 0; i < rows && *Top + i < mEntCount; i++) {
    BOOT_ENTRY *x = &mEnt[*Top + i];
    BOOLEAN cur = (*Top + i) == Sel;

    y = Y0 + 2 + i;

    if (x->Heading) {
      HpUiSectionRow (1, y, lw - 2, mSecName[x->Sec], NULL);
      continue;
    }

    if (cur) HpUiFill (1, y, lw - 2, 1, HpColRowHl);
    HpUiText (1, y, 2, HpColCyan, cur ? HpColRowHl : HpColBarBg, 0, cur ? "▸" : " ");
    HpUiText (3, y, 26, cur ? HpColCyan : HpColFg, cur ? HpColRowHl : HpColBarBg, cur ? HP_ATTR_BOLD : 0, "%s",
              x->Name);
    HpUiText (30, y, 26,
              (!HpStrCmpA (x->Detected, "missing") || !HpStrCmpA (x->Detected, "unresolved")) ? HpColRed
              : HpStrStrA (x->Detected, "unsigned")                                           ? HpColYellow
              : HpStrStrA (x->Detected, "(host)")                                             ? HpColMuted
                                                                                              : HpColGreen,
              cur ? HpColRowHl : HpColBarBg, 0, "%s", x->Detected);

    if (x->Vol || x->Target)
      HpUiText (57, y, lw > 58 ? lw - 58 : 0, HpColPurple, cur ? HpColRowHl : HpColBarBg, 0, "vmm:%s brk:%s",
                mVmmName[x->StagedVmm & 3], mBreak0[x->StagedBreak]);
  }
  /* right column */
  HpUiPanel (lw, Y0, rw, 9, "Selected Target", HpColPurple);
  y = Y0 + 1;

  if (e && !e->Heading) {
    W2A (b, sizeof (b), e->Path);
    Kv (lw + 2, y++, rw - 3, "path", HpColFg, b[0] ? b : "-");
    HpSPrint (b, sizeof (b), "%lu KiB", e->Size >> 10);
    Kv (lw + 2, y++, rw - 3, "size", HpColFg, b);
    Kv (lw + 2, y++, rw - 3, "detected", HpColGreen, e->Detected);
    Kv (lw + 2, y++, rw - 3, "SB signature", HpStrStrA (e->Detected, " signed") ? HpColGreen : HpColYellow,
        HpStrStrA (e->Detected, "unsigned")  ? "unsigned"
        : HpStrStrA (e->Detected, " signed") ? "Authenticode present (verify: d)"
                                             : "n/a");
    Kv (lw + 2, y++, rw - 3, "cmdline", HpColFg, e->Target && e->Target->Cmdline[0] ? e->Target->Cmdline : "-");

    if (e->Target)
      W2A (b, sizeof (b), e->Target->Symbols);
    else
      b[0] = 0;
    Kv (lw + 2, y++, rw - 3, "symbols", b[0] ? HpColGreen : HpColDim, b[0] ? b : "none (kallsyms at runtime)");
  }

  HpUiPanel (lw, Y0 + 9, rw, 5, "Boot Persistence", HpColPurple);
  HpSPrint (b, sizeof (b), "%s", gBs.Config.DefaultTarget[0] ? gBs.Config.DefaultTarget : "-");
  Kv (lw + 2, Y0 + 10, rw - 3, "default", HpColFg, b);
  HpSPrint (b, sizeof (b), "%u s   (+/- to change)", gBs.Config.TimeoutSec);
  Kv (lw + 2, Y0 + 11, rw - 3, "auto-boot", HpColFg, b);
  Kv (lw + 2, Y0 + 12, rw - 3, "save default", HpColMuted, "s  (NV var now, toml write: phase 2)");

  if (H > 15) {
    UINTN yy = Y0 + 14, x;

    HpUiPanel (lw, yy, rw, H - 14, "Safety & Quick Actions", HpColPurple);
    x = lw + 2;
    x += HpUiKeycap (x, yy + 1, "Enter", "Boot");
    HpUiKeycap (x, yy + 1, "d", "Dry-run validate");
    x = lw + 2;
    x += HpUiKeycap (x, yy + 2, "e", "Edit cmdline");
    x += HpUiKeycap (x, yy + 2, "u", "Undo");
    HpUiKeycap (x, yy + 2, "R", "Rollback");
  }
}

/**
 * @brief Tab Cpu.
 *
 * @param Y0
 * @param H
 */
STATIC VOID TabCpu (UINTN Y0, UINTN H)
{
  UINTN cols = HpUiCols (), y = Y0 + 1;
  CHAR8 b[96];
  UINT64 cr0 = HpReadCr0 (), cr4 = HpReadCr4 (), efer = HpRdmsr (0xC0000080);

  HpUiPanel (0, Y0, cols, H, "CPU state (host, pre-launch) - guest view at break-in", HpColCyan);
  HpSPrint (b, sizeof (b), "%016lx  PE=%u PG=%u WP=%u", cr0, (UINT32)(cr0 & 1), (UINT32)(cr0 >> 31) & 1,
            (UINT32)(cr0 >> 16) & 1);
  Kv (2, y++, cols - 4, "CR0", HpColFg, b);
  HpSPrint (b, sizeof (b), "%016lx  PAE=%u VMXE=%u SMEP=%u SMAP=%u LA57=%u", cr4, (UINT32)(cr4 >> 5) & 1,
            (UINT32)(cr4 >> 13) & 1, (UINT32)(cr4 >> 20) & 1, (UINT32)(cr4 >> 21) & 1, (UINT32)(cr4 >> 12) & 1);
  Kv (2, y++, cols - 4, "CR4", HpColFg, b);
  HpSPrint (b, sizeof (b), "%016lx  LME=%u LMA=%u NXE=%u SVME=%u", efer, (UINT32)(efer >> 8) & 1,
            (UINT32)(efer >> 10) & 1, (UINT32)(efer >> 11) & 1, (UINT32)(efer >> 12) & 1);
  Kv (2, y++, cols - 4, "EFER", HpColFg, b);
  HpSPrint (b, sizeof (b), "%016lx", HpReadCr3 ());
  Kv (2, y++, cols - 4, "CR3", HpColFg, b);

  if (gHpRt.GuestValid) {
    HpSPrint (b, sizeof (b), "CPL%u %s", gHpRt.GuestCpl, gHpRt.GuestMode);
    Kv (2, y++, cols - 4, "guest", HpColGreen, b);
  }
}

/**
 * @brief Tab Kernel.
 *
 * @param Y0
 * @param H
 */
STATIC VOID TabKernel (UINTN Y0, UINTN H)
{
  UINTN cols = HpUiCols ();

  HpUiPanel (0, Y0, cols, H, "Kernel inspector", HpColCyan);
  HpUiText (
      2, Y0 + 1, cols - 4, gHpRt.GuestValid ? HpColFg : HpColDim, HpColBarBg, 0, "%s",
      gHpRt.GuestValid
          ? "guest paused: cred/task_struct, LSM, lockdown, KASLR, IDT/GDT, LSTAR, syscall table, modules, kprobes"
          : "available at break-in once a guest kernel runs (Introspect/LinuxIntrospect.c, WinIntrospect.c)");
}

/**
 * @brief Tab Memory.
 *
 * @param Y0
 * @param H
 * @param Sel
 */
STATIC VOID TabMemory (UINTN Y0, UINTN H, UINTN Sel)
{
  STATIC EFI_MEMORY_DESCRIPTOR *map;
  STATIC UINTN mapSz, descSz, n;

  STATIC CONST CHAR8 *Ty[] = {"Reserved", "LoaderCode", "LoaderData",   "BSCode",   "BSData",
                              "RTCode",   "RTData",     "Conventional", "Unusable", "ACPIReclaim",
                              "ACPINVS",  "MMIO",       "MMIOPort",     "PalCode",  "Persistent"};
  UINTN cols = HpUiCols (), i, rows = H > 12 ? H - 12 : 2, top;

  if (!map && gHpRt.BootServices) {
    UINTN key;
    UINT32 ver;

    mapSz = 0;
    gHpBS->GetMemoryMap (&mapSz, NULL, &key, &descSz, &ver);
    mapSz += 8 * 64;
    map = HpAlloc (mapSz);

    if (map && EFI_ERROR (gHpBS->GetMemoryMap (&mapSz, map, &key, &descSz, &ver))) {
      HpFree (map);
      map = NULL;
    }

    n = map ? mapSz / descSz : 0;
  }

  HpUiPanel (0, Y0, cols, rows + 2, "UEFI memory map (↑↓ select)", HpColCyan);

  if (!n) {
    HpUiText (2, Y0 + 1, 0, HpColDim, HpColBarBg, 0, "memory map unavailable");
    return;
  }

  if (Sel >= n) Sel = n - 1;
  top = Sel >= rows ? Sel - rows + 1 : 0;

  for (i = 0; i < rows && top + i < n; i++) {
    EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)map + (top + i) * descSz);
    BOOLEAN cur = top + i == Sel;

    if (cur) HpUiFill (1, Y0 + 1 + i, cols - 2, 1, HpColRowHl);
    HpUiText (2, Y0 + 1 + i, cols - 4, cur ? HpColCyan : HpColFg, cur ? HpColRowHl : HpColBarBg, 0,
              "%016lx-%016lx  %-13s attr %016lx", d->PhysicalStart, d->PhysicalStart + d->NumberOfPages * 4096 - 1,
              d->Type < 15 ? Ty[d->Type] : "?", d->Attribute);
  }
  {
    EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)map + Sel * descSz);
    UINTN y = Y0 + rows + 2, r, k;

    BOOLEAN safe = d->Type >= 1 && d->Type <= 10 && d->Type != 8 && d->PhysicalStart >= 0x1000; /* RAM-backed only */
    HpUiPanel (0, y, cols, 10, "Hexdump (first 128 bytes of range)", HpColTeal);

    if (!safe) {
      HpUiText (2, y + 1, 0, HpColYellow, HpColBarBg, 0, "not RAM-backed: not read (MMIO side effects)");
      return;
    }

    for (r = 0; r < 8; r++) {
      CONST UINT8 *p = (CONST UINT8 *)(UINTN)(d->PhysicalStart + r * 16);
      UINTN x = 2;

      x += HpUiText (x, y + 1 + r, 0, HpColMuted, HpColBarBg, 0, "%016lx  ", (UINT64)(UINTN)p);

      for (k = 0; k < 16; k++) x += HpUiText (x, y + 1 + r, 0, p[k] ? HpColFg : HpColDim, HpColBarBg, 0, "%02x ", p[k]);
      for (k = 0; k < 16; k++)
        HpUiPutCp (x + 1 + k, y + 1 + r, p[k] >= 0x20 && p[k] < 0x7F ? p[k] : '.', HpColGreen, HpColBarBg, 0);
    }
  }
}

/**
 * @brief Tab Smm.
 *
 * @param Y0
 * @param H
 */
STATIC VOID TabSmm (UINTN Y0, UINTN H)
{
  UINTN cols = HpUiCols (), w = cols / 2 - 1, y = Y0 + 1;
  CHAR8 b[96];
  HP_PLATFORM_STATUS *p = &gHpPlatform;

  HpUiPanel (0, Y0, w, H, "Ring -2  SMM", HpColOrange);
  HpUiText (2, y++, w - 4, HpColMuted, HpColBarBg, 0, "SMM runs above the VMM: observe & audit only on HW");
  HpSPrint (b, sizeof (b), "%lu", p->SmiCount);
  Kv (2, y++, w - 4, "SMI count", p->SmiCountValid ? HpColGreen : HpColDim,
      p->SmiCountValid ? b : "n/a (AMD: SVM SMI intercept)");
  HpSPrint (b, sizeof (b), "%016lx / %016lx", p->AmdSmmAddr, p->AmdSmmMask);
  Kv (2, y++, w - 4, "AMD TSEG", p->AmdSmmValid ? HpColFg : HpColDim, p->AmdSmmValid ? b : "n/a");
  Kv (2, y++, w - 4, "SMMLOCK", p->AmdSmmLock ? HpColGreen : HpColDim, p->AmdSmmLock ? "locked" : "n/a / clear");
  Kv (2, y++, w - 4, "SMRR", HpColDim, p->SmrrValid ? "valid" : "phase 3 (safe rdmsr)");
  HpSPrint (b, sizeof (b), "0x%02x  count %lu", p->LastSwSmi, p->SwSmiCount);
  Kv (2, y++, w - 4, "last SW SMI", p->SwSmiCount ? HpColYellow : HpColDim, p->SwSmiCount ? b : "none trapped (0xB2)");
  y++;
  HpUiSectionRow (1, y++, w - 2, "QEMU backend (host companion)", NULL);
  Kv (2, y++, w - 4, "SMM per vCPU", p->QemuSmmLive ? HpColOrange : HpColDim,
      p->QemuSmmLive ? "LIVE (Ring -2 badge)" : "HMP 'info registers' SMM=0/1 via QMP");
  Kv (2, y++, w - 4, "SMRAM dump", HpColMuted, "memory-backend-file TSEG | gdb in SMM | pre-D_LCK");
  Kv (2, y++, w - 4, "SMI handlers", HpColMuted, "SMST/smie/smih walk -> driver+offset");
  Kv (2, y++, w - 4, "step", HpColMuted, "hbreak SMBASE+0x8000, save state +0xFE00");
  Kv (2, y++, w - 4, "tools", HpColMuted, "tools/smram_dump.py, tools/smm_parse.py");

  y = Y0 + 1;
  HpUiPanel (w + 1, Y0, cols - w - 1, H, "Ring -3  CSME / PSP", HpColPurple);
  Kv (w + 3, y++, cols - w - 5, "presence", p->CsmePresent ? HpColGreen : HpColDim,
      p->CsmePresent ? (p->IsAmdPsp ? "AMD PSP / CCP" : "Intel CSME (HECI1 00:16.0)") : "not present (QEMU/VM)");

  if (p->CsmePresent) {
    HpSPrint (b, sizeof (b), "%02x:%02x.%x  dev %04x", p->Bus, p->Dev, p->Fn, p->DeviceId);
    Kv (w + 3, y++, cols - w - 5, "PCI", HpColFg, b);

    if (!p->IsAmdPsp) {
      HpSPrint (b, sizeof (b), "%08x %s err=%u", p->Hfsts[0], HpCsmeStateName (p->Hfsts[0]), (p->Hfsts[0] >> 12) & 0xF);
      Kv (w + 3, y++, cols - w - 5, "FWSTS1", (p->Hfsts[0] & 0xF) == 5 ? HpColGreen : HpColYellow, b);
      Kv (w + 3, y++, cols - w - 5, "mfg mode", p->ManufacturingMode ? HpColRed : HpColGreen,
          p->ManufacturingMode ? "ENABLED (unlocked platform!)" : "off");
    }

    Kv (w + 3, y++, cols - w - 5, "fw version", HpColDim,
        p->FwVersion[0] ? p->FwVersion : "MKHI GetFwVersion (phase 4)");
    Kv (w + 3, y++, cols - w - 5, "BootGuard/PSB", HpColDim, p->BootGuardPsb);
  }
}

/**
 * @brief Tab Break.
 *
 * @param Y0
 * @param H
 */
STATIC VOID TabBreak (UINTN Y0, UINTN H)
{
  HP_BREAK_RULE r[HpRingSelCount];
  UINTN n = HpBreakRulesParse (&gBs.Config, r), i, cols = HpUiCols ();

  HpUiPanel (0, Y0, cols, H, "Automatic break-in per ring  [break]", HpColCyan);
  HpUiText (2, Y0 + 1, 0, HpColMuted, HpColBarBg, HP_ATTR_UNDER, "%-8s %-34s %s", "Ring", "Rule", "Mechanism");

  for (i = 0; i < n; i++) {
    HpUiText (2, Y0 + 2 + i, 8, HpColCyan, HpColBarBg, 0, "%s", HpRingSelName (r[i].Ring));
    HpUiText (11, Y0 + 2 + i, 34, r[i].Enabled ? HpColGreen : HpColDim, HpColBarBg, 0, "%s%s", r[i].Spec,
              r[i].NeedsQemu ? " [QEMU]" : "");
    HpUiText (46, Y0 + 2 + i, cols > 48 ? cols - 48 : 0, HpColFg, HpColBarBg, 0, "%s", r[i].Mechanism);
  }

  HpUiText (2, Y0 + 3 + n, cols - 4, HpColMuted, HpColBarBg, 0,
            "edit in tab 8 (Settings) or hyperprobe.toml [break]; arming happens at Virtualization ON (phase 2/3)");
}

/**
 * @brief Tab Settings.
 *
 * @param Y0
 * @param H
 * @param Sel
 */
STATIC VOID TabSettings (UINTN Y0, UINTN H, UINTN Sel)
{
  UINTN cols = HpUiCols (), i;

  HpUiPanel (0, Y0, cols, H, "Settings  (Live | Staged)", HpColCyan);
  HpUiText (3, Y0 + 1, 0, HpColMuted, HpColBarBg, HP_ATTR_UNDER, "%-20s %-34s %s", "Key", "Live", "Staged");

  for (i = 0; i < NSET; i++) {
    BOOLEAN cur = i == Sel, dirty = mSet[i].Staged != mSet[i].Live;
    UINTN y = Y0 + 2 + i;

    if (cur) HpUiFill (1, y, cols - 2, 1, HpColRowHl);
    HpUiText (1, y, 2, HpColCyan, cur ? HpColRowHl : HpColBarBg, 0, cur ? "▸" : " ");
    HpUiText (3, y, 20, cur ? HpColCyan : HpColFg, cur ? HpColRowHl : HpColBarBg, 0, "%s", mSet[i].Key);
    HpUiText (24, y, 34, HpColGreen, cur ? HpColRowHl : HpColBarBg, 0, "%s", mSet[i].Choices[mSet[i].Live]);
    HpUiText (59, y, 0, dirty ? HpColPurple : HpColDim, cur ? HpColRowHl : HpColBarBg, dirty ? HP_ATTR_BOLD : 0, "%s%s",
              dirty ? "→ " : "", mSet[i].Choices[mSet[i].Staged]);
  }

  HpUiText (3, Y0 + 3 + NSET, cols - 6, HpColMuted, HpColBarBg, 0,
            "applies to the running session; persisting to hyperprobe.toml is phase 2");
}

/**
 * @brief Tab Log.
 *
 * @param Y0
 * @param H
 */
STATIC VOID TabLog (UINTN Y0, UINTN H)
{
  STATIC CHAR8 buf[8192];
  UINTN n = HpLogRingCopy (buf, sizeof (buf)), rows = H - 2, cols = HpUiCols (), lines = 0, i, start, y;

  HpUiPanel (0, Y0, cols, H, "Log (memory ring)", HpColCyan);

  for (i = n; i > 0; i--)
    if (buf[i - 1] == '\n' && ++lines > rows) break;
  start = i;
  y = Y0 + 1;

  while (start < n && y < Y0 + 1 + rows) {
    CHAR8 line[HP_UI_MAX_COLS];
    UINTN k = 0;

    while (start < n && buf[start] != '\n') {
      if (k + 1 < sizeof (line) && buf[start] >= 0x20) line[k++] = buf[start];
      start++;
    }

    line[k] = 0;
    start++;
    HpUiText (2, y++, cols - 4,
              HpStrStrA (line, "ERR")    ? HpColRed
              : HpStrStrA (line, "WARN") ? HpColYellow
                                         : HpColFg,
              HpColBarBg, 0, "%s", line);
  }
}

/* ------------------------------------------------------------------ main loop */
/**
 * @brief Ui run.
 *
 * @param Cfg
 * @param Ctx
 * @param Reason
 * @param Start
 * @param Volume
 * @param Path
 * @param PathChars
 * @param Target
 * @return
 */
HP_UI_RESULT HpUiRun (IN OUT HP_CONFIG *Cfg, IN HP_UI_CONTEXT Ctx, IN CONST CHAR8 *Reason, IN HP_UI_TAB Start,
                      OUT EFI_HANDLE *Volume, OUT CHAR16 *Path, IN UINTN PathChars, OUT HP_TARGET **Target)
{
  HP_UI_TAB tab = Start;
  UINTN sel[HpTabCount] = {0}, top = 0, hdr;
  CONST CHAR8 *modal[8];
  UINTN nModal = 0;
  CHAR8 modalTitle[32];
  CHAR8 ml[6][96];
  UINT8 modalAccent = HpColCyan;
  enum { MNone, MInfo, MApply, MBoot } mk = MNone;
  HP_UI_RESULT res = HpUiResultContinue;

  if (EFI_ERROR (HpUiOpen (Ctx, Cfg))) return HpUiResultConsole;
  mSnapshot = *Cfg;
  LoadSettings (Cfg);

  if (Ctx == HpUiCtxPreBoot) BuildBootList (Cfg);
  for (sel[HpTabBoot] = 0; sel[HpTabBoot] < mEntCount && mEnt[sel[HpTabBoot]].Heading; sel[HpTabBoot]++) {
  }

  hdr = HpUiHeaderRows ();

  for (;;) {
    HP_UI_KEY k;
/**
 * @brief Hp Ui Rows.
 *
 */
    UINTN bodyH = HpUiRows () - hdr - 1;

    HpUiBegin ();
    HpUiDrawHeader (tab, Reason);

    switch (tab) {
      case HpTabOverview: TabOverview (hdr, bodyH, Reason); break;
      case HpTabBoot: TabBoot (hdr, bodyH, sel[tab], &top); break;
      case HpTabCpu: TabCpu (hdr, bodyH); break;
      case HpTabKernel: TabKernel (hdr, bodyH); break;
      case HpTabMemory: TabMemory (hdr, bodyH, sel[tab]); break;
      case HpTabSmm: TabSmm (hdr, bodyH); break;
      case HpTabBreakpoints: TabBreak (hdr, bodyH); break;
      case HpTabSettings: TabSettings (hdr, bodyH, sel[tab]); break;
      default: TabLog (hdr, bodyH); break;
    }

    if (mk != MNone) Modal (modalTitle, modal, nModal, modalAccent);
    HpUiDrawFooter (tab, mk != MNone);
    HpUiEnd ();

    while (!HpUiPollKey (&k)) {
      if (gHpBS && gHpRt.BootServices) gHpBS->Stall (10000);
    }

    if (mk != MNone) { /* modal input */
      BOOLEAN yes = k.Ch == 'y' || k.Ch == 'Y' || k.Ch == '\r';

      if (yes && mk == MApply) ApplySettings (Cfg);
      if (yes && mk == MBoot) {
        res = HpUiResultBoot;
        break;
      }

      mk = MNone;
      continue;
    }

    if (k.Ch >= '1' && k.Ch <= '9') {
      tab = (HP_UI_TAB)(k.Ch - '1');
      continue;
    }

    if (k.Ch == '\t') {
      tab = (HP_UI_TAB)((tab + 1) % HpTabCount);
      continue;
    }

    if (k.Scan == HP_KEY_F10 || k.Scan == HP_KEY_ESC) {
      if (Ctx == HpUiCtxPreBoot) {
        res = HpUiResultShell;
        break;
      }
    }

    if (k.Ch == 'c') {
      res = HpUiResultConsole;
      break;
    }

    if (k.Ch == 'g' && Ctx == HpUiCtxRuntime) {
      res = HpUiResultContinue;
      break;
    }

    if (k.Ch == 'R') {
      *Cfg = mSnapshot;
      LoadSettings (Cfg);
      HpStrCpyA (modalTitle, sizeof (modalTitle), "Rollback");
      modal[0] = "configuration restored to the snapshot taken when the UI opened";
      nModal = 1;
      mk = MInfo;
      continue;
    }

    if (tab == HpTabBoot) {
      BOOT_ENTRY *e = sel[tab] < mEntCount ? &mEnt[sel[tab]] : NULL;

      if (k.Scan == HP_KEY_DOWN) {
        UINTN s = sel[tab];

        do s++;

        while (s < mEntCount && mEnt[s].Heading);
        if (s < mEntCount) sel[tab] = s;
      } else if (k.Scan == HP_KEY_UP) {
        UINTN s = sel[tab];

        while (s > 0) {
          s--;

          if (!mEnt[s].Heading) {
            sel[tab] = s;
            break;
          }
        }
      } else if (k.Ch == ']' || k.Ch == '[') {
        UINTN s = sel[tab];
        BOOT_SEC cur = e ? e->Sec : SecConfigured;

        if (k.Ch == ']') {
          while (s < mEntCount && (mEnt[s].Sec == cur || mEnt[s].Heading)) s++;
        } else {
          while (s > 0 && (mEnt[s].Sec == cur || mEnt[s].Heading)) s--;
          while (s > 0 && mEnt[s - 1].Sec == mEnt[s].Sec && !mEnt[s - 1].Heading) s--;
        }

        if (s < mEntCount && !mEnt[s].Heading) sel[tab] = s;
      } else if (e && (k.Scan == HP_KEY_RIGHT || k.Scan == HP_KEY_LEFT))
        e->StagedVmm = (UINT8)((e->StagedVmm + (k.Scan == HP_KEY_RIGHT ? 1 : 3)) % 4);
      else if (e && k.Ch == 'b')
        e->StagedBreak = (UINT8)((e->StagedBreak + 1) % HP_ARRAY_SIZE (mBreak0));
      else if (e && k.Ch == 'u') {
        e->StagedVmm = (UINT8)Cfg->Backend;
        e->StagedBreak = 0;
      } else if (k.Ch == '+' && Cfg->TimeoutSec < 600)
        Cfg->TimeoutSec++;
      else if (k.Ch == '-' && Cfg->TimeoutSec > 0)
        Cfg->TimeoutSec--;
      else if (e && k.Ch == 's' && e->Target) {
        HpStrCpyA (Cfg->DefaultTarget, sizeof (Cfg->DefaultTarget), e->Target->Name);
        HpStrCpyA (modalTitle, sizeof (modalTitle), "Boot persistence");
        HpSPrint (ml[0], 96, "default target for this session: %s", e->Target->Name);
        modal[0] = ml[0];
        nModal = 1;
        mk = MInfo;
      } else if (e && k.Ch == 'e' && e->Target) {
        HpUiClose (); /* simple line editor on ConOut */
        HpReadLine (e->Target->Cmdline, sizeof (e->Target->Cmdline), "cmdline> ");
        HpUiOpen (Ctx, Cfg);
        HpUiInvalidate ();
      } else if (e && (k.Ch == 'd' || k.Ch == '\r') && (e->Vol || e->Target)) {
        HP_UI_WHY w = HpUiWhyNone;

        ml[0][0] = 0;

        if (e->Target)
          w = HpBootValidateTarget (e->Target, ml[0], 96);
        else if (e->Sec == SecVolumes) {
          w = HpUiWhyTargetInvalid;
          HpStrCpyA (ml[0], 96, "a volume is not bootable - pick a file");
        } else if (e->Sec == SecKernels && !HpStrStrA (e->Detected, "EFI")) {
          w = HpUiWhyTargetInvalid;
          HpStrCpyA (ml[0], 96, "needs the host tooling (FIT/DTB/U-Boot)");
        }

        HpSPrint (ml[1], 96, "vmm backend: %s   ring0 break: %s", mVmmName[e->StagedVmm & 3], mBreak0[e->StagedBreak]);
        HpSPrint (ml[2], 96, "result: %s", w == HpUiWhyNone ? "OK - ready to boot" : HpUiWhyName (w));
        modal[0] = ml[2];
        modal[1] = ml[0][0] ? ml[0] : e->Detected;
        modal[2] = ml[1];
        modal[3] = k.Ch == '\r' && w == HpUiWhyNone ? "boot now?  y / n" : "any key to close";
        nModal = 4;
        modalAccent = w == HpUiWhyNone ? HpColGreen : HpColYellow;
        HpStrCpyA (modalTitle, sizeof (modalTitle), "Dry-run validate");
        mk = (k.Ch == '\r' && w == HpUiWhyNone) ? MBoot : MInfo;

        if (mk == MBoot) {
          *Volume = e->Vol;
          HpStrCpyW (Path, PathChars, e->Path);
          *Target = e->Target;
          Cfg->Backend = (HP_VMM_BACKEND)e->StagedVmm;

          if (e->StagedBreak) HpStrCpyA (Cfg->BreakRing0, sizeof (Cfg->BreakRing0), mBreak0[e->StagedBreak]);
        }
      }

      continue;
    }

    if (tab == HpTabSettings) {
      SETTING *s = &mSet[sel[tab]];

      if (k.Scan == HP_KEY_DOWN && sel[tab] + 1 < NSET)
        sel[tab]++;
      else if (k.Scan == HP_KEY_UP && sel[tab] > 0)
        sel[tab]--;
      else if (k.Scan == HP_KEY_RIGHT)
        s->Staged = (s->Staged + 1) % s->NChoices;
      else if (k.Scan == HP_KEY_LEFT)
        s->Staged = (s->Staged + s->NChoices - 1) % s->NChoices;
      else if (k.Ch == 'u')
        s->Staged = s->Live;
      else if (k.Ch == 'a' || k.Ch == '\r') {
        UINTN i;

        nModal = 0;

        for (i = 0; i < NSET && nModal < 5; i++)
          if (mSet[i].Staged != mSet[i].Live) {
            HpSPrint (ml[nModal], 96, "%-16s %s -> %s", mSet[i].Key, mSet[i].Choices[mSet[i].Live],
                      mSet[i].Choices[mSet[i].Staged]);
            modal[nModal] = ml[nModal];
            nModal++;
          }

        HpStrCpyA (modalTitle, sizeof (modalTitle), "Dry-run: apply changes?");

        if (!nModal) {
          modal[0] = "nothing staged";
          nModal = 1;
          mk = MInfo;
        } else {
          modal[nModal++] = "y apply / n cancel";
          mk = MApply;
        }

        modalAccent = HpColPurple;
      }

      continue;
    }

    if (tab == HpTabMemory) {
      if (k.Scan == HP_KEY_DOWN)
        sel[tab]++;
      else if (k.Scan == HP_KEY_UP && sel[tab])
        sel[tab]--;
    }
  }

  HpUiClose ();
  return res;
}
