/** @file
  UiScreens.c - Tabbed zensmu-style UI (HpUiRun) with two-pane split body,
  real modal stack, in-UI text/hex input modal, and MVI façade side effects.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Parsers.h>
#include <HyperProbe/Ui.h>
#include <HyperProbe/UiFacade.h>
#include <HyperProbe/Platform.h>
#include <HyperProbe/HpCpu.h>
#include <HyperProbe/Vmm.h>
#include <HyperProbe/AmdSmu.h>

enum {
  kMaxBootEntries       = 96,
  kModalWidth           = 68,
  kModalStackCap        = 4,
  kModalMaxLines        = 6,
  kModalLineCap         = 96,
  kModalTitleCap        = 48,
  kInputBufCap          = 128,
  kBootDetailRow        = 10,
  kBootTelemetryMinRows = 18,
  kTwoPaneMinCols       = 90,
  kMaxMemRanges         = 256,
  kPickTargetFile       = 0x70000001u,
  kPickBiosImage        = 0x70000002u
};

typedef enum { SecConfigured = 0, SecVolumes, SecIso, SecEfi, SecKernels, SecRecent, SecCount } BOOT_SEC;

STATIC CONST CHAR8 *mSecName[SecCount] = {
  "Configured targets", "Volumes / ESP", "ISO files",
  "EFI loaders", "Kernels / FIT / U-Boot", "Recent"
};

typedef struct {
  BOOT_SEC   Sec;
  CHAR8      Name[40];
  CHAR8      Detected[40];
  EFI_HANDLE Vol;
  CHAR16     Path[HP_PATH_MAX];
  UINT64     Size;
  HP_TARGET *Target;
  UINT8      StagedVmm;
  UINT8      StagedBreak;
  BOOLEAN    Heading;
} BOOT_ENTRY;

STATIC BOOT_ENTRY  mEnt[kMaxBootEntries];
STATIC UINTN       mEntCount;
STATIC CONST CHAR8 *mVmmName[]  = {"off", "auto", "vmx", "svm"};
STATIC CONST CHAR8 *mBreak0[]   = {"cfg", "off", "kernel-entry", "start_kernel", "first-exception"};
STATIC CONST CHAR8 *mArchList[] = {"x86_64", "aarch64", "riscv64", "riscv32", "armv7"};
STATIC BOOLEAN      mVmmBackendReady;
STATIC UINT64       mCachedRamBytes;
STATIC EFI_MEMORY_DESCRIPTOR *mMemMap;
STATIC UINTN        mMemMapDescSz;
STATIC UINTN        mMemMapCount;

/* ------------------------------------------------------------------ helpers */
STATIC VOID WideToAscii (CHAR8 *D, UINTN N, CONST CHAR16 *S)
{
  UINTN i = 0;

  if (!D || N == 0) return;
  if (!S) { D[0] = 0; return; }
  while (S[i] && i + 1 < N) {
    D[i] = S[i] < 0x80 ? (CHAR8)S[i] : '?';
    i++;
  }
  D[i] = 0;
}

STATIC BOOT_ENTRY *AddBootEntry (BOOT_SEC Sec)
{
  BOOT_ENTRY *e;

  if (mEntCount >= kMaxBootEntries) return NULL;
  e = &mEnt[mEntCount++];
  HpMemSet (e, 0, sizeof (*e));
  e->Sec       = Sec;
  e->StagedVmm = (UINT8)gBs.Config.Backend;
  return e;
}

STATIC VOID ScanDir (EFI_HANDLE Vol, CONST CHAR16 *Dir)
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs;
  EFI_FILE_PROTOCOL               *root = NULL, *d = NULL;
  UINT8                            buf[sizeof (EFI_FILE_INFO) + 512];

  if (!gHpBS || EFI_ERROR (gHpBS->HandleProtocol (Vol, &gHpSimpleFsGuid, (VOID **)&fs)) ||
      EFI_ERROR (fs->OpenVolume (fs, &root))) {
    return;
  }

  if (EFI_ERROR (root->Open (root, &d, (CHAR16 *)Dir, EFI_FILE_MODE_READ, 0))) {
    root->Close (root);
    return;
  }

  for (;;) {
    UINTN          sz = sizeof (buf), l;
    EFI_FILE_INFO *fi = (EFI_FILE_INFO *)buf;
    BOOT_SEC       sec;
    BOOT_ENTRY    *e;
    CONST CHAR16  *n;

    if (EFI_ERROR (d->Read (d, &sz, buf)) || sz == 0) break;
    if (fi->Attribute & EFI_FILE_DIRECTORY) continue;
    n = fi->FileName;

    if (HpEndsWithIW (n, L".iso")) sec = SecIso;
    else if (HpEndsWithIW (n, L".efi")) sec = SecEfi;
    else if (HpEndsWithIW (n, L".itb") || HpEndsWithIW (n, L".fit") || HpEndsWithIW (n, L".dtb") ||
             (n[0] == L'b' && n[1] == L'z') || (n[0] == L'v' && n[1] == L'm' && n[2] == L'l') ||
             (n[0] == L'u' && n[1] == L'-' && n[2] == L'b'))
      sec = SecKernels;
    else
      continue;

    if (!(e = AddBootEntry (sec))) break;
    WideToAscii (e->Name, sizeof (e->Name), n);
    e->Vol  = Vol;
    e->Size = fi->FileSize;
    HpStrCpyW (e->Path, HP_PATH_MAX, Dir);
    l = HpStrLenW (e->Path);
    if (l > 1 && l + 1 < HP_PATH_MAX) e->Path[l++] = L'\\';
    HpStrCpyW (e->Path + l, HP_PATH_MAX - l, n);
  }

  d->Close (d);
  root->Close (root);
}

STATIC VOID SniffEntry (BOOT_ENTRY *E)
{
  STATIC UINT8 head[0x8800];
  UINTN        n = sizeof (head);
  UINT64       sz = 0;
  HP_PE_INFO   pe;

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
  } else if (HpPeInspect (head, n, &pe)) {
    HpSPrint (E->Detected, sizeof (E->Detected), "%s %s%s%s",
              pe.LinuxEfiStub ? "Linux EFI stub" : "PE/EFI",
              HpPeMachineName (pe.Machine),
              pe.Signed ? " signed" : " unsigned",
              pe.HasSbat ? " sbat" : "");
  } else if (n > 4 && head[0] == 0xD0 && head[1] == 0x0D && head[2] == 0xFE && head[3] == 0xED) {
    HpStrCpyA (E->Detected, sizeof (E->Detected), "FDT/FIT (host tooling)");
  } else {
    HpStrCpyA (E->Detected, sizeof (E->Detected), "unknown");
  }
}

STATIC VOID BuildBootList (HP_CONFIG *Cfg)
{
  STATIC HP_VOLUME  vols[HP_MAX_VOLUMES];
  STATIC BOOT_ENTRY tmp[kMaxBootEntries];
  UINTN             nv, i, s, nt = 0;
  BOOT_ENTRY       *e;

  mEntCount = 0;

  for (i = 0; i < Cfg->TargetCount; i++) {
    HP_TARGET *t = &Cfg->Targets[i];

    if (!(e = AddBootEntry (SecConfigured))) break;
    HpStrCpyA (e->Name, sizeof (e->Name), t->Name);
    e->Target = t;

    if (!t->NativeBootable)
      HpSPrint (e->Detected, sizeof (e->Detected), "%s %s (host)", HpTargetKindName (t->Kind), t->Arch);
    else if (!EFI_ERROR (HpResolvePath (t->Path[0] ? t->Path : t->Kernel, &e->Vol, e->Path, HP_PATH_MAX)))
      SniffEntry (e);
    else
      HpStrCpyA (e->Detected, sizeof (e->Detected), "unresolved");
  }

  nv = gHpBS ? HpEnumerateVolumes (vols, HP_MAX_VOLUMES) : 0;

  for (i = 0; i < nv; i++) {
    if (!(e = AddBootEntry (SecVolumes))) break;
    WideToAscii (e->Name, sizeof (e->Name), vols[i].Label[0] ? vols[i].Label : L"(no label)");
    HpSPrint (e->Detected, sizeof (e->Detected), "%lu MiB%s", vols[i].SizeBytes >> 20,
              vols[i].IsBootVolume ? " boot" : "");
    e->Vol = vols[i].Handle;
    HpStrCpyW (e->Path, HP_PATH_MAX, L"\\");
  }

  for (i = 0; i < nv; i++) {
    ScanDir (vols[i].Handle, L"\\");
    ScanDir (vols[i].Handle, L"\\images");
    ScanDir (vols[i].Handle, L"\\EFI\\BOOT");
  }

  for (s = 0; s < SecCount; s++) {
    BOOLEAN any = FALSE;

    for (i = 0; i < mEntCount && nt + 2 < kMaxBootEntries; i++) {
      if (mEnt[i].Sec == s) {
        if (!any) {
          HpMemSet (&tmp[nt], 0, sizeof (tmp[nt]));
          tmp[nt].Sec     = (BOOT_SEC)s;
          tmp[nt].Heading = TRUE;
          nt++;
          any = TRUE;
        }
        tmp[nt] = mEnt[i];
        if (s >= SecIso && s <= SecKernels) SniffEntry (&tmp[nt]);
        nt++;
      }
    }

    if (s == SecRecent && nt + 2 < kMaxBootEntries) {
      HpMemSet (&tmp[nt], 0, sizeof (tmp[nt]));
      tmp[nt].Sec     = SecRecent;
      tmp[nt].Heading = TRUE;
      nt++;
      HpMemSet (&tmp[nt], 0, sizeof (tmp[nt]));
      tmp[nt].Sec = SecRecent;
      HpStrCpyA (tmp[nt].Name, sizeof (tmp[nt].Name), "(none yet)");
      nt++;
    }
  }

  HpMemCopy (mEnt, tmp, nt * sizeof (BOOT_ENTRY));
  mEntCount = nt;
}

STATIC UINT64 QueryTotalRamBytes (VOID)
{
  UINTN  mapSz = 0, key = 0, descSz = 0, count, i;
  UINT32 ver   = 0;
  UINT8 *buf;
  UINT64 total = 0;

  if (mCachedRamBytes != 0) return mCachedRamBytes;
  if (!gHpBS || !gHpRt.BootServices) return 0;

  gHpBS->GetMemoryMap (&mapSz, NULL, &key, &descSz, &ver);
  if (mapSz == 0 || descSz == 0) return 0;
  mapSz += descSz * 8;
  buf = (UINT8 *)HpAlloc (mapSz);
  if (!buf) return 0;

  if (!EFI_ERROR (gHpBS->GetMemoryMap (&mapSz, (EFI_MEMORY_DESCRIPTOR *)buf, &key, &descSz, &ver))) {
    count = mapSz / descSz;
    for (i = 0; i < count; i++) {
      CONST EFI_MEMORY_DESCRIPTOR *d = (CONST EFI_MEMORY_DESCRIPTOR *)(buf + i * descSz);
      if ((d->Type >= 1 && d->Type <= 7) || d->Type == 9) {
        total += d->NumberOfPages * 4096ULL;
      }
    }
  }
  HpFree (buf);
  mCachedRamBytes = total;
  return total;
}

STATIC VOID PopulateFacadeContext (CONST HP_CONFIG *Cfg)
{
  CHAR8  fwVendor[32];
  CHAR8  fwVer[32];
  UINT64 ramBytes = QueryTotalRamBytes ();

  HpUiFacadeSetCpuVendor (gBs.Cpu.Vendor == HpCpuAmd);
  HpUiFacadeSetRing (gHpPlatform.QemuSmmLive ? -2 : (gHpRt.Ring == HpRingUefiApp ? 0 : -1));
  HpUiFacadeSetTargetArch ((Cfg && Cfg->TargetArch[0]) ? Cfg->TargetArch : "x86_64");
  HpUiFacadeSetSmramWindow (gHpPlatform.AmdSmmValid ? gHpPlatform.AmdSmmAddr : gHpPlatform.SmrrBase,
                            gHpPlatform.AmdSmmValid ? gHpPlatform.AmdSmmMask : gHpPlatform.SmrrMask,
                            gHpPlatform.AmdSmmLock || gHpPlatform.SmrrValid,
                            (UINT32)gHpPlatform.SmiCount);

  if (gHpST && gHpST->FirmwareVendor) WideToAscii (fwVendor, sizeof (fwVendor), gHpST->FirmwareVendor);
  else HpStrCpyA (fwVendor, sizeof (fwVendor), "UEFI");
  HpSPrint (fwVer, sizeof (fwVer), "rev 0x%x", gHpST ? gHpST->FirmwareRevision : 0);

  HpUiFacadeSetSysinfo (gBs.Cpu.Brand[0] ? gBs.Cpu.Brand : gBs.Cpu.VendorStr,
                        gHpRt.VcpuCount ? gHpRt.VcpuCount : 1,
                        ramBytes, fwVendor, fwVer);

  if (Cfg && Cfg->BiosImage[0]) {
    CHAR8 biosA[HP_PATH_MAX];
    WideToAscii (biosA, sizeof (biosA), Cfg->BiosImage);
    HpUiFacadePickBios (biosA, gHpRt.BootServices);
  } else {
    HpUiFacadeClearBios ();
  }
}

/* ------------------------------------------------------------------ settings */
typedef struct {
  CONST CHAR8  *Key;
  CONST CHAR8 **Choices;
  UINTN         NChoices;
  UINTN         Live;
  UINTN         Staged;
  BOOLEAN       IsFilePicker;
} SETTING;

STATIC CONST CHAR8 *cUiMode[] = {"auto", "always", "never"};
STATIC CONST CHAR8 *cBool[]   = {"false", "true"};
STATIC CONST CHAR8 *cVsm[]    = {"auto", "l0", "l1", "off"};
STATIC CONST CHAR8 *cEvmcs[]  = {"disable", "parse"};
STATIC CONST CHAR8 *cTmo[]    = {"0", "3", "5", "10", "30"};
STATIC CONST CHAR8 *cR3[]     = {"off", "first-user-process"};
STATIC CONST CHAR8 *cR0[]     = {"off", "kernel-entry", "start_kernel", "first-exception"};
STATIC CONST CHAR8 *cRm1[]    = {"off", "vmm-launch", "exit:\"cpuid,msr,ept-violation\""};
STATIC CONST CHAR8 *cRm2[]    = {"off", "sw-smi", "smm-entry"};
STATIC CONST CHAR8 *cRm3[]    = {"off", "me-psp-access"};
STATIC CONST CHAR8 *cVtl[]    = {"off", "vtl:0", "vtl:1", "vtl:any"};
STATIC CONST CHAR8 *cSess[]   = {"off", "session:0", "session:1", "session:any"};
STATIC CONST CHAR8 *cLvl[]    = {"error", "warn", "info", "debug", "trace"};

STATIC BOOLEAN mRefreshMap;
STATIC BOOLEAN mBreakEnabled[HpRingSelCount];
STATIC UINTN   mSetTop;

enum {
  kSetTargetArch = 0,
  kSetTargetFile,
  kSetBiosImage,
  kSetUiMode,
  kSetBackend,
  kSetHideHv,
  kSetVsmMode,
  kSetNestedVirt,
  kSetEvmcsMode,
  kSetTimeout,
  kSetRing3,
  kSetRing0,
  kSetRingM1,
  kSetRingM2,
  kSetRingM3,
  kSetVtl,
  kSetSession,
  kSetLogLevel,
  kSettingCount
};

STATIC SETTING mSet[kSettingCount] = {
  {"boot.target_arch",  mArchList, HP_ARRAY_SIZE (mArchList), 0, 0, FALSE},
  {"boot.target_file",  NULL,      0,                         0, 0, TRUE},
  {"boot.bios_image",   NULL,      0,                         0, 0, TRUE},
  {"ui.mode",           cUiMode,   HP_ARRAY_SIZE (cUiMode),   0, 0, FALSE},
  {"vmm.backend",       mVmmName,  HP_ARRAY_SIZE (mVmmName),  0, 0, FALSE},
  {"vmm.hide_hv",       cBool,     HP_ARRAY_SIZE (cBool),     0, 0, FALSE},
  {"vmm.vsm_mode",      cVsm,      HP_ARRAY_SIZE (cVsm),      0, 0, FALSE},
  {"vmm.nested_virt",   cBool,     HP_ARRAY_SIZE (cBool),     0, 0, FALSE},
  {"vmm.evmcs_mode",    cEvmcs,    HP_ARRAY_SIZE (cEvmcs),    0, 0, FALSE},
  {"boot.timeout",      cTmo,      HP_ARRAY_SIZE (cTmo),      0, 0, FALSE},
  {"break.ring3",       cR3,       HP_ARRAY_SIZE (cR3),       0, 0, FALSE},
  {"break.ring0",       cR0,       HP_ARRAY_SIZE (cR0),       0, 0, FALSE},
  {"break.ring_1",      cRm1,      HP_ARRAY_SIZE (cRm1),      0, 0, FALSE},
  {"break.ring_2",      cRm2,      HP_ARRAY_SIZE (cRm2),      0, 0, FALSE},
  {"break.ring_3",      cRm3,      HP_ARRAY_SIZE (cRm3),      0, 0, FALSE},
  {"break.vtl",         cVtl,      HP_ARRAY_SIZE (cVtl),      0, 0, FALSE},
  {"break.session",     cSess,     HP_ARRAY_SIZE (cSess),     0, 0, FALSE},
  {"debug.log_level",   cLvl,      HP_ARRAY_SIZE (cLvl),      0, 0, FALSE},
};

STATIC HP_CONFIG mSnapshot;

STATIC UINTN FindChoice (CONST CHAR8 **C, UINTN N, CONST CHAR8 *V)
{
  UINTN i;

  if (!C || !V) return 0;
  for (i = 0; i < N; i++) {
    if (!HpStrICmpA (C[i], V)) return i;
  }
  return 0;
}

STATIC VOID LoadSettings (CONST HP_CONFIG *C)
{
  CHAR8 t[16];
  UINTN i;

  HpSPrint (t, sizeof (t), "%u", C->TimeoutSec);
  mSet[kSetTargetArch].Live = FindChoice (mArchList, HP_ARRAY_SIZE (mArchList),
                                          C->TargetArch[0] ? C->TargetArch : "x86_64");
  mSet[kSetTargetFile].Live = 0;
  mSet[kSetBiosImage].Live  = 0;
  mSet[kSetUiMode].Live     = C->UiMode == HpUiAlways ? 1 : (C->UiMode == HpUiNever ? 2 : 0);
  mSet[kSetBackend].Live    = (UINTN)C->Backend;
  mSet[kSetHideHv].Live     = C->HideHypervisor ? 1 : 0;
  mSet[kSetVsmMode].Live    = FindChoice (cVsm, HP_ARRAY_SIZE (cVsm), C->VsmMode[0] ? C->VsmMode : "auto");
  mSet[kSetNestedVirt].Live = C->NestedVirt ? 1 : 0;
  mSet[kSetEvmcsMode].Live  = FindChoice (cEvmcs, HP_ARRAY_SIZE (cEvmcs), C->EvmcsMode[0] ? C->EvmcsMode : "disable");
  mSet[kSetTimeout].Live    = FindChoice (cTmo, HP_ARRAY_SIZE (cTmo), t);
  mSet[kSetRing3].Live      = FindChoice (cR3, HP_ARRAY_SIZE (cR3), C->BreakRing3);
  mSet[kSetRing0].Live      = FindChoice (cR0, HP_ARRAY_SIZE (cR0), C->BreakRing0);
  mSet[kSetRingM1].Live     = !HpStrICmpA (C->BreakRingM1, "off") ? 0 : (!HpStrICmpA (C->BreakRingM1, "vmm-launch") ? 1 : 2);
  mSet[kSetRingM2].Live     = FindChoice (cRm2, HP_ARRAY_SIZE (cRm2), C->BreakRingM2);
  mSet[kSetRingM3].Live     = FindChoice (cRm3, HP_ARRAY_SIZE (cRm3), C->BreakRingM3);
  mSet[kSetVtl].Live        = FindChoice (cVtl, HP_ARRAY_SIZE (cVtl), C->BreakVtl);
  mSet[kSetSession].Live    = FindChoice (cSess, HP_ARRAY_SIZE (cSess), C->BreakSession);
  mSet[kSetLogLevel].Live   = (UINTN)C->LogLevel;

  for (i = 0; i < kSettingCount; i++) mSet[i].Staged = mSet[i].Live;
}

STATIC VOID ApplySettings (HP_CONFIG *C)
{
  UINT64 v = 0;

  HpStrCpyA (C->TargetArch, sizeof (C->TargetArch), mArchList[mSet[kSetTargetArch].Staged]);
  C->UiMode         = mSet[kSetUiMode].Staged == 1 ? HpUiAlways : (mSet[kSetUiMode].Staged == 2 ? HpUiNever : HpUiAuto);
  C->Backend        = (HP_VMM_BACKEND)mSet[kSetBackend].Staged;
  C->HideHypervisor = mSet[kSetHideHv].Staged != 0;
  HpStrCpyA (C->VsmMode, sizeof (C->VsmMode), cVsm[mSet[kSetVsmMode].Staged]);
  C->NestedVirt     = mSet[kSetNestedVirt].Staged != 0;
  HpStrCpyA (C->EvmcsMode, sizeof (C->EvmcsMode), cEvmcs[mSet[kSetEvmcsMode].Staged]);
  HpParseU64 (cTmo[mSet[kSetTimeout].Staged], &v);
  C->TimeoutSec = (UINT32)v;

  HpStrCpyA (C->BreakRing3, sizeof (C->BreakRing3), cR3[mSet[kSetRing3].Staged]);
  HpStrCpyA (C->BreakRing0, sizeof (C->BreakRing0), cR0[mSet[kSetRing0].Staged]);
  if (mSet[kSetRingM1].Staged != 2 || mSet[kSetRingM1].Live != 2)
    HpStrCpyA (C->BreakRingM1, sizeof (C->BreakRingM1), cRm1[mSet[kSetRingM1].Staged]);
  if (!(mSet[kSetRingM2].Staged == 0 && mSet[kSetRingM2].Live == 0 && HpStrICmpA (C->BreakRingM2, "off")))
    HpStrCpyA (C->BreakRingM2, sizeof (C->BreakRingM2), cRm2[mSet[kSetRingM2].Staged]);
  HpStrCpyA (C->BreakRingM3, sizeof (C->BreakRingM3), cRm3[mSet[kSetRingM3].Staged]);
  HpStrCpyA (C->BreakVtl, sizeof (C->BreakVtl), cVtl[mSet[kSetVtl].Staged]);
  HpStrCpyA (C->BreakSession, sizeof (C->BreakSession), cSess[mSet[kSetSession].Staged]);
  C->LogLevel = (HP_LOG_LEVEL)mSet[kSetLogLevel].Staged;

  if (C->TargetFile[0] != 0) HpConfigParse ("", 0, C);
  HpVtlApplyConfig (C);
  HpUiFacadeSetTargetArch (C->TargetArch);
  mVmmBackendReady = (HpVmmSelectBackend (&gBs.Cpu, C->Backend) != NULL);
  LoadSettings (C);
}

/* ------------------------------------------------------------------ modal stack */
typedef enum {
  MNone = 0,
  MInfo,
  MApply,
  MSaveCfg,
  MBoot,
  MReboot,
  MInputText,
  MInputHex,
  MInputCmdline,
  MInputSessionId
} MODAL_KIND;

typedef struct {
  MODAL_KIND Kind;
  CHAR8      Title[kModalTitleCap];
  CHAR8      Lines[kModalMaxLines][kModalLineCap];
  UINTN      LineCount;
  UINT8      Accent;
  CHAR8      Input[kInputBufCap];
  UINTN      InputLen;
  HP_TARGET *EditTarget;
} MODAL_FRAME;

typedef struct {
  MODAL_FRAME Stack[kModalStackCap];
  UINTN       Depth;
} MODAL_STACK;

STATIC MODAL_FRAME *ModalTop (MODAL_STACK *S)
{
  return S->Depth > 0 ? &S->Stack[S->Depth - 1] : NULL;
}

STATIC MODAL_FRAME *ModalPush (MODAL_STACK *S, MODAL_KIND Kind, CONST CHAR8 *Title, UINT8 Accent)
{
  MODAL_FRAME *m;

  if (S->Depth >= kModalStackCap) return NULL;
  m = &S->Stack[S->Depth++];
  HpMemSet (m, 0, sizeof (*m));
  m->Kind   = Kind;
  m->Accent = Accent;
  HpStrCpyA (m->Title, sizeof (m->Title), Title ? Title : "");
  return m;
}

STATIC VOID ModalPop (MODAL_STACK *S)
{
  if (S->Depth > 0) S->Depth--;
}

STATIC VOID ModalAddLine (MODAL_FRAME *M, CONST CHAR8 *Line)
{
  if (!M || M->LineCount >= kModalMaxLines) return;
  HpStrCpyA (M->Lines[M->LineCount++], kModalLineCap, Line ? Line : "");
}

STATIC VOID DrawModalFrame (CONST MODAL_FRAME *M)
{
  UINTN cols = HpUiCols (), rows = HpUiRows ();
  UINTN extra = (M->Kind == MInputText || M->Kind == MInputHex ||
                 M->Kind == MInputCmdline || M->Kind == MInputSessionId) ? 2 : 0;
  UINTN h = M->LineCount + extra + 4;
  UINTN w = kModalWidth;
  UINTN x, y, i;

  if (cols < 6 || rows < h + 2) return;
  if (w > cols - 2) w = cols - 2;
  x = (cols - w) / 2;
  y = (rows - h) / 2;

  HpUiFill (x, y, w, h, HpColPopupBg);
  HpUiPanelBg (x, y, w, h, M->Title, M->Accent, HpColPopupBg);

  for (i = 0; i < M->LineCount; i++) {
    HpUiText (x + 2, y + 2 + i, w - 4, HpColFg, HpColPopupBg, 0, "%s", M->Lines[i]);
  }

  if (extra > 0) {
    UINTN iy = y + 2 + M->LineCount + 1;
    HpUiFill (x + 2, iy, w - 4, 1, HpColRowHl);
    HpUiText (x + 3, iy, w - 6, HpColCyan, HpColRowHl, HP_ATTR_BOLD, "%s_", M->Input);
  }
}

/* ------------------------------------------------------------------ widgets */
STATIC VOID KeyValue (UINTN X, UINTN Y, UINTN W, CONST CHAR8 *K, UINT8 Fg, CONST CHAR8 *V)
{
  if (W < 4) return;
  HpUiText (X, Y, 14, HpColMuted, HpColBarBg, 0, "%s", K);
  if (W > 14) HpUiText (X + 14, Y, W - 14, Fg, HpColBarBg, 0, "%s", V);
}

STATIC VOID DrawContextHelpPane (UINTN X, UINTN Y0, UINTN W, UINTN H, HP_UI_TAB Tab)
{
  UINTN y = Y0 + 1;

  if (W < 18 || H < 6) return;
  HpUiPanel (X, Y0, W, H, "Context Help", HpColPurple);
  HpUiText (X + 2, y++, W - 4, HpColTeal, HpColBarBg, HP_ATTR_BOLD, "%s", HpUiTabName (Tab));
  y++;
  HpUiText (X + 2, y++, W - 4, HpColFg, HpColBarBg, 0, "F1  Full scrollable help");
  HpUiText (X + 2, y++, W - 4, HpColFg, HpColBarBg, 0, "F4  Disasm + Watch + Cmd");
  HpUiText (X + 2, y++, W - 4, HpColFg, HpColBarBg, 0, "F5  Play   F6  Stop");
  HpUiText (X + 2, y++, W - 4, HpColFg, HpColBarBg, 0, "F10 Embedded UEFI Shell");
  if (y + 7 < Y0 + H) {
    y++;
    HpUiText (X + 2, y++, W - 4, HpColCyan, HpColBarBg, 0, "n   NT Struct Popup");
    HpUiText (X + 2, y++, W - 4, HpColCyan, HpColBarBg, 0, "M   SMRAM Analyzer Popup");
    HpUiText (X + 2, y++, W - 4, HpColCyan, HpColBarBg, 0, "m   SMRAM Memory Panel");
    HpUiText (X + 2, y++, W - 4, HpColGreen, HpColBarBg, 0, "E/K ESP & NVRAM Keys");
    HpUiText (X + 2, y++, W - 4, HpColGreen, HpColBarBg, 0, "D/C db/dbx & BCD");
    HpUiText (X + 2, y++, W - 4, HpColMuted, HpColBarBg, 0, "f:FS  B:BIOS  i:Info");
    HpUiText (X + 2, y++, W - 4, HpColMuted, HpColBarBg, 0, "R:Reboot  U:Rollback");
  }
}

/* ------------------------------------------------------------------ tabs */
STATIC VOID TabOverview (UINTN Y0, UINTN W, UINTN H, CONST CHAR8 *Reason)
{
  BOOLEAN            sideBySide = (W >= 84);
  UINTN              cpuX = 0, cpuY = Y0, cpuW = sideBySide ? (W / 2 - 1) : W;
  UINTN              fwX  = sideBySide ? (cpuW + 1) : 0;
  UINTN              fwY  = sideBySide ? Y0 : (Y0 + 8);
  UINTN              fwW  = sideBySide ? (W - cpuW - 1) : W;
  UINTN              y;
  CHAR8              b[96];
  CONST HP_CPU_INFO *c = &gBs.Cpu;

  if (H < 10 || W < 40) return;
  if (gHpAmd.PmBase && gHpRt.BootServices) HpAmdPmTableRefresh ();

  HpUiPanel (cpuX, cpuY, cpuW, 8, "Processor & Virtualization", HpColCyan);
  y = cpuY + 1;
  KeyValue (cpuX + 2, y++, cpuW - 4, "vendor", HpColFg, c->VendorStr);
  KeyValue (cpuX + 2, y++, cpuW - 4, "brand", HpColFg, c->Brand);
  HpSPrint (b, sizeof (b), "%s%s%s%s", c->VmxSupported ? "VT-x " : "", c->VmxEpt ? "EPT " : "",
            c->VmxUnrestricted ? "UG " : "", c->VmxVpid ? "VPID" : "");
  KeyValue (cpuX + 2, y++, cpuW - 4, "intel", c->VmxSupported ? HpColGreen : HpColDim,
            c->VmxSupported ? b : (c->VmxLockedOff ? "VMX locked off" : "n/a"));
  HpSPrint (b, sizeof (b), "%s%s%s%s", c->SvmSupported ? "SVM " : "", c->SvmNpt ? "NPT " : "",
            c->SvmNrips ? "NRIPS " : "", c->SvmVgif ? "vGIF" : "");
  KeyValue (cpuX + 2, y++, cpuW - 4, "amd", c->SvmSupported ? HpColGreen : HpColDim,
            c->SvmSupported ? b : (c->SvmDisabledByBios ? "SVM disabled" : "n/a"));
  KeyValue (cpuX + 2, y++, cpuW - 4, "nested under", c->HypervisorPresent ? HpColYellow : HpColDim,
            c->HypervisorPresent ? c->HypervisorVendor : "bare metal");
  KeyValue (cpuX + 2, y++, cpuW - 4, "vmm backend", mVmmBackendReady ? HpColGreen : HpColRed,
            mVmmBackendReady ? "ready" : "unavailable");

  if (fwY + 9 <= Y0 + H) {
    HpUiPanel (fwX, fwY, fwW, 9, "Firmware & Boot", HpColCyan);
    y = fwY + 1;
    if (gHpST) {
      HpSPrint (b, sizeof (b), "%ls rev 0x%x", gHpST->FirmwareVendor, gHpST->FirmwareRevision);
      KeyValue (fwX + 2, y++, fwW - 4, "firmware", HpColFg, b);
    }
    KeyValue (fwX + 2, y++, fwW - 4, "config", gBs.Config.Loaded ? HpColGreen : HpColYellow,
              gBs.Config.Loaded ? "hyperprobe.toml loaded" : "none (defaults)");
    HpSPrint (b, sizeof (b), "%s (arch: %s)",
              gBs.Config.DefaultTarget[0] ? gBs.Config.DefaultTarget : "-",
              gBs.Config.TargetArch[0] ? gBs.Config.TargetArch : "x86_64");
    KeyValue (fwX + 2, y++, fwW - 4, "default", HpColFg, b);
    HpSPrint (b, sizeof (b), "%u (threshold %u)", HpBootCounterGet (), gBs.Config.UiCrashThreshold);
    KeyValue (fwX + 2, y++, fwW - 4, "unfinished", HpColFg, b);
    HpSPrint (b, sizeof (b), "%s (enter:%lu ret:%lu)",
              gHpVtlSession.VtlDetected ? (gHpVtlSession.CurrentVtl ? "VTL 1" : "VTL 0") : "not detected",
              gHpVtlSession.VtlEnterCount, gHpVtlSession.VtlReturnCount);
    KeyValue (fwX + 2, y++, fwW - 4, "VTL / VSM",
              gHpVtlSession.VtlDetected ? (gHpVtlSession.CurrentVtl ? HpColOrange : HpColTeal) : HpColDim, b);
    if (gHpVtlSession.SessionDetected) {
      HpSPrint (b, sizeof (b), "Session %u (%s)", gHpVtlSession.CurrentSessionId,
                gHpVtlSession.SessionProcess[0] ? gHpVtlSession.SessionProcess : "active");
      KeyValue (fwX + 2, y++, fwW - 4, "Win session", HpColPurple, b);
    } else {
      KeyValue (fwX + 2, y++, fwW - 4, "Win session", HpColDim, "waiting for Session Manager");
    }
    KeyValue (fwX + 2, y++, fwW - 4, "ui reason", Reason && *Reason ? HpColYellow : HpColDim,
              Reason && *Reason ? Reason : "-");
  }

  y = sideBySide ? (Y0 + 9) : (Y0 + 17);
  if (y + 5 <= Y0 + H) {
    HpUiPanel (0, y, W, 5, "Platform telemetry (AMD SMU)", HpColTeal);
    HpSPrint (b, sizeof (b), "fam %xh model %xh  %s", gHpAmd.Family, gHpAmd.Model, gHpAmd.CodenameStr);
    KeyValue (2, y + 1, W - 4, "codename", gHpAmd.Safe ? HpColGreen : HpColDim, gHpAmd.Family ? b : "not an AMD CPU");
    HpSPrint (b, sizeof (b), "v%06x  %u bytes @ %lx", gHpAmd.PmVersion, gHpAmd.PmSize, gHpAmd.PmBase);
    KeyValue (2, y + 2, W - 4, "PM table", gHpAmd.PmBase ? HpColGreen : HpColDim,
              gHpAmd.PmVersion ? b : "n/a");
    y += 5;
  }

  if (y + 4 <= Y0 + H) {
    HpUiPanel (0, y, W, 4, "Telemetry - VM exits/s", HpColTeal);
    if (gHpUiTelemetry.VmmActive)
      HpUiSparkline (2, y + 1, W > 4 ? W - 4 : 0, gHpUiTelemetry.ExitHistory, HP_UI_HISTORY, 0, HpColGreen);
    else
      HpUiText (2, y + 1, W - 4, HpColDim, HpColBarBg, 0, "VMM not running - telemetry starts at Virt ON");
  }
}

STATIC VOID TabBoot (UINTN Y0, UINTN W, UINTN H, UINTN Sel, UINTN *Top)
{
  UINTN       lw = W * 3 / 5, rw = W - lw, rows, i, y;
  UINTN       nameW     = lw >= 56 ? 16 : (lw > 32 ? 14 : 12);
  UINTN       detCol    = 3 + nameW + 1;
  BOOLEAN     showStage = (lw >= 54);
  UINTN       stagedCol = showStage ? (lw - 19) : lw;
  UINTN       detW      = (stagedCol > detCol + 2) ? (stagedCol - detCol - 1) : 0;
  BOOT_ENTRY *e         = Sel < mEntCount ? &mEnt[Sel] : NULL;
  CHAR8       b[128];

  if (H < 4 || W < 40) return;
  rows = H - 3;

  HpUiPanel (0, Y0, lw, H, "Boot Targets", HpColCyan);
  HpUiText (3, Y0 + 1, nameW, HpColMuted, HpColBarBg, HP_ATTR_UNDER, "Name");
  if (detW > 4) HpUiText (detCol, Y0 + 1, detW, HpColMuted, HpColBarBg, HP_ATTR_UNDER, "Detected");
  if (showStage) HpUiText (stagedCol, Y0 + 1, lw - stagedCol - 1, HpColMuted, HpColBarBg, HP_ATTR_UNDER, "Staged");

  if (Sel < *Top) *Top = Sel;
  if (Sel >= *Top + rows) *Top = Sel - rows + 1;

  for (i = 0; i < rows && *Top + i < mEntCount; i++) {
    BOOT_ENTRY *x   = &mEnt[*Top + i];
    BOOLEAN     cur = (*Top + i) == Sel;
    UINT8       bg  = cur ? HpColRowHl : HpColBarBg;

    y = Y0 + 2 + i;
    if (x->Heading) {
      HpUiSectionRow (1, y, lw - 2, mSecName[x->Sec], NULL);
      continue;
    }

    if (cur) HpUiFill (1, y, lw - 2, 1, HpColRowHl);
    HpUiText (1, y, 2, HpColCyan, bg, 0, cur ? "▸" : " ");
    HpUiText (3, y, nameW, cur ? HpColCyan : HpColFg, bg, cur ? HP_ATTR_BOLD : 0, "%s", x->Name);
    if (detW > 4) {
      HpUiText (detCol, y, detW,
                (!HpStrCmpA (x->Detected, "missing") || !HpStrCmpA (x->Detected, "unresolved")) ? HpColRed
                : HpStrStrA (x->Detected, "unsigned")                                           ? HpColYellow
                                                                                                : HpColGreen,
                bg, 0, "%s", x->Detected);
    }
    if ((x->Vol || x->Target) && showStage) {
      HpUiText (stagedCol, y, lw - stagedCol - 1, HpColPurple, bg, 0,
                "vmm:%s brk:%s", mVmmName[x->StagedVmm & 3], mBreak0[x->StagedBreak]);
    }
  }

  HpUiPanel (lw, Y0, rw, 10, "Selected Target", HpColPurple);
  y = Y0 + 1;
  if (e && !e->Heading) {
    WideToAscii (b, sizeof (b), e->Path);
    KeyValue (lw + 2, y++, rw - 3, "path", HpColFg, b[0] ? b : "-");
    KeyValue (lw + 2, y++, rw - 3, "arch", HpColCyan,
              (e->Target && e->Target->Arch[0]) ? e->Target->Arch
                                                : (gBs.Config.TargetArch[0] ? gBs.Config.TargetArch : "x86_64"));
    HpSPrint (b, sizeof (b), "%lu KiB", e->Size >> 10);
    KeyValue (lw + 2, y++, rw - 3, "size", HpColFg, b);
    KeyValue (lw + 2, y++, rw - 3, "detected", HpColGreen, e->Detected);
    KeyValue (lw + 2, y++, rw - 3, "cmdline", HpColFg, e->Target && e->Target->Cmdline[0] ? e->Target->Cmdline : "-");
  }

  if (H > 17) {
    HpUiPanel (lw, Y0 + kBootDetailRow, rw, 8, "Boot Persistence", HpColPurple);
    KeyValue (lw + 2, Y0 + kBootDetailRow + 1, rw - 3, "default", HpColFg,
              gBs.Config.DefaultTarget[0] ? gBs.Config.DefaultTarget : "-");
    KeyValue (lw + 2, Y0 + kBootDetailRow + 2, rw - 3, "target_arch", HpColCyan,
              gBs.Config.TargetArch[0] ? gBs.Config.TargetArch : "x86_64");
    WideToAscii (b, sizeof (b), gBs.Config.TargetFile);
    KeyValue (lw + 2, Y0 + kBootDetailRow + 3, rw - 3, "target_file", HpColGreen, b[0] ? b : "(press f:FS)");
    WideToAscii (b, sizeof (b), gBs.Config.BiosImage);
    KeyValue (lw + 2, Y0 + kBootDetailRow + 4, rw - 3, "bios_image", b[0] ? HpColGreen : HpColDim,
              b[0] ? b : "(default OVMF)");
    HpSPrint (b, sizeof (b), "%u s (+/-)", gBs.Config.TimeoutSec);
    KeyValue (lw + 2, Y0 + kBootDetailRow + 5, rw - 3, "auto-boot", HpColFg, b);
  } else if (H > 16) {
    HpUiPanel (lw, Y0 + kBootDetailRow, rw, 7, "Boot Persistence", HpColPurple);
    KeyValue (lw + 2, Y0 + kBootDetailRow + 1, rw - 3, "default", HpColFg,
              gBs.Config.DefaultTarget[0] ? gBs.Config.DefaultTarget : "-");
    KeyValue (lw + 2, Y0 + kBootDetailRow + 2, rw - 3, "target_arch", HpColCyan,
              gBs.Config.TargetArch[0] ? gBs.Config.TargetArch : "x86_64");
    WideToAscii (b, sizeof (b), gBs.Config.TargetFile);
    KeyValue (lw + 2, Y0 + kBootDetailRow + 3, rw - 3, "target_file", HpColGreen, b[0] ? b : "(press f:FS)");
    HpSPrint (b, sizeof (b), "%u s (+/-)", gBs.Config.TimeoutSec);
    KeyValue (lw + 2, Y0 + kBootDetailRow + 4, rw - 3, "auto-boot", HpColFg, b);
  }
}

STATIC VOID TabCpu (UINTN Y0, UINTN W, UINTN H)
{
  UINTN  y = Y0 + 1;
  CHAR8  b[96];
  UINT64 cr0 = HpReadCr0 (), cr4 = HpReadCr4 (), efer = HpRdmsr (0xC0000080);

  if (H < 6) return;
  HpUiPanel (0, Y0, W, H, "CPU state (CR0 / CR4 / EFER / CR3)", HpColCyan);
  HpSPrint (b, sizeof (b), "%016lx  PE=%u PG=%u WP=%u", cr0, (UINT32)(cr0 & 1), (UINT32)(cr0 >> 31) & 1,
            (UINT32)(cr0 >> 16) & 1);
  KeyValue (2, y++, W - 4, "CR0", HpColFg, b);
  HpSPrint (b, sizeof (b), "%016lx  PAE=%u VMXE=%u SMEP=%u SMAP=%u", cr4, (UINT32)(cr4 >> 5) & 1,
            (UINT32)(cr4 >> 13) & 1, (UINT32)(cr4 >> 20) & 1, (UINT32)(cr4 >> 21) & 1);
  KeyValue (2, y++, W - 4, "CR4", HpColFg, b);
  HpSPrint (b, sizeof (b), "%016lx  LME=%u LMA=%u NXE=%u SVME=%u", efer, (UINT32)(efer >> 8) & 1,
            (UINT32)(efer >> 10) & 1, (UINT32)(efer >> 11) & 1, (UINT32)(efer >> 12) & 1);
  KeyValue (2, y++, W - 4, "EFER", HpColFg, b);
  HpSPrint (b, sizeof (b), "%016lx", HpReadCr3 ());
  KeyValue (2, y++, W - 4, "CR3", HpColFg, b);
}

STATIC VOID TabKernel (UINTN Y0, UINTN W, UINTN H)
{
  UINTN  y = Y0 + 1;
  CHAR8  b[96];
  UINT64 cr3   = gHpRt.GuestValid ? gHpGuestState.Cr3 : HpReadCr3 ();
  UINT64 lstar = gHpRt.GuestValid ? gHpGuestState.Lstar : HpRdmsr (0xC0000082u);

  if (H < 10 || W < 36) return;
  HpUiPanel (0, Y0, W, H, "Kernel Inspector", HpColCyan);

  KeyValue (2, y++, W - 4, "context", gHpRt.GuestValid ? HpColGreen : HpColYellow,
            gHpRt.GuestValid ? "Frozen guest (Ring -1 break-in)" : "Pre-boot UEFI (host context)");
  HpSPrint (b, sizeof (b), "0x%016lx", cr3);
  KeyValue (2, y++, W - 4, "CR3", HpColFg, b);
  HpSPrint (b, sizeof (b), "0x%016lx", lstar);
  KeyValue (2, y++, W - 4, "IA32_LSTAR", lstar ? HpColFg : HpColDim, b);
  HpSPrint (b, sizeof (b), "%s (enter:%lu ret:%lu)",
            gHpVtlSession.VtlDetected ? (gHpVtlSession.CurrentVtl ? "VTL 1" : "VTL 0") : "not detected",
            gHpVtlSession.VtlEnterCount, gHpVtlSession.VtlReturnCount);
  KeyValue (2, y++, W - 4, "VTL / VSM",
            gHpVtlSession.VtlDetected ? (gHpVtlSession.CurrentVtl ? HpColOrange : HpColTeal) : HpColDim, b);
  if (gHpVtlSession.SessionDetected) {
    HpSPrint (b, sizeof (b), "Session %u (%s)", gHpVtlSession.CurrentSessionId,
              gHpVtlSession.SessionProcess[0] ? gHpVtlSession.SessionProcess : "active");
    KeyValue (2, y++, W - 4, "Win session", HpColPurple, b);
  } else {
    KeyValue (2, y++, W - 4, "Win session", HpColDim, "waiting for Session Manager");
  }
  WideToAscii (b, sizeof (b), gBs.Config.Profile);
  KeyValue (2, y++, W - 4, "profile", b[0] ? HpColGreen : HpColDim, b[0] ? b : "(none)");

  if (y + 4 < Y0 + H) {
    y++;
    HpUiText (2, y++, W - 4, HpColCyan, HpColBarBg, 0, "n   NT Struct Inspector (_EPROCESS / _KPCR / _PEB)");
    HpUiText (2, y++, W - 4, HpColCyan, HpColBarBg, 0, "F4  Disassembly, Watch & WinDbg/SMM Commands");
    HpUiText (2, y++, W - 4, HpColCyan, HpColBarBg, 0, "c   Open hp> Console (lx-*, nt-*, v2p, ptmap)");
  }
}

STATIC VOID TabMemory (UINTN Y0, UINTN W, UINTN H, UINTN *SelPtr, BOOLEAN Refresh)
{
  STATIC CONST CHAR8 *Ty[] = {
    "Reserved", "LoaderCode", "LoaderData", "BSCode", "BSData", "RTCode", "RTData",
    "Conventional", "Unusable", "ACPIReclaim", "ACPINVS", "MMIO", "MMIOPort", "PalCode", "Persistent"
  };
  UINTN i, rows, top, sel;

  if (H < 14) return;
  rows = H - 12;

  if ((Refresh || !mMemMap) && gHpRt.BootServices && gHpBS) {
    UINTN  mapSz = 0, key = 0;
    UINT32 ver   = 0;

    if (mMemMap) { HpFree (mMemMap); mMemMap = NULL; }
    gHpBS->GetMemoryMap (&mapSz, NULL, &key, &mMemMapDescSz, &ver);
    mapSz += 8 * 64;
    mMemMap = HpAlloc (mapSz);
    if (mMemMap && EFI_ERROR (gHpBS->GetMemoryMap (&mapSz, mMemMap, &key, &mMemMapDescSz, &ver))) {
      HpFree (mMemMap);
      mMemMap = NULL;
    }
    mMemMapCount = (mMemMap && mMemMapDescSz) ? mapSz / mMemMapDescSz : 0;
  }

  HpUiPanel (0, Y0, W, rows + 2, "UEFI Memory Map (↑↓ select, r refresh)", HpColCyan);
  if (!mMemMapCount) {
    HpUiText (2, Y0 + 1, W - 4, HpColDim, HpColBarBg, 0, "memory map unavailable");
    return;
  }

  if (*SelPtr >= mMemMapCount) *SelPtr = mMemMapCount - 1;
  sel = *SelPtr;
  top = sel >= rows ? sel - rows + 1 : 0;

  for (i = 0; i < rows && top + i < mMemMapCount; i++) {
    EFI_MEMORY_DESCRIPTOR *d   = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)mMemMap + (top + i) * mMemMapDescSz);
    BOOLEAN                cur = (top + i == sel);

    if (cur) HpUiFill (1, Y0 + 1 + i, W - 2, 1, HpColRowHl);
    HpUiText (2, Y0 + 1 + i, W - 4, cur ? HpColCyan : HpColFg, cur ? HpColRowHl : HpColBarBg, 0,
              "%016lx-%016lx %-12s", d->PhysicalStart, d->PhysicalStart + d->NumberOfPages * 4096 - 1,
              d->Type < 15 ? Ty[d->Type] : "?");
  }

  {
    EFI_MEMORY_DESCRIPTOR *d    = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)mMemMap + sel * mMemMapDescSz);
    UINTN                  y    = Y0 + rows + 2, r, k;
    BOOLEAN                safe = gHpRt.BootServices && d->Type >= 1 && d->Type <= 7 && d->PhysicalStart >= 0x1000;

    HpUiPanel (0, y, W, 10, "Hexdump (first 128 bytes)", HpColTeal);
    if (!safe) {
      HpUiText (2, y + 1, W - 4, HpColYellow, HpColBarBg, 0, "not read: requires Boot Services and RAM type");
      return;
    }

    for (r = 0; r < 8 && (y + 1 + r) < Y0 + H - 1; r++) {
      UINT8        rowBytes[16];
      UINT64       addr = d->PhysicalStart + r * 16;
      UINTN        x    = 2;

      HpMemSet (rowBytes, 0, sizeof (rowBytes));
      if (!HpSafeCopy (rowBytes, (CONST VOID *)(UINTN)addr, sizeof (rowBytes))) {
        HpUiText (x, y + 1 + r, W - 4, HpColRed, HpColBarBg, 0, "%012lx <unreadable>", addr);
        continue;
      }
      x += HpUiText (x, y + 1 + r, 0, HpColMuted, HpColBarBg, 0, "%012lx ", addr);
      for (k = 0; k < 16 && x + 3 < W - 2; k++)
        x += HpUiText (x, y + 1 + r, 0, rowBytes[k] ? HpColFg : HpColDim, HpColBarBg, 0, "%02x ", rowBytes[k]);
    }
  }
}

STATIC VOID TabSmm (UINTN Y0, UINTN W, UINTN H)
{
  UINTN               hw = W / 2 - 1, y = Y0 + 1;
  CHAR8               b[96];
  HP_PLATFORM_STATUS *p = &gHpPlatform;

  if (H < 10 || W < 40) return;
  HpUiPanel (0, Y0, hw, H, "Ring -2  SMM", HpColOrange);
  HpSPrint (b, sizeof (b), "%lu", p->SmiCount);
  KeyValue (2, y++, hw - 4, "SMI count", p->SmiCountValid ? HpColGreen : HpColDim,
            p->SmiCountValid ? b : "n/a");
  HpSPrint (b, sizeof (b), "%lx / %lx", p->AmdSmmAddr, p->AmdSmmMask);
  KeyValue (2, y++, hw - 4, "AMD TSEG", p->AmdSmmValid ? HpColFg : HpColDim, p->AmdSmmValid ? b : "n/a");
  KeyValue (2, y++, hw - 4, "SMMLOCK", p->AmdSmmLock ? HpColGreen : HpColDim, p->AmdSmmLock ? "locked" : "clear");
  KeyValue (2, y++, hw - 4, "SMRR", HpColDim, p->SmrrValid ? "valid" : "not read");
  y++;
  HpUiText (2, y++, hw - 4, HpColCyan, HpColBarBg, 0, "M  SMRAM Analyzer");
  HpUiText (2, y++, hw - 4, HpColCyan, HpColBarBg, 0, "m  SMRAM Memory Panel");

  y = Y0 + 1;
  HpUiPanel (hw + 1, Y0, W - hw - 1, H, "Ring -3  CSME / PSP", HpColPurple);
  KeyValue (hw + 3, y++, W - hw - 5, "presence", p->CsmePresent ? HpColGreen : HpColDim,
            p->CsmePresent ? (p->IsAmdPsp ? "AMD PSP / CCP" : "Intel CSME") : "not present (VM)");
  if (p->CsmePresent && !p->IsAmdPsp) {
    HpSPrint (b, sizeof (b), "%08x %s", p->Hfsts[0], HpCsmeStateName (p->Hfsts[0]));
    KeyValue (hw + 3, y++, W - hw - 5, "FWSTS1", HpColGreen, b);
    KeyValue (hw + 3, y++, W - hw - 5, "mfg mode", p->ManufacturingMode ? HpColRed : HpColGreen,
              p->ManufacturingMode ? "ENABLED" : "off");
  }
}

enum { kBreakTotalRows = HpRingSelCount + 4 };

STATIC VOID TabBreak (UINTN Y0, UINTN W, UINTN H, UINTN Sel, BOOLEAN *Enabled)
{
  HP_BREAK_RULE r[HpRingSelCount];
  UINTN         n = HpBreakRulesParse (&gBs.Config, r), i;
  CHAR8         b[64];

  if (H < 6) return;
  HpUiPanel (0, Y0, W, H, "Break-in Rules (Enter:toggle, e:Sess#)", HpColCyan);
  HpUiText (2, Y0 + 1, 13, HpColMuted, HpColBarBg, HP_ATTR_UNDER, "Target");
  HpUiText (16, Y0 + 1, 20, HpColMuted, HpColBarBg, HP_ATTR_UNDER, "Rule / State");
  if (W > 39) HpUiText (37, Y0 + 1, W - 39, HpColMuted, HpColBarBg, HP_ATTR_UNDER, "Mechanism");

  for (i = 0; i < n && (Y0 + 2 + i) < Y0 + H - 1; i++) {
    BOOLEAN on  = Enabled ? Enabled[i] : r[i].Enabled;
    BOOLEAN cur = (i == Sel);
    UINT8   bg  = cur ? HpColRowHl : HpColBarBg;
    UINTN   y   = Y0 + 2 + i;

    if (cur) HpUiFill (1, y, W - 2, 1, HpColRowHl);
    HpUiText (2, y, 13, cur ? HpColCyan : HpColFg, bg, cur ? HP_ATTR_BOLD : 0, "%s%s",
              cur ? "> " : "  ", HpRingSelName (r[i].Ring));
    HpUiText (16, y, 20, on ? HpColGreen : HpColDim, bg, 0, "%s", r[i].Spec);
    if (W > 39) HpUiText (37, y, W - 39, HpColFg, bg, 0, "%s", r[i].Mechanism);
  }

  /* VTL 0, VTL 1, Session 0, and custom Session # breakpoint rows (rows 5..8). */
  for (i = 0; i < 4 && (Y0 + 2 + n + i) < Y0 + H - 1; i++) {
    UINTN        row  = n + i;
    UINTN        y    = Y0 + 2 + row;
    BOOLEAN      cur  = (row == Sel);
    UINT8        bg   = cur ? HpColRowHl : HpColBarBg;
    CONST CHAR8 *lbl  = "";
    CONST CHAR8 *mech = "";
    BOOLEAN      on   = FALSE;

    if (i == 0) {
      lbl  = "VTL 0";
      on   = gHpVtlSession.BreakVtl0;
      HpSPrint (b, sizeof (b), "vtl:0 (%s)", on ? "ARMED" : "off");
      mech = "HvCallReturn (0x12) / ISR";
    } else if (i == 1) {
      lbl  = "VTL 1";
      on   = gHpVtlSession.BreakVtl1;
      HpSPrint (b, sizeof (b), "vtl:1 (%s)", on ? "ARMED" : "off");
      mech = "HvCallEnterVtl (0x0011)";
    } else if (i == 2) {
      lbl  = "Session 0";
      on   = gHpVtlSession.BreakSession0;
      HpSPrint (b, sizeof (b), "session:0 (%s)", on ? "ARMED" : "off");
      mech = "CR3 match: Windows Sess 0";
    } else {
      UINT32 sid = gHpVtlSession.BreakSessionId ? gHpVtlSession.BreakSessionId : 1;
      lbl  = "Session #";
      on   = gHpVtlSession.BreakSessionCustom || gHpVtlSession.BreakSessionAny;
      if (gHpVtlSession.BreakSessionAny) HpSPrint (b, sizeof (b), "session:any (ARMED)");
      else HpSPrint (b, sizeof (b), "session:%u (%s)", sid, on ? "ARMED" : "off");
      mech = "CR3 match: Sess # (e: ID)";
    }

    if (cur) HpUiFill (1, y, W - 2, 1, HpColRowHl);
    HpUiText (2, y, 13, cur ? HpColCyan : HpColFg, bg, cur ? HP_ATTR_BOLD : 0, "%s%s",
              cur ? "> " : "  ", lbl);
    HpUiText (16, y, 20, on ? HpColOrange : HpColDim, bg, 0, "%s", b);
    if (W > 39) HpUiText (37, y, W - 39, HpColFg, bg, 0, "%s", mech);
  }
}

STATIC VOID TabSettings (UINTN Y0, UINTN W, UINTN H, UINTN Sel)
{
  UINTN i, rows;
  CHAR8 fileBuf[HP_PATH_MAX];
  CHAR8 biosBuf[HP_PATH_MAX];

  if (H < 6) return;
  rows = H - 3;
  if (Sel < mSetTop) mSetTop = Sel;
  if (Sel >= mSetTop + rows) mSetTop = Sel - rows + 1;

  HpUiPanel (0, Y0, W, H, "Settings (Live | Staged · s:Save to hyperprobe.toml)", HpColCyan);
  HpUiText (3, Y0 + 1, 18, HpColMuted, HpColBarBg, HP_ATTR_UNDER, "Key");
  HpUiText (22, Y0 + 1, 20, HpColMuted, HpColBarBg, HP_ATTR_UNDER, "Live");
  if (W > 45) HpUiText (43, Y0 + 1, W - 45, HpColMuted, HpColBarBg, HP_ATTR_UNDER, "Staged");

  WideToAscii (fileBuf, sizeof (fileBuf), gBs.Config.TargetFile);
  WideToAscii (biosBuf, sizeof (biosBuf), gBs.Config.BiosImage);

  for (i = 0; i < rows && mSetTop + i < kSettingCount; i++) {
    UINTN   idx   = mSetTop + i;
    BOOLEAN cur   = (idx == Sel);
    UINT8   bg    = cur ? HpColRowHl : HpColBarBg;
    UINTN   y     = Y0 + 2 + i;

    if (cur) HpUiFill (1, y, W - 2, 1, HpColRowHl);
    HpUiText (1, y, 2, HpColCyan, bg, 0, cur ? "▸" : " ");
    HpUiText (3, y, 18, cur ? HpColCyan : HpColFg, bg, cur ? HP_ATTR_BOLD : 0, "%s", mSet[idx].Key);

    if (mSet[idx].IsFilePicker) {
      CONST CHAR8 *val   = (idx == kSetBiosImage) ? biosBuf : fileBuf;
      CONST CHAR8 *empty = (idx == kSetBiosImage)
                               ? "(default OVMF - Enter: browse, c: clear)"
                               : "(none - Enter: browse UEFI FS, c: clear)";
      HpUiText (22, y, W > 24 ? W - 24 : 0, val[0] ? HpColGreen : HpColDim, bg, 0, "%s",
                val[0] ? val : empty);
    } else {
      BOOLEAN dirty = (mSet[idx].Staged != mSet[idx].Live);
      HpUiText (22, y, 20, HpColGreen, bg, 0, "%s", mSet[idx].Choices[mSet[idx].Live]);
      if (W > 45) {
        HpUiText (43, y, W - 45, dirty ? HpColPurple : HpColDim, bg,
                  dirty ? HP_ATTR_BOLD : 0, "%s%s", dirty ? "→ " : "", mSet[idx].Choices[mSet[idx].Staged]);
      }
    }
  }
}

STATIC VOID TabSecureBoot (UINTN Y0, UINTN W, UINTN H)
{
  UINTN y = Y0 + 1;
  UINT8 sb = 0, setup = 0, audit = 0, deployed = 0;
  UINTN sz;
  VOID *tcg2 = NULL;
  CHAR8 b[96];

  if (H < 10) return;
  HpUiPanel (0, Y0, W, H, "Secure Boot & TPM 2.0 Detail", HpColGreen);

  if (gHpRt.BootServices && gHpRT && gHpRT->GetVariable) {
    sz = 1; gHpRT->GetVariable (L"SecureBoot",   &gHpGlobalVariableGuid, NULL, &sz, &sb);
    sz = 1; gHpRT->GetVariable (L"SetupMode",    &gHpGlobalVariableGuid, NULL, &sz, &setup);
    sz = 1; gHpRT->GetVariable (L"AuditMode",    &gHpGlobalVariableGuid, NULL, &sz, &audit);
    sz = 1; gHpRT->GetVariable (L"DeployedMode", &gHpGlobalVariableGuid, NULL, &sz, &deployed);
  }
  HpSPrint (b, sizeof (b), "SB=%u Setup=%u Audit=%u Deployed=%u", sb, setup, audit, deployed);
  KeyValue (2, y++, W - 4, "policy", sb ? HpColGreen : HpColYellow, b);

  if (gHpRt.BootServices && gHpBS) {
    BOOLEAN hasTpm = !EFI_ERROR (gHpBS->LocateProtocol (&gHpTcg2ProtocolGuid, NULL, &tcg2));
    KeyValue (2, y++, W - 4, "TPM 2.0", hasTpm ? HpColGreen : HpColDim, hasTpm ? "TCG2 present" : "absent");
  }

  y++;
  HpUiText (2, y++, W - 4, HpColCyan, HpColBarBg, 0, "E  ESP Binaries (bootmgfw, bootx64, BCD, winload)");
  HpUiText (2, y++, W - 4, HpColCyan, HpColBarBg, 0, "K  NVRAM Key Stores (PK, KEK, db, dbx) - export/replace");
  HpUiText (2, y++, W - 4, HpColCyan, HpColBarBg, 0, "D  db / dbx Signature Database Analyzer");
  HpUiText (2, y++, W - 4, HpColCyan, HpColBarBg, 0, "C  BCD Hive Analyzer (nointegritychecks, testsigning)");
}

typedef struct {
  CHAR8 Text[HP_UI_MAX_COLS];
  UINT8 Color;
} LOG_VISUAL_LINE;

STATIC VOID TabLog (UINTN Y0, UINTN W, UINTN H)
{
  STATIC CHAR8           buf[8192];
  STATIC LOG_VISUAL_LINE vis[HP_UI_MAX_ROWS];
  UINTN                  n, rows, wrapW, pos = 0, visCount = 0, visIdx, i;

  if (H < 4 || W < 8) return;
  rows  = H - 2;
  if (rows > HP_UI_MAX_ROWS) rows = HP_UI_MAX_ROWS;
  wrapW = W - 4;
  if (wrapW >= HP_UI_MAX_COLS) wrapW = HP_UI_MAX_COLS - 1;

  n = HpLogRingCopy (buf, sizeof (buf));
  HpUiPanel (0, Y0, W, H, "Log (memory ring)", HpColCyan);

  while (pos < n) {
    CHAR8 raw[512];
    UINTN rlen = 0, off = 0;
    UINT8 col;

    while (pos < n && buf[pos] != '\n') {
      if (rlen + 1 < sizeof (raw) && (UINT8)buf[pos] >= 0x20 && (UINT8)buf[pos] < 0x7F) {
        raw[rlen++] = buf[pos];
      }
      pos++;
    }
    raw[rlen] = 0;
    if (pos < n && buf[pos] == '\n') pos++;

    col = HpStrStrA (raw, "ERR") ? HpColRed : (HpStrStrA (raw, "WARN") ? HpColYellow : HpColFg);

    if (rlen == 0) {
      LOG_VISUAL_LINE *slot = &vis[visCount % rows];
      slot->Text[0] = 0;
      slot->Color   = col;
      visCount++;
      continue;
    }

    while (off < rlen) {
      UINTN            rem   = rlen - off;
      UINTN            chunk = rem > wrapW ? wrapW : rem;
      LOG_VISUAL_LINE *slot;

      if (rem > wrapW) {
        UINTN sp = chunk;
        while (sp > (wrapW > 16 ? wrapW - 16 : 1) && raw[off + sp - 1] != ' ') sp--;
        if (raw[off + sp - 1] == ' ' && sp > 1) chunk = sp;
      }

      slot = &vis[visCount % rows];
      HpMemCopy (slot->Text, raw + off, chunk);
      slot->Text[chunk] = 0;
      slot->Color       = col;
      visCount++;
      off += chunk;
      while (off < rlen && raw[off] == ' ') off++;
    }
  }

  visIdx = (visCount > rows) ? (visCount - rows) : 0;
  for (i = 0; i < rows && (visIdx + i) < visCount; i++) {
    CONST LOG_VISUAL_LINE *slot = &vis[(visIdx + i) % rows];
    HpUiText (2, Y0 + 1 + i, wrapW, slot->Color, HpColBarBg, 0, "%s", slot->Text);
  }
}

/* ------------------------------------------------------------------ key handlers */
STATIC VOID HandleMemoryKey (CONST HP_UI_KEY *K, UINTN *Sel)
{
  if (K->Scan == HP_KEY_DOWN && *Sel + 1 < kMaxMemRanges) (*Sel)++;
  else if (K->Scan == HP_KEY_UP && *Sel > 0) (*Sel)--;
  else if (K->Ch == 'r') mRefreshMap = TRUE;
}

STATIC BOOLEAN HandleBootNav (CONST HP_UI_KEY *K, UINTN *Sel, HP_CONFIG *Cfg)
{
  BOOT_ENTRY *e = *Sel < mEntCount ? &mEnt[*Sel] : NULL;

  if (K->Scan == HP_KEY_DOWN) {
    UINTN s = *Sel;
    do s++;
    while (s < mEntCount && mEnt[s].Heading);
    if (s < mEntCount) *Sel = s;
    return TRUE;
  }
  if (K->Scan == HP_KEY_UP) {
    UINTN s = *Sel;
    while (s > 0) {
      s--;
      if (!mEnt[s].Heading) { *Sel = s; break; }
    }
    return TRUE;
  }
  if (K->Ch == ']' || K->Ch == '[') {
    UINTN    s   = *Sel;
    BOOT_SEC cur = e ? e->Sec : SecConfigured;

    if (K->Ch == ']') {
      while (s < mEntCount && (mEnt[s].Sec == cur || mEnt[s].Heading)) s++;
    } else {
      while (s > 0 && (mEnt[s].Sec == cur || mEnt[s].Heading)) s--;
      while (s > 0 && mEnt[s - 1].Sec == mEnt[s].Sec && !mEnt[s - 1].Heading) s--;
    }
    if (s < mEntCount && !mEnt[s].Heading) *Sel = s;
    return TRUE;
  }
  if (e && (K->Scan == HP_KEY_RIGHT || K->Scan == HP_KEY_LEFT)) {
    e->StagedVmm = (UINT8)((e->StagedVmm + (K->Scan == HP_KEY_RIGHT ? 1 : 3)) % 4);
    return TRUE;
  }
  if (e && K->Ch == 'b') {
    e->StagedBreak = (UINT8)((e->StagedBreak + 1) % HP_ARRAY_SIZE (mBreak0));
    return TRUE;
  }
  if (e && K->Ch == 'u') {
    e->StagedVmm   = (UINT8)Cfg->Backend;
    e->StagedBreak = 0;
    return TRUE;
  }
  if (K->Ch == '+' && Cfg->TimeoutSec < 600) { Cfg->TimeoutSec++; return TRUE; }
  if (K->Ch == '-' && Cfg->TimeoutSec > 0) { Cfg->TimeoutSec--; return TRUE; }
  return FALSE;
}

STATIC VOID PushSaveConfigModal (MODAL_STACK *Modals, CONST HP_CONFIG *Cfg)
{
  MODAL_FRAME *m = ModalPush (Modals, MSaveCfg, "Save Config to UEFI Filesystem", HpColGreen);
  CHAR8        pathA[HP_PATH_MAX];
  CHAR8        ln[kModalLineCap];

  if (!m) return;
  WideToAscii (pathA, sizeof (pathA),
               (Cfg && Cfg->SourcePath[0]) ? Cfg->SourcePath : L"\\EFI\\HyperProbe\\hyperprobe.toml");
  HpSPrint (ln, sizeof (ln), "Write active config to: %s", pathA);
  ModalAddLine (m, ln);
  ModalAddLine (m, "Includes target_arch, target_file, bios_image, VMM, and [break].");
  ModalAddLine (m, "y/Enter save  ·  n/Esc cancel");
}

STATIC VOID HandleSettingsKey (CONST HP_UI_KEY *K, UINTN *Sel, HP_CONFIG *Cfg, MODAL_STACK *Modals)
{
  SETTING *s = &mSet[*Sel];

  if (K->Scan == HP_KEY_DOWN && *Sel + 1 < kSettingCount) (*Sel)++;
  else if (K->Scan == HP_KEY_UP && *Sel > 0) (*Sel)--;
  else if (s->IsFilePicker && (K->Ch == '\r' || K->Scan == HP_KEY_RIGHT || K->Scan == HP_KEY_LEFT)) {
    HpUiFsShowVolumes ();
    HpUiFacadeOpenFilePicker (HpCmdFiles, (*Sel == kSetBiosImage) ? kPickBiosImage : kPickTargetFile);
  } else if (s->IsFilePicker && (K->Ch == 'c' || K->Ch == 'C' || K->Ch == '\b' || K->Ch == 0x7F || K->Ch == 'u')) {
    if (*Sel == kSetBiosImage) {
      Cfg->BiosImage[0] = 0;
      HpUiFacadeClearBios ();
    } else {
      HpConfigClearTargetFile (Cfg);
      BuildBootList (Cfg);
    }
    LoadSettings (Cfg);
  } else if (!s->IsFilePicker && K->Scan == HP_KEY_RIGHT) {
    s->Staged = (s->Staged + 1) % s->NChoices;
  } else if (!s->IsFilePicker && K->Scan == HP_KEY_LEFT) {
    s->Staged = (s->Staged + s->NChoices - 1) % s->NChoices;
  } else if (K->Ch == 'u') {
    if (!s->IsFilePicker) s->Staged = s->Live;
  } else if (K->Ch == 's' || K->Ch == 'S') {
    PushSaveConfigModal (Modals, Cfg);
  } else if (K->Ch == 'a' || K->Ch == '\r') {
    MODAL_FRAME *m = ModalPush (Modals, MApply, "Dry-run: apply changes?", HpColPurple);
    UINTN        i, changed = 0;

    if (!m) return;
    for (i = 0; i < kSettingCount && changed < 4; i++) {
      if (!mSet[i].IsFilePicker && mSet[i].Staged != mSet[i].Live) {
        CHAR8 ln[kModalLineCap];
        HpSPrint (ln, sizeof (ln), "%-16s %s -> %s", mSet[i].Key,
                  mSet[i].Choices[mSet[i].Live], mSet[i].Choices[mSet[i].Staged]);
        ModalAddLine (m, ln);
        changed++;
      }
    }
    if (changed == 0) {
      m->Kind = MInfo;
      ModalAddLine (m, "nothing staged");
    } else {
      ModalAddLine (m, "y/Enter apply  ·  n/Esc cancel");
    }
  }
}

STATIC BOOLEAN HandleGlobalKey (CONST HP_UI_KEY *K, HP_UI_CONTEXT Ctx, HP_UI_TAB *Tab, HP_UI_RESULT *Result)
{
  if (K->Ch >= '1' && K->Ch <= '9') {
    *Tab = (HP_UI_TAB)(K->Ch - '1');
    return TRUE;
  }
  if (K->Ch == '0') {
    *Tab = HpTabSecureBoot;
    return TRUE;
  }
  if (K->Ch == '\t') {
    *Tab = (HP_UI_TAB)((*Tab + 1) % HpTabCount);
    return TRUE;
  }
  if (K->Scan == HP_KEY_F10) {
    if (HpUiFacadeIsOpen () && HpUiFacadeActiveCommand () == HpCmdShell) HpUiFacadeClose ();
    else HpUiFacadeOpen (HpCmdShell);
    return TRUE;
  }
  if (K->Scan == HP_KEY_ESC) {
    if (Ctx == HpUiCtxPreBoot) { *Result = HpUiResultShell; return TRUE; }
  }
  if (K->Ch == 'c') {
    *Result = HpUiResultConsole;
    return TRUE;
  }
  if (K->Ch == 'g' && Ctx == HpUiCtxRuntime) {
    *Result = HpUiResultContinue;
    return TRUE;
  }
  return FALSE;
}

/* Gated SMRAM writer callback for HpUiFacadePlaySmram. */
STATIC bool FirmwareSmramWriter (unsigned Source, uint32_t Address, uint8_t Size, uint64_t Value, void *Ctx)
{
  (VOID)Source;
  (VOID)Address;
  (VOID)Size;
  (VOID)Value;
  (VOID)Ctx;
  /* Hardware SMRAM/MSR writes require Ring -2 / unlocked TSEG; reject safely in Ring 0. */
  return FALSE;
}

STATIC VOID ProcessFacadeEffects (HP_CONFIG *Cfg, MODAL_STACK *Modals,
                                  EFI_HANDLE *OutVol, CHAR16 *OutPath, UINTN OutPathChars, HP_TARGET **OutTarget)
{
  HP_UI_EFFECT fx;

  while (HpUiFacadeTakeEffect (&fx)) {
    switch (fx.kind) {
      case HpFxRequestHexEdit: {
        MODAL_FRAME *m = ModalPush (Modals, MInputHex, "Edit Field (hex)", HpColCyan);
        if (m) {
          CHAR8 ln[kModalLineCap];
          HpSPrint (ln, sizeof (ln), "Field: %s  (current: 0x%lx)", fx.text, fx.value);
          ModalAddLine (m, ln);
          ModalAddLine (m, "Type hex value and press Enter, or Esc to cancel:");
          HpSPrint (m->Input, sizeof (m->Input), "0x%lx", fx.value);
          m->InputLen = HpStrLenA (m->Input);
        }
        break;
      }
      case HpFxRequestTextEdit: {
        MODAL_FRAME *m = ModalPush (Modals, MInputText, fx.text[0] ? fx.text : "Input", HpColCyan);
        if (m) {
          ModalAddLine (m, "Enter command/text and press Enter (Esc cancels):");
        }
        break;
      }
      case HpFxOpenFilePicker:
        HpUiFsShowVolumes ();
        break;
      case HpFxFsNavigate:
        HpUiFsShowDir (fx.index, fx.text);
        break;
      case HpFxBiosSelected: {
        CHAR16 biosW[HP_PATH_MAX];
        HpAsciiToWide (biosW, HP_ARRAY_SIZE (biosW), fx.text);
        HpStrCpyW (Cfg->BiosImage, HP_PATH_MAX, biosW);
        LoadSettings (Cfg);
        {
          MODAL_FRAME *m = ModalPush (Modals, MInfo, "BIOS Image Selected", HpColGreen);
          if (m) {
            CHAR8 ln[kModalLineCap];
            HpSPrint (ln, sizeof (ln), "boot.bios_image = '%s'", fx.text);
            ModalAddLine (m, ln);
            ModalAddLine (m, "Press s to save to hyperprobe.toml (applied on next host launch).");
          }
        }
        break;
      }
      case HpFxBiosCleared: {
        Cfg->BiosImage[0] = 0;
        LoadSettings (Cfg);
        break;
      }
      case HpFxSaveConfig: {
        PushSaveConfigModal (Modals, Cfg);
        break;
      }
      case HpFxFsPickFile: {
        CHAR16     specW[HP_PATH_MAX];
        EFI_HANDLE vol = NULL;
        CHAR16     relPath[HP_PATH_MAX];

        HpAsciiToWide (specW, HP_ARRAY_SIZE (specW), fx.text);
        HpUiFacadeClose ();

        if (fx.index == kPickBiosImage || HpEndsWithIW (specW, L".fd") ||
            HpEndsWithIW (specW, L".rom") || HpEndsWithIW (specW, L".bin")) {
          BOOLEAN      ok = HpUiFacadePickBios (fx.text, gHpRt.BootServices);
          MODAL_FRAME *m;
          if (ok) {
            HpStrCpyW (Cfg->BiosImage, HP_PATH_MAX, specW);
            LoadSettings (Cfg);
          }
          m = ModalPush (Modals, MInfo, "BIOS Image Selected", ok ? HpColGreen : HpColYellow);
          if (m) {
            CHAR8 ln[kModalLineCap];
            HpSPrint (ln, sizeof (ln), "boot.bios_image = '%s'", fx.text);
            ModalAddLine (m, ln);
            ModalAddLine (m, ok ? "Press s in Settings or B to save to hyperprobe.toml."
                                : "Guest already running; reboot and relaunch host with new BIOS.");
          }
          break;
        }

        if (fx.index == kPickTargetFile) {
          HpStrCpyW (Cfg->TargetFile, HP_PATH_MAX, specW);
          HpConfigParse ("", 0, Cfg);
          BuildBootList (Cfg);
          LoadSettings (Cfg);
          {
            MODAL_FRAME *m = ModalPush (Modals, MInfo, "Target File Selected", HpColGreen);
            if (m) {
              CHAR8 ln[kModalLineCap];
              HpSPrint (ln, sizeof (ln), "boot.target_file = '%s'", fx.text);
              ModalAddLine (m, ln);
              ModalAddLine (m, "Press s in Settings to save to hyperprobe.toml.");
            }
          }
          break;
        }

        if (HpEndsWithIW (specW, L".toml")) {
          VOID *data = NULL;
          UINTN sz   = 0;
          EFI_STATUS st = HpResolvePath (specW, &vol, relPath, HP_PATH_MAX);
          if (!EFI_ERROR (st)) st = HpReadFile (vol, relPath, &data, &sz, EfiLoaderData);
          if (!EFI_ERROR (st) && data) {
            HpConfigDefaults (Cfg);
            HpConfigParse ((CONST CHAR8 *)data, sz, Cfg);
            HpStrCpyW (Cfg->SourcePath, HP_PATH_MAX, relPath);
            HpFreePages (data, HP_PAGES (sz + 1));
            HpVtlApplyConfig (Cfg);
            LoadSettings (Cfg);
            BuildBootList (Cfg);
            PopulateFacadeContext (Cfg);
          }
          {
            MODAL_FRAME *m = ModalPush (Modals, MInfo, "Load Config (.toml)", EFI_ERROR (st) ? HpColRed : HpColGreen);
            if (m) {
              CHAR8 ln[kModalLineCap];
              HpSPrint (ln, sizeof (ln), "%s (status=0x%lx)", fx.text, (UINT64)st);
              ModalAddLine (m, ln);
            }
          }
          break;
        }

        /* Any attached UEFI bootable/target file: bind to config and offer immediate boot. */
        HpStrCpyW (Cfg->TargetFile, HP_PATH_MAX, specW);
        HpConfigParse ("", 0, Cfg);
        BuildBootList (Cfg);
        LoadSettings (Cfg);
        {
          EFI_STATUS   st = HpResolvePath (specW, &vol, relPath, HP_PATH_MAX);
          BOOLEAN      canBoot = (!EFI_ERROR (st) && vol != NULL &&
                                  (HpStrICmpA (Cfg->TargetArch, "x86_64") == 0 || HpStrICmpA (Cfg->TargetArch, "x64") == 0));
          MODAL_FRAME *m = ModalPush (Modals, canBoot ? MBoot : MInfo,
                                      "Attached UEFI File", canBoot ? HpColGreen : HpColCyan);
          if (m) {
            CHAR8 ln1[kModalLineCap], ln2[kModalLineCap];
            HpSPrint (ln1, sizeof (ln1), "file: %s", fx.text);
            HpSPrint (ln2, sizeof (ln2), "arch: %s  (saved to [boot].target_file)", Cfg->TargetArch);
            ModalAddLine (m, ln1);
            ModalAddLine (m, ln2);
            ModalAddLine (m, canBoot ? "y/Enter: boot now  ·  n/Esc: keep in config" : "Enter/Esc to close");
          }
          if (canBoot && OutVol && OutPath) {
            *OutVol = vol;
            HpStrCpyW (OutPath, OutPathChars, relPath);
            if (OutTarget) *OutTarget = HpConfigFindTarget (Cfg, "attached");
          }
        }
        break;
      }
      case HpFxApplySmram: {
        size_t       written = HpUiFacadePlaySmram (FirmwareSmramWriter, NULL);
        MODAL_FRAME *m       = ModalPush (Modals, MInfo, "SMRAM Play Result", written ? HpColGreen : HpColYellow);
        if (m) {
          CHAR8 ln[kModalLineCap];
          HpSPrint (ln, sizeof (ln), "Fields written: %u (0 when SMRAM is locked/protected)", (UINT32)written);
          ModalAddLine (m, ln);
        }
        break;
      }
      case HpFxExportNt:
      case HpFxExportEsp:
      case HpFxExportNvram:
      case HpFxExportSmramMem: {
        MODAL_FRAME *m = ModalPush (Modals, MInfo, "Export", HpColTeal);
        if (m) {
          EFI_STATUS st = EFI_UNSUPPORTED;
          if (gHpRt.BootServices && gBs.BootDevice) {
            CHAR16 dstW[HP_PATH_MAX];
            HpAsciiToWide (dstW, HP_ARRAY_SIZE (dstW), fx.text);
            if (fx.kind == HpFxExportNvram) {
              STATIC CONST CHAR16 *kNames[4] = {L"PK", L"KEK", L"db", L"dbx"};
              EFI_GUID            *guids[4]  = {&gHpGlobalVariableGuid, &gHpGlobalVariableGuid,
                                                &gHpImageSecurityDbGuid, &gHpImageSecurityDbGuid};
              if (fx.index < 4) st = HpSbExportVariable (kNames[fx.index], guids[fx.index], gBs.BootDevice, dstW);
            } else if (fx.kind == HpFxExportEsp) {
              VOID *data = NULL;
              UINTN sz   = 0;
              st = HpReadFile (gBs.BootDevice, dstW, &data, &sz, EfiLoaderData);
              if (!EFI_ERROR (st) && data) {
                CHAR16 bakW[HP_PATH_MAX];
                HpStrCpyW (bakW, HP_ARRAY_SIZE (bakW), dstW);
                if (HpStrLenW (bakW) + 4 < HP_ARRAY_SIZE (bakW)) {
                  HpStrCpyW (bakW + HpStrLenW (bakW), HP_ARRAY_SIZE (bakW) - HpStrLenW (bakW), L".bak");
                }
                st = HpWriteFile (gBs.BootDevice, bakW, data, sz);
                HpFreePages (data, HP_PAGES (sz + 1));
              }
            } else if (fx.kind == HpFxExportNt) {
              CHAR8 dump[1024];
              UINTN pos = 0, li, cnt = HpUiFacadeLineCount ();
              for (li = 0; li < cnt && pos + 130 < sizeof (dump); li++) {
                CHAR8 lineBuf[128];
                if (HpUiFacadeLine (li, lineBuf, sizeof (lineBuf))) {
                  pos += HpSPrint (dump + pos, sizeof (dump) - pos, "%s\n", lineBuf);
                }
              }
              st = HpWriteFile (gBs.BootDevice, dstW, dump, pos);
            }
          }
          {
            CHAR8 ln[kModalLineCap];
            HpSPrint (ln, sizeof (ln), "Target: %s  status=0x%lx", fx.text, (UINT64)st);
            ModalAddLine (m, ln);
          }
        }
        break;
      }
      case HpFxReplaceEsp:
      case HpFxReplaceNvram: {
        EFI_STATUS st = EFI_UNSUPPORTED;
        if (gHpRt.BootServices && gBs.BootDevice) {
          CHAR16     srcSpecW[HP_PATH_MAX], srcRel[HP_PATH_MAX];
          EFI_HANDLE srcVol = NULL;
          VOID      *data   = NULL;
          UINTN      sz     = 0;

          HpAsciiToWide (srcSpecW, HP_ARRAY_SIZE (srcSpecW), fx.text);
          st = HpResolvePath (srcSpecW, &srcVol, srcRel, HP_PATH_MAX);
          if (!EFI_ERROR (st)) st = HpReadFile (srcVol, srcRel, &data, &sz, EfiLoaderData);
          if (!EFI_ERROR (st) && data) {
            if (fx.kind == HpFxReplaceNvram && fx.index < 4) {
              STATIC CONST CHAR16 *kNames[4] = {L"PK", L"KEK", L"db", L"dbx"};
              EFI_GUID            *guids[4]  = {&gHpGlobalVariableGuid, &gHpGlobalVariableGuid,
                                                &gHpImageSecurityDbGuid, &gHpImageSecurityDbGuid};
              UINT32 attr = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS |
                            EFI_VARIABLE_RUNTIME_ACCESS | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
              st = HpSbUpdateVariable (kNames[fx.index], guids[fx.index], attr, data, sz);
            } else if (fx.kind == HpFxReplaceEsp && fx.index < 4) {
              STATIC CONST CHAR16 *kEspPaths[4] = {
                L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi",
                L"\\EFI\\BOOT\\BOOTX64.EFI",
                L"\\EFI\\Microsoft\\Boot\\BCD",
                L"\\Windows\\System32\\winload.efi"
              };
              st = HpWriteFile (gBs.BootDevice, kEspPaths[fx.index], data, sz);
            }
            HpFreePages (data, HP_PAGES (sz + 1));
          }
        }
        {
          MODAL_FRAME *m = ModalPush (Modals, MInfo,
                                      fx.kind == HpFxReplaceNvram ? "NVRAM Update" : "ESP Replace",
                                      EFI_ERROR (st) ? HpColYellow : HpColGreen);
          if (m) {
            CHAR8 ln[kModalLineCap];
            HpSPrint (ln, sizeof (ln), "Source: %s  status=0x%lx", fx.text, (UINT64)st);
            ModalAddLine (m, ln);
          }
        }
        break;
      }
      case HpFxApplyBcd: {
        STATIC UINT8 hive[8192];
        size_t       len = HpUiFacadeRebuildBcdHive (hive, sizeof (hive));
        EFI_STATUS   st  = EFI_UNSUPPORTED;
        if (len > 0 && gHpRt.BootServices && gBs.BootDevice) {
          st = HpWriteFile (gBs.BootDevice, L"\\EFI\\Microsoft\\Boot\\BCD", hive, len);
        }
        {
          MODAL_FRAME *m = ModalPush (Modals, MInfo, "BCD Hive Apply", EFI_ERROR (st) ? HpColYellow : HpColGreen);
          if (m) {
            CHAR8 ln[kModalLineCap];
            HpSPrint (ln, sizeof (ln), "Rebuilt %u-byte regf hive (write status=0x%lx)", (UINT32)len, (UINT64)st);
            ModalAddLine (m, ln);
          }
        }
        break;
      }
      case HpFxRebootCold:
        if (gHpRT && gHpRT->ResetSystem) gHpRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
        break;
      case HpFxRebootWarm:
        if (gHpRT && gHpRT->ResetSystem) gHpRT->ResetSystem (EfiResetWarm, EFI_SUCCESS, 0, NULL);
        break;
      case HpFxToast:
      case HpFxPlayGuest:
      case HpFxStopGuest:
      default: {
        MODAL_FRAME *m = ModalPush (Modals, MInfo, "Notice", HpColCyan);
        if (m) ModalAddLine (m, fx.text[0] ? fx.text : "Done");
        break;
      }
    }
  }
}

/* ------------------------------------------------------------------ main loop */
HP_UI_RESULT HpUiRun (IN OUT HP_CONFIG *Cfg, IN HP_UI_CONTEXT Ctx, IN CONST CHAR8 *Reason, IN HP_UI_TAB Start,
                      OUT EFI_HANDLE *Volume, OUT CHAR16 *Path, IN UINTN PathChars, OUT HP_TARGET **Target)
{
  HP_UI_TAB    tab = Start;
  UINTN        sel[HpTabCount] = {0};
  UINTN        top = 0, hdr;
  MODAL_STACK  modals;
  HP_UI_RESULT res = HpUiResultContinue;

  HpMemSet (&modals, 0, sizeof (modals));
  HpUiFacadeClose ();
  if (EFI_ERROR (HpUiOpen (Ctx, Cfg))) return HpUiResultConsole;

  mSnapshot        = *Cfg;
  mSetTop          = 0;
  mVmmBackendReady = (HpVmmSelectBackend (&gBs.Cpu, Cfg->Backend) != NULL);
  LoadSettings (Cfg);
  {
    HP_BREAK_RULE r[HpRingSelCount];
    UINTN         n = HpBreakRulesParse (Cfg, r), i;
    for (i = 0; i < n && i < HpRingSelCount; i++) mBreakEnabled[i] = r[i].Enabled;
  }

  if (Ctx == HpUiCtxPreBoot) BuildBootList (Cfg);
  for (sel[HpTabBoot] = 0; sel[HpTabBoot] < mEntCount && mEnt[sel[HpTabBoot]].Heading; sel[HpTabBoot]++) {
  }

  PopulateFacadeContext (Cfg);
  HpUiFsShowVolumes ();
  hdr = HpUiHeaderRows ();

  for (;;) {
    HP_UI_KEY k;
    UINTN     cols   = HpUiCols ();
    UINTN     rows   = HpUiRows ();
    UINTN     bodyH  = rows > hdr + 1 ? rows - hdr - 1 : 1;
    BOOLEAN   split  = (cols >= kTwoPaneMinCols && tab != HpTabBoot);
    UINTN     leftW  = split ? (cols * 68) / 100 : cols;
    UINTN     rightW = cols - leftW;
    UINTN     mIdx;

    HpUiBegin ();
    HpUiDrawHeader (tab, Reason, HpUiFacadeIsOpen () ? HpUiFacadeTitle () : NULL);

    switch (tab) {
      case HpTabOverview:    TabOverview (hdr, leftW, bodyH, Reason); break;
      case HpTabBoot:        TabBoot (hdr, leftW, bodyH, sel[tab], &top); break;
      case HpTabCpu:         TabCpu (hdr, leftW, bodyH); break;
      case HpTabKernel:      TabKernel (hdr, leftW, bodyH); break;
      case HpTabMemory:      TabMemory (hdr, leftW, bodyH, &sel[tab], mRefreshMap); mRefreshMap = FALSE; break;
      case HpTabSmm:         TabSmm (hdr, leftW, bodyH); break;
      case HpTabBreakpoints: TabBreak (hdr, leftW, bodyH, sel[tab], mBreakEnabled); break;
      case HpTabSettings:    TabSettings (hdr, leftW, bodyH, sel[tab]); break;
      case HpTabSecureBoot:  TabSecureBoot (hdr, leftW, bodyH); break;
      default:               TabLog (hdr, leftW, bodyH); break;
    }

    if (split) DrawContextHelpPane (leftW, hdr, rightW, bodyH, tab);

    /* Full-width overlay popup under persistent header: zero col-1 cursor bleed-through. */
    if (HpUiFacadeIsOpen ()) {
      CHAR8   line[256];
      UINTN   n, i, y = hdr + 1;
      UINTN   innerW   = cols > 4 ? cols - 4 : 1;
      BOOLEAN wrapHelp = (HpUiFacadeActiveCommand () == HpCmdHelp && innerW > 36);

      HpUiFacadeSetViewportRows (bodyH > 2 ? bodyH - 2 : 1);
      n = HpUiFacadeLineCount ();
      HpUiFill (0, hdr, cols, bodyH, HpColPopupBg);
      HpUiPanelBg (0, hdr, cols, bodyH, HpUiFacadeTitle (), HpColCyan, HpColPopupBg);
      for (i = 0; i < n && y < hdr + bodyH - 1; i++) {
        if (!HpUiFacadeLine (i, line, sizeof (line))) continue;
        if (!wrapHelp) {
          HpUiText (2, y++, innerW, HpColFg, HpColPopupBg, 0, "%s", line);
        } else {
          UINTN len    = HpStrLenA (line);
          UINTN off    = 0;
          UINTN indent = 24;
          while (off < len && y < hdr + bodyH - 1) {
            UINTN avail = (off == 0) ? innerW : (innerW - indent);
            UINTN rem   = len - off;
            UINTN chunk = rem > avail ? avail : rem;
            CHAR8 seg[HP_UI_MAX_COLS];

            if (rem > avail) {
              UINTN sp = chunk;
              while (sp > (avail > 18 ? avail - 18 : 1) && line[off + sp - 1] != ' ') sp--;
              if (line[off + sp - 1] == ' ' && sp > 1) chunk = sp;
            }
            if (chunk >= sizeof (seg)) chunk = sizeof (seg) - 1;
            HpMemCopy (seg, line + off, chunk);
            seg[chunk] = 0;
            HpUiText (off == 0 ? 2 : (2 + indent), y++, avail, HpColFg, HpColPopupBg, 0, "%s", seg);
            off += chunk;
            while (off < len && line[off] == ' ') off++;
          }
        }
      }
    }

    /* Draw modal stack in bottom-to-top order in the same frame pass. */
    for (mIdx = 0; mIdx < modals.Depth; mIdx++) {
      DrawModalFrame (&modals.Stack[mIdx]);
    }

    HpUiDrawFooter (tab, modals.Depth > 0);
    HpUiEnd ();

    while (!HpUiPollKey (&k)) {
      if (gHpBS && gHpRt.BootServices) gHpBS->Stall (10000);
      else HpPause ();
    }

    /* 1. Top modal consumes all keys while open. */
    if (modals.Depth > 0) {
      MODAL_FRAME *m = ModalTop (&modals);

      if (m->Kind == MInputText || m->Kind == MInputHex ||
          m->Kind == MInputCmdline || m->Kind == MInputSessionId) {
        if (k.Scan == HP_KEY_ESC) {
          ModalPop (&modals);
        } else if (k.Ch == '\r') {
          if (m->Kind == MInputHex) {
            UINT64 val = 0;
            if (HpParseU64 (m->Input, &val)) HpUiFacadeSubmitHex (val);
          } else if (m->Kind == MInputText) {
            HpUiFacadeSubmitText (m->Input);
          } else if (m->Kind == MInputCmdline && m->EditTarget) {
            HpStrCpyA (m->EditTarget->Cmdline, sizeof (m->EditTarget->Cmdline), m->Input);
          } else if (m->Kind == MInputSessionId) {
            UINT64 sid = 0;
            if (HpParseU64 (m->Input, &sid) && sid <= 65535ULL) {
              HpSessionSetBreakpoint ((UINT32)sid, TRUE);
            }
          }
          ModalPop (&modals);
          ProcessFacadeEffects (Cfg, &modals, Volume, Path, PathChars, Target);
        } else if ((k.Ch == '\b' || k.Ch == 0x7F) && m->InputLen > 0) {
          m->Input[--m->InputLen] = 0;
        } else if (k.Ch >= 0x20 && k.Ch < 0x7F && m->InputLen + 1 < sizeof (m->Input)) {
          m->Input[m->InputLen++] = (CHAR8)k.Ch;
          m->Input[m->InputLen]   = 0;
        }
        continue;
      }

      {
        BOOLEAN yes     = (k.Ch == 'y' || k.Ch == 'Y' || k.Ch == '\r');
        BOOLEAN dismiss = (k.Scan == HP_KEY_ESC || k.Ch == 'n' || k.Ch == 'N');

        if (m->Kind == MInfo && !yes && !dismiss) continue;

        if (yes && m->Kind == MApply) ApplySettings (Cfg);
        if (yes && m->Kind == MSaveCfg) {
          CONST CHAR16 *dst = Cfg->SourcePath[0] ? Cfg->SourcePath : L"\\EFI\\HyperProbe\\hyperprobe.toml";
          EFI_STATUS    st  = (gHpRt.BootServices && gBs.BootDevice)
                                  ? HpConfigSave (Cfg, gBs.BootDevice, dst)
                                  : EFI_UNSUPPORTED;
          ModalPop (&modals);
          {
            MODAL_FRAME *nm = ModalPush (&modals, MInfo, "Save Config Result", EFI_ERROR (st) ? HpColRed : HpColGreen);
            if (nm) {
              CHAR8 ln[kModalLineCap];
              HpSPrint (ln, sizeof (ln), EFI_ERROR (st) ? "Save failed (status=0x%lx)" : "Saved hyperprobe.toml cleanly!",
                        (UINT64)st);
              ModalAddLine (nm, ln);
            }
          }
          continue;
        }
        if (yes && m->Kind == MBoot) {
          res = HpUiResultBoot;
          break;
        }
        if (m->Kind == MReboot && gHpRT && gHpRT->ResetSystem) {
          if (k.Ch == 'w' || k.Ch == 'W') gHpRT->ResetSystem (EfiResetWarm, EFI_SUCCESS, 0, NULL);
          else if (yes) gHpRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
        }
        ModalPop (&modals);
      }
      continue;
    }

    /* 2. Open façade panel consumes interactive keys before tab navigation. */
    if (HpUiFacadeIsOpen ()) {
      if (HpUiFacadeHandleKey (k.Scan, k.Ch, k.Shift)) {
        ProcessFacadeEffects (Cfg, &modals, Volume, Path, PathChars, Target);
        continue;
      }
    }

    /* 3. Global tab/shell/console keys. */
    if (HandleGlobalKey (&k, Ctx, &tab, &res)) {
      if (res == HpUiResultConsole || res == HpUiResultShell) break;
      if (k.Ch == 'g' && Ctx == HpUiCtxRuntime) break;
      continue;
    }

    /* 4. Authoritative shortcut table from UiFacade. */
    {
      CHAR8         keyStr[4] = {0, 0, 0, 0};
      HP_UI_COMMAND cmd;

      if (k.Scan == HP_KEY_F1)       { keyStr[0] = 'F'; keyStr[1] = '1'; }
      else if (k.Scan == HP_KEY_F4)  { keyStr[0] = 'F'; keyStr[1] = '4'; }
      else if (k.Scan == HP_KEY_F5)  { keyStr[0] = 'F'; keyStr[1] = '5'; }
      else if (k.Scan == HP_KEY_F6)  { keyStr[0] = 'F'; keyStr[1] = '6'; }
      else if (k.Ch)                 { keyStr[0] = (CHAR8)k.Ch; keyStr[1] = 0; }

      cmd = keyStr[0] ? HpUiCommandFor (keyStr) : HpCmdNone;
      if (cmd == HpCmdReboot) {
        MODAL_FRAME *m = ModalPush (&modals, MReboot, "Reboot Platform", HpColOrange);
        if (m) {
          ModalAddLine (m, "y / Enter : Cold boot (full platform reset)");
          ModalAddLine (m, "w         : Warm boot");
          ModalAddLine (m, "n / Esc   : Cancel");
        }
        continue;
      }
      if (cmd != HpCmdNone && cmd != HpCmdShell) {
        if (cmd == HpCmdFiles) HpUiFsShowVolumes ();
        if (cmd == HpCmdSysinfo || cmd == HpCmdSmram || cmd == HpCmdBios) PopulateFacadeContext (Cfg);
        HpUiFacadeOpen (cmd);
        ProcessFacadeEffects (Cfg, &modals, Volume, Path, PathChars, Target);
        continue;
      }
    }

    /* 5. Rollback ('U') — distinct from Reboot ('R'). */
    if (k.Ch == 'U') {
      MODAL_FRAME *m;
      *Cfg = mSnapshot;
      LoadSettings (Cfg);
      PopulateFacadeContext (Cfg);
      m = ModalPush (&modals, MInfo, "Rollback", HpColCyan);
      if (m) ModalAddLine (m, "Configuration restored to UI startup snapshot.");
      continue;
    }

    /* 6. Per-tab handlers. */
    if (tab == HpTabBoot) {
      if (HandleBootNav (&k, &sel[tab], Cfg)) continue;
      {
        BOOT_ENTRY *entry = sel[tab] < mEntCount ? &mEnt[sel[tab]] : NULL;
        if (k.Ch == 'A') {
          CHAR8 *archDst = (entry && entry->Target) ? entry->Target->Arch : Cfg->TargetArch;
          UINTN  curIdx  = FindChoice (mArchList, HP_ARRAY_SIZE (mArchList), archDst[0] ? archDst : "x86_64");
          UINTN  nxtIdx  = (curIdx + 1) % HP_ARRAY_SIZE (mArchList);
          HpStrCpyA (archDst, 16, mArchList[nxtIdx]);
          if (entry && entry->Target) {
            entry->Target->NativeBootable =
                (HpStrICmpA (entry->Target->Arch, "x86_64") == 0 || HpStrICmpA (entry->Target->Arch, "x64") == 0) &&
                (entry->Target->Kind == HpKindIso || entry->Target->Kind == HpKindEfi || entry->Target->Kind == HpKindKernel) &&
                (HpStrICmpA (entry->Target->Transport, "native") == 0);
            if (!entry->Target->NativeBootable)
              HpSPrint (entry->Detected, sizeof (entry->Detected), "%s %s (host)",
                        HpTargetKindName (entry->Target->Kind), entry->Target->Arch);
            else
              SniffEntry (entry);
          } else {
            HpUiFacadeSetTargetArch (Cfg->TargetArch);
          }
          LoadSettings (Cfg);
        } else if (entry && k.Ch == 's' && entry->Target) {
          MODAL_FRAME *m = ModalPush (&modals, MInfo, "Boot persistence", HpColCyan);
          HpStrCpyA (Cfg->DefaultTarget, sizeof (Cfg->DefaultTarget), entry->Target->Name);
          if (m) {
            CHAR8 ln[kModalLineCap];
            HpSPrint (ln, sizeof (ln), "Default target for this session: %s", entry->Target->Name);
            ModalAddLine (m, ln);
          }
        } else if (entry && k.Ch == 'e' && entry->Target) {
          /* In-UI text-input modal (no HpUiClose / ConOut bleed-through!). */
          MODAL_FRAME *m = ModalPush (&modals, MInputCmdline, "Edit Kernel Cmdline", HpColCyan);
          if (m) {
            m->EditTarget = entry->Target;
            ModalAddLine (m, "Edit command line (Enter saves, Esc cancels):");
            HpStrCpyA (m->Input, sizeof (m->Input), entry->Target->Cmdline);
            m->InputLen = HpStrLenA (m->Input);
          }
        } else if (entry && (k.Ch == 'd' || k.Ch == '\r') && (entry->Vol || entry->Target)) {
          HP_UI_WHY    why = HpUiWhyNone;
          CHAR8        whyBuf[kModalLineCap];
          CHAR8        ln1[kModalLineCap], ln2[kModalLineCap];
          MODAL_FRAME *m;

          whyBuf[0] = 0;
          if (entry->Target) why = HpBootValidateTarget (entry->Target, whyBuf, sizeof (whyBuf));
          else if (entry->Sec == SecVolumes) {
            why = HpUiWhyTargetInvalid;
            HpStrCpyA (whyBuf, sizeof (whyBuf), "a volume is not bootable - press f to browse files");
          }

          m = ModalPush (&modals, (k.Ch == '\r' && why == HpUiWhyNone) ? MBoot : MInfo,
                         "Dry-run validate", why == HpUiWhyNone ? HpColGreen : HpColYellow);
          if (m) {
            HpSPrint (ln1, sizeof (ln1), "result: %s", why == HpUiWhyNone ? "OK - ready to boot" : HpUiWhyName (why));
            HpSPrint (ln2, sizeof (ln2), "vmm: %s  ring0 break: %s", mVmmName[entry->StagedVmm & 3], mBreak0[entry->StagedBreak]);
            ModalAddLine (m, ln1);
            ModalAddLine (m, whyBuf[0] ? whyBuf : entry->Detected);
            ModalAddLine (m, ln2);
            ModalAddLine (m, (m->Kind == MBoot) ? "boot now? y / n" : "Enter/Esc to close");
          }
          if (m && m->Kind == MBoot) {
            *Volume = entry->Vol;
            HpStrCpyW (Path, PathChars, entry->Path);
            *Target      = entry->Target;
            Cfg->Backend = (HP_VMM_BACKEND)entry->StagedVmm;
            if (entry->StagedBreak) HpStrCpyA (Cfg->BreakRing0, sizeof (Cfg->BreakRing0), mBreak0[entry->StagedBreak]);
          }
        }
      }
      continue;
    }

    if (tab == HpTabMemory) {
      HandleMemoryKey (&k, &sel[tab]);
      continue;
    }

    if (tab == HpTabSettings) {
      HandleSettingsKey (&k, &sel[tab], Cfg, &modals);
      continue;
    }

    if (tab == HpTabBreakpoints) {
      if (k.Ch == '\r') {
        if (sel[tab] < HpRingSelCount) {
          STATIC CONST CHAR8 *kRingDef[HpRingSelCount] = {
            "first-user-process", "kernel-entry", "vmm-launch", "sw-smi", "me-psp-access"
          };
          CHAR8 *dsts[HpRingSelCount] = {
            Cfg->BreakRing3, Cfg->BreakRing0, Cfg->BreakRingM1, Cfg->BreakRingM2, Cfg->BreakRingM3
          };
          mBreakEnabled[sel[tab]] = !mBreakEnabled[sel[tab]];
          HpStrCpyA (dsts[sel[tab]], 64, mBreakEnabled[sel[tab]] ? kRingDef[sel[tab]] : "off");
          LoadSettings (Cfg);
        } else if (sel[tab] == HpRingSelCount + 0) {
          HpVtlSetBreakpoint (0, !gHpVtlSession.BreakVtl0);
        } else if (sel[tab] == HpRingSelCount + 1) {
          HpVtlSetBreakpoint (1, !gHpVtlSession.BreakVtl1);
        } else if (sel[tab] == HpRingSelCount + 2) {
          HpSessionSetBreakpoint (0, !gHpVtlSession.BreakSession0);
        } else if (sel[tab] == HpRingSelCount + 3) {
          UINT32 sid = gHpVtlSession.BreakSessionId ? gHpVtlSession.BreakSessionId : 1;
          HpSessionSetBreakpoint (sid, !gHpVtlSession.BreakSessionCustom);
        }
      } else if (k.Ch == 'e' && sel[tab] == HpRingSelCount + 3) {
        MODAL_FRAME *m = ModalPush (&modals, MInputSessionId, "Set Windows Session # Breakpoint", HpColPurple);
        if (m) {
          ModalAddLine (m, "Enter target Windows Session ID (0..65535, Enter arms):");
          HpSPrint (m->Input, sizeof (m->Input), "%u",
                    gHpVtlSession.BreakSessionId ? gHpVtlSession.BreakSessionId : 1);
          m->InputLen = HpStrLenA (m->Input);
        }
      } else if (k.Scan == HP_KEY_DOWN && sel[tab] + 1 < kBreakTotalRows) sel[tab]++;
      else if (k.Scan == HP_KEY_UP && sel[tab] > 0) sel[tab]--;
      continue;
    }
  }

  HpUiFacadeClose ();
  if (mMemMap) {
    HpFree (mMemMap);
    mMemMap      = NULL;
    mMemMapCount = 0;
  }
  HpUiClose ();
  return res;
}
