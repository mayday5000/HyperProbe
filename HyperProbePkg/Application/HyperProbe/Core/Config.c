/** @file
  Config.c - hyperprobe.toml loader (TOML subset).

  Supported: [section] and dotted [target.name] headers, key = value with
  "basic strings" (\\ \" \n escapes), 'literal strings' (no escapes - handy

  for Windows/UEFI paths), integers (dec/0x hex), booleans, flat string
  arrays, and # comments. Unknown keys are reported, never fatal.

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>

STATIC CONST CHAR8 *mKindNames[HpKindMax] = {"none",  "iso", "efi",  "kernel", "wic", "fit",
                                             "uboot", "dtb", "qemu", "remote", "sim", "petalinux"};
CONST CHAR8 *HpTargetKindName (HP_TARGET_KIND K)
{
  return (K < HpKindMax) ? mKindNames[K] : "?";
}

/**
 * @brief Kind from str.
 *
 * @param S
 * @return
 */
STATIC HP_TARGET_KIND KindFromStr (CONST CHAR8 *S)
{
  UINTN i;

  for (i = 0; i < HpKindMax; i++)
    if (HpStrICmpA (S, mKindNames[i]) == 0) return (HP_TARGET_KIND)i;
  if (HpStrICmpA (S, "u-boot") == 0 || HpStrICmpA (S, "u-boot.bin") == 0) return HpKindUboot;
  if (HpStrICmpA (S, "img") == 0) return HpKindWic;
  return HpKindNone;
}

/**
 * @brief Config defaults.
 *
 * @param C
 */
VOID HpConfigDefaults (OUT HP_CONFIG *C)
{
  HpMemSet (C, 0, sizeof (*C));
  C->TimeoutSec = 5;
  C->Backend = HpVmmAuto;
  C->AllCpus = TRUE;
  C->VmwareCpuidLeaves = FALSE;
  C->VmwareBackdoor = FALSE;

  HpStrCpyA (C->Hotkey, sizeof (C->Hotkey), "ctrl+alt+f12");
  HpStrCpyA (C->SerialEscape, sizeof (C->SerialEscape), "^]^]");
  C->SerialPort = HP_COM1_PORT;  /* 0x3F8 */
  C->SerialBaud = HP_SERIAL_BAUD_DEFAULT;
  C->LogSinks = HP_SINK_CONOUT | HP_SINK_DEBUGCON | HP_SINK_MEMRING;
  C->LogLevel = HpLogInfo;
  C->BreakOnExitBootServices = FALSE;

  HpStrCpyA (C->GdbStub, sizeof (C->GdbStub), "off");
  C->SbAudit = TRUE;
  C->SbTcgLog = TRUE;
  C->SbWatchVars = TRUE;

  HpStrCpyA (C->AssistTransport, sizeof (C->AssistTransport), "off");
  HpStrCpyA (C->PlatSmu, sizeof (C->PlatSmu), "auto");
  HpStrCpyA (C->BreakRing3, sizeof (C->BreakRing3), "off");
  HpStrCpyA (C->BreakRing0, sizeof (C->BreakRing0), "off");
  HpStrCpyA (C->BreakRingM1, sizeof (C->BreakRingM1), "off");
  HpStrCpyA (C->BreakRingM2, sizeof (C->BreakRingM2), "off");
  HpStrCpyA (C->BreakRingM3, sizeof (C->BreakRingM3), "off");
  C->UiMode = HpUiAuto;

  HpStrCpyA (C->UiRenderer, sizeof (C->UiRenderer), "auto");
  C->UiSerialMirror = FALSE; /* OVMF already mirrors ConOut to COM1 */
  HpStrCpyA (C->UiMenuKey, sizeof (C->UiMenuKey), "f2");
  C->UiCrashThreshold = 2;

  HpStrCpyA (C->UiTheme, sizeof (C->UiTheme), "zensmu");
}

/**
 * @brief Find a target by name (case-insensitive).
 *
 * @param C     Configuration.
 * @param Name  Target name to look up.
 * @return Pointer to the target, or NULL if not found.
 */
HP_TARGET *HpConfigFindTarget(HP_CONFIG *C, CONST CHAR8 *Name)
{
    UINTN i;

    for (i = 0; i < C->TargetCount; i++) {
        if (HpStrICmpA(C->Targets[i].Name, Name) == 0) {
            return &C->Targets[i];
        }
    }

    return NULL;
}

/**
 * @brief Return the default native-bootable target.
 *
 * Prefers the configured default when it is native-bootable; otherwise
 * returns the first native-bootable target in the list.
 *
 * @param C  Configuration.
 * @return Target pointer, or NULL if none qualify.
 */
HP_TARGET *HpConfigDefaultNativeTarget(HP_CONFIG *C)
{
    HP_TARGET *target = NULL;
    UINTN i;

    if (C->DefaultTarget[0] != '\0') {
        target = HpConfigFindTarget(C, C->DefaultTarget);
    }

    if (target != NULL && target->NativeBootable) {
        return target;
    }

    for (i = 0; i < C->TargetCount; i++) {
        if (C->Targets[i].NativeBootable) {
            return &C->Targets[i];
        }
    }

    return NULL;
}

/* ---- lexer helpers -------------------------------------------------------- */
typedef struct {
  CONST CHAR8 *P, *End;
  UINTN Line;
} CUR;

/**
 * @brief Advance past spaces, tabs and carriage returns.
 *
 * @param c  Lexer cursor.
 */
STATIC VOID SkipWs(CUR *c)
{
    while (c->P < c->End &&
           (*c->P == ' ' || *c->P == '\t' || *c->P == '\r')) {
        c->P++;
    }
}

/**
 * @brief Skip the rest of the current line and count it.
 *
 * @param c  Lexer cursor.
 */
STATIC VOID SkipLine(CUR *c)
{
    while (c->P < c->End && *c->P != '\n') {
        c->P++;
    }

    if (c->P < c->End) {
        c->P++;
        c->Line++;
    }
}

/* Parses one scalar value into Out (strings unescaped, others verbatim). */
/**
 * @brief Parse scalar.
 *
 * @param c
 * @param Out
 * @param OutSize
 * @param IsString
 * @return
 */
STATIC BOOLEAN ParseScalar (CUR *c, CHAR8 *Out, UINTN OutSize, BOOLEAN *IsString)
{
  UINTN n = 0;

  SkipWs (c);
  *IsString = FALSE;
  if (c->P >= c->End) return FALSE;
  if (*c->P == '"' || *c->P == '\'') {
    CHAR8 q = *c->P++;
    *IsString = TRUE;
    while (c->P < c->End && *c->P != q && *c->P != '\n') {
      CHAR8 ch = *c->P++;

      if (q == '"' && ch == '\\' && c->P < c->End) {
        ch = *c->P++;

        if (ch == 'n')
          ch = '\n';
        else if (ch == 't')
          ch = '\t';
      }

      if (n + 1 < OutSize) Out[n++] = ch;
    }

    if (c->P < c->End && *c->P == q) c->P++;
  } else {
    while (c->P < c->End && *c->P != '\n' && *c->P != '#' && *c->P != ',' && *c->P != ']') {
      if (n + 1 < OutSize) Out[n++] = *c->P;
      c->P++;
    }

    while (n && (Out[n - 1] == ' ' || Out[n - 1] == '\t' || Out[n - 1] == '\r')) n--;
  }

  Out[n] = 0;

  return TRUE;
}

/**
 * @brief As bool.
 *
 * @param V
 * @return
 */
STATIC BOOLEAN AsBool (CONST CHAR8 *V)
{
  return HpStrICmpA (V, "true") == 0 || HpStrICmpA (V, "yes") == 0 || HpStrCmpA (V, "1") == 0;
}

/**
 * @brief As u64.
 *
 * @param V
 * @return
 */
STATIC UINT64 AsU64 (CONST CHAR8 *V)
{
  UINT64 x = 0;

  HpParseU64 (V, &x);
  return x;
}

/**
 * @brief As path.
 *
 * @param Dst
 * @param V
 */
STATIC VOID AsPath (CHAR16 *Dst, CONST CHAR8 *V)
{
  UINTN i;

  HpAsciiToWide (Dst, HP_PATH_MAX, V);

  for (i = 0; Dst[i]; i++)
    if (Dst[i] == L'/') Dst[i] = L'\\';
}

/**
 * @brief Sink bit.
 *
 * @param V
 * @return
 */
STATIC UINT64 SinkBit (CONST CHAR8 *V)
{
  if (!HpStrICmpA (V, "conout")) return HP_SINK_CONOUT;
  if (!HpStrICmpA (V, "serial")) return HP_SINK_SERIAL;
  if (!HpStrICmpA (V, "debugcon")) return HP_SINK_DEBUGCON;
  if (!HpStrICmpA (V, "memring") || !HpStrICmpA (V, "memory")) return HP_SINK_MEMRING;
  return 0;
}

/**
 * @brief Apply target.
 *
 * @param T
 * @param K
 * @param V
 * @param Known
 */
STATIC VOID ApplyTarget (HP_TARGET *T, CONST CHAR8 *K, CONST CHAR8 *V, BOOLEAN *Known)
{
  *Known = TRUE;
  if (!HpStrICmpA (K, "kind"))
    T->Kind = KindFromStr (V);
  else if (!HpStrICmpA (K, "arch"))
    HpStrCpyA (T->Arch, sizeof (T->Arch), V);
  else if (!HpStrICmpA (K, "path") || !HpStrICmpA (K, "iso") || !HpStrICmpA (K, "image") || !HpStrICmpA (K, "payload"))
    AsPath (T->Path, V);
  else if (!HpStrICmpA (K, "loader"))
    AsPath (T->Loader, V);
  else if (!HpStrICmpA (K, "kernel"))
    AsPath (T->Kernel, V);
  else if (!HpStrICmpA (K, "initrd"))
    AsPath (T->Initrd, V);
  else if (!HpStrICmpA (K, "dtb"))
    AsPath (T->Dtb, V);
  else if (!HpStrICmpA (K, "symbols") || !HpStrICmpA (K, "system_map"))
    AsPath (T->Symbols, V);
  else if (!HpStrICmpA (K, "cmdline"))
    HpStrCpyA (T->Cmdline, sizeof (T->Cmdline), V);
  else if (!HpStrICmpA (K, "transport"))
    HpStrCpyA (T->Transport, sizeof (T->Transport), V);
  else
    *Known = FALSE; /* host-only keys (machine, qemu_args, bsp, fit...) */
}

/**
 * @brief Apply.
 *
 * @param C
 * @param Sec
 * @param K
 * @param V
 * @param Line
 */
STATIC VOID Apply (HP_CONFIG *C, CONST CHAR8 *Sec, CONST CHAR8 *K, CONST CHAR8 *V, UINTN Line)
{
  BOOLEAN known = TRUE;

  if (!HpStrNCmpA (Sec, "target.", 7)) {
    HP_TARGET *t = HpConfigFindTarget (C, Sec + 7);

    if (t) ApplyTarget (t, K, V, &known);
    known = TRUE; /* host-side keys are allowed in targets */
  } else if (!HpStrICmpA (Sec, "boot")) {
    if (!HpStrICmpA (K, "default"))
      HpStrCpyA (C->DefaultTarget, sizeof (C->DefaultTarget), V);
    else if (!HpStrICmpA (K, "timeout"))
      C->TimeoutSec = (UINT32)AsU64 (V);
    else if (!HpStrICmpA (K, "tui"))
      C->ShowTui = AsBool (V);
    else
      known = FALSE;
  } else if (!HpStrICmpA (Sec, "vmm")) {
    if (!HpStrICmpA (K, "backend")) {
      C->Backend = !HpStrICmpA (V, "off")   ? HpVmmOff
                   : !HpStrICmpA (V, "vmx") ? HpVmmVmx
                   : !HpStrICmpA (V, "svm") ? HpVmmSvm
                                            : HpVmmAuto;
    } else if (!HpStrICmpA (K, "all_cpus"))
      C->AllCpus = AsBool (V);
    else if (!HpStrICmpA (K, "hide_hypervisor"))
      C->HideHypervisor = AsBool (V);
    else if (!HpStrICmpA (K, "vmware_backdoor"))
      C->VmwareBackdoor = AsBool (V);
    else if (!HpStrICmpA (K, "vmware_cpuid"))
      C->VmwareCpuidLeaves = AsBool (V);
    else
      known = FALSE;
  } else if (!HpStrICmpA (Sec, "debug")) {
    if (!HpStrICmpA (K, "hotkey"))
      HpStrCpyA (C->Hotkey, sizeof (C->Hotkey), V);
    else if (!HpStrICmpA (K, "selftest"))
      C->SelfTest = !HpStrICmpA (V, "true");
    else if (!HpStrICmpA (K, "serial_escape"))
      HpStrCpyA (C->SerialEscape, sizeof (C->SerialEscape), V);
    else if (!HpStrICmpA (K, "serial_port"))
      C->SerialPort = (UINT16)AsU64 (V);
    else if (!HpStrICmpA (K, "serial_baud"))
      C->SerialBaud = (UINT32)AsU64 (V);
    else if (!HpStrICmpA (K, "log_level"))
      C->LogLevel = !HpStrICmpA (V, "error")   ? HpLogError
                    : !HpStrICmpA (V, "warn")  ? HpLogWarn
                    : !HpStrICmpA (V, "debug") ? HpLogDebug
                    : !HpStrICmpA (V, "trace") ? HpLogTrace
                                               : HpLogInfo;
    else if (!HpStrICmpA (K, "log_sinks")) { /* handled by array path */
    } else if (!HpStrICmpA (K, "break_on_exit_boot_services"))
      C->BreakOnExitBootServices = AsBool (V);
    else if (!HpStrICmpA (K, "break_on_kernel_entry"))
      C->BreakOnKernelEntry = AsBool (V);
    else if (!HpStrICmpA (K, "break_on_first_syscall"))
      C->BreakOnFirstSyscall = AsBool (V);
    else if (!HpStrICmpA (K, "gdbstub"))
      HpStrCpyA (C->GdbStub, sizeof (C->GdbStub), V);
    else
      known = FALSE;
  } else if (!HpStrICmpA (Sec, "introspect")) {
    if (!HpStrICmpA (K, "profile"))
      AsPath (C->Profile, V);
    else
      known = (HpStrICmpA (K, "symbol_cache") == 0 || HpStrICmpA (K, "os") == 0);
  } else if (!HpStrICmpA (Sec, "secureboot")) {
    if (!HpStrICmpA (K, "audit"))
      C->SbAudit = AsBool (V);
    else if (!HpStrICmpA (K, "tcg_log"))
      C->SbTcgLog = AsBool (V);
    else if (!HpStrICmpA (K, "watch_vars"))
      C->SbWatchVars = AsBool (V);
    else
      known = FALSE;
  } else if (!HpStrICmpA (Sec, "ui")) {
    if (!HpStrICmpA (K, "mode"))
      C->UiMode = !HpStrICmpA (V, "always") ? HpUiAlways : (!HpStrICmpA (V, "never") ? HpUiNever : HpUiAuto);
    else if (!HpStrICmpA (K, "renderer"))
      HpStrCpyA (C->UiRenderer, sizeof (C->UiRenderer), V);
    else if (!HpStrICmpA (K, "serial_mirror"))
      C->UiSerialMirror = AsBool (V);
    else if (!HpStrICmpA (K, "menu_key"))
      HpStrCpyA (C->UiMenuKey, sizeof (C->UiMenuKey), V);
    else if (!HpStrICmpA (K, "crash_threshold"))
      C->UiCrashThreshold = (UINT32)AsU64 (V);
    else if (!HpStrICmpA (K, "theme"))
      HpStrCpyA (C->UiTheme, sizeof (C->UiTheme), V);
    else
      known = FALSE;
  } else if (!HpStrICmpA (Sec, "platform")) {
    if (!HpStrICmpA (K, "smu"))
      HpStrCpyA (C->PlatSmu, sizeof (C->PlatSmu), V);
    else if (!HpStrICmpA (K, "smu_writes"))
      C->PlatSmuWrites = AsBool (V);
    else if (!HpStrICmpA (K, "trap_smn"))
      C->PlatTrapSmn = AsBool (V);
    else
      known = FALSE;
  } else if (!HpStrICmpA (Sec, "break")) {
    if (!HpStrICmpA (K, "ring3"))
      HpStrCpyA (C->BreakRing3, sizeof (C->BreakRing3), V);
    else if (!HpStrICmpA (K, "ring0"))
      HpStrCpyA (C->BreakRing0, sizeof (C->BreakRing0), V);
    else if (!HpStrICmpA (K, "ring_1"))
      HpStrCpyA (C->BreakRingM1, sizeof (C->BreakRingM1), V);
    else if (!HpStrICmpA (K, "ring_2"))
      HpStrCpyA (C->BreakRingM2, sizeof (C->BreakRingM2), V);
    else if (!HpStrICmpA (K, "ring_3"))
      HpStrCpyA (C->BreakRingM3, sizeof (C->BreakRingM3), V);
    else
      known = FALSE;
  } else if (!HpStrICmpA (Sec, "assist")) {
    if (!HpStrICmpA (K, "enable"))
      C->AssistEnable = AsBool (V);
    else if (!HpStrICmpA (K, "transport"))
      HpStrCpyA (C->AssistTransport, sizeof (C->AssistTransport), V);
    else
      known = TRUE; /* model/endpoint are host-side         */
  } else {
    known = TRUE; /* [host], [qemu], [bsp.*]: host tooling */
  }

  if (!known) HP_WARN ("config:%u: unknown key '%s' in [%s]\n", (UINT32)Line, K, Sec);
}

/**
 * @brief Config parse.
 *
 * @param Text
 * @param Len
 * @param C
 * @return
 */
EFI_STATUS HpConfigParse (IN CONST CHAR8 *Text, IN UINTN Len, IN OUT HP_CONFIG *C)
{
  CUR c;
  CHAR8 sec[48] = "";
  CHAR8 key[48];
  CHAR8 val[512];

  c.P = Text;
  c.End = Text + Len;
  c.Line = 1;

  if (Len >= 3 && (UINT8)Text[0] == 0xEF && (UINT8)Text[1] == 0xBB && (UINT8)Text[2] == 0xBF) c.P += 3; /* BOM */

  while (c.P < c.End) {
    UINTN n = 0;

    SkipWs (&c);

    if (c.P >= c.End) break;
    if (*c.P == '\n') {
      c.P++;
      c.Line++;
      continue;
    }

    if (*c.P == '#') {
      SkipLine (&c);
      continue;
    }

    if (*c.P == '[') { /* section header */
      c.P++;

      while (c.P < c.End && *c.P != ']' && *c.P != '\n') {
        if (n + 1 < sizeof (sec) && *c.P != ' ') sec[n++] = *c.P;
        c.P++;
      }

      sec[n] = 0;

      if (!HpStrNCmpA (sec, "target.", 7) && !HpConfigFindTarget (C, sec + 7)) {
        if (C->TargetCount < HP_MAX_TARGETS) {
          HP_TARGET *t = &C->Targets[C->TargetCount++];

          HpMemSet (t, 0, sizeof (*t));
          HpStrCpyA (t->Name, sizeof (t->Name), sec + 7);
          HpStrCpyA (t->Arch, sizeof (t->Arch), "x86_64");
          HpStrCpyA (t->Transport, sizeof (t->Transport), "native");
        } else {
          HP_WARN ("config:%u: too many targets (max %u)\n", (UINT32)c.Line, (UINT32)HP_MAX_TARGETS);
        }
      }

      SkipLine (&c);
      continue;
    }
    /* key */
    while (c.P < c.End && *c.P != '=' && *c.P != '\n') {
      if (n + 1 < sizeof (key) && *c.P != ' ' && *c.P != '\t') key[n++] = *c.P;
      c.P++;
    }

    key[n] = 0;

    if (c.P >= c.End || *c.P != '=') {
      HP_WARN ("config:%u: expected key = value\n", (UINT32)c.Line);
      SkipLine (&c);
      continue;
    }

    c.P++;
    SkipWs (&c);

    if (c.P < c.End && *c.P == '[') { /* string array   */
      c.P++;

      if (!HpStrICmpA (sec, "debug") && !HpStrICmpA (key, "log_sinks")) C->LogSinks = 0;
      for (;;) {
        BOOLEAN isStr;

        SkipWs (&c);

        if (c.P >= c.End || *c.P == ']' || *c.P == '\n') break;
        if (*c.P == ',') {
          c.P++;
          continue;
        }

        if (!ParseScalar (&c, val, sizeof (val), &isStr)) break;
        if (!HpStrICmpA (sec, "debug") && !HpStrICmpA (key, "log_sinks")) C->LogSinks |= SinkBit (val);
      }

      SkipLine (&c);
      continue;
    } else {
      BOOLEAN isStr;

      ParseScalar (&c, val, sizeof (val), &isStr);
      Apply (C, sec, key, val, c.Line);
      SkipLine (&c);
    }
  }

  /* Post-process targets: which ones can HyperProbe.efi launch itself? */
  {
    UINTN i;

    for (i = 0; i < C->TargetCount; i++) {
      HP_TARGET *t = &C->Targets[i];

      if (t->Kind == HpKindNone) { /* infer from the file extension */
        if (HpEndsWithIW (t->Path, L".iso"))
          t->Kind = HpKindIso;
        else if (HpEndsWithIW (t->Path, L".efi"))
          t->Kind = HpKindEfi;
        else if (t->Kernel[0])
          t->Kind = HpKindKernel;
      }

      t->NativeBootable = (HpStrICmpA (t->Arch, "x86_64") == 0 || HpStrICmpA (t->Arch, "x64") == 0) &&
                          (t->Kind == HpKindIso || t->Kind == HpKindEfi || t->Kind == HpKindKernel) &&
                          (HpStrICmpA (t->Transport, "native") == 0);
    }
  }

  C->Loaded = TRUE;

  return EFI_SUCCESS;
}

/**
 * @brief Config load.
 *
 * @param C
 * @param OPTIONAL
 * @return
 */
EFI_STATUS HpConfigLoad (IN OUT HP_CONFIG *C, IN CONST CHAR16 *Explicit OPTIONAL)
{
  STATIC CONST CHAR16 *Names[] = {L"hyperprobe.toml", L"\\EFI\\HyperProbe\\hyperprobe.toml", L"\\hyperprobe.toml"};
  CHAR16 path[HP_PATH_MAX];
  VOID *data = NULL;
  UINTN size = 0, i;
  EFI_STATUS st = EFI_NOT_FOUND;
  EFI_HANDLE vol = gBs.BootDevice;

  if (Explicit && Explicit[0]) {
    st = HpResolvePath (Explicit, &vol, path, HP_PATH_MAX);

    if (!EFI_ERROR (st)) st = HpReadFile (vol, path, &data, &size, EfiLoaderData);
  } else {
    for (i = 0; i < HP_ARRAY_SIZE (Names) && EFI_ERROR (st); i++) {
      if (i == 0) { /* next to image  */
        UINTN n = HpStrLenW (gBs.ImageDir);

        HpStrCpyW (path, HP_PATH_MAX, gBs.ImageDir);

        if (n && path[n - 1] != L'\\' && n + 1 < HP_PATH_MAX) {
          path[n++] = L'\\';
          path[n] = 0;
        }

        HpStrCpyW (path + n, HP_PATH_MAX - n, Names[0]);
      } else {
        HpStrCpyW (path, HP_PATH_MAX, Names[i]);
      }

      st = HpReadFile (vol, path, &data, &size, EfiLoaderData);
    }
  }

  if (EFI_ERROR (st)) return st;
  HpStrCpyW (C->SourcePath, HP_PATH_MAX, path);
  st = HpConfigParse ((CONST CHAR8 *)data, size, C);
  HpFree (data);
  return st;
}

/**
 * @brief Config print.
 *
 * @param C
 */
VOID HpConfigPrint (IN CONST HP_CONFIG *C)
{
  UINTN i;

  HpPrint ("config   : %ls\n", C->Loaded ? C->SourcePath : L"(none - defaults)");
  HpPrint ("boot     : default='%s' timeout=%us tui=%u targets=%u\n", C->DefaultTarget, C->TimeoutSec, C->ShowTui,
           (UINT32)C->TargetCount);

  for (i = 0; i < C->TargetCount; i++) {
    CONST HP_TARGET *t = &C->Targets[i];

    HpPrint ("  [%u] %-14s kind=%-6s arch=%-8s %s %ls%ls\n", (UINT32)i, t->Name, HpTargetKindName (t->Kind), t->Arch,
             t->NativeBootable ? "native" : "host  ", t->Path[0] ? t->Path : t->Kernel, L"");
  }

  STATIC CONST CHAR8 *BeName[] = {"off", "auto", "vmx", "svm"};

  HpPrint ("vmm      : backend=%s all_cpus=%u hide=%u vmware_backdoor=%u vmware_cpuid=%u\n", BeName[C->Backend & 3],
           C->AllCpus, C->HideHypervisor, C->VmwareBackdoor, C->VmwareCpuidLeaves);

  HpPrint ("ui       : mode=%s renderer=%s serial_mirror=%u menu_key=%s crash_threshold=%u theme=%s\n",
           C->UiMode == HpUiAlways  ? "always"
           : C->UiMode == HpUiNever ? "never"
                                    : "auto",
           C->UiRenderer, C->UiSerialMirror, C->UiMenuKey, C->UiCrashThreshold, C->UiTheme);

  HpPrint ("break    : ring3=%s ring0=%s ring-1=%s ring-2=%s ring-3=%s\n", C->BreakRing3, C->BreakRing0, C->BreakRingM1,
           C->BreakRingM2, C->BreakRingM3);

  HpPrint ("debug    : hotkey=%s escape=%s serial=0x%x sinks=0x%lx gdbstub=%s\n", C->Hotkey, C->SerialEscape,
           C->SerialPort, C->LogSinks, C->GdbStub);
}
