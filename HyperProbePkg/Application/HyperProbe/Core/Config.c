/** @file
  Config.c - hyperprobe.toml loader (TOML subset).

  Supported: [section] and dotted [target.name] headers, key = value with
  "basic strings" (\\ \" \n escapes), 'literal strings' (no escapes - handy

  for Windows/UEFI paths), integers (dec/0x hex), booleans, flat string
  arrays, and # comments. Unknown keys are reported, never fatal.

  SPDX-License-Identifier: GPL-3.0-only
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
 */
VOID HpConfigDefaults (OUT HP_CONFIG *C)
{
  HpMemSet (C, 0, sizeof (*C));
  HpStrCpyA (C->TargetArch, sizeof (C->TargetArch), "x86_64");
  C->TimeoutSec = 5;
  C->Backend = HpVmmAuto;
  C->AllCpus = TRUE;
  C->VmwareCpuidLeaves = FALSE;
  C->VmwareBackdoor = FALSE;
  HpStrCpyA (C->VsmMode, sizeof (C->VsmMode), "auto");
  C->NestedVirt = FALSE;
  HpStrCpyA (C->EvmcsMode, sizeof (C->EvmcsMode), "disable");

  HpStrCpyA (C->Hotkey, sizeof (C->Hotkey), "ctrl+alt+f12");
  HpStrCpyA (C->SerialEscape, sizeof (C->SerialEscape), "^]^]");
  C->SerialPort = HP_COM1_PORT;  /* 0x3F8 */
  C->SerialBaud = HP_SERIAL_BAUD_DEFAULT;
  C->LogSinks = HP_SINK_CONOUT | HP_SINK_DEBUGCON | HP_SINK_MEMRING;
  C->LogLevel = HpLogInfo;
  C->BreakOnExitBootServices = FALSE;

  HpStrCpyA (C->GdbStub, sizeof (C->GdbStub), "off");
  HpStrCpyA (C->IntrospectOs, sizeof (C->IntrospectOs), "auto");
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
  HpStrCpyA (C->BreakVtl, sizeof (C->BreakVtl), "off");
  HpStrCpyA (C->BreakSession, sizeof (C->BreakSession), "off");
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
 */
STATIC BOOLEAN AsBool (CONST CHAR8 *V)
{
  return HpStrICmpA (V, "true") == 0 || HpStrICmpA (V, "yes") == 0 || HpStrCmpA (V, "1") == 0;
}

/**
 * @brief As u64.
 */
STATIC UINT64 AsU64 (CONST CHAR8 *V)
{
  UINT64 x = 0;

  HpParseU64 (V, &x);
  return x;
}

/**
 * @brief As path.
 */
STATIC VOID AsPath (CHAR16 *Dst, CONST CHAR8 *V)
{
  UINTN i;

  HpAsciiToWide (Dst, HP_PATH_MAX, V);

  for (i = 0; Dst[i]; i++)
    if (Dst[i] == L'/') Dst[i] = L'\\';
}

/**
 * @brief Convert a BIOS firmware path, preserving leading-slash Unix host paths.
 */
STATIC VOID AsBiosPath (CHAR16 *Dst, CONST CHAR8 *V)
{
  if (!Dst) return;
  if (!V || !V[0]) {
    Dst[0] = 0;
    return;
  }
  if (V[0] == '/') {
    HpAsciiToWide (Dst, HP_PATH_MAX, V);
  } else {
    AsPath (Dst, V);
  }
}

/**
 * @brief Sink bit.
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
    else if (!HpStrICmpA (K, "target_arch") || !HpStrICmpA (K, "arch"))
      HpStrCpyA (C->TargetArch, sizeof (C->TargetArch), V);
    else if (!HpStrICmpA (K, "target_file") || !HpStrICmpA (K, "file"))
      AsPath (C->TargetFile, V);
    else if (!HpStrICmpA (K, "bios_image") || !HpStrICmpA (K, "bios"))
      AsBiosPath (C->BiosImage, V);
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
    else if (!HpStrICmpA (K, "vsm_mode"))
      HpStrCpyA (C->VsmMode, sizeof (C->VsmMode), V);
    else if (!HpStrICmpA (K, "nested_virt") || !HpStrICmpA (K, "nested_vmx"))
      C->NestedVirt = AsBool (V);
    else if (!HpStrICmpA (K, "evmcs_mode"))
      HpStrCpyA (C->EvmcsMode, sizeof (C->EvmcsMode), V);
    else
      known = FALSE;
  } else if (!HpStrICmpA (Sec, "debug")) {
    if (!HpStrICmpA (K, "hotkey"))
      HpStrCpyA (C->Hotkey, sizeof (C->Hotkey), V);
    else if (!HpStrICmpA (K, "selftest"))
      C->SelfTest = !HpStrICmpA (V, "true");
    else if (!HpStrICmpA (K, "selftest_vmm"))
      C->SelfTestVmm = !HpStrICmpA (V, "true");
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
    else if (!HpStrICmpA (K, "symbol_cache"))
      AsPath (C->SymbolCache, V);
    else if (!HpStrICmpA (K, "os"))
      HpStrCpyA (C->IntrospectOs, sizeof (C->IntrospectOs), V);
    else
      known = FALSE;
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
    else if (!HpStrICmpA (K, "vtl"))
      HpStrCpyA (C->BreakVtl, sizeof (C->BreakVtl), V);
    else if (!HpStrICmpA (K, "session"))
      HpStrCpyA (C->BreakSession, sizeof (C->BreakSession), V);
    else
      known = FALSE;
  } else if (!HpStrICmpA (Sec, "assist")) {
    if (!HpStrICmpA (K, "enable"))
      C->AssistEnable = AsBool (V);
    else if (!HpStrICmpA (K, "transport"))
      HpStrCpyA (C->AssistTransport, sizeof (C->AssistTransport), V);
    else
      known = TRUE; /* model/endpoint are host-side         */
  } else if (!HpStrICmpA (Sec, "host")) {
    if (!HpStrICmpA (K, "ovmf_code")) {
      AsBiosPath (C->HostOvmfCode, V);
    } else if (!HpStrICmpA (K, "ovmf_vars")) {
      AsBiosPath (C->BiosVars, V);
    } else if (!HpStrICmpA (K, "esp_size_mb")) {
      C->HostEspSizeMb = (UINT32)AsU64 (V);
    }
    known = TRUE; /* host tooling keys (esp_size_mb, ovmf_code, ovmf_vars, ...) */
  } else {
    known = TRUE; /* [qemu], [bsp.*]: host tooling */
  }

  if (!known) HP_WARN ("config:%u: unknown key '%s' in [%s]\n", (UINT32)Line, K, Sec);
}

/**
 * @brief Config parse.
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

  /* If [boot].target_file is configured, synthesize/sync an "attached" target entry. */
  if (C->TargetFile[0] != 0) {
    HP_TARGET *at = HpConfigFindTarget (C, "attached");
    if (!at && C->TargetCount < HP_MAX_TARGETS) {
      at = &C->Targets[C->TargetCount++];
      HpMemSet (at, 0, sizeof (*at));
      HpStrCpyA (at->Name, sizeof (at->Name), "attached");
      HpStrCpyA (at->Transport, sizeof (at->Transport), "native");
    }
    if (at) {
      HpStrCpyA (at->Arch, sizeof (at->Arch), C->TargetArch[0] ? C->TargetArch : "x86_64");
      HpStrCpyW (at->Path, HP_PATH_MAX, C->TargetFile);
      at->Kind = HpKindNone;
      if (C->DefaultTarget[0] == 0) HpStrCpyA (C->DefaultTarget, sizeof (C->DefaultTarget), "attached");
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
        else if (t->Path[0])
          t->Kind = HpKindEfi;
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
  HpFreePages (data, HP_PAGES (size + 1));
  return st;
}

/**
 * @brief Config print.
 */
VOID HpConfigPrint (IN CONST HP_CONFIG *C)
{
  UINTN i;

  HpPrint ("config   : %ls\n", C->Loaded ? C->SourcePath : L"(none - defaults)");
  HpPrint ("boot     : default='%s' arch=%s file='%ls' bios='%ls' timeout=%us tui=%u targets=%u\n", C->DefaultTarget,
           C->TargetArch[0] ? C->TargetArch : "x86_64", C->TargetFile, C->BiosImage, C->TimeoutSec, C->ShowTui,
           (UINT32)C->TargetCount);

  for (i = 0; i < C->TargetCount; i++) {
    CONST HP_TARGET *t = &C->Targets[i];

    HpPrint ("  [%u] %-14s kind=%-6s arch=%-8s %s %ls%ls\n", (UINT32)i, t->Name, HpTargetKindName (t->Kind), t->Arch,
             t->NativeBootable ? "native" : "host  ", t->Path[0] ? t->Path : t->Kernel, L"");
  }

  STATIC CONST CHAR8 *BeName[] = {"off", "auto", "vmx", "svm"};

  HpPrint ("vmm      : backend=%s all_cpus=%u hide=%u vsm=%s nested=%u evmcs=%s vmware_bdoor=%u vmware_cpuid=%u\n",
           BeName[C->Backend & 3], C->AllCpus, C->HideHypervisor, C->VsmMode, C->NestedVirt, C->EvmcsMode,
           C->VmwareBackdoor, C->VmwareCpuidLeaves);

  HpPrint ("ui       : mode=%s renderer=%s serial_mirror=%u menu_key=%s crash_threshold=%u theme=%s\n",
           C->UiMode == HpUiAlways  ? "always"
           : C->UiMode == HpUiNever ? "never"
                                    : "auto",
           C->UiRenderer, C->UiSerialMirror, C->UiMenuKey, C->UiCrashThreshold, C->UiTheme);

  HpPrint ("break    : ring3=%s ring0=%s ring-1=%s ring-2=%s ring-3=%s vtl=%s session=%s\n", C->BreakRing3,
           C->BreakRing0, C->BreakRingM1, C->BreakRingM2, C->BreakRingM3, C->BreakVtl, C->BreakSession);

  HpPrint ("debug    : hotkey=%s escape=%s serial=0x%x sinks=0x%lx gdbstub=%s\n", C->Hotkey, C->SerialEscape,
           C->SerialPort, C->LogSinks, C->GdbStub);
}

STATIC VOID AppendCfgFmt (CHAR8 *Buf, UINTN Cap, UINTN *Pos, CONST CHAR8 *Fmt, ...)
{
  HP_VA_LIST ap;
  UINTN      rem;

  if (!Buf || !Pos || *Pos + 1 >= Cap) return;
  rem = Cap - *Pos;
  HP_VA_START (ap, Fmt);
  *Pos += HpVSPrint (Buf + *Pos, rem, Fmt, ap);
  HP_VA_END (ap);
  if (*Pos >= Cap) *Pos = Cap - 1;
}

UINTN HpConfigSerialize (IN CONST HP_CONFIG *C, OUT CHAR8 *Buf, IN UINTN Cap)
{
  STATIC CONST CHAR8 *kBeName[]  = {"off", "auto", "vmx", "svm"};
  STATIC CONST CHAR8 *kLvlName[] = {"error", "warn", "info", "debug", "trace"};
  UINTN               pos        = 0;
  UINTN               i;
  CHAR8               pathA[HP_PATH_MAX];

  if (!C || !Buf || Cap < 16) return 0;
  Buf[0] = 0;

  AppendCfgFmt (Buf, Cap, &pos, "# HyperProbe configuration (saved from HyperProbe.efi)\n\n[boot]\n");
  if (C->DefaultTarget[0]) AppendCfgFmt (Buf, Cap, &pos, "default     = \"%s\"\n", C->DefaultTarget);
  AppendCfgFmt (Buf, Cap, &pos, "target_arch = \"%s\"\n", C->TargetArch[0] ? C->TargetArch : "x86_64");
  if (C->TargetFile[0]) {
    HpWideToAscii (pathA, sizeof (pathA), C->TargetFile);
    AppendCfgFmt (Buf, Cap, &pos, "target_file = '%s'\n", pathA);
  }
  if (C->BiosImage[0]) {
    HpWideToAscii (pathA, sizeof (pathA), C->BiosImage);
    AppendCfgFmt (Buf, Cap, &pos, "bios_image  = '%s'\n", pathA);
  }
  AppendCfgFmt (Buf, Cap, &pos, "timeout     = %u\ntui         = %s\n\n", C->TimeoutSec, C->ShowTui ? "true" : "false");

  AppendCfgFmt (Buf, Cap, &pos, "[vmm]\nbackend         = \"%s\"\nall_cpus        = %s\nhide_hypervisor = %s\n",
                kBeName[C->Backend & 3], C->AllCpus ? "true" : "false", C->HideHypervisor ? "true" : "false");
  AppendCfgFmt (Buf, Cap, &pos, "vmware_backdoor = %s\nvmware_cpuid    = %s\nvsm_mode        = \"%s\"\n",
                C->VmwareBackdoor ? "true" : "false", C->VmwareCpuidLeaves ? "true" : "false",
                C->VsmMode[0] ? C->VsmMode : "auto");
  AppendCfgFmt (Buf, Cap, &pos, "nested_virt     = %s\nevmcs_mode      = \"%s\"\n\n",
                C->NestedVirt ? "true" : "false", C->EvmcsMode[0] ? C->EvmcsMode : "disable");

  AppendCfgFmt (Buf, Cap, &pos, "[ui]\nmode            = \"%s\"\nrenderer        = \"%s\"\nserial_mirror   = %s\n",
                C->UiMode == HpUiAlways ? "always" : (C->UiMode == HpUiNever ? "never" : "auto"),
                C->UiRenderer[0] ? C->UiRenderer : "auto", C->UiSerialMirror ? "true" : "false");
  AppendCfgFmt (Buf, Cap, &pos, "menu_key        = \"%s\"\ncrash_threshold = %u\ntheme           = \"%s\"\n\n",
                C->UiMenuKey[0] ? C->UiMenuKey : "f2", C->UiCrashThreshold, C->UiTheme[0] ? C->UiTheme : "zensmu");

  AppendCfgFmt (Buf, Cap, &pos, "[debug]\nhotkey        = \"%s\"\nserial_escape = \"%s\"\nserial_port   = 0x%x\n",
                C->Hotkey[0] ? C->Hotkey : "ctrl+alt+f12", C->SerialEscape[0] ? C->SerialEscape : "^]^]",
                (UINT32)C->SerialPort);
  AppendCfgFmt (Buf, Cap, &pos, "serial_baud   = %u\nlog_level     = \"%s\"\n",
                C->SerialBaud ? C->SerialBaud : HP_SERIAL_BAUD_DEFAULT,
                kLvlName[C->LogLevel <= HpLogTrace ? C->LogLevel : HpLogInfo]);
  {
    BOOLEAN firstSink = TRUE;
    AppendCfgFmt (Buf, Cap, &pos, "log_sinks     = [");
    if (C->LogSinks & HP_SINK_CONOUT)   { AppendCfgFmt (Buf, Cap, &pos, "%s\"conout\"",   firstSink ? "" : ", "); firstSink = FALSE; }
    if (C->LogSinks & HP_SINK_SERIAL)   { AppendCfgFmt (Buf, Cap, &pos, "%s\"serial\"",   firstSink ? "" : ", "); firstSink = FALSE; }
    if (C->LogSinks & HP_SINK_DEBUGCON) { AppendCfgFmt (Buf, Cap, &pos, "%s\"debugcon\"", firstSink ? "" : ", "); firstSink = FALSE; }
    if (C->LogSinks & HP_SINK_MEMRING)  { AppendCfgFmt (Buf, Cap, &pos, "%s\"memring\"",  firstSink ? "" : ", "); }
    AppendCfgFmt (Buf, Cap, &pos, "]\n");
  }
  AppendCfgFmt (Buf, Cap, &pos, "break_on_exit_boot_services = %s\nbreak_on_kernel_entry       = %s\n",
                C->BreakOnExitBootServices ? "true" : "false", C->BreakOnKernelEntry ? "true" : "false");
  AppendCfgFmt (Buf, Cap, &pos, "break_on_first_syscall      = %s\ngdbstub       = \"%s\"\n",
                C->BreakOnFirstSyscall ? "true" : "false", C->GdbStub[0] ? C->GdbStub : "off");
  if (C->SelfTest) AppendCfgFmt (Buf, Cap, &pos, "selftest      = true\n");
  if (C->SelfTestVmm) AppendCfgFmt (Buf, Cap, &pos, "selftest_vmm  = true\n");
  AppendCfgFmt (Buf, Cap, &pos, "\n");

  AppendCfgFmt (Buf, Cap, &pos, "[introspect]\nos           = \"%s\"\n",
                C->IntrospectOs[0] ? C->IntrospectOs : "auto");
  if (C->Profile[0]) {
    HpWideToAscii (pathA, sizeof (pathA), C->Profile);
    AppendCfgFmt (Buf, Cap, &pos, "profile      = '%s'\n", pathA);
  }
  if (C->SymbolCache[0]) {
    HpWideToAscii (pathA, sizeof (pathA), C->SymbolCache);
    AppendCfgFmt (Buf, Cap, &pos, "symbol_cache = '%s'\n", pathA);
  }
  AppendCfgFmt (Buf, Cap, &pos, "\n");

  AppendCfgFmt (Buf, Cap, &pos, "[secureboot]\naudit      = %s\ntcg_log    = %s\nwatch_vars = %s\n\n",
                C->SbAudit ? "true" : "false", C->SbTcgLog ? "true" : "false", C->SbWatchVars ? "true" : "false");

  AppendCfgFmt (Buf, Cap, &pos, "[assist]\nenable    = %s\ntransport = \"%s\"\n\n",
                C->AssistEnable ? "true" : "false", C->AssistTransport[0] ? C->AssistTransport : "off");

  AppendCfgFmt (Buf, Cap, &pos, "[platform]\nsmu        = \"%s\"\nsmu_writes = %s\ntrap_smn   = %s\n\n",
                C->PlatSmu[0] ? C->PlatSmu : "auto", C->PlatSmuWrites ? "true" : "false",
                C->PlatTrapSmn ? "true" : "false");

  AppendCfgFmt (Buf, Cap, &pos, "[break]\nring3   = \"%s\"\nring0   = \"%s\"\nring_1  = \"%s\"\n",
                C->BreakRing3[0] ? C->BreakRing3 : "off", C->BreakRing0[0] ? C->BreakRing0 : "off",
                C->BreakRingM1[0] ? C->BreakRingM1 : "off");
  AppendCfgFmt (Buf, Cap, &pos, "ring_2  = \"%s\"\nring_3  = \"%s\"\nvtl     = \"%s\"\nsession = \"%s\"\n",
                C->BreakRingM2[0] ? C->BreakRingM2 : "off", C->BreakRingM3[0] ? C->BreakRingM3 : "off",
                C->BreakVtl[0] ? C->BreakVtl : "off", C->BreakSession[0] ? C->BreakSession : "off");

  for (i = 0; i < C->TargetCount; i++) {
    CONST HP_TARGET *t = &C->Targets[i];
    if (!t->Name[0] || !HpStrICmpA (t->Name, "attached")) continue;
    AppendCfgFmt (Buf, Cap, &pos, "\n[target.%s]\nkind = \"%s\"\narch = \"%s\"\n",
                  t->Name, HpTargetKindName (t->Kind), t->Arch[0] ? t->Arch : "x86_64");
    if (t->Path[0]) {
      HpWideToAscii (pathA, sizeof (pathA), t->Path);
      AppendCfgFmt (Buf, Cap, &pos, "path = '%s'\n", pathA);
    }
    if (t->Kernel[0]) {
      HpWideToAscii (pathA, sizeof (pathA), t->Kernel);
      AppendCfgFmt (Buf, Cap, &pos, "kernel = '%s'\n", pathA);
    }
    if (t->Initrd[0]) {
      HpWideToAscii (pathA, sizeof (pathA), t->Initrd);
      AppendCfgFmt (Buf, Cap, &pos, "initrd = '%s'\n", pathA);
    }
    if (t->Dtb[0]) {
      HpWideToAscii (pathA, sizeof (pathA), t->Dtb);
      AppendCfgFmt (Buf, Cap, &pos, "dtb = '%s'\n", pathA);
    }
    if (t->Loader[0]) {
      HpWideToAscii (pathA, sizeof (pathA), t->Loader);
      AppendCfgFmt (Buf, Cap, &pos, "loader = '%s'\n", pathA);
    }
    if (t->Symbols[0]) {
      HpWideToAscii (pathA, sizeof (pathA), t->Symbols);
      AppendCfgFmt (Buf, Cap, &pos, "symbols = '%s'\n", pathA);
    }
    if (t->Cmdline[0]) AppendCfgFmt (Buf, Cap, &pos, "cmdline = \"%s\"\n", t->Cmdline);
    if (t->Transport[0] && HpStrICmpA (t->Transport, "native") != 0)
      AppendCfgFmt (Buf, Cap, &pos, "transport = \"%s\"\n", t->Transport);
  }

  if (C->HostEspSizeMb != 0 || C->HostOvmfCode[0] != 0 || C->BiosVars[0] != 0) {
    AppendCfgFmt (Buf, Cap, &pos, "\n[host]\n");
    if (C->HostEspSizeMb != 0) AppendCfgFmt (Buf, Cap, &pos, "esp_size_mb = %u\n", C->HostEspSizeMb);
    if (C->HostOvmfCode[0]) {
      HpWideToAscii (pathA, sizeof (pathA), C->HostOvmfCode);
      AppendCfgFmt (Buf, Cap, &pos, "ovmf_code = '%s'\n", pathA);
    }
    if (C->BiosVars[0]) {
      HpWideToAscii (pathA, sizeof (pathA), C->BiosVars);
      AppendCfgFmt (Buf, Cap, &pos, "ovmf_vars = '%s'\n", pathA);
    }
  }

  return pos;
}

VOID HpConfigClearTargetFile (IN OUT HP_CONFIG *C)
{
  UINTN i;

  if (!C) return;
  C->TargetFile[0] = 0;
  if (!HpStrICmpA (C->DefaultTarget, "attached")) C->DefaultTarget[0] = 0;

  for (i = 0; i < C->TargetCount; i++) {
    if (!HpStrICmpA (C->Targets[i].Name, "attached")) {
      UINTN j;
      for (j = i + 1; j < C->TargetCount; j++) C->Targets[j - 1] = C->Targets[j];
      C->TargetCount--;
      HpMemSet (&C->Targets[C->TargetCount], 0, sizeof (C->Targets[0]));
      break;
    }
  }
}

EFI_STATUS HpConfigSave (IN CONST HP_CONFIG *C, IN EFI_HANDLE Volume, IN CONST CHAR16 *Path)
{
  STATIC CHAR8 out[8192];
  UINTN        len;

  if (!C || !Volume || !Path || !Path[0]) return EFI_INVALID_PARAMETER;
  len = HpConfigSerialize (C, out, sizeof (out));
  if (len == 0) return EFI_INVALID_PARAMETER;
  return HpWriteFile (Volume, Path, out, len);
}
