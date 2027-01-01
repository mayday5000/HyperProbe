/** @file
  HyperProbe.h - Global context and cross-module interfaces.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HYPERPROBE_H_
#define HYPERPROBE_H_
#include "HpBase.h"
#include "HpCpu.h"

/* ------------------------------------------------------------------------ */
/* Logging (Core/Log.c)                                                     */
/* ------------------------------------------------------------------------ */
#define HP_SINK_CONOUT   HP_BIT (0) /* UEFI ConOut (pre-ExitBootServices)  */
#define HP_SINK_SERIAL   HP_BIT (1) /* raw 16550 at Config.SerialPort      */
#define HP_SINK_DEBUGCON HP_BIT (2) /* QEMU/Bochs isa-debugcon port 0xE9   */
#define HP_SINK_MEMRING  HP_BIT (3) /* in-memory ring, dumped by 'log'     */

typedef enum { HpLogError = 0, HpLogWarn, HpLogInfo, HpLogDebug, HpLogTrace } HP_LOG_LEVEL;

/**
  Initialise the log sinks.

  @param Sinks      bitmask of HP_SINK_* (CONOUT, SERIAL, DEBUGCON, MEMRING)
  @param SerialPort 16550 I/O base (e.g. 0x3F8; 0 = none)
  @param Level      most verbose level that is emitted
  Context: UEFI app, boot services available.
**/
VOID HpLogInit (UINT64 Sinks, UINT16 SerialPort, HP_LOG_LEVEL Level);

/**
  Format and emit one log line at Level to every enabled sink.

  @param Level      severity; dropped when above the configured level
  @param Fmt        printf-like format (%s = CHAR8*, %ls = CHAR16*, %x/%lx/%d/%u/%p)
  Context: any. After ExitBootServices or in VM-exit context only the serial/debugcon/ring sinks are used.
**/
VOID HpLog (HP_LOG_LEVEL Level, CONST CHAR8 *Fmt, ...);

/**
  Print to the console (ConOut while boot services exist) and mirror to the serial/debugcon sinks.

  @param Fmt        printf-like format
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpPrint (CONST CHAR8 *Fmt, ...); /* console (+mirrors)  */

/**
  Format into a caller buffer; always NUL-terminates.

  @param Buf        destination
  @param Size       size of Buf in bytes
  @param Fmt        printf-like format
  @return characters written, excluding the NUL
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINTN HpSPrint (CHAR8 *Buf, UINTN Size, CONST CHAR8 *Fmt, ...);

/**
  va_list variant of HpSPrint.

  @param Buf        destination
  @param Size       size of Buf in bytes
  @param Fmt        format
  @param Ap         argument list
  @return characters written, excluding the NUL
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINTN HpVSPrint (CHAR8 *Buf, UINTN Size, CONST CHAR8 *Fmt, HP_VA_LIST Ap);

/**
  Print the in-memory log ring (oldest first) to the console.
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpLogDumpRing (VOID);

/**
  Copy the newest log ring contents into Out (used by the UI Log tab).

  @param Out        destination buffer
  @param Size       size of Out in bytes
  @return bytes copied
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINTN HpLogRingCopy (CHAR8 *Out, UINTN Size);

/**
  Write one byte to the configured 16550 UART (polled, no interrupts).

  @param C          byte to send
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpSerialPutc (CHAR8 C);
VOID HpSerialEnsureInit (UINT16 Port);

/**
  Non-blocking read of one byte from the UART.

  @param C          receives the byte
  @return TRUE if a byte was available
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
BOOLEAN HpSerialGetc (CHAR8 *C); /* non-blocking        */

#define HP_ERR(...)  HpLog (HpLogError, __VA_ARGS__)
#define HP_WARN(...) HpLog (HpLogWarn, __VA_ARGS__)
#define HP_INFO(...) HpLog (HpLogInfo, __VA_ARGS__)
#define HP_DBG(...)  HpLog (HpLogDebug, __VA_ARGS__)

/* ------------------------------------------------------------------------ */
/* Configuration (Core/Config.c) - see config/hyperprobe.toml                */
/* ------------------------------------------------------------------------ */
/*
 * The config file is a small TOML subset shared by the firmware app and the
 * host-side Python tooling (tools/hyperprobe_tools). Section names may be
 * dotted, e.g. [target.x86-iso]. Target kinds that need a non-x86 or remote
 * backend (qemu, remote, sim, fit, uboot, dtb) are parsed but are executed
 * by the host tooling, not by HyperProbe.efi.
 */
typedef enum {
  HpKindNone = 0,
  HpKindIso,
  HpKindEfi,
  HpKindKernel, /* native x86 (HyperProbe.efi) */
  HpKindWic,    /* raw disk image (host/QEMU) */
  HpKindFit,
  HpKindUboot,
  HpKindDtb, /* U-Boot / DT payloads       */
  HpKindQemu,
  HpKindRemote,
  HpKindSim,       /* gdb-remote / UART+JTAG / LiteX */
  HpKindPetalinux, /* PetaLinux project: qemu-xilinx or board over JTAG (host tooling) */
  HpKindMax
} HP_TARGET_KIND;
typedef enum { HpVmmOff = 0, HpVmmAuto, HpVmmVmx, HpVmmSvm } HP_VMM_BACKEND;

enum {
  HP_COM1_PORT            = 0x3F8,
  HP_SERIAL_BAUD_DEFAULT  = 115200,
  HP_PATH_MAX             = 260,
  HP_MAX_TARGETS          = 16,
  HP_MAX_VOLUMES          = 32,
  HP_QEMU_DEBUG_EXIT_PORT = 0xF4
};

typedef struct {
  CHAR8 Name[32]; /* from [target.<name>]               */
  HP_TARGET_KIND Kind;

  CHAR8 Arch[16];             /* x86_64 | aarch64 | riscv64 | ...   */
  CHAR16 Path[HP_PATH_MAX];   /* iso / efi / wic / u-boot.bin       */
  CHAR16 Loader[HP_PATH_MAX]; /* EFI loader inside an ISO           */
  CHAR16 Kernel[HP_PATH_MAX];
  CHAR16 Initrd[HP_PATH_MAX];
  CHAR16 Dtb[HP_PATH_MAX];

  CHAR16 Symbols[HP_PATH_MAX]; /* vmlinux / System.map               */
  CHAR8 Cmdline[512];

  CHAR8 Transport[32];    /* native | gdb | uart+jtag           */
  BOOLEAN NativeBootable; /* HyperProbe.efi can launch it        */
} HP_TARGET;

typedef struct {
  BOOLEAN Loaded; /* a config file was found & parsed  */
  CHAR16 SourcePath[HP_PATH_MAX];
  /* [boot] */
  CHAR8 DefaultTarget[32];
  CHAR8 TargetArch[16];           /* x86_64 | aarch64 | riscv64 | riscv32 | armv7 */
  CHAR16 TargetFile[HP_PATH_MAX]; /* direct attached UEFI FS file: fsN:\path\to\file */
  CHAR16 BiosImage[HP_PATH_MAX];  /* explicit [boot].bios_image override: fsN:\path.fd or host path */
  CHAR16 HostOvmfCode[HP_PATH_MAX]; /* [host].ovmf_code preserved across saves (distinct from BiosImage) */
  CHAR16 BiosVars[HP_PATH_MAX];   /* [host].ovmf_vars preserved across saves */
  UINT32 HostEspSizeMb;           /* [host].esp_size_mb preserved across saves */
  UINT32 TimeoutSec;

  BOOLEAN ShowTui; /* always show the picker            */
  UINTN TargetCount;
  HP_TARGET Targets[HP_MAX_TARGETS];
  /* [vmm] */
  HP_VMM_BACKEND Backend;
  BOOLEAN AllCpus;
  BOOLEAN HideHypervisor;
  BOOLEAN VmwareBackdoor;
  BOOLEAN VmwareCpuidLeaves;
  CHAR8 VsmMode[16];      /* "auto" | "l0" | "l1" | "off"       */
  BOOLEAN NestedVirt;     /* expose VMX/SVM to L1 Hyper-V (hvix64/hvax64) */
  CHAR8 EvmcsMode[16];    /* "disable" | "parse" (CPUID 0x4000000A eVMCS/eVMCB) */
  /* [debug] */
  CHAR8 Hotkey[32];       /* "ctrl+alt+f12"                    */
  CHAR8 SerialEscape[16]; /* "^]^]"                            */
  BOOLEAN SelfTest;       /* [debug].selftest: run HpSelfTest after READY, exit QEMU via isa-debug-exit */
  BOOLEAN SelfTestVmm;    /* [debug].selftest_vmm: live VMM launch + CPUID/VMMCALL + devirt smoke */
  UINT16 SerialPort;
  UINT32 SerialBaud;
  UINT64 LogSinks;
  HP_LOG_LEVEL LogLevel;
  BOOLEAN BreakOnExitBootServices;
  BOOLEAN BreakOnKernelEntry;
  BOOLEAN BreakOnFirstSyscall;

  CHAR8 GdbStub[16]; /* "off" | "com2" | "debugcon"       */
  /* [introspect] */
  CHAR8 IntrospectOs[16];          /* auto | linux | windows            */
  CHAR16 Profile[HP_PATH_MAX];     /* offsets JSON generated from BTF   */
  CHAR16 SymbolCache[HP_PATH_MAX]; /* offline MS-symbol-server cache    */
  /* [secureboot] */
  BOOLEAN SbAudit;
  BOOLEAN SbTcgLog;
  BOOLEAN SbWatchVars;
  /* [assist] */
  BOOLEAN AssistEnable;

  CHAR8 AssistTransport[16]; /* "off" | "serial" | "vmcall"      */
  /* [ui] */
  UINT8 UiMode;            /* HP_UI_MODE: always | auto | never */
  CHAR8 UiRenderer[12];    /* auto | gop | text                 */
  BOOLEAN UiSerialMirror;  /* ANSI mirror of the UI on COM1     */
  CHAR8 UiMenuKey[24];     /* key held at startup forces the UI */
  UINT32 UiCrashThreshold; /* unfinished boots before forcing UI */
  CHAR8 UiTheme[16];       /* "zensmu" (default) | "classic"     */
  /* [break] - automatic stop into the UI per privilege ring (Debug/BreakPolicy.c) */
  CHAR8 BreakRing3[64];  /* off | first-user-process | process:"name"          */
  CHAR8 BreakRing0[64];  /* off | kernel-entry | start_kernel | symbol:"x" | first-exception */
  CHAR8 BreakRingM1[64]; /* off | vmm-launch | exit:"cpuid,msr,ept-violation"  */
  CHAR8 BreakRingM2[64]; /* off | sw-smi | smi:0xNN | smm-entry (QEMU only)    */
  CHAR8 BreakRingM3[64]; /* off | me-psp-access                                */
  CHAR8 BreakVtl[32];    /* off | vtl:0 | vtl:1 | vtl:any                      */
  CHAR8 BreakSession[32];/* off | session:0 | session:1 | session:<N> | session:any */
  /* [platform] - AMD SMU telemetry (Platform/Amd) */
  CHAR8 PlatSmu[8];      /* auto (bare metal, known codename) | off        */
  BOOLEAN PlatSmuWrites; /* allow write-type SMU messages via dry-run/apply */
  BOOLEAN PlatTrapSmn;   /* Ring -1: trap guest SMN index/data + mailbox    */
} HP_CONFIG;

/* [ui].mode */
typedef enum { HpUiAuto = 0, HpUiAlways, HpUiNever } HP_UI_MODE;

/**
  Name of a target kind as written in hyperprobe.toml ("iso", "efi", ...).

  @param K          kind
  @return static string; "?" for unknown
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
CONST CHAR8 *HpTargetKindName (HP_TARGET_KIND K);

/**
  Find a [target.NAME] entry by name.

  @param Cfg        parsed configuration
  @param Name       target name (case-insensitive)
  @return the target, or NULL
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
HP_TARGET *HpConfigFindTarget (HP_CONFIG *Cfg, CONST CHAR8 *Name);

/**
  Target HyperProbe.efi boots by default: [boot] default if native, else the first native x86 target.

  @param Cfg        parsed configuration
  @return the target, or NULL if none is native
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
HP_TARGET *HpConfigDefaultNativeTarget (HP_CONFIG *Cfg);

/**
  Fill Cfg with built-in defaults (used before and under the parsed file).

  @param Cfg        receives the defaults
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpConfigDefaults (OUT HP_CONFIG *Cfg);

/**
  Parse the hyperprobe.toml subset into Cfg (unknown keys are warned about, not fatal).

  @param Text       file contents (need not be NUL-terminated)
  @param Len        length of Text in bytes
  @param Cfg        configuration to update (call HpConfigDefaults first)
  @return EFI_SUCCESS, or EFI_INVALID_PARAMETER on a syntax error (line logged)
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
EFI_STATUS HpConfigParse (IN CONST CHAR8 *Text, IN UINTN Len, IN OUT HP_CONFIG *Cfg);

/**
  Locate and parse hyperprobe.toml (explicit -c path, image dir, \\EFI\\HyperProbe, volume root).

  @param Cfg        configuration to update
  @param ExplicitPath optional path from the command line
  @return EFI_SUCCESS, EFI_NOT_FOUND (defaults kept) or a parse/file error
  Context: UEFI app, boot services available.
**/
EFI_STATUS HpConfigLoad (IN OUT HP_CONFIG *Cfg, IN CONST CHAR16 *ExplicitPath OPTIONAL);

/**
  Print the effective configuration.

  @param Cfg        configuration
  Context: UEFI app, boot services available.
**/
VOID HpConfigPrint (IN CONST HP_CONFIG *Cfg);
/** Serialize @p Cfg into a valid hyperprobe.toml buffer; returns bytes written. */
UINTN HpConfigSerialize (IN CONST HP_CONFIG *Cfg, OUT CHAR8 *Buf, IN UINTN Cap);
/** Persist @p Cfg to an attached UEFI filesystem path via HpWriteFile. */
EFI_STATUS HpConfigSave (IN CONST HP_CONFIG *Cfg, IN EFI_HANDLE Volume, IN CONST CHAR16 *Path);
/** Clear [boot].target_file and remove any synthesized "attached" target entry. */
VOID HpConfigClearTargetFile (IN OUT HP_CONFIG *Cfg);

/* ------------------------------------------------------------------------ */
/* Files & volumes (Core/FileUtil.c)                                        */
/* ------------------------------------------------------------------------ */
typedef struct {
  EFI_HANDLE Handle;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs;
  CHAR16 Label[64];
  UINT64 SizeBytes;
  BOOLEAN IsBootVolume;
} HP_VOLUME;

/**
  Connect all UEFI device controllers so secondary attached disks/USB FAT
  volumes expose EFI_SIMPLE_FILE_SYSTEM_PROTOCOL (fs1:, fs2:, ...).
  Context: UEFI app, boot services available.
**/
VOID HpConnectAllControllers (VOID);

/**
  Enumerate Simple File System volumes.

  @param Vols       output array
  @param Max        capacity of Vols
  @return number of volumes stored
  Context: UEFI app, boot services available.
**/
UINTN HpEnumerateVolumes (OUT HP_VOLUME *Vols, IN UINTN Max);

/**
  Device and directory HyperProbe.efi was loaded from (LoadedImage + FilePath).

  @param Device     receives the volume handle
  @param ImageDir   receives the directory (e.g. \\EFI\\HyperProbe)
  @param DirChars   capacity of ImageDir in CHAR16
  @return EFI_SUCCESS or the protocol error
  Context: UEFI app, boot services available.
**/
EFI_STATUS HpGetBootVolume (OUT EFI_HANDLE *Device, OUT CHAR16 *ImageDir, IN UINTN DirChars);

/**
  Read a whole file into newly allocated page-aligned memory.

  @param Volume     volume handle
  @param Path       absolute path on the volume
  @param Data       receives the buffer (free with HpFreePages(Data, HP_PAGES(Size + 1)))
  @param Size       receives the size in bytes
  @param Type       memory type for AllocatePages
  @return EFI_SUCCESS or the file/allocation error
  Context: UEFI app, boot services available.
**/
EFI_STATUS HpReadFile (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path, OUT VOID **Data, OUT UINTN *Size,
                       IN EFI_MEMORY_TYPE Type);

/**
  Write a buffer to a file on a volume, creating or replacing it.

  @param Volume     volume handle
  @param Path       absolute path on the volume
  @param Data       bytes to write
  @param Size       number of bytes
  @return EFI_SUCCESS or the file error
  Context: UEFI app, boot services available.
**/
EFI_STATUS HpWriteFile (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path, IN CONST VOID *Data, IN UINTN Size);

/**
  Export one NVRAM variable to a file. Reads with GetVariable, writes with HpWriteFile.

  @param Name    variable name
  @param Guid    vendor GUID
  @param Volume  destination volume
  @param Path    absolute path on the volume
  @return EFI_SUCCESS or the read or write error
**/
EFI_STATUS HpSbExportVariable(IN CONST CHAR16 *Name, IN EFI_GUID *Guid,
                              IN EFI_HANDLE Volume, IN CONST CHAR16 *Path);

/**
  Update one authenticated key store. Rejects a blob shorter than the
  authentication header instead of writing it.

  @param Name    variable name
  @param Guid    vendor GUID
  @param Attr    attributes including the authenticated-write bit
  @param Data    authenticated payload
  @param Size    payload size
  @return EFI_SUCCESS, EFI_SECURITY_VIOLATION, or the SetVariable status
**/
EFI_STATUS HpSbUpdateVariable(IN CONST CHAR16 *Name, IN EFI_GUID *Guid, IN UINT32 Attr,
                              IN CONST VOID *Data, IN UINTN Size);

/**
  Resolve "fsN:\\path", "\\path" (boot volume) or a relative path to a volume + absolute path.

  @param Spec       user-supplied path
  @param Volume     receives the volume handle
  @param Path       receives the absolute path
  @param PathChars  capacity of Path in CHAR16
  @return EFI_SUCCESS or EFI_NOT_FOUND
  Context: UEFI app, boot services available.
**/
EFI_STATUS HpResolvePath (IN CONST CHAR16 *Spec, OUT EFI_HANDLE *Volume, OUT CHAR16 *Path, IN UINTN PathChars);

/**
  Build a full device path (volume + file node) for LoadImage.

  @param Device     volume handle
  @param Path       absolute path on the volume
  @return newly allocated device path, or NULL
  Context: UEFI app, boot services available.
**/
EFI_DEVICE_PATH_PROTOCOL *HpFileDevicePath (IN EFI_HANDLE Device, IN CONST CHAR16 *Path);

/**
  Get a file's size and its first bytes without reading it all (target sniffing).

  @param Volume     volume handle
  @param Path       absolute path
  @param Size       receives the file size
  @param Head       receives the first bytes
  @param HeadLen    in: capacity of Head; out: bytes read
  @return EFI_SUCCESS or the file error
  Context: UEFI app, boot services available.
**/
EFI_STATUS HpFileProbe (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path, OUT UINT64 *Size, OUT UINT8 *Head,
                        IN OUT UINTN *HeadLen);

/* ------------------------------------------------------------------------ */
/* UI (Ui/Tui.c)                                                             */
/* ------------------------------------------------------------------------ */
/**
  Show the splash/countdown screen.

  @param Cpu        probed CPU info
  @param Cfg        configuration
  @param TimeoutSec countdown in seconds (0 = no wait)
  @param Interrupted receives TRUE if a key interrupted the countdown
  @return EFI_SUCCESS
  Context: UEFI app, boot services available.
**/
EFI_STATUS HpTuiSplash (IN CONST HP_CPU_INFO *Cpu, IN CONST HP_CONFIG *Cfg, IN UINT32 TimeoutSec,
                        OUT BOOLEAN *Interrupted);

/**
  Interactive file picker for an .efi/.iso/kernel on any volume.

  @param Volume     receives the chosen volume
  @param Path       receives the chosen path
  @param PathChars  capacity of Path
  @return EFI_SUCCESS, or EFI_ABORTED if cancelled
  Context: UEFI app, boot services available.
**/
EFI_STATUS HpTuiPickTarget (OUT EFI_HANDLE *Volume, OUT CHAR16 *Path, IN UINTN PathChars);

/**
  Read one edited line from the console (ConIn or serial).

  @param Buf        destination
  @param Size       capacity of Buf
  @param Prompt     prompt to print
  @return length of the line
  Context: UEFI app, boot services available.
**/
UINTN HpReadLine (CHAR8 *Buf, UINTN Size, CONST CHAR8 *Prompt);

/* ------------------------------------------------------------------------ */
/* Boot targets (Boot/BootTarget.c)                                          */
/* ------------------------------------------------------------------------ */
/**
  Load and start a boot target (EFI app, Linux EFI-stub kernel, ISO El Torito image).

  @param Volume     volume holding the target
  @param Path       target path
  @param Tgt        optional [target] entry (cmdline, initrd)
  @param Cfg        configuration
  @return status returned by the started image, or the load error
  Context: UEFI app, boot services available.
**/
EFI_STATUS HpBootTarget (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path, IN CONST HP_TARGET *Tgt OPTIONAL,
                         IN CONST HP_CONFIG *Cfg);

/* ------------------------------------------------------------------------ */
/* Secure Boot audit (SecureBoot/SbAudit.c)                                  */
/* ------------------------------------------------------------------------ */
/**
  Print SecureBoot/SetupMode/PK/KEK/db/dbx/MokList/SBAT state and the TPM event log summary.

  @param Verbose    also list certificates and hashes
  Context: UEFI app, boot services available.
**/
VOID HpSecureBootAudit (BOOLEAN Verbose);

/* ------------------------------------------------------------------------ */
/* Debug console (Debug/DebugConsole.c) and break-in (Debug/BreakIn.c)       */
/* ------------------------------------------------------------------------ */
typedef enum {
  HpConsoleContinue = 0,
  HpConsoleBoot,
  HpConsoleExitToShell,
  HpConsoleResume,
  HpConsoleSingleStep,
  HpConsoleDevirt
} HP_CONSOLE_RESULT;

/**
  Run the interactive debug console (inspection commands) until the user leaves it.

  @param Cfg        configuration (may be edited by commands)
  @param Reason     why the console was entered (shown in the header)
  @return what the caller should do next
  Context: UEFI app now; VMX root/SVM host at break-in (phase 2).
**/
HP_CONSOLE_RESULT HpDebugConsole (IN HP_CONFIG *Cfg, IN CONST CHAR8 *Reason);

/**
  Register the [debug] hotkey with SimpleTextInputEx key notify.

  @param Cfg        configuration holding the hotkey spec
  @return EFI_SUCCESS or EFI_UNSUPPORTED
  Context: UEFI app, boot services available.
**/
EFI_STATUS HpBreakInInstallUefiHotkey (IN CONST HP_CONFIG *Cfg);

/**
  Whether a break-in was requested (hotkey, serial escape, break rule).
  @return TRUE if pending
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
BOOLEAN HpBreakInPending (VOID);

/**
  Acknowledge a pending break-in.
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpBreakInClear (VOID);

/* Global state shared between modules. */
typedef struct {
  HP_CONFIG Config;
  HP_CPU_INFO Cpu;
  EFI_HANDLE BootDevice;
  CHAR16 ImageDir[HP_PATH_MAX];
  BOOLEAN VmmActive;
  BOOLEAN WantConsole;
} HP_GLOBAL;
extern HP_GLOBAL gBs;

/**
  Built-in self test (C++, Core/SelfTest.cpp): exercises kstd, the stage
  machine, the [break] parser and the PE parser on HyperProbe's own image.
  @return number of failed checks (0 = pass). Context: UEFI app.
**/
UINTN HpSelfTest (VOID);

/* QEMU isa-debug-exit port (-device isa-debug-exit,iobase=0xf4): QEMU exits with (value << 1) | 1.
   Defined in the enum above as HP_QEMU_DEBUG_EXIT_PORT. */

#endif /* HYPERPROBE_H_ */
