/** @file
  Ui.h - HyperProbe menu UI (boot menu + break-in inspector).

  One immediate-mode renderer, two execution contexts:
    PRE-BOOT  - HyperProbe.efi started from the UEFI shell or a boot entry.
                Boot services available: GOP, SimpleTextInputEx, SimpleFS/BlockIo.
                Leaving the UI can return to the shell.
    RUNTIME   - break-in after the guest called ExitBootServices. No boot
                services: all vCPUs are paused by the VMM, the UI draws into the
                framebuffer captured before EBS (contents saved/restored around
                the session; mode re-read if the guest's i915/amdgpu/simpledrm
                driver changed it), or only to the serial ANSI mirror / host
                client. Input comes from PS/2 (0x60/0x64, owned while paused),
                the UART, or later xHCI polling.

  Frames are built in a cell grid (char + palette fg/bg + attr) and diffed
  against the previous frame; only changed cells go to the backends
  (like ratatui's double buffer) - important for the 115200-baud mirror.

  Layout and widget vocabulary are a port of zensmu's `top` TUI (MIT):
  3-row header (badge, title, status badges / tab strip / rule), body of
  rounded panels, 1-row key legend; sectioned list with "── Section" rows,
  ▸ cursor + highlighted bar, Live vs Staged columns, inspector panes,
  dry-run modal before apply, undo / rollback snapshots.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_UI_H_
#define HP_UI_H_
#include "HyperProbe.h"
#include "UiTheme.h"

enum {
  HP_UI_MAX_COLS = 240,
  HP_UI_MAX_ROWS = 90,
  HP_UI_HISTORY  = 120
};

typedef struct {
  CHAR16 Cp;
  UINT8 Fg, Bg, Attr;
} HP_UI_CELL;

/* Keys: UEFI scan codes are the lingua franca for every input path. */
enum {
  HP_KEY_UP = 0x01,
  HP_KEY_DOWN = 0x02,
  HP_KEY_RIGHT = 0x03,
  HP_KEY_LEFT = 0x04,
  HP_KEY_HOME = 0x05,
  HP_KEY_END = 0x06,
  HP_KEY_PGUP = 0x09,
  HP_KEY_PGDN = 0x0A,
  HP_KEY_F1 = 0x0B,
  HP_KEY_F4 = 0x0E,
  HP_KEY_F5 = 0x0F,
  HP_KEY_F6 = 0x10,
  HP_KEY_F10 = 0x14,
  HP_KEY_F12 = 0x16,
  HP_KEY_ESC = 0x17
};
typedef struct {
  UINT16 Scan;
  CHAR16 Ch;
  BOOLEAN Shift;
} HP_UI_KEY;

typedef enum { HpUiCtxPreBoot = 0, HpUiCtxRuntime } HP_UI_CONTEXT;

/* ---- backends (Ui/UiBackends.c) ------------------------------------------ */
typedef struct _BS_UI_BACKEND HP_UI_BACKEND;

struct _BS_UI_BACKEND {
  CONST CHAR8 *Name;
  BOOLEAN NeedsBootServices;

  EFI_STATUS (*Init) (HP_UI_BACKEND *Self, UINTN *Cols, UINTN *Rows);
  VOID (*BeginFrame) (HP_UI_BACKEND *Self);
  VOID (*Draw) (HP_UI_BACKEND *Self, UINTN X, UINTN Y, CONST HP_UI_CELL *C);
  VOID (*DrawRun) (HP_UI_BACKEND *Self, UINTN X, UINTN Y, CONST HP_UI_CELL *Cells, UINTN Count);
  VOID (*Flush) (HP_UI_BACKEND *Self);
  BOOLEAN (*PollKey) (HP_UI_BACKEND *Self, HP_UI_KEY *K);
  VOID (*Leave) (HP_UI_BACKEND *Self); /* restore screen / modes */
  VOID *Ctx;
};
extern HP_UI_BACKEND gHpUiBackendGopBs;  /* ui_backend_gop_bs : GOP + glyph blitter, pre-boot     */
extern HP_UI_BACKEND gHpUiBackendConOut; /* ui_backend_conout : ConOut 16-colour text fallback     */
extern HP_UI_BACKEND gHpUiBackendFbRaw;  /* ui_backend_fb_raw : saved framebuffer, no boot services */
extern HP_UI_BACKEND gHpUiBackendSerial; /* ui_backend_serial : VT100/ANSI 24-bit|256|16 on UART   */

/* Framebuffer captured pre-EBS for the runtime backend (Ui/UiBackends.c). */
typedef struct {
  UINT64 Base;
  UINT64 Size;
  UINT32 Width, Height, Stride;
  BOOLEAN Bgr;
  VOID *SaveArea;

  UINT64 SaveSize; /* runtime-memory copy buffer */
} HP_UI_FB_INFO;
extern HP_UI_FB_INFO gHpUiFb;

/**
  Record the GOP framebuffer and reserve a runtime save area so the UI works after the guest's ExitBootServices.
  @return EFI_SUCCESS or EFI_UNSUPPORTED (no GOP)
  Context: UEFI app; call before launching the guest.
**/
EFI_STATUS HpUiCaptureFramebuffer (VOID); /* call before guest EBS */

/* ---- screens / tabs (Ui/UiScreens.c) ---- */
typedef enum {
  HpTabOverview = 0,
  HpTabBoot,
  HpTabCpu,
  HpTabKernel,
  HpTabMemory,
  HpTabSmm,
  HpTabBreakpoints,
  HpTabSettings,
  HpTabLog,
  HpTabSecureBoot,
  HpTabCount
} HP_UI_TAB;

/* ---- immediate-mode frame + widgets (Ui/UiRender.c) ------------------------ */
/**
  Open the UI in a context, choosing backends (gop, fb_raw, serial) from [ui].

  @param Ctx        firmware (boot services) or runtime (after launch)
  @param Cfg        configuration
  @return EFI_SUCCESS or EFI_UNSUPPORTED
  Context: UEFI app or VMX root/SVM host (runtime context: no firmware calls).
**/
EFI_STATUS HpUiOpen (HP_UI_CONTEXT Ctx, IN CONST HP_CONFIG *Cfg);

/**
  Close the UI and restore the console / saved framebuffer.
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpUiClose (VOID);

/**
  Text columns of the current UI surface.
  @return columns
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINTN HpUiCols (VOID);

/**
  Text rows of the current UI surface.
  @return rows
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINTN HpUiRows (VOID);

/**
  Non-blocking key poll from the active input backend.

  @param K          receives the key
  @return TRUE if a key was read
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
BOOLEAN HpUiPollKey (HP_UI_KEY *K);

/**
  Start an immediate-mode frame (clears the back buffer).
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpUiBegin (VOID); /* clear back buffer            */

/**
  Finish a frame: diff against the front buffer and flush changed cells to the backends.
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpUiEnd (VOID); /* diff + flush to backends     */

/**
  Force a full redraw on the next HpUiEnd.
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpUiInvalidate (VOID); /* force full redraw next End   */

/**
  Draw formatted text clipped to MaxW cells.

  @param X          column
  @param Y          row
  @param MaxW       maximum width
  @param Fg         foreground palette index
  @param Bg         background palette index
  @param Attr       HP_UI_ATTR_* bits
  @param Fmt        printf-like format
  @return cells drawn
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINTN HpUiText (UINTN X, UINTN Y, UINTN MaxW, UINT8 Fg, UINT8 Bg, UINT8 Attr, CONST CHAR8 *Fmt, ...);

/**
  Draw one Unicode code point.

  @param X          column
  @param Y          row
  @param Cp         code point (box drawing, blocks, triangles)
  @param Fg         foreground
  @param Bg         background
  @param Attr       attributes
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpUiPutCp (UINTN X, UINTN Y, CHAR16 Cp, UINT8 Fg, UINT8 Bg, UINT8 Attr);
VOID HpUiSaveRegion (UINTN X, UINTN Y, UINTN W, UINTN H);
VOID HpUiRestoreRegion (VOID);
VOID HpUiAttachTestBackends (HP_UI_BACKEND *Primary, HP_UI_BACKEND *Mirror, UINTN Cols, UINTN Rows);

/**
  Fill a rectangle with a background colour.

  @param X          column
  @param Y          row
  @param W          width
  @param H          height
  @param Bg         background
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpUiFill (UINTN X, UINTN Y, UINTN W, UINTN H, UINT8 Bg);

/**
  Draw a titled panel frame.

  @param X          column
  @param Y          row
  @param W          width
  @param H          height
  @param Title      title text
  @param Accent     accent colour
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpUiPanel (UINTN X, UINTN Y, UINTN W, UINTN H, CONST CHAR8 *Title, UINT8 Accent);
VOID HpUiPanelBg (UINTN X, UINTN Y, UINTN W, UINTN H, CONST CHAR8 *Title, UINT8 Accent, UINT8 Bg);

/**
  Draw a coloured badge (e.g. "SB ON").

  @param X          column
  @param Y          row
  @param Label      text
  @param Bg         colour
  @return cells used
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINTN HpUiBadge (UINTN X, UINTN Y, CONST CHAR8 *Label, UINT8 Bg);

/**
  Draw a keycap hint ("F2 Settings").

  @param X          column
  @param Y          row
  @param Key        key label
  @param Desc       description
  @return cells used
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINTN HpUiKeycap (UINTN X, UINTN Y, CONST CHAR8 *Key, CONST CHAR8 *Desc);

/**
  Draw a horizontal gauge.

  @param X          column
  @param Y          row
  @param W          width
  @param Value      value
  @param Max        full-scale value
  @param Fg         colour
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpUiGauge (UINTN X, UINTN Y, UINTN W, UINT64 Value, UINT64 Max, UINT8 Fg);

/**
  Draw a sparkline from samples (exit rate history).

  @param X          column
  @param Y          row
  @param W          width
  @param Samples    sample array
  @param N          sample count
  @param Max        full-scale value
  @param Fg         colour
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpUiSparkline (UINTN X, UINTN Y, UINTN W, CONST UINT32 *Samples, UINTN N, UINT32 Max, UINT8 Fg);

/**
  Rows used by the header (banner, tab bar, full ring legend + stage strip, breadcrumb, divider).
  @return rows
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
UINTN HpUiHeaderRows (VOID);

/**
  Display name for a tab index.
  @param Tab        tab enum
  @return static string
**/
CONST CHAR8 *HpUiTabName (HP_UI_TAB Tab);

/**
  Draw the header, tab bar, full -3..3 ring legend, and breadcrumb.

  @param Active     active tab
  @param Reason     break/entry reason (may be NULL)
  @param SubTitle   optional active popup/panel breadcrumb (may be NULL)
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpUiDrawHeader (HP_UI_TAB Active, CONST CHAR8 *Reason, CONST CHAR8 *SubTitle);

/**
  Draw the keycap footer.

  @param Active     active tab
  @param Modal      TRUE while a modal dialog is open
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpUiDrawFooter (HP_UI_TAB Active, BOOLEAN Modal);

/**
  Draw a section title row with a right-aligned hint.

  @param X          column
  @param Y          row
  @param W          width
  @param Title      title
  @param Hint       hint (may be NULL)
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpUiSectionRow (UINTN X, UINTN Y, UINTN W, CONST CHAR8 *Title, CONST CHAR8 *Hint);

/* ---- boot policy (Boot/BootPolicy.c) -------------------------------------- */
typedef enum {
  HpUiWhyNone = 0,
  HpUiWhyConfigAlways,
  HpUiWhyNoTarget,
  HpUiWhyTargetMissing,
  HpUiWhyTargetInvalid,
  HpUiWhySecureBoot,
  HpUiWhyNoVirtualization,
  HpUiWhyCrashLoop,
  HpUiWhyHotkey,
  HpUiWhyBreakIn,
  HpUiWhyCmdline
} HP_UI_WHY;
typedef struct {
  BOOLEAN ShowUi;
  HP_UI_WHY Why;
  CHAR8 Text[96];
  HP_TARGET *Target;
  UINT32 BootCount;
} HP_BOOT_DECISION;

/**
  Decide whether to show the UI or boot directly (config, missing target, crash loop, hotkey, cmdline).

  @param Cfg        configuration
  @param Cpu        probed CPU info
  @param D          receives the decision and reason
  Context: UEFI app, boot services available.
**/
VOID HpBootPolicyEvaluate (IN HP_CONFIG *Cfg, IN CONST HP_CPU_INFO *Cpu, OUT HP_BOOT_DECISION *D);

/**
  Short name of a UI reason.

  @param W          reason
  @return static string
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
CONST CHAR8 *HpUiWhyName (HP_UI_WHY W);

/**
  Dry-run check that a target exists and is bootable.

  @param T          target
  @param Why        receives a human-readable reason
  @param WhySize    capacity of Why
  @return HpUiWhyNone if OK, else the reason code
  Context: UEFI app, boot services available.
**/
HP_UI_WHY HpBootValidateTarget (HP_TARGET *T, CHAR8 *Why, UINTN WhySize); /* dry-run */

/**
  Consecutive-boot counter (NV variable) used for crash-loop detection.
  @return counter value
  Context: UEFI app, boot services available.
**/
UINT32 HpBootCounterGet (VOID);

/**
  Increment the boot counter before starting a target.
  Context: UEFI app, boot services available.
**/
VOID HpBootCounterBegin (VOID);

/**
  Reset the boot counter (target reached READY / user chose).
  Context: UEFI app, boot services available.
**/
VOID HpBootCounterClear (VOID);

/* ---- telemetry strip (VMM fills it in phase 2) ---------------------------- */
typedef struct {
  BOOLEAN VmmActive;
  UINT64 ExitsPerSec, TotalExits, GuestRip;
  UINT64 UptimeMs;
  CONST CHAR8 *Stage;
  CONST CHAR8 *GuestOs;
  UINT32 ExitHistory[HP_UI_HISTORY];
  UINTN HistoryHead;
} HP_UI_TELEMETRY;
extern HP_UI_TELEMETRY gHpUiTelemetry;

extern BOOLEAN gHpUiActive; /* Log.c: suppress ConOut sink */

/* ---- live attached UEFI filesystem browser enumerator (Ui/UiFs.c) -------- */
BOOLEAN HpUiFsResolveVolume (UINTN VolIdx, EFI_HANDLE *OutHandle);
VOID    HpUiFsShowVolumes (VOID);
VOID    HpUiFsShowDir (UINTN VolIdx, CONST CHAR8 *DirPathA);

/* ---- screens (Ui/UiScreens.c) --------------------------------------------- */
typedef enum { HpUiResultBoot = 0, HpUiResultShell, HpUiResultConsole, HpUiResultContinue } HP_UI_RESULT;

/**
  Run the tabbed UI until the user boots, exits to the shell, or opens the console.

  @param Cfg        configuration (Settings tab may edit it)
  @param Ctx        UI context
  @param Reason     why the UI opened
  @param Start      initial tab
  @param Volume     receives the chosen volume
  @param Path       receives the chosen path
  @param PathChars  capacity of Path
  @param Target     receives the chosen [target] entry (may be NULL)
  @return the user's choice
  Context: UEFI app (firmware context) or break-in (runtime context).
**/
HP_UI_RESULT HpUiRun (IN OUT HP_CONFIG *Cfg, IN HP_UI_CONTEXT Ctx, IN CONST CHAR8 *Reason, IN HP_UI_TAB Start,
                      OUT EFI_HANDLE *Volume, OUT CHAR16 *Path, IN UINTN PathChars, OUT HP_TARGET **Target);

#endif
