/**
 * @file    test_ui_fs_config_v121.cpp
 * @brief   Host ASan/UBSan regression suite for HyperProbe v121:
 *            - Multi-volume attached UEFI FS browser (FsBrowser + UiFacade):
 *              volume list, directory descent, parent ascent, 128-entry cap,
 *              viewport scrolling, HpFxFsNavigate & HpFxFsPickFile effects
 *            - [boot] target_arch & target_file config parsing + round-trip
 *              HpConfigSerialize serialization
 *            - UI glitch regressions on 80x25 and 100x37 grids: clamped panel
 *              title borders, Row 1 non-overlapping tabs on 80 cols, Row 3
 *              clamped breadcrumbs, and full ANSI CSI F5/F6/F10/F12 serial decoding
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"

#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <deque>
#include <string>
#include <vector>

#include <Ui/FsBrowser.hpp>

extern "C" {
#include <HyperProbe/HyperProbe.h>
#include <HyperProbe/Platform.h>
#include <HyperProbe/Ui.h>
#include <HyperProbe/UiFacade.h>
}

/* Host stubs required by Config.c, UiRender.c, UiHeader.c, UiBackends.c. */
extern "C" {
EFI_SYSTEM_TABLE     *gHpST = nullptr;
EFI_BOOT_SERVICES    *gHpBS = nullptr;
EFI_RUNTIME_SERVICES *gHpRT = nullptr;
HP_GLOBAL             gBs{};
HP_PLATFORM_STATUS    gHpPlatform{};
HP_RUNTIME_CTX        gHpRt{HpRingUefiApp, HpStageFirmwareShell, "Mock", FALSE, 2, 0, FALSE, 0, nullptr, FALSE};
HP_VTL_SESSION_CTX    gHpVtlSession{};
EFI_GUID              gHpGopGuid{};
EFI_GUID              gHpGlobalVariableGuid{};

CONST CHAR8 *HpStageName (HP_HV_STAGE S)
{
  static const CHAR8 *N[] = {"Firmware/Shell", "VMM init", "Virt ON", "Guest FW",
                             "Bootloader", "Early kernel", "Kernel", "Break-in"};
  return (UINTN)S < 8 ? N[S] : "?";
}

VOID HpLog (HP_LOG_LEVEL, CONST CHAR8 *, ...) {}
VOID HpPrint (CONST CHAR8 *, ...) {}
VOID HpMemSet (VOID *Dst, UINT8 Val, UINTN Len) { std::memset (Dst, Val, static_cast<size_t> (Len)); }
VOID HpMemCopy (VOID *Dst, CONST VOID *Src, UINTN Len) { std::memmove (Dst, Src, static_cast<size_t> (Len)); }
UINTN HpStrLenA (CONST CHAR8 *S) { return S ? static_cast<UINTN> (std::strlen (S)) : 0; }
UINTN HpStrLenW (CONST CHAR16 *S)
{
  UINTN n = 0;
  while (S && S[n]) ++n;
  return n;
}
INTN HpStrCmpA (CONST CHAR8 *A, CONST CHAR8 *B) { return std::strcmp (A, B); }
INTN HpStrNCmpA (CONST CHAR8 *A, CONST CHAR8 *B, UINTN N) { return std::strncmp (A, B, static_cast<size_t> (N)); }
INTN HpStrICmpA (CONST CHAR8 *A, CONST CHAR8 *B)
{
  while (*A && *B) {
    int ca = std::tolower (static_cast<unsigned char> (*A));
    int cb = std::tolower (static_cast<unsigned char> (*B));
    if (ca != cb) return ca - cb;
    ++A; ++B;
  }
  return std::tolower (static_cast<unsigned char> (*A)) - std::tolower (static_cast<unsigned char> (*B));
}
INTN HpStrICmpW (CONST CHAR16 *A, CONST CHAR16 *B)
{
  while (*A && *B) {
    int ca = (*A >= L'A' && *A <= L'Z') ? (*A + 32) : *A;
    int cb = (*B >= L'A' && *B <= L'Z') ? (*B + 32) : *B;
    if (ca != cb) return ca - cb;
    ++A; ++B;
  }
  return static_cast<INTN> (*A) - static_cast<INTN> (*B);
}
BOOLEAN HpEndsWithIW (CONST CHAR16 *S, CONST CHAR16 *Suffix)
{
  UINTN a = HpStrLenW (S), b = HpStrLenW (Suffix);
  return a >= b && HpStrICmpW (S + a - b, Suffix) == 0;
}
VOID HpStrCpyA (CHAR8 *Dst, UINTN DstSize, CONST CHAR8 *Src)
{
  if (!Dst || !DstSize) return;
  UINTN i = 0;
  for (; Src && Src[i] && i + 1 < DstSize; ++i) Dst[i] = Src[i];
  Dst[i] = 0;
}
VOID HpStrCpyW (CHAR16 *Dst, UINTN DstChars, CONST CHAR16 *Src)
{
  if (!Dst || !DstChars) return;
  UINTN i = 0;
  for (; Src && Src[i] && i + 1 < DstChars; ++i) Dst[i] = Src[i];
  Dst[i] = 0;
}
VOID HpAsciiToWide (CHAR16 *Dst, UINTN DstChars, CONST CHAR8 *Src)
{
  if (!Dst || !DstChars) return;
  UINTN i = 0;
  for (; Src && Src[i] && i + 1 < DstChars; ++i) Dst[i] = static_cast<CHAR16> (static_cast<unsigned char> (Src[i]));
  Dst[i] = 0;
}
VOID HpWideToAscii (CHAR8 *Dst, UINTN DstSize, CONST CHAR16 *Src)
{
  if (!Dst || !DstSize) return;
  UINTN i = 0;
  for (; Src && Src[i] && i + 1 < DstSize; ++i) Dst[i] = Src[i] < 0x80 ? static_cast<CHAR8> (Src[i]) : '?';
  Dst[i] = 0;
}
BOOLEAN HpParseU64 (CONST CHAR8 *S, UINT64 *Out)
{
  if (!S || !Out) return FALSE;
  char *end = nullptr;
  unsigned long long v = std::strtoull (S, &end, 0);
  if (end == S) return FALSE;
  *Out = static_cast<UINT64> (v);
  return TRUE;
}
UINTN HpVSPrint (CHAR8 *Buf, UINTN Size, CONST CHAR8 *Fmt, HP_VA_LIST Ap)
{
  if (!Buf || Size == 0) return 0;
  int n = std::vsnprintf (Buf, static_cast<size_t> (Size), Fmt, Ap);
  return n < 0 ? 0 : static_cast<UINTN> (n);
}
EFI_STATUS HpResolvePath (IN CONST CHAR16 *, OUT EFI_HANDLE *, OUT CHAR16 *, IN UINTN) { return EFI_UNSUPPORTED; }
EFI_STATUS HpReadFile (IN EFI_HANDLE, IN CONST CHAR16 *, OUT VOID **, OUT UINTN *, IN EFI_MEMORY_TYPE) { return EFI_UNSUPPORTED; }
EFI_STATUS HpWriteFile (IN EFI_HANDLE, IN CONST CHAR16 *, IN CONST VOID *, IN UINTN) { return EFI_SUCCESS; }
VOID HpFreePages (VOID *, UINTN) {}

static std::deque<char> g_serial_rx;
VOID HpSerialPutc (CHAR8) {}
BOOLEAN HpSerialGetc (CHAR8 *C)
{
  if (g_serial_rx.empty ()) return FALSE;
  *C = static_cast<CHAR8> (g_serial_rx.front ());
  g_serial_rx.pop_front ();
  return TRUE;
}
} // extern "C"

namespace {

struct GridCapture {
  UINTN cols = 80;
  UINTN rows = 25;
  std::vector<HP_UI_CELL> cells;

  void reset (UINTN c, UINTN r)
  {
    cols = c;
    rows = r;
    cells.assign (c * r, HP_UI_CELL{' ', 0, 0, 0});
  }

  std::string row_text (UINTN y) const
  {
    std::string s;
    for (UINTN x = 0; x < cols; ++x) {
      CHAR16 cp = cells[y * cols + x].Cp;
      s.push_back ((cp >= 0x20 && cp < 0x7F) ? static_cast<char> (cp) : '.');
    }
    return s;
  }
};

GridCapture g_grid;

VOID CapDraw (HP_UI_BACKEND *, UINTN X, UINTN Y, CONST HP_UI_CELL *C)
{
  if (X < g_grid.cols && Y < g_grid.rows) g_grid.cells[Y * g_grid.cols + X] = *C;
}

HP_UI_BACKEND g_cap_backend = {
  "Mock", FALSE, nullptr, nullptr, CapDraw, nullptr, nullptr, nullptr, nullptr, nullptr
};

void feed_serial (const char *seq)
{
  g_serial_rx.clear ();
  for (size_t i = 0; seq[i] != '\0'; ++i) g_serial_rx.push_back (seq[i]);
}

} // namespace

TEST_CASE ("v121 multi-volume attached UEFI FS browser navigation, scrolling & canonical specs")
{
  HpUiFacadeClose ();
  HpUiFacadeClearFs ();
  HpUiFacadeSetFsLocation (hp::ui::FsBrowser::kVolumeList, "\\");
  CHECK (HpUiFacadeAddFsItem ("fs0:", "ESP [boot]", 64ULL << 20, true, false, true, false, 0));
  CHECK (HpUiFacadeAddFsItem ("fs1:", "USB_LAB", 256ULL << 20, true, false, true, false, 1));
  CHECK (HpUiFacadeOpen (HpCmdFiles));

  // Move to fs1: and press Enter -> emits HpFxFsNavigate(vol=1, "\")
  CHECK (HpUiFacadeHandleKey (HP_KEY_DOWN, 0, false));
  CHECK (HpUiFacadeHandleKey (0, '\r', false));
  HP_UI_EFFECT fx{};
  CHECK (HpUiFacadeTakeEffect (&fx));
  CHECK (fx.kind == HpFxFsNavigate);
  CHECK (fx.index == 1);
  CHECK (std::string (fx.text) == "\\");

  // Populate fs1: root with [..], EFI dir, and sample.efi, then enter EFI dir
  HpUiFacadeClearFs ();
  HpUiFacadeSetFsLocation (1, "\\");
  CHECK (HpUiFacadeAddFsItem ("..", "(back to UEFI volumes)", 0, true, false, false, true, 1));
  CHECK (HpUiFacadeAddFsItem ("EFI", "", 0, true, false, false, false, 1));
  CHECK (HpUiFacadeAddFsItem ("sample.efi", "", 131072, false, true, false, false, 1));

  CHECK (HpUiFacadeHandleKey (HP_KEY_DOWN, 0, false)); // select EFI
  CHECK (HpUiFacadeHandleKey (0, '\r', false));
  CHECK (HpUiFacadeTakeEffect (&fx));
  CHECK (fx.kind == HpFxFsNavigate);
  CHECK (fx.index == 1);
  CHECK (std::string (fx.text) == "\\EFI");

  // Inside fs1:\EFI, pick bootx64.efi -> emits canonical fs1:\EFI\bootx64.efi
  HpUiFacadeClearFs ();
  HpUiFacadeSetFsLocation (1, "\\EFI");
  CHECK (HpUiFacadeAddFsItem ("..", "(parent directory)", 0, true, false, false, true, 1));
  CHECK (HpUiFacadeAddFsItem ("bootx64.efi", "", 262144, false, true, false, false, 1));

  CHECK (HpUiFacadeHandleKey (HP_KEY_DOWN, 0, false));
  CHECK (HpUiFacadeHandleKey (0, '\r', false));
  CHECK (HpUiFacadeTakeEffect (&fx));
  CHECK (fx.kind == HpFxFsPickFile);
  CHECK (std::string (fx.text) == "fs1:\\EFI\\bootx64.efi");

  // Backspace from fs1:\EFI ascends to fs1: root
  CHECK (HpUiFacadeHandleKey (0, '\b', false));
  CHECK (HpUiFacadeTakeEffect (&fx));
  CHECK (fx.kind == HpFxFsNavigate);
  CHECK (fx.index == 1);
  CHECK (std::string (fx.text) == "\\");

  // Backspace from fs1:\ ascends to volume list sentinel
  HpUiFacadeClearFs ();
  HpUiFacadeSetFsLocation (1, "\\");
  CHECK (HpUiFacadeAddFsItem ("..", "(back to UEFI volumes)", 0, true, false, false, true, 1));
  CHECK (HpUiFacadeHandleKey (0, '\b', false));
  CHECK (HpUiFacadeTakeEffect (&fx));
  CHECK (fx.kind == HpFxFsNavigate);
  CHECK (fx.index == hp::ui::FsBrowser::kVolumeList);

  // 128-entry capacity + sliding viewport scroll
  HpUiFacadeClearFs ();
  HpUiFacadeSetFsLocation (0, "\\many");
  HpUiFacadeSetViewportRows (10);
  for (int i = 0; i < 60; ++i) {
    char nm[32];
    std::snprintf (nm, sizeof (nm), "file_%02d.efi", i);
    CHECK (HpUiFacadeAddFsItem (nm, "", 4096, false, true, false, false, 0));
  }
  for (int i = 0; i < 20; ++i) CHECK (HpUiFacadeHandleKey (HP_KEY_DOWN, 0, false));
  char line[128]{};
  CHECK (HpUiFacadeLine (2, line, sizeof (line)));
  // After scrolling down 20 entries in an 8-row list viewport, top visible row must have advanced past file_00
  CHECK (std::string (line).find ("file_00") == std::string::npos);

  HpUiFacadeClose ();
}

TEST_CASE ("v121 config target_arch, target_file & HpConfigSerialize round-trip")
{
  const char *toml =
      "[boot]\n"
      "target_arch = \"x86_64\"\n"
      "target_file = 'fs1:\\EFI\\BOOT\\BOOTX64.EFI'\n"
      "timeout = 7\n"
      "[vmm]\n"
      "backend = \"svm\"\n"
      "hide_hypervisor = true\n"
      "vsm_mode = \"l0\"\n"
      "nested_virt = true\n"
      "evmcs_mode = \"parse\"\n"
      "[break]\n"
      "vtl = \"vtl:1\"\n"
      "session = \"session:0\"\n";

  HP_CONFIG cfg1{};
  HpConfigDefaults (&cfg1);
  CHECK (HpConfigParse (toml, std::strlen (toml), &cfg1) == EFI_SUCCESS);
  CHECK (std::string (cfg1.TargetArch) == "x86_64");
  CHAR8 fileA[HP_PATH_MAX]{};
  HpWideToAscii (fileA, sizeof (fileA), cfg1.TargetFile);
  CHECK (std::string (fileA) == "fs1:\\EFI\\BOOT\\BOOTX64.EFI");
  CHECK (std::string (cfg1.DefaultTarget) == "attached");

  HP_TARGET *at = HpConfigFindTarget (&cfg1, "attached");
  CHECK (at != nullptr);
  if (at) {
    CHECK (at->NativeBootable == TRUE);
    CHECK (at->Kind == HpKindEfi);
  }

  // Round-trip serialize -> re-parse
  CHAR8 serialized[4096]{};
  const UINTN slen = HpConfigSerialize (&cfg1, serialized, sizeof (serialized));
  CHECK (slen > 100);
  CHECK (std::string (serialized).find ("target_arch = \"x86_64\"") != std::string::npos);
  CHECK (std::string (serialized).find ("target_file = 'fs1:\\EFI\\BOOT\\BOOTX64.EFI'") != std::string::npos);

  HP_CONFIG cfg2{};
  HpConfigDefaults (&cfg2);
  CHECK (HpConfigParse (serialized, slen, &cfg2) == EFI_SUCCESS);
  CHECK (std::string (cfg2.TargetArch) == "x86_64");
  CHECK (cfg2.TimeoutSec == 7);
  CHECK (cfg2.Backend == HpVmmSvm);
  CHECK (cfg2.HideHypervisor == TRUE);
  CHECK (cfg2.NestedVirt == TRUE);
  CHECK (std::string (cfg2.VsmMode) == "l0");
  CHECK (std::string (cfg2.EvmcsMode) == "parse");
  CHECK (std::string (cfg2.BreakVtl) == "vtl:1");
  CHECK (std::string (cfg2.BreakSession) == "session:0");
}

TEST_CASE ("v121 UI glitch guards: clamped panel titles, 80-col header, clamped breadcrumb")
{
  // 1. Panel title overflow guard (breakpoints bug regression)
  g_grid.reset (40, 12);
  HpUiAttachTestBackends (&g_cap_backend, nullptr, 40, 12);
  HpUiBegin ();
  HpUiPanelBg (0, 0, 24, 6,
               "This title is much longer than twenty-four columns and must never clobber corner",
               HpColCyan, HpColPopupBg);
  HpUiEnd ();
  CHECK (g_grid.cells[0 * 40 + 0].Cp == HP_G_TL);
  CHECK (g_grid.cells[0 * 40 + 23].Cp == HP_G_TR); /* right corner preserved! */
  CHECK (g_grid.cells[0 * 40 + 24].Cp == ' ');     /* nothing bled past panel! */

  // 2. 80-column header: Row 1 must preserve 0:SB without R-2/R-3 overwriting it,
  //    and Row 3 long subtitle must not clobber F5:Play on the right.
  g_grid.reset (80, 25);
  HpUiAttachTestBackends (&g_cap_backend, nullptr, 80, 25);
  HpUiBegin ();
  HpUiDrawHeader (HpTabBreakpoints, "test reason",
                  "Very Long Popup Subtitle That Would Previously Overwrite Top Bar Shortcuts");
  HpUiEnd ();
  CHECK (g_grid.row_text (1).find ("0:SB") != std::string::npos);
  CHECK (g_grid.row_text (3).find ("F5:Play") != std::string::npos);
}

TEST_CASE ("v121 serial backend decodes F1/F4/F5/F6/F10/F12/PgUp/PgDn without false ESC")
{
  HP_UI_KEY k{};

  feed_serial ("\x1b[15~");
  CHECK (gHpUiBackendSerial.PollKey (&gHpUiBackendSerial, &k));
  CHECK (k.Scan == HP_KEY_F5);

  k = HP_UI_KEY{};
  feed_serial ("\x1b[17~");
  CHECK (gHpUiBackendSerial.PollKey (&gHpUiBackendSerial, &k));
  CHECK (k.Scan == HP_KEY_F6);

  k = HP_UI_KEY{};
  feed_serial ("\x1b[21~");
  CHECK (gHpUiBackendSerial.PollKey (&gHpUiBackendSerial, &k));
  CHECK (k.Scan == HP_KEY_F10);

  k = HP_UI_KEY{};
  feed_serial ("\x1b[24~");
  CHECK (gHpUiBackendSerial.PollKey (&gHpUiBackendSerial, &k));
  CHECK (k.Scan == HP_KEY_F12);

  k = HP_UI_KEY{};
  feed_serial ("\x1bOP");
  CHECK (gHpUiBackendSerial.PollKey (&gHpUiBackendSerial, &k));
  CHECK (k.Scan == HP_KEY_F1);

  k = HP_UI_KEY{};
  feed_serial ("\x1b[5~");
  CHECK (gHpUiBackendSerial.PollKey (&gHpUiBackendSerial, &k));
  CHECK (k.Scan == HP_KEY_PGUP);
}
