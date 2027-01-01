/**
 * @file    test_ui_render.cpp
 * @brief   Host tests exercising the real C renderer (UiRender.c), serial
 *          backend (UiBackends.c), DEC 2026 framing order, MaxW=0 clipping,
 *          dirty-run batching, bottom-right cell avoidance, modal save/restore
 *          bounds clamping, and MVI UiFacade interactive flows.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

extern "C" {
#include <HyperProbe/Ui.h>
#include <HyperProbe/UiFacade.h>
#include <HyperProbe/Platform.h>
}

/* Minimal host stubs for symbols referenced by UiRender.c / UiBackends.c. */
extern "C" {
EFI_SYSTEM_TABLE   *gHpST = nullptr;
EFI_BOOT_SERVICES  *gHpBS = nullptr;
EFI_RUNTIME_SERVICES *gHpRT = nullptr;
HP_GLOBAL           gBs{};
HP_PLATFORM_STATUS  gHpPlatform{};
HP_RUNTIME_CTX      gHpRt{HpRingUefiApp, HpStageFirmwareShell, "Mock", FALSE, 1, 0, FALSE, 0, nullptr, FALSE};
HP_VTL_SESSION_CTX  gHpVtlSession{};
EFI_GUID            gHpGopGuid{};
EFI_GUID            gHpGlobalVariableGuid{};

CONST CHAR8 *HpStageName (HP_HV_STAGE S)
{
  static const CHAR8 *N[] = {"Firmware/Shell", "VMM init", "Virt ON", "Guest FW",
                             "Bootloader", "Early kernel", "Kernel", "Break-in"};
  return (UINTN)S < 8 ? N[S] : "?";
}

UINTN HpStrLenA (CONST CHAR8 *S)
{
  return S ? static_cast<UINTN> (std::strlen (S)) : 0;
}

static std::string g_serial_capture;

VOID HpSerialPutc (CHAR8 C)
{
  g_serial_capture.push_back (static_cast<char> (C));
}

BOOLEAN HpSerialGetc (CHAR8 *)
{
  return FALSE;
}

VOID HpLog (HP_LOG_LEVEL, CONST CHAR8 *, ...) {}

VOID HpMemSet (VOID *Dst, UINT8 Val, UINTN Len) { std::memset (Dst, Val, static_cast<size_t> (Len)); }
VOID HpMemCopy (VOID *Dst, CONST VOID *Src, UINTN Len) { std::memcpy (Dst, Src, static_cast<size_t> (Len)); }
INTN HpStrICmpA (CONST CHAR8 *A, CONST CHAR8 *B)
{
  while (*A && *B) {
    int ca = (*A >= 'A' && *A <= 'Z') ? (*A + 32) : *A;
    int cb = (*B >= 'A' && *B <= 'Z') ? (*B + 32) : *B;
    if (ca != cb) return ca - cb;
    ++A; ++B;
  }
  return static_cast<unsigned char> (*A) - static_cast<unsigned char> (*B);
}

UINTN HpVSPrint (CHAR8 *Buf, UINTN Size, CONST CHAR8 *Fmt, HP_VA_LIST Ap)
{
  if (!Buf || Size == 0) return 0;
  int n = std::vsnprintf (Buf, static_cast<size_t> (Size), Fmt, Ap);
  return n < 0 ? 0 : static_cast<UINTN> (n);
}
} // extern "C"

namespace {

struct MockScreen {
  UINTN cols = 40;
  UINTN rows = 10;
  std::vector<HP_UI_CELL> grid;
  int draw_calls = 0;
  int run_calls = 0;
  bool wrote_bottom_right = false;

  void reset (UINTN c, UINTN r)
  {
    cols = c;
    rows = r;
    grid.assign (c * r, HP_UI_CELL{' ', 0, 0, 0});
    draw_calls = 0;
    run_calls = 0;
    wrote_bottom_right = false;
  }
};

MockScreen g_mock;

VOID MockDraw (HP_UI_BACKEND *, UINTN X, UINTN Y, CONST HP_UI_CELL *C)
{
  g_mock.draw_calls++;
  if (X == g_mock.cols - 1 && Y == g_mock.rows - 1) g_mock.wrote_bottom_right = true;
  if (X < g_mock.cols && Y < g_mock.rows) g_mock.grid[Y * g_mock.cols + X] = *C;
}

VOID MockDrawRun (HP_UI_BACKEND *, UINTN X, UINTN Y, CONST HP_UI_CELL *Cells, UINTN Count)
{
  g_mock.run_calls++;
  for (UINTN i = 0; i < Count; ++i) {
    if (X + i == g_mock.cols - 1 && Y == g_mock.rows - 1) g_mock.wrote_bottom_right = true;
    if (X + i < g_mock.cols && Y < g_mock.rows) g_mock.grid[Y * g_mock.cols + (X + i)] = Cells[i];
  }
}

HP_UI_BACKEND g_mock_backend = {
  "Mock", FALSE, nullptr, nullptr, MockDraw, MockDrawRun, nullptr, nullptr, nullptr, nullptr
};

} // namespace

TEST_CASE("UiRender skips bottom-right cell and batches dirty runs") {
  g_mock.reset (40, 10);
  gHpRt.BootServices = FALSE; /* post-EBS: must not touch ConOut->QueryMode */
  HpUiAttachTestBackends (&g_mock_backend, nullptr, 40, 10);

  HpUiBegin ();
  HpUiPutCp (39, 9, 'Z', HpColRed, HpColBarBg, 0); /* bottom-right must be ignored */
  HpUiText (2, 1, 0, HpColCyan, HpColBarBg, 0, "Hello");
  HpUiEnd ();

  CHECK_FALSE (g_mock.wrote_bottom_right);
  CHECK (g_mock.run_calls > 0);
  CHECK (g_mock.grid[1 * 40 + 2].Cp == 'H');
  CHECK (g_mock.grid[1 * 40 + 6].Cp == 'o');

  /* Second identical frame must emit zero runs (dirty diff). */
  const int prev_runs = g_mock.run_calls;
  HpUiBegin ();
  HpUiText (2, 1, 0, HpColCyan, HpColBarBg, 0, "Hello");
  HpUiEnd ();
  CHECK (g_mock.run_calls == prev_runs);
}

TEST_CASE("HpUiText with MaxW=0 clips without overwriting columns to the right") {
  g_mock.reset (40, 10);
  HpUiAttachTestBackends (&g_mock_backend, nullptr, 40, 10);

  HpUiBegin ();
  HpUiPutCp (15, 2, '|', HpColBorder, HpColBarBg, 0);
  HpUiText (2, 2, 0, HpColFg, HpColBarBg, 0, "Short");
  HpUiEnd ();

  CHECK (g_mock.grid[2 * 40 + 2].Cp == 'S');
  CHECK (g_mock.grid[2 * 40 + 15].Cp == '|'); /* border preserved */
}

TEST_CASE("Serial backend wraps entire frame inside DEC 2026 synchronized output") {
  g_mock.reset (40, 10);
  g_serial_capture.clear ();
  HpUiAttachTestBackends (&g_mock_backend, &gHpUiBackendSerial, 40, 10);

  HpUiBegin ();
  HpUiText (1, 1, 10, HpColGreen, HpColBarBg, 0, "SYNC_TEST");
  HpUiEnd ();

  const auto begin_pos = g_serial_capture.find ("\x1b[?2026h");
  const auto text_pos  = g_serial_capture.find ("SYNC_TEST");
  const auto end_pos   = g_serial_capture.find ("\x1b[?2026l");
  CHECK (begin_pos != std::string::npos);
  CHECK (text_pos != std::string::npos);
  CHECK (end_pos != std::string::npos);
  CHECK (begin_pos < text_pos);
  CHECK (text_pos < end_pos);
}

TEST_CASE("HpUiSaveRegion and RestoreRegion clamp out-of-bounds rects safely") {
  g_mock.reset (40, 10);
  HpUiAttachTestBackends (&g_mock_backend, nullptr, 40, 10);

  HpUiBegin ();
  HpUiText (5, 5, 0, HpColFg, HpColBarBg, 0, "ORIG");
  HpUiSaveRegion (5, 5, 200, 200); /* far larger than 40x10; must clamp without OOB */
  HpUiText (5, 5, 4, HpColRed, HpColBarBg, 0, "XXXX");
  HpUiRestoreRegion ();
  HpUiEnd ();

  CHECK (g_mock.grid[5 * 40 + 5].Cp == 'O');
  CHECK (g_mock.grid[5 * 40 + 8].Cp == 'G');
}

TEST_CASE("UiFacade MVI interactive popup flow and one-shot effect consumption") {
  HpUiFacadeSetCpuVendor (true);
  CHECK (HpUiFacadeOpen (HpCmdSmram));
  CHECK (HpUiFacadeActiveCommand () == HpCmdSmram);

  /* Enter on current SMRAM field enqueues a one-shot hex edit request. */
  CHECK (HpUiFacadeHandleKey (0, '\r', false));
  HP_UI_EFFECT fx{};
  CHECK (HpUiFacadeTakeEffect (&fx));
  CHECK (fx.kind == HpFxRequestHexEdit);
  CHECK_FALSE (HpUiFacadeTakeEffect (&fx)); /* consumed once, never sticky */

  /* Submitting a hex value marks the field edited, F5 enqueues HpFxApplySmram. */
  CHECK (HpUiFacadeSubmitHex (0xABCD));
  CHECK (HpUiFacadeHandleKey (HP_KEY_F5, 0, false));
  CHECK (HpUiFacadeTakeEffect (&fx));
  CHECK (fx.kind == HpFxApplySmram);
  HpUiFacadeClose ();
}

TEST_CASE("Top panel renders VTL 0/1 right of Ring # and Windows Session # right of VTL") {
  g_mock.reset (100, 10);
  HpUiAttachTestBackends (&g_mock_backend, nullptr, 100, 10);

  auto read_row = [&] (UINTN row) -> std::string {
    std::string s;
    for (UINTN x = 0; x < g_mock.cols; ++x) {
      UINT32 cp = g_mock.grid[row * g_mock.cols + x].Cp;
      s.push_back ((cp >= 0x20 && cp < 0x7F) ? static_cast<char> (cp) : ' ');
    }
    return s;
  };

  /* 1. Before VTL or Session Manager runs: shows Ring ... then VTL -, no Sess badge. */
  gHpVtlSession = HP_VTL_SESSION_CTX{};
  gHpRt.Stage   = HpStageFirmwareShell;
  HpUiBegin ();
  HpUiDrawHeader (HpTabOverview, "init", nullptr);
  HpUiEnd ();
  const std::string row2_idle = read_row (2);
  const auto p_ring0 = row2_idle.find ("Ring ");
  const auto p_vtl0  = row2_idle.find ("VTL -");
  CHECK (p_ring0 != std::string::npos);
  CHECK (p_vtl0 != std::string::npos);
  CHECK (p_ring0 < p_vtl0);
  CHECK (row2_idle.find ("Sess ") == std::string::npos);

  /* 2. Active VTL 1 + Windows Session 1: Ring # -> VTL 1 -> Sess 1 -> Stage in exact left-to-right order. */
  gHpVtlSession.VtlDetected      = TRUE;
  gHpVtlSession.CurrentVtl       = 1;
  gHpVtlSession.SessionDetected  = TRUE;
  gHpVtlSession.CurrentSessionId = 1;
  gHpRt.Stage                    = HpStageBreakIn;
  HpUiBegin ();
  HpUiDrawHeader (HpTabBreakpoints, "VTL 1 entry", nullptr);
  HpUiEnd ();
  const std::string row2_live = read_row (2);
  const auto p_ring  = row2_live.find ("Ring ");
  const auto p_vtl   = row2_live.find ("VTL 1");
  const auto p_sess  = row2_live.find ("Sess 1");
  const auto p_stage = row2_live.find ("Break-in");
  CHECK (p_ring != std::string::npos);
  CHECK (p_vtl != std::string::npos);
  CHECK (p_sess != std::string::npos);
  CHECK (p_stage != std::string::npos);
  CHECK (p_ring < p_vtl);
  CHECK (p_vtl < p_sess);
  CHECK (p_sess < p_stage);
}
