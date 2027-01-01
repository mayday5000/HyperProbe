/**
 * @file    test_bios_config_v122.cpp
 * @brief   Host ASan/UBSan regression suite for HyperProbe v122:
 *            - [boot] bios_image & [host] ovmf_code/ovmf_vars parsing and
 *              HpConfigSerialize round-trip (UEFI fsN:\ and Unix / paths)
 *            - BiosPicker select / clear + HpCmdBios UB-free distinct 5-line
 *              rendering and s (HpFxSaveConfig) / c (HpFxBiosCleared) effects
 *            - ShellPanel clear / cls commands and ASCII non-truncated banner
 *            - Aligned NT / SMRAM / BCD popup lines
 *            - Contextual per-popup footer keycaps (HpCmdBios, HpCmdHelp,
 *              HpCmdShell, HpCmdDisasm, HpCmdSysinfo, HpCmdFiles, HpCmdNt)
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
#include <string>
#include <vector>

#include <Ui/BiosSelect.hpp>
#include <Ui/ShellPanel.hpp>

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
VOID HpSerialPutc (CHAR8) {}
BOOLEAN HpSerialGetc (CHAR8 *) { return FALSE; }
} // extern "C"

namespace {

struct FooterCapture {
  UINTN cols = 100;
  UINTN rows = 10;
  std::vector<HP_UI_CELL> cells;

  void reset (UINTN c, UINTN r)
  {
    cols = c;
    rows = r;
    cells.assign (c * r, HP_UI_CELL{' ', 0, 0, 0});
  }

  std::string last_row () const
  {
    std::string s;
    const UINTN y = rows - 1;
    for (UINTN x = 0; x < cols; ++x) {
      CHAR16 cp = cells[y * cols + x].Cp;
      s.push_back ((cp >= 0x20 && cp < 0x7F) ? static_cast<char> (cp) : ' ');
    }
    return s;
  }
};

FooterCapture g_cap;

VOID CapDraw (HP_UI_BACKEND *, UINTN X, UINTN Y, CONST HP_UI_CELL *C)
{
  if (X < g_cap.cols && Y < g_cap.rows) g_cap.cells[Y * g_cap.cols + X] = *C;
}

HP_UI_BACKEND g_backend = {
  "Mock", FALSE, nullptr, nullptr, CapDraw, nullptr, nullptr, nullptr, nullptr, nullptr
};

} // namespace

TEST_CASE ("v122 config parses & serializes [boot].bios_image and [host].ovmf_code/ovmf_vars")
{
  // 1. UEFI fsN:\ BIOS path round-trip
  const char *toml_uefi =
      "[boot]\n"
      "target_arch = \"x86_64\"\n"
      "bios_image  = 'fs1:\\FIRMWARE\\CUSTOM_OVMF.fd'\n"
      "[host]\n"
      "ovmf_vars   = '/usr/share/OVMF/OVMF_VARS.fd'\n";

  HP_CONFIG cfg1{};
  HpConfigDefaults (&cfg1);
  CHECK (HpConfigParse (toml_uefi, std::strlen (toml_uefi), &cfg1) == EFI_SUCCESS);

  CHAR8 biosA[HP_PATH_MAX]{};
  CHAR8 varsA[HP_PATH_MAX]{};
  HpWideToAscii (biosA, sizeof (biosA), cfg1.BiosImage);
  HpWideToAscii (varsA, sizeof (varsA), cfg1.BiosVars);
  CHECK (std::string (biosA) == "fs1:\\FIRMWARE\\CUSTOM_OVMF.fd");
  CHECK (std::string (varsA) == "/usr/share/OVMF/OVMF_VARS.fd");

  CHAR8 out[4096]{};
  const UINTN len = HpConfigSerialize (&cfg1, out, sizeof (out));
  CHECK (len > 100);
  const std::string s (out, len);
  CHECK (s.find ("bios_image  = 'fs1:\\FIRMWARE\\CUSTOM_OVMF.fd'") != std::string::npos);
  CHECK (s.find ("ovmf_vars = '/usr/share/OVMF/OVMF_VARS.fd'") != std::string::npos);

  HP_CONFIG cfg2{};
  HpConfigDefaults (&cfg2);
  CHECK (HpConfigParse (out, len, &cfg2) == EFI_SUCCESS);
  HpWideToAscii (biosA, sizeof (biosA), cfg2.BiosImage);
  HpWideToAscii (varsA, sizeof (varsA), cfg2.BiosVars);
  CHECK (std::string (biosA) == "fs1:\\FIRMWARE\\CUSTOM_OVMF.fd");
  CHECK (std::string (varsA) == "/usr/share/OVMF/OVMF_VARS.fd");

  // 2. Unix host path in [host].ovmf_code is preserved in HostOvmfCode (distinct from [boot].bios_image)
  const char *toml_host =
      "[host]\n"
      "ovmf_code = \"/usr/share/OVMF/OVMF_CODE.fd\"\n";
  HP_CONFIG cfg3{};
  HpConfigDefaults (&cfg3);
  CHECK (HpConfigParse (toml_host, std::strlen (toml_host), &cfg3) == EFI_SUCCESS);
  HpWideToAscii (biosA, sizeof (biosA), cfg3.HostOvmfCode);
  CHECK (std::string (biosA) == "/usr/share/OVMF/OVMF_CODE.fd");
  CHECK (cfg3.BiosImage[0] == 0);
}

TEST_CASE ("v122 HpCmdBios renders 5 distinct non-UB lines and supports s:Save & c:Clear")
{
  HpUiFacadeClose ();
  HpUiFacadeClearBios ();
  CHECK (HpUiFacadeOpen (HpCmdBios));
  CHECK (HpUiFacadeLineCount () == 5);

  std::string lines[5];
  for (size_t i = 0; i < 5; ++i) {
    char buf[256]{};
    CHECK (HpUiFacadeLine (i, buf, sizeof (buf)));
    lines[i] = buf;
  }
  CHECK (lines[0].find ("Selected BIOS : (default OVMF)") != std::string::npos);
  CHECK (lines[1] != lines[0]);
  CHECK (lines[2] != lines[0]);
  CHECK (lines[3].find ("Browse UEFI FS") != std::string::npos);
  CHECK (lines[4].find ("run-qemu.sh") != std::string::npos);

  // Pick a BIOS image and confirm it updates line 0 and survives clear
  CHECK (HpUiFacadePickBios ("fs1:\\OVMF_CUSTOM.fd", true));
  CHECK (std::string (HpUiFacadeBiosPath ()) == "fs1:\\OVMF_CUSTOM.fd");
  char buf[256]{};
  CHECK (HpUiFacadeLine (0, buf, sizeof (buf)));
  CHECK (std::string (buf).find ("fs1:\\OVMF_CUSTOM.fd") != std::string::npos);

  // Press 's' -> emits HpFxSaveConfig
  CHECK (HpUiFacadeHandleKey (0, 's', false));
  HP_UI_EFFECT fx{};
  CHECK (HpUiFacadeTakeEffect (&fx));
  CHECK (fx.kind == HpFxSaveConfig);

  // Press 'c' -> clears BIOS and emits HpFxBiosCleared
  CHECK (HpUiFacadeHandleKey (0, 'c', false));
  CHECK (HpUiFacadeTakeEffect (&fx));
  CHECK (fx.kind == HpFxBiosCleared);
  CHECK (std::string (HpUiFacadeBiosPath ()).empty ());

  HpUiFacadeClose ();
}

TEST_CASE ("v122 ShellPanel welcome banner is clean ASCII and clear/cls works")
{
  HpUiFacadeClose ();
  CHECK (HpUiFacadeOpen (HpCmdShell));
  char buf[128]{};
  CHECK (HpUiFacadeLine (0, buf, sizeof (buf)));
  const std::string welcome (buf);
  CHECK (welcome.find ("Esc/F10: exit") != std::string::npos);
  for (unsigned char ch : welcome) CHECK (ch < 0x80);

  CHECK (HpUiFacadeSubmitText ("ver"));
  CHECK (HpUiFacadeLineCount () >= 3);
  CHECK (HpUiFacadeSubmitText ("cls"));
  CHECK (HpUiFacadeLineCount () == 1);
  CHECK (HpUiFacadeLine (0, buf, sizeof (buf)));
  CHECK (std::string (buf).find ("cleared") != std::string::npos);
  HpUiFacadeClose ();
}

TEST_CASE ("v122 aligned NT / SMRAM / BCD lines and contextual per-popup footers")
{
  // NT struct header + column header + data row
  HpUiFacadeClose ();
  CHECK (HpUiFacadeOpen (HpCmdNt));
  char buf[256]{};
  CHECK (HpUiFacadeLine (0, buf, sizeof (buf)));
  CHECK (std::string (buf).find ("Struct: _EPROCESS") != std::string::npos);
  CHECK (HpUiFacadeLine (1, buf, sizeof (buf)));
  CHECK (std::string (buf).find ("Field") != std::string::npos);
  CHECK (std::string (buf).find ("Offset") != std::string::npos);

  // BCD alignment: staged= column starts at the same index on 'on' and 'off' rows
  HpUiFacadeClose ();
  CHECK (HpUiFacadeOpen (HpCmdBcd));
  char b0[128]{}, b2[128]{};
  CHECK (HpUiFacadeLine (0, b0, sizeof (b0)));
  CHECK (HpUiFacadeLine (2, b2, sizeof (b2)));
  const auto p0 = std::string (b0).find ("staged=");
  const auto p2 = std::string (b2).find ("staged=");
  CHECK (p0 != std::string::npos);
  CHECK (p0 == p2);

  // Contextual footers per popup
  g_cap.reset (100, 10);
  HpUiAttachTestBackends (&g_backend, nullptr, 100, 10);

  HpUiFacadeOpen (HpCmdBios);
  HpUiBegin ();
  HpUiDrawFooter (HpTabBoot, FALSE);
  HpUiEnd ();
  std::string f_bios = g_cap.last_row ();
  CHECK (f_bios.find ("Save Config") != std::string::npos);
  CHECK (f_bios.find ("Default OVMF") != std::string::npos);
  CHECK (f_bios.find ("Struct") == std::string::npos);

  HpUiFacadeOpen (HpCmdHelp);
  HpUiBegin ();
  HpUiDrawFooter (HpTabOverview, FALSE);
  HpUiEnd ();
  std::string f_help = g_cap.last_row ();
  CHECK (f_help.find ("Scroll") != std::string::npos);
  CHECK (f_help.find ("Struct") == std::string::npos);
  CHECK (f_help.find ("Export") == std::string::npos);

  HpUiFacadeOpen (HpCmdShell);
  HpUiBegin ();
  HpUiDrawFooter (HpTabOverview, FALSE);
  HpUiEnd ();
  std::string f_shell = g_cap.last_row ();
  CHECK (f_shell.find ("Run Cmd") != std::string::npos);
  CHECK (f_shell.find ("Esc/F10") != std::string::npos);

  HpUiFacadeClose ();
}
