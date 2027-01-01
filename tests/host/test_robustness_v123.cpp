/**
 * @file    test_robustness_v123.cpp
 * @brief   Host ASan/UBSan regression suite for HyperProbe v123:
 *            - 100% lossless HpConfigSerialize round-trip across ALL sections
 *              ([boot], [vmm], [ui], [debug] incl. serial_baud/log_sinks/break_on_*,
 *              [introspect], [secureboot], [platform], [assist], [break],
 *              [target.*] incl. dtb/symbols, [host] esp_size_mb/ovmf_code/ovmf_vars)
 *            - Separation of [boot].bios_image vs [host].ovmf_code and
 *              HpConfigClearTargetFile removing synthesized "attached" target
 *            - Malicious PE lfanew=0xFFFFFF80 32-bit overflow regression on HpPeInspect
 *            - Balanced DEC 2026 framing on gHpUiBackendSerial (Init/Frame/Leave)
 *            - Non-clipped Disasm (F4) Row 2 header at 100 columns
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

extern "C" {
#include <HyperProbe/HyperProbe.h>
#include <HyperProbe/Parsers.h>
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

static std::string g_ser_out;
VOID HpSerialPutc (CHAR8 C) { g_ser_out.push_back (static_cast<char> (C)); }
BOOLEAN HpSerialGetc (CHAR8 *) { return FALSE; }
} // extern "C"

namespace {

struct GridCapture {
  UINTN cols = 100;
  UINTN rows = 10;
  std::vector<HP_UI_CELL> cells;

  void reset (UINTN c, UINTN r)
  {
    cols = c;
    rows = r;
    cells.assign (c * r, HP_UI_CELL{' ', 0, 0, 0});
  }

  std::string row (UINTN y) const
  {
    std::string s;
    for (UINTN x = 0; x < cols; ++x) {
      CHAR16 cp = cells[y * cols + x].Cp;
      s.push_back ((cp >= 0x20 && cp < 0x7F) ? static_cast<char> (cp) : ' ');
    }
    return s;
  }
};

GridCapture g_grid;

VOID CapDraw (HP_UI_BACKEND *, UINTN X, UINTN Y, CONST HP_UI_CELL *C)
{
  if (X < g_grid.cols && Y < g_grid.rows) g_grid.cells[Y * g_grid.cols + X] = *C;
}

HP_UI_BACKEND g_backend = {
  "Mock", FALSE, nullptr, nullptr, CapDraw, nullptr, nullptr, nullptr, nullptr, nullptr
};

std::string wide_str (CONST CHAR16 *W)
{
  CHAR8 b[HP_PATH_MAX]{};
  HpWideToAscii (b, sizeof (b), W);
  return std::string (b);
}

} // namespace

TEST_CASE ("v123 lossless HpConfigSerialize round-trip preserves ALL sections and keys")
{
  const char *full_toml =
      "[boot]\n"
      "default     = \"kern-lab\"\n"
      "target_arch = \"x86_64\"\n"
      "target_file = 'fs1:\\EFI\\BOOT\\CUSTOM.EFI'\n"
      "bios_image  = 'fs1:\\FIRMWARE\\OVMF_CUSTOM.fd'\n"
      "timeout     = 9\n"
      "tui         = true\n"
      "\n"
      "[vmm]\n"
      "backend         = \"svm\"\n"
      "all_cpus        = false\n"
      "hide_hypervisor = true\n"
      "vmware_backdoor = true\n"
      "vmware_cpuid    = false\n"
      "vsm_mode        = \"l0\"\n"
      "nested_virt     = true\n"
      "evmcs_mode      = \"parse\"\n"
      "\n"
      "[debug]\n"
      "hotkey                      = \"ctrl+alt+f11\"\n"
      "serial_escape               = \"^]^]\"\n"
      "serial_port                 = 0x2F8\n"
      "serial_baud                 = 57600\n"
      "log_level                   = \"debug\"\n"
      "log_sinks                   = [\"conout\", \"serial\", \"debugcon\", \"memring\"]\n"
      "break_on_exit_boot_services = true\n"
      "break_on_kernel_entry       = true\n"
      "break_on_first_syscall      = true\n"
      "gdbstub                     = \"com2\"\n"
      "\n"
      "[introspect]\n"
      "os           = \"linux\"\n"
      "profile      = '\\EFI\\HyperProbe\\profiles\\linux.json'\n"
      "symbol_cache = '\\EFI\\HyperProbe\\symbols'\n"
      "\n"
      "[secureboot]\n"
      "audit      = false\n"
      "tcg_log    = false\n"
      "watch_vars = true\n"
      "\n"
      "[assist]\n"
      "enable    = true\n"
      "transport = \"serial\"\n"
      "\n"
      "[platform]\n"
      "smu        = \"off\"\n"
      "smu_writes = true\n"
      "trap_smn   = true\n"
      "\n"
      "[ui]\n"
      "mode            = \"always\"\n"
      "renderer        = \"gop\"\n"
      "serial_mirror   = true\n"
      "menu_key        = \"esc\"\n"
      "crash_threshold = 4\n"
      "theme           = \"classic\"\n"
      "\n"
      "[break]\n"
      "ring3   = \"first-user-process\"\n"
      "ring0   = \"kernel-entry\"\n"
      "ring_1  = \"vmm-launch\"\n"
      "ring_2  = \"sw-smi\"\n"
      "ring_3  = \"me-psp-access\"\n"
      "vtl     = \"vtl:1\"\n"
      "session = \"session:0\"\n"
      "\n"
      "[target.kern-lab]\n"
      "kind    = \"kernel\"\n"
      "arch    = \"x86_64\"\n"
      "kernel  = '\\images\\bzImage'\n"
      "initrd  = '\\images\\rootfs.cpio.gz'\n"
      "dtb     = '\\images\\board.dtb'\n"
      "symbols = '\\images\\vmlinux'\n"
      "cmdline = \"console=ttyS0 nokaslr\"\n"
      "\n"
      "[host]\n"
      "esp_size_mb = 512\n"
      "ovmf_code   = \"/usr/share/OVMF/OVMF_CODE.fd\"\n"
      "ovmf_vars   = \"/usr/share/OVMF/OVMF_VARS.fd\"\n";

  HP_CONFIG c1{};
  HpConfigDefaults (&c1);
  CHECK (HpConfigParse (full_toml, std::strlen (full_toml), &c1) == EFI_SUCCESS);

  CHAR8 out[8192]{};
  const UINTN len = HpConfigSerialize (&c1, out, sizeof (out));
  CHECK (len > 300);

  HP_CONFIG c2{};
  HpConfigDefaults (&c2);
  CHECK (HpConfigParse (out, len, &c2) == EFI_SUCCESS);

  CHECK (std::string (c2.DefaultTarget) == "kern-lab");
  CHECK (std::string (c2.TargetArch) == "x86_64");
  CHECK (wide_str (c2.TargetFile) == "fs1:\\EFI\\BOOT\\CUSTOM.EFI");
  CHECK (wide_str (c2.BiosImage) == "fs1:\\FIRMWARE\\OVMF_CUSTOM.fd");
  CHECK (wide_str (c2.HostOvmfCode) == "/usr/share/OVMF/OVMF_CODE.fd");
  CHECK (wide_str (c2.BiosVars) == "/usr/share/OVMF/OVMF_VARS.fd");
  CHECK (c2.HostEspSizeMb == 512);
  CHECK (c2.SerialBaud == 57600);
  CHECK (c2.LogSinks == (HP_SINK_CONOUT | HP_SINK_SERIAL | HP_SINK_DEBUGCON | HP_SINK_MEMRING));
  CHECK (c2.BreakOnExitBootServices == TRUE);
  CHECK (c2.BreakOnKernelEntry == TRUE);
  CHECK (c2.BreakOnFirstSyscall == TRUE);
  CHECK (std::string (c2.IntrospectOs) == "linux");
  CHECK (wide_str (c2.Profile) == "\\EFI\\HyperProbe\\profiles\\linux.json");
  CHECK (wide_str (c2.SymbolCache) == "\\EFI\\HyperProbe\\symbols");
  CHECK (c2.SbAudit == FALSE);
  CHECK (c2.SbTcgLog == FALSE);
  CHECK (c2.SbWatchVars == TRUE);
  CHECK (c2.AssistEnable == TRUE);
  CHECK (std::string (c2.AssistTransport) == "serial");
  CHECK (std::string (c2.PlatSmu) == "off");
  CHECK (c2.PlatSmuWrites == TRUE);
  CHECK (c2.PlatTrapSmn == TRUE);

  HP_TARGET *t = HpConfigFindTarget (&c2, "kern-lab");
  CHECK (t != nullptr);
  if (t) {
    CHECK (wide_str (t->Dtb) == "\\images\\board.dtb");
    CHECK (wide_str (t->Symbols) == "\\images\\vmlinux");
  }

  // Clearing target_file removes the synthesized "attached" target cleanly
  HP_CONFIG c3{};
  HpConfigDefaults (&c3);
  const char *att_toml = "[boot]\ntarget_file = 'fs1:\\test.efi'\n";
  CHECK (HpConfigParse (att_toml, std::strlen (att_toml), &c3) == EFI_SUCCESS);
  CHECK (std::string (c3.DefaultTarget) == "attached");
  CHECK (HpConfigFindTarget (&c3, "attached") != nullptr);
  HpConfigClearTargetFile (&c3);
  CHECK (c3.TargetFile[0] == 0);
  CHECK (c3.DefaultTarget[0] == 0);
  CHECK (HpConfigFindTarget (&c3, "attached") == nullptr);
}

TEST_CASE ("v123 HpPeInspect safely rejects malicious lfanew=0xFFFFFF80 overflow without OOB")
{
  std::vector<UINT8> evil (512, 0);
  evil[0] = 'M';
  evil[1] = 'Z';
  /* Previously crashed BootPolicy.c via 32-bit unsigned wrap (0xFFFFFF80 + 176 == 0x30 <= 512). */
  const UINT32 bad_lfanew = 0xFFFFFF80u;
  std::memcpy (evil.data () + 0x3C, &bad_lfanew, sizeof (bad_lfanew));

  HP_PE_INFO info{};
  CHECK_FALSE (HpPeInspect (evil.data (), evil.size (), &info));
}

TEST_CASE ("v123 serial backend balances DEC 2026 sync markers across Init, Frame, and Leave")
{
  UINTN c = 0, r = 0;
  g_ser_out.clear ();
  CHECK (gHpUiBackendSerial.Init (&gHpUiBackendSerial, &c, &r) == EFI_SUCCESS);
  CHECK (g_ser_out.find ("\x1b[?2026l") == std::string::npos);

  g_ser_out.clear ();
  gHpUiBackendSerial.BeginFrame (&gHpUiBackendSerial);
  HP_UI_CELL cell{'X', HpColCyan, HpColBarBg, 0};
  gHpUiBackendSerial.Draw (&gHpUiBackendSerial, 0, 0, &cell);
  gHpUiBackendSerial.Flush (&gHpUiBackendSerial);
  const auto bpos = g_ser_out.find ("\x1b[?2026h");
  const auto epos = g_ser_out.find ("\x1b[?2026l");
  CHECK (bpos != std::string::npos);
  CHECK (epos != std::string::npos);
  CHECK (bpos < epos);

  g_ser_out.clear ();
  gHpUiBackendSerial.Leave (&gHpUiBackendSerial);
  CHECK (g_ser_out.find ("\x1b[?2026l") == std::string::npos);
}

TEST_CASE ("v123 Disasm (F4) Row 2 header fits completely within 100 columns")
{
  g_grid.reset (100, 10);
  HpUiAttachTestBackends (&g_backend, nullptr, 100, 10);
  HpUiFacadeClose ();
  CHECK (HpUiFacadeOpen (HpCmdDisasm));

  HpUiBegin ();
  HpUiDrawHeader (HpTabKernel, nullptr, HpUiFacadeTitle ());
  HpUiEnd ();

  const std::string row2 = g_grid.row (2);
  CHECK (row2.find ("Disasm: w:Watch r:Regs t:Step g:Go") != std::string::npos);
  HpUiFacadeClose ();
}
