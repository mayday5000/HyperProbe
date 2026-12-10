/**
 * @file    SelfTest.cpp
 * @brief   In-firmware self test run by CI under QEMU ([debug].selftest = true):
 *          the same checks as the host unit tests, but compiled with the
 *          freestanding flags and executed in real UEFI.
 *
 * Module:  HyperProbeCxxLib/Core
 * Context: UEFI app, boot services available.
 *
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#include "../Parsers/PeImage.hpp"
#include "../Runtime/HpCxxBridge.hpp"
#include "StageMachine.hpp"

namespace {

/// Count and log one failed check.
struct Checker {
  UINTN failed = 0;

  void expect (bool ok, const char *what) noexcept
  {
    if (!ok) {
      ++failed;
      HP_ERR ("selftest: FAILED %s\n", what);
    }
  }
};

/**
 * @brief Test kstd.
 *
 * @param c
 */
void test_kstd (Checker &c) noexcept
{
  c.expect (kstd::parse_u64 ("0xB2").value_or (0) == 0xB2, "parse_u64 hex");
  c.expect (!kstd::parse_u64 ("12x").has_value (), "parse_u64 rejects junk");
  kstd::ring_buffer<kstd::u32, 4> rb;

  for (kstd::u32 i = 0; i < 6; ++i) rb.push (i);
  c.expect (rb.size () == 4 && rb.at (0) == 2 && rb.dropped () == 2, "ring_buffer wrap");
  auto p = kstd::make_pages<kstd::u8> (1);

  c.expect (p && (reinterpret_cast<kstd::uptr> (p.get ()) & 0xFFF) == 0, "page allocation alignment");
}

/**
 * @brief Test stage machine.
 *
 * @param c
 */
void test_stage_machine (Checker &c) noexcept
{
  using hp::stage::Stage;
  hp::stage::Machine m;

  c.expect (bool (m.advance (Stage::VmmInit)) && bool (m.advance (Stage::BreakIn)) && bool (m.resume ()) &&
                m.current () == Stage::VmmInit,
            "stage break-in/resume");
  c.expect (bool (m.advance (Stage::GuestKernel)), "stage forward skip");
  c.expect (!m.advance (Stage::GuestBootloader), "stage rejects backwards move");
}

/**
 * @brief Test break rules.
 *
 * @param c
 */
void test_break_rules (Checker &c) noexcept
{
  HP_CONFIG cfg{};

  kstd::copy_to (cfg.BreakRing3, "process:\"systemd\"");
  kstd::copy_to (cfg.BreakRing0, "symbol:\"start_kernel\"");
  kstd::copy_to (cfg.BreakRingM1, "off");
  kstd::copy_to (cfg.BreakRingM2, "smi:0xB2");
  kstd::copy_to (cfg.BreakRingM3, "bogus");
  HP_BREAK_RULE r[HpRingSelCount];

  HpBreakRulesParse (&cfg, r);
  c.expect (r[0].Enabled && kstd::string_view (r[0].Arg) == "systemd", "break ring3 process");
  c.expect (r[1].Enabled && kstd::string_view (r[1].Arg) == "start_kernel", "break ring0 symbol");
  c.expect (!r[2].Enabled, "break ring_1 off");
  c.expect (r[3].Enabled && kstd::string_view (r[3].Kind) == "sw-smi", "break ring_2 smi alias");
  c.expect (!r[4].Enabled, "break ring_3 unknown rule rejected");
}

/**
 * @brief Test own image.
 *
 * @param c
 */
void test_own_image (Checker &c) noexcept
{
  EFI_LOADED_IMAGE_PROTOCOL *li = nullptr;

  if (EFI_ERROR (gHpBS->HandleProtocol (gHpImage, &gHpLoadedImageGuid, reinterpret_cast<VOID **> (&li))) || !li) {
    c.expect (false, "LoadedImage protocol");
    return;
  }
  // The loaded image keeps the PE headers at ImageBase (sections at their RVAs).
  auto img = hp::pe::Image::parse (kstd::bytes (static_cast<const kstd::u8 *> (li->ImageBase), UINTN (li->ImageSize)));

  c.expect (img.has_value () && img.value ().machine () == 0x8664 && img.value ().subsystem () == 10,
            "own image parses as x64 EFI application");
}

} // namespace

extern "C" UINTN HpSelfTest (VOID)
{
  Checker c;

  test_kstd (c);
  test_stage_machine (c);
  test_break_rules (c);
  test_own_image (c);
  return c.failed;
}
