/**
 * @file    test_parsers.cpp
 * @brief   Host unit tests for the C++ parsers and pure-logic modules
 *          (PE/COFF reader, stage machine), run under ASan/UBSan.
 *
 * Module:  tests/host
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"

#include <Core/StageMachine.hpp>
#include <Parsers/PeImage.hpp>

#include <cstdio>
#include <cstring>
#include <vector>

namespace {

/// Build a minimal valid PE32+ EFI application image in memory.
std::vector<kstd::u8> make_pe (bool with_security_dir)
{
  std::vector<kstd::u8> f (0x400, 0);
  auto w16 = [&] (size_t o, kstd::u16 v) { std::memcpy (&f[o], &v, 2); };
  auto w32 = [&] (size_t o, kstd::u32 v) { std::memcpy (&f[o], &v, 4); };
  w16 (0, 0x5A4D);        // "MZ"
  w32 (0x3C, 0x80);       // e_lfanew
  w32 (0x80, 0x00004550); // "PE\0\0"
  const size_t coff = 0x84;
  w16 (coff + 0, 0x8664); // Machine x64
  w16 (coff + 2, 1);      // NumberOfSections
  w16 (coff + 16, 240);   // SizeOfOptionalHeader (PE32+ with 16 dirs)
  const size_t opt = coff + 20;
  w16 (opt, 0x20B);       // PE32+
  w32 (opt + 16, 0x1000); // AddressOfEntryPoint
  w32 (opt + 56, 0x3000); // SizeOfImage
  w16 (opt + 68, 10);     // Subsystem EFI application
  w32 (opt + 108, 16);    // NumberOfRvaAndSizes
  if (with_security_dir) w32 (opt + 112 + 4 * 8 + 4, 0x100);
  const size_t sect = opt + 240;
  std::memcpy (&f[sect], ".sbat\0\0\0", 8);
  w32 (sect + 8, 0x100);
  w32 (sect + 12, 0x2000);
  w32 (sect + 16, 0x100);
  w32 (sect + 20, 0x300);
  return f;
}

} // namespace

TEST_CASE ("PE: minimal PE32+ EFI application")
{
  auto f = make_pe (true);
  auto r = hp::pe::Image::parse (kstd::bytes (f.data (), f.size ()));
  REQUIRE (r.has_value ());
  const auto &img = r.value ();
  CHECK (img.machine () == 0x8664);
  CHECK (img.subsystem () == 10);
  CHECK (img.pe32plus ());
  CHECK (img.entry_rva () == 0x1000);
  CHECK (img.has_security_dir ());
  bool sbat = false;
  img.visit_sections ([&] (const hp::pe::Section &s) {
    sbat |= std::strcmp (s.name, ".sbat") == 0;
    return true;
  });
  CHECK (sbat);
  CHECK (img.pdb_path ().empty ());
}

TEST_CASE ("PE: unsigned image")
{
  auto f = make_pe (false);
  auto r = hp::pe::Image::parse (kstd::bytes (f.data (), f.size ()));
  REQUIRE (r.has_value ());
  CHECK_FALSE (r.value ().has_security_dir ());
}

TEST_CASE ("PE: every truncation fails cleanly (no out-of-bounds read under ASan)")
{
  auto f = make_pe (true);
  for (size_t n = 0; n < 0x84 + 20 + 72; ++n) {
    std::vector<kstd::u8> t (f.begin (), f.begin () + long (n)); // exact-size heap buffer: ASan catches overreads
    auto r = hp::pe::Image::parse (kstd::bytes (t.data (), t.size ()));
    CHECK_FALSE (r.has_value ());
  }
}

TEST_CASE ("PE: hostile e_lfanew")
{
  auto f = make_pe (true);
  kstd::u32 bad = 0xFFFFFFF0u;
  std::memcpy (&f[0x3C], &bad, 4);
  CHECK_FALSE (hp::pe::Image::parse (kstd::bytes (f.data (), f.size ())).has_value ());
}

TEST_CASE ("PE: the freshly built HyperProbe.efi (if present)")
{
  std::FILE *fp = std::fopen ("_out/HyperProbe.efi", "rb");
  if (!fp) return; // tests may run before the firmware build
  std::vector<kstd::u8> f;
  int c;
  while ((c = std::fgetc (fp)) != EOF) f.push_back (kstd::u8 (c));
  std::fclose (fp);
  auto r = hp::pe::Image::parse (kstd::bytes (f.data (), f.size ()));
  REQUIRE (r.has_value ());
  CHECK (r.value ().machine () == 0x8664);
  CHECK (r.value ().subsystem () == 10);
}

TEST_CASE ("stage machine")
{
  using hp::stage::Stage;
  hp::stage::Machine m;
  CHECK (m.advance (Stage::VmmInit).has_value ());
  CHECK (m.advance (Stage::VirtOn).has_value ());
  CHECK (m.advance (Stage::BreakIn).has_value ());
  CHECK (m.resume ().has_value ());
  CHECK (m.current () == Stage::VirtOn);
  CHECK (m.advance (Stage::GuestKernel).has_value ());
  CHECK_FALSE (m.advance (Stage::GuestFirmware).has_value ());
  CHECK (m.advance (Stage::FirmwareShell).has_value ()); // boot target returned
  CHECK_FALSE (m.advance (Stage::BreakIn).has_value ()); // no break-in without a VMM
}
