/**
 * @file    ParsersCApi.cpp
 * @brief   C ABI for the C++ parsers (HyperProbe/Parsers.h). Kept separate from
 *          PeImage.cpp so the parser itself builds on the host without the
 *          UEFI headers (tests/host/test_parsers.cpp).
 *
 * Module:  HyperProbeCxxLib/Parsers
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#include "PeImage.hpp"

#include <HyperProbe/Parsers.h>

extern "C" {

CONST CHAR8 *HpPeMachineName (UINT16 Machine)
{
  switch (Machine) {
    case 0x8664: return "x64";
    case 0xAA64: return "arm64";
    case 0x5064: return "rv64";
    case 0x014C: return "ia32";
    default: return "?";
  }
}

BOOLEAN HpPeInspect (CONST VOID *Buf, UINTN Len, HP_PE_INFO *Out)
{
  if (!Buf || !Out) return FALSE;
  auto r = hp::pe::Image::parse (kstd::bytes (static_cast<const kstd::u8 *> (Buf), Len));
  if (!r) return FALSE;
  const hp::pe::Image &img = r.value ();
  *Out = HP_PE_INFO{};
  Out->Machine = img.machine ();
  Out->Subsystem = img.subsystem ();
  Out->Pe32Plus = img.pe32plus ();
  Out->Signed = img.has_security_dir ();
  Out->EntryRva = img.entry_rva ();
  Out->SizeOfImage = img.size_of_image ();
  Out->NumberOfSections = img.section_count ();
  bool linux_section = false, sbat = false;
  img.visit_sections ([&] (const hp::pe::Section &s) {
    kstd::string_view n (s.name);
    linux_section |= n == ".linux";
    sbat |= n == ".sbat";
    return true;
  });
  Out->LinuxEfiStub = img.linux_hdrs () || linux_section;
  Out->HasSbat = sbat;
  kstd::string_view pdb = img.pdb_path ();
  const kstd::usize slash = [&] {
    kstd::usize k = 0;
    for (kstd::usize i = 0; i < pdb.size (); ++i)
      if (pdb[i] == '/' || pdb[i] == '\\') k = i + 1;
    return k;
  }();
  kstd::copy_to (Out->PdbName, pdb.substr (slash));
  return TRUE;
}

} // extern "C"
