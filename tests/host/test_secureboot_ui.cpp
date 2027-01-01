/**
 * @file    test_secureboot_ui.cpp
 * @brief   ESP boot binaries, NVRAM key stores, db/dbx analyzer (overflow-safe
 *          ESL counting + 40-byte EFI_VARIABLE_AUTHENTICATION_2), and BCD
 *          8192-byte regf analyzer.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"

#include "SecureBoot/EspBootBinaries.hpp"
#include "SecureBoot/NvramKeys.hpp"
#include "SecureBoot/DbAnalyzer.hpp"
#include "SecureBoot/BcdAnalyzer.hpp"
#include "Platform/AmdSmmFeatures.hpp"
#include "Ui/UiHelp.hpp"
#include <vector>

using namespace hp::sb;
using hp::ui::HelpPanel;

TEST_CASE("ESP catalog is available only with Boot Services or a firmware break") {
  CHECK(esp_available(true, false));
  CHECK(esp_available(false, true));
  CHECK_FALSE(esp_available(false, false));

  EspCatalog catalog;
  CHECK_FALSE(catalog.open(false, false));
  CHECK(catalog.open(true, false));
  CHECK(catalog.count() == 4);
  CHECK(std::string(boot_file_name(BootFile::Bootmgfw)) == "bootmgfw.efi");
  CHECK(std::string(boot_file_path(BootFile::Winload)) == "\\Windows\\System32\\winload.efi");
  CHECK_FALSE(catalog.export_to(BootFile::Count, "\\bad")); /* OOB enum guard */
}

TEST_CASE("ESP binaries can be exported and live-replaced from a browser file") {
  EspCatalog catalog;
  CHECK(catalog.open(true, false));
  CHECK(catalog.export_to(BootFile::Bootmgfw, "\\EFI\\HyperProbe\\bootmgfw.efi"));
  CHECK(std::string(catalog.export_path(BootFile::Bootmgfw)) == "\\EFI\\HyperProbe\\bootmgfw.efi");

  CHECK(catalog.replace_with(BootFile::Bootx64, "\\images\\bootx64.efi"));
  CHECK(catalog.pending_replace().pending);
  CHECK(catalog.pending_replace().target == BootFile::Bootx64);
  CHECK_FALSE(catalog.replace_with(BootFile::Bcd, ""));
}

TEST_CASE("NVRAM key stores export, replace, and guard out-of-range enum") {
  NvramPanel panel;
  CHECK(panel.open(true));
  CHECK(panel.count() == 4);
  CHECK(std::string(key_store_name(KeyStore::Kek)) == "KEK");

  CHECK(panel.export_to(KeyStore::Db, "\\EFI\\HyperProbe\\db.bin"));
  CHECK(panel.exported(KeyStore::Db).set);
  CHECK_FALSE(panel.export_to(KeyStore::Count, "\\bad"));
  CHECK_FALSE(panel.exported(KeyStore::Count).set);
  CHECK(panel.replace_with(KeyStore::Dbx, "\\images\\dbx.auth"));
  CHECK(panel.replace_pending());
  CHECK(panel.replace_store() == KeyStore::Dbx);
}

TEST_CASE("db analyzer counts signatures and rejects hostile header_size underflow") {
  kstd::u8 blob[44]{};
  blob[16] = 44; /* list size */
  blob[24] = 16; /* signature size */
  CHECK(DbAnalyzer::count_signatures(blob, sizeof(blob)) == 1);
  CHECK(DbAnalyzer::count_signatures(blob, 10) == 0);
  CHECK(DbAnalyzer::count_signatures(nullptr, 44) == 0);

  /* Regression: header_size > list_size - 28 must NOT wrap unsigned u32. */
  blob[20] = 32;
  CHECK(DbAnalyzer::count_signatures(blob, sizeof(blob)) == 0);
}

TEST_CASE("db analyzer builds a 40-byte EFI_VARIABLE_AUTHENTICATION_2 header") {
  kstd::u8 buf[40]{};
  CHECK(DbAnalyzer::build_auth_header(buf, sizeof(buf), 2026, 12, 25) == 40);
  CHECK(buf[0] == 0xEA);
  CHECK(buf[1] == 0x07);
  CHECK(buf[2] == 12);
  CHECK(buf[3] == 25);
  CHECK(buf[16] == 24);   /* dwLength */
  CHECK(buf[21] == 0x02); /* wRevision 0x0200 */
  CHECK(buf[22] == 0xF1); /* WIN_CERT_TYPE_EFI_GUID */
  CHECK(buf[23] == 0x0E);
  CHECK(DbAnalyzer::build_auth_header(buf, 24, 2026, 12, 25) == 0);
}

TEST_CASE("AMD tseg_size ignores SMM_MASK control bits [16:0]") {
  /* TSEG = 2 MiB (bit 21 = 0x200000), TValid = bit 1 set. */
  const kstd::u64 mask = 0x0000FFFFFE000002ull;
  CHECK(hp::amd::tseg_size(mask) == 0x002000000ull);
  CHECK(hp::amd::tseg_size(0x0000FFFFFFE00002ull) == 0x00200000ull);
  CHECK(hp::amd::tseg_size(0x3ull) == 0);
}

TEST_CASE("BCD analyzer stages, applies, and rebuilds spec-compliant 8192-byte regf") {
  BcdAnalyzer bcd;
  bcd.open();
  BcdSettings initial;
  bcd.load(initial);
  bcd.set_test_signing(true);
  bcd.set_no_integrity_checks(true);
  CHECK(bcd.apply());

  std::vector<kstd::u8> hive(BcdAnalyzer::kHiveSize, 0);
  const kstd::usize n = bcd.rebuild(hive.data(), hive.size());
  CHECK(n == 8192);
  auto hdr = BcdAnalyzer::read_regf(hive.data(), n);
  CHECK(hdr.valid);
  CHECK(hdr.checksum_ok);
  CHECK(BcdAnalyzer::sequences_match(hive.data(), n));
}

TEST_CASE("help documents the Secure Boot panels") {
  HelpPanel help;
  bool saw_esp = false, saw_nvram = false, saw_db = false, saw_bcd = false;
  for (kstd::usize i = 0; i < help.count(); ++i) {
    const auto *t = help.topic(i);
    if (std::string(t->title) == "ESP binaries") saw_esp = true;
    if (std::string(t->title) == "NVRAM keys") saw_nvram = true;
    if (std::string(t->title) == "db analyzer") saw_db = true;
    if (std::string(t->title) == "BCD analyzer") saw_bcd = true;
  }
  CHECK(saw_esp);
  CHECK(saw_nvram);
  CHECK(saw_db);
  CHECK(saw_bcd);
}
