/**
 * @file    test_bcd_regf.cpp
 * @brief   Spec-compliant 8192-byte Windows BCD registry hive (regf + hbin)
 *          round-trip tests: header checksum, sequence numbers, nk/lf/vk cells,
 *          canonical BCD element IDs (0x16000048, 0x16000049, 0x16000009).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include "SecureBoot/BcdAnalyzer.hpp"
#include <vector>

using namespace hp::sb;

TEST_CASE("BcdAnalyzer builds a spec-compliant 8192-byte regf hive and round-trips") {
  BcdAnalyzer writer;
  BcdSettings s;
  s.no_integrity_checks = true;
  s.test_signing        = true;
  s.recovery_enabled    = false;
  writer.load (s);

  std::vector<kstd::u8> hive (BcdAnalyzer::kHiveSize, 0);
  CHECK (writer.rebuild (hive.data (), hive.size ()) == 8192);
  CHECK (writer.rebuild (hive.data (), 4096) == 0);

  auto hdr = BcdAnalyzer::read_regf (hive.data (), hive.size ());
  CHECK (hdr.valid);
  CHECK (hdr.major == 1);
  CHECK (hdr.minor == 3);
  CHECK (hdr.root_cell == 0x20);
  CHECK (hdr.bins_size == 4096);
  CHECK (hdr.checksum_ok);
  CHECK (BcdAnalyzer::sequences_match (hive.data (), hive.size ()));

  /* Verify hbin signature at 0x1000 and root nk cell at 0x1024. */
  CHECK (hive[0x1000] == 'h');
  CHECK (hive[0x1001] == 'b');
  CHECK (hive[0x1002] == 'i');
  CHECK (hive[0x1003] == 'n');

  auto root = BcdAnalyzer::read_key (hive.data (), hive.size (), 0x1024);
  CHECK (root.valid);
  CHECK (root.subkey_count == 1);

  /* Round-trip through BcdAnalyzer::load_from_hive and bcd_find. */
  BcdAnalyzer reader;
  CHECK (reader.load_from_hive (hive.data (), hive.size ()));
  CHECK (reader.settings ().no_integrity_checks == true);
  CHECK (reader.settings ().test_signing == true);
  CHECK (reader.settings ().recovery_enabled == false);

  /* Corrupt checksum must be rejected by load_from_hive. */
  hive[508] ^= 0xFF;
  CHECK_FALSE (reader.load_from_hive (hive.data (), hive.size ()));
}
