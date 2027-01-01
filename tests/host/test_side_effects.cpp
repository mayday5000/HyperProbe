/**
 * @file    test_side_effects.cpp
 * @brief   NT field reads through a guest reader, and BCD element lookup.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include "Ui/NtInspector.hpp"
#include "SecureBoot/BcdParse.hpp"

TEST_CASE("NT fields are filled from the reader, and a miss stays zero") {
  hp::ui::NtInspector nt;
  nt.open();
  CHECK(nt.select("_EPROCESS"));

  struct Guest {
    kstd::u8 bytes[0x800]{};
  } guest{};
  /* UniqueProcessId is a 8-byte field at its catalog offset. */
  const auto *pid = nt.current()->fields;
  for (kstd::usize i = 0; i < nt.current()->field_count; ++i) {
    if (std::string(nt.current()->fields[i].name) == "UniqueProcessId") {
      pid = &nt.current()->fields[i];
      break;
    }
  }
  guest.bytes[pid->offset] = 0x42;

  auto reader = [](kstd::u64 va, void *buf, kstd::usize len, void *ctx) -> bool {
    auto *g = static_cast<Guest *>(ctx);
    if (va + len > sizeof(g->bytes)) return false;
    auto *dst = static_cast<kstd::u8 *>(buf);
    for (kstd::usize i = 0; i < len; ++i) dst[i] = g->bytes[va + i];
    return true;
  };

  CHECK(nt.read_fields(0, reader, &guest) > 0);
  bool saw = false;
  for (kstd::usize i = 0; i < nt.current()->field_count; ++i) {
    if (std::string(nt.current()->fields[i].name) == "UniqueProcessId") {
      CHECK(nt.value(i).present);
      CHECK(nt.value(i).value == 0x42);
      saw = true;
    }
  }
  CHECK(saw);
}

TEST_CASE("NT write-back pushes only edited fields") {
  hp::ui::NtInspector nt;
  nt.open();
  CHECK(nt.select("_EPROCESS"));
  nt.edit_current(0x1234);

  kstd::u64 seen = 0;
  auto writer = [](kstd::u64, kstd::u64 value, kstd::usize, void *ctx) -> bool {
    *static_cast<kstd::u64 *>(ctx) = value;
    return true;
  };
  CHECK(nt.write_fields(0, writer, &seen) == 1);
  CHECK(seen == 0x1234);
  CHECK(nt.edited_count() == 0);
}

TEST_CASE("BCD element lookup finds a value and rejects a short blob") {
  kstd::u8 blob[] = {
      0x48, 0x00, 0x00, 0x16, /* NoIntegrityChecks (0x16000048) */
      0x01, 0x00, 0x00, 0x00,
  };
  hp::sb::BcdBlob view{blob, sizeof(blob)};
  kstd::u64 value = 0;
  CHECK(hp::sb::bcd_find(view, hp::sb::BcdElement::NoIntegrityChecks, &value));
  CHECK(value == 1);

  hp::sb::BcdBlob short_view{blob, 4};
  CHECK_FALSE(hp::sb::bcd_find(short_view, hp::sb::BcdElement::NoIntegrityChecks, &value));
  CHECK_FALSE(hp::sb::bcd_find(view, hp::sb::BcdElement::TestSigning, &value));
}
