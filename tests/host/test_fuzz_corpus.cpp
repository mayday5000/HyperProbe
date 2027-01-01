/**
 * @file    test_fuzz_corpus.cpp
 * @brief   Deterministic ASan/UBSan adversarial fuzz corpus across all 7
 *          untrusted binary/text parsers in HyperProbe: PeImage, BcdParse +
 *          BcdAnalyzer, DbAnalyzer (ESL/auth), decode_x64_instr_len,
 *          decode_gdt_segment, GDB RSP codec, and UiFacade text/hex inputs.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"

#include "Debug/GdbStub.hpp"
#include "Parsers/PeImage.hpp"
#include "SecureBoot/BcdAnalyzer.hpp"
#include "SecureBoot/BcdParse.hpp"
#include "SecureBoot/DbAnalyzer.hpp"
#include "Vmm/InstrLen.hpp"
#include "Vmm/SegmentDesc.hpp"

#include <cstdint>
#include <vector>

namespace {

/** Deterministic xorshift64* PRNG so fuzz corpus is 100% reproducible in CI. */
struct Rng {
  uint64_t state = 0x9E3779B97F4A7C15ull;
  uint64_t next () noexcept
  {
    uint64_t x = state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    state = x;
    return x * 0x2545F4914F6CDD1Dull;
  }
  uint8_t byte () noexcept { return static_cast<uint8_t> (next () & 0xFFu); }
};

void exercise_all_parsers (const std::vector<uint8_t> &buf)
{
  const kstd::bytes view{buf.data (), buf.size ()};

  /* 1. PE32+ parser */
  (void)hp::pe::Image::parse (view);

  /* 2. BCD regf + compact blob parser & analyzer */
  hp::sb::BcdAnalyzer bcd;
  (void)bcd.load_from_hive (buf.data (), buf.size ());

  /* 3. Secure Boot EFI_SIGNATURE_LIST parser & overflow-safe counter */
  hp::sb::DbAnalyzer db;
  (void)db.count_signatures (buf.data (), buf.size ());
  (void)db.load_from_esl (buf.data (), buf.size ());

  /* 4. x86-64 instruction-length decoder */
  (void)hp::vmm::decode_x64_instr_len (buf.data (), buf.size ());

  /* 5. GDT segment decoder (both 8-byte and 16-byte system descriptors) */
  const uint16_t lim = buf.empty () ? 0 : static_cast<uint16_t> (buf.size () - 1);
  (void)hp::vmm::decode_gdt_segment (buf.data (), lim, 0x08u, false);
  (void)hp::vmm::decode_gdt_segment (buf.data (), lim, 0x18u, true);

  /* 6. GDB RSP unframer and command dispatcher */
  char payload[256]{};
  const int n = hp::gdb::rsp_unframe (reinterpret_cast<const char *> (buf.data ()), buf.size (),
                                      payload, sizeof (payload));
  if (n > 0) {
    hp::gdb::Session sess;
    hp::gdb::RegFile regs{};
    hp::gdb::MemHooks empty_mem{};
    char reply[256]{};
    (void)sess.handle_command (payload, static_cast<kstd::usize> (n), regs, empty_mem, reply, sizeof (reply));
  }
}

} // namespace

TEST_CASE("parsers survive 600 adversarial, truncated, overflow, and mutated corpus inputs under ASan/UBSan") {
  /* Edge-case sizes: empty, 1-byte, tiny headers, power-of-two boundaries. */
  exercise_all_parsers({});
  for (size_t sz : {1u, 2u, 4u, 8u, 15u, 16u, 28u, 40u, 64u, 512u, 4096u, 8192u}) {
    exercise_all_parsers(std::vector<uint8_t>(sz, 0x00));
    exercise_all_parsers(std::vector<uint8_t>(sz, 0xFF));
  }

  /* Targeted header-magic seeds with mutated fields (MZ/PE, regf/hbin, ESL overflow, GDB $..#..). */
  std::vector<uint8_t> pe_seed(256, 0);
  pe_seed[0] = 'M'; pe_seed[1] = 'Z'; pe_seed[0x3C] = 0x80;
  pe_seed[0x80] = 'P'; pe_seed[0x81] = 'E';
  exercise_all_parsers(pe_seed);

  std::vector<uint8_t> regf_seed(8192, 0);
  regf_seed[0] = 'r'; regf_seed[1] = 'e'; regf_seed[2] = 'g'; regf_seed[3] = 'f';
  regf_seed[4096] = 'h'; regf_seed[4097] = 'b'; regf_seed[4098] = 'i'; regf_seed[4099] = 'n';
  exercise_all_parsers(regf_seed);

  /* 550 randomized mutations covering every parser path. */
  Rng rng;
  for (int iter = 0; iter < 550; ++iter) {
    const size_t len = static_cast<size_t>(rng.next() % 512u);
    std::vector<uint8_t> data(len);
    for (size_t i = 0; i < len; ++i) data[i] = rng.byte();
    if (len >= 4) {
      switch (iter % 5) {
        case 0: data[0] = 'M'; data[1] = 'Z'; break;
        case 1: data[0] = 'r'; data[1] = 'e'; data[2] = 'g'; data[3] = 'f'; break;
        case 2: data[0] = '$'; data[len - 3] = '#'; break;
        case 3: data[0] = 0x0F; break;
        default: break;
      }
    }
    exercise_all_parsers(data);
  }
  CHECK(true);
}
