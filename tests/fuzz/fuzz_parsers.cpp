/**
 * @file    fuzz_parsers.cpp
 * @brief   libFuzzer entry point for continuous fuzzing of HyperProbe's
 *          binary parsers under AddressSanitizer + UndefinedBehaviorSanitizer.
 *
 * Build with:
 *   clang++ -std=c++20 -g -O1 -fno-exceptions -fno-rtti \
 *     -fsanitize=fuzzer,address,undefined \
 *     -IHyperProbePkg/Include -IHyperProbePkg/Library/HyperProbeCxxLib \
 *     tests/fuzz/fuzz_parsers.cpp tests/host/support.cpp \
 *     HyperProbePkg/Library/HyperProbeCxxLib/Parsers/PeImage.cpp \
 *     -o _out/fuzz_parsers
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#include "Debug/GdbStub.hpp"
#include "Parsers/PeImage.hpp"
#include "SecureBoot/BcdAnalyzer.hpp"
#include "SecureBoot/BcdParse.hpp"
#include "SecureBoot/DbAnalyzer.hpp"
#include "Vmm/InstrLen.hpp"
#include "Vmm/SegmentDesc.hpp"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  const kstd::bytes view{data, size};
  (void)hp::pe::Image::parse (view);

  hp::sb::BcdAnalyzer bcd;
  (void)bcd.load_from_hive (data, size);

  hp::sb::DbAnalyzer db;
  (void)db.count_signatures (data, size);
  (void)db.load_from_esl (data, size);

  (void)hp::vmm::decode_x64_instr_len (data, size);
  const uint16_t lim = size ? static_cast<uint16_t> (size - 1) : 0;
  (void)hp::vmm::decode_gdt_segment (data, lim, 0x08u, false);

  char payload[256]{};
  const int n = hp::gdb::rsp_unframe (reinterpret_cast<const char *> (data), size, payload, sizeof (payload));
  if (n > 0) {
    hp::gdb::Session sess;
    hp::gdb::RegFile regs{};
    hp::gdb::MemHooks empty{};
    char reply[256]{};
    (void)sess.handle_command (payload, static_cast<kstd::usize> (n), regs, empty, reply, sizeof (reply));
  }
  return 0;
}
