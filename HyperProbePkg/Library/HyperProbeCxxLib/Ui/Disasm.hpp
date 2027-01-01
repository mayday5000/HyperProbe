/**
 * @file    Disasm.hpp
 * @brief   Host-side x86-64 disassembler backed by Capstone.
 *
 * The firmware records raw bytes. This wrapper turns them into a length
 * and a mnemonic for the host tests and the UI trace. Capstone handles
 * prefixes, REX, ModR/M, SIB, displacements and immediates; the caller
 * does not.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <capstone/capstone.h>
#include <string>

namespace hp::ui {

/** One decoded instruction. */
struct Insn {
  bool valid = false;
  unsigned length = 0;
  std::string mnemonic;
  std::string operands;
};

/**
 * @brief Decode one instruction at @p bytes. Returns an invalid Insn when
 *        the buffer is empty or Capstone rejects it.
 */
inline Insn disasm_one(const uint8_t *bytes, size_t len) noexcept
{
  Insn out;
  if (bytes == nullptr || len == 0) return out;
  csh handle = 0;
  if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) return out;
  cs_insn *insn = nullptr;
  const size_t n = cs_disasm(handle, bytes, len, 0, 1, &insn);
  if (n == 1 && insn != nullptr) {
    out.valid = true;
    out.length = insn[0].size;
    out.mnemonic = insn[0].mnemonic;
    out.operands = insn[0].op_str;
  }
  if (insn != nullptr) cs_free(insn, n);
  cs_close(&handle);
  return out;
}

} // namespace hp::ui
