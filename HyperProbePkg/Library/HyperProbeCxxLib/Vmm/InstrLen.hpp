/**
 * @file    InstrLen.hpp
 * @brief   Freestanding, zero-allocation x86-64 instruction-length decoder
 *          for VM-exit RIP advancement on AMD CPUs / QEMU TCG without NRIPS.
 *
 * Covers legacy prefixes, REX (0x40..0x4F), 1/2/3-byte opcodes (0F, 0F 38,
 * 0F 3A), ModR/M + SIB + disp8/disp32, and immediates for all VM-exiting
 * x86-64 instructions (CPUID, RDMSR, WRMSR, VMCALL, VMMCALL, XSETBV, HLT,
 * IN/OUT/INS/OUTS, MOV CRx/DRx, RDTSC/RDTSCP, INVD/WBINVD, INT n, etc.).
 *
 * Spec: Intel SDM Vol. 2A Chapter 2 (Instruction Format).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#pragma once
#include <kstd/base.hpp>

namespace hp::vmm {

using kstd::u32;
using kstd::u8;
using kstd::usize;

/** Decode the byte length of one 64-bit x86-64 instruction (1..15, or 0 on invalid/truncated). */
inline u8 decode_x64_instr_len (const u8 *code, usize max_len) noexcept
{
  if (!code || max_len == 0) return 0;
  const usize cap = max_len > 15 ? 15 : max_len;
  usize       p   = 0;

  bool has_66  = false;
  bool has_67  = false;
  bool has_rex = false;
  u8   rex     = 0;

  /* 1. Legacy prefixes + REX prefix. */
  while (p < cap) {
    const u8 b = code[p];
    if (b == 0xF0 || b == 0xF2 || b == 0xF3 ||
        b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) {
      ++p;
      continue;
    }
    if (b == 0x66) { has_66 = true; ++p; continue; }
    if (b == 0x67) { has_67 = true; ++p; continue; }
    if (b >= 0x40 && b <= 0x4F) { has_rex = true; rex = b; ++p; break; }
    break;
  }

  if (p >= cap) return 0;

  const auto parse_modrm = [&] (usize pos) noexcept -> usize {
    if (pos >= cap) return 0;
    const u8 modrm = code[pos++];
    const u8 mod   = (modrm >> 6) & 3u;
    const u8 rm    = modrm & 7u;
    if (mod == 3u) return pos;

    if (has_67) {
      /* 32-bit addressing in 64-bit mode still uses SIB when rm == 4. */
      if (rm == 4u) {
        if (pos >= cap) return 0;
        const u8 sib = code[pos++];
        if (mod == 0u && (sib & 7u) == 5u) pos += 4;
      } else if (mod == 0u && rm == 5u) {
        pos += 4;
      }
    } else {
      if (rm == 4u) {
        if (pos >= cap) return 0;
        const u8 sib = code[pos++];
        if (mod == 0u && (sib & 7u) == 5u) pos += 4;
      } else if (mod == 0u && rm == 5u) {
        pos += 4; /* RIP-relative disp32 */
      }
    }

    if (mod == 1u) pos += 1;
    else if (mod == 2u) pos += 4;
    return pos <= cap ? pos : 0;
  };

  const u8 op = code[p++];

  /* 2. Two-byte and three-byte opcodes (0x0F ...). */
  if (op == 0x0F) {
    if (p >= cap) return 0;
    const u8 op2 = code[p++];

    /* 0x0F 0x01: VMCALL (C1), VMLAUNCH (C2), VMRESUME (C3), VMXOFF (C4),
       VMRUN (D8), VMMCALL (D9), VMLOAD (DA), VMSAVE (DB), STGI (DC), CLGI (DD),
       XGETBV (D0), XSETBV (D1), RDTSCP (F9), INVLPG / SGDT / SIDT / LGDT / LIDT. */
    if (op2 == 0x01) {
      const usize next = parse_modrm (p);
      return next ? static_cast<u8> (next) : 0;
    }

    /* 0x0F 0x20..0x23: MOV CRx / DRx (always ModR/M with mod=3, 3 bytes + prefixes). */
    if (op2 >= 0x20 && op2 <= 0x23) {
      const usize next = parse_modrm (p);
      return next ? static_cast<u8> (next) : 0;
    }

    /* 0x0F 0x06 CLTS, 0x0F 0x08 INVD, 0x0F 0x09 WBINVD, 0x0F 0x0B UD2,
       0x0F 0x30 WRMSR, 0x0F 0x31 RDTSC, 0x0F 0x32 RDMSR, 0x0F 0x33 RDPMC,
       0x0F 0xA2 CPUID, 0x0F 0xAA RSM, 0x0F 0x05 SYSCALL, 0x0F 0x07 SYSRET. */
    if (op2 == 0x05 || op2 == 0x06 || op2 == 0x07 || op2 == 0x08 || op2 == 0x09 ||
        op2 == 0x0B || op2 == 0x30 || op2 == 0x31 || op2 == 0x32 || op2 == 0x33 ||
        op2 == 0xA2 || op2 == 0xAA) {
      return static_cast<u8> (p);
    }

    /* 0x0F 0x38 / 0x0F 0x3A three-byte opcodes (INVEPT, INVVPID, INVPCID, etc.). */
    if (op2 == 0x38 || op2 == 0x3A) {
      if (p >= cap) return 0;
      ++p; /* third opcode byte */
      usize next = parse_modrm (p);
      if (!next) return 0;
      if (op2 == 0x3A) next += 1; /* 0F 3A always has imm8 */
      return next <= cap ? static_cast<u8> (next) : 0;
    }

    /* 0x0F 0x78 VMREAD, 0x0F 0x79 VMWRITE, 0x0F 0xC7 VMXON/VMCLEAR/VMPTRLD. */
    if (op2 == 0x78 || op2 == 0x79 || op2 == 0xC7 || op2 == 0x00 || op2 == 0x02 || op2 == 0x03) {
      const usize next = parse_modrm (p);
      return next ? static_cast<u8> (next) : 0;
    }

    /* 0x0F 0x80..0x8F: Jcc rel32. */
    if (op2 >= 0x80 && op2 <= 0x8F) {
      return (p + 4 <= cap) ? static_cast<u8> (p + 4) : 0;
    }

    /* Default 0F xx with ModR/M. */
    const usize next = parse_modrm (p);
    return next ? static_cast<u8> (next) : 0;
  }

  /* 3. Single-byte instructions commonly seen at VM exits. */
  switch (op) {
    /* Zero-operand: NOP, HLT, INT3, IRET, INS/OUTS, IN/OUT DX, CLI, STI, PAUSE, RET. */
    case 0x6C: case 0x6D: case 0x6E: case 0x6F: /* INS/OUTS */
    case 0x90: case 0x9C: case 0x9D: case 0xC3: case 0xCC: case 0xCF:
    case 0xEC: case 0xED: case 0xEE: case 0xEF: /* IN/OUT DX */
    case 0xF4: case 0xFA: case 0xFB:            /* HLT, CLI, STI */
      return static_cast<u8> (p);

    /* Imm8: IN/OUT imm8, INT imm8, JMP rel8, Jcc rel8. */
    case 0xCD: case 0xE4: case 0xE5: case 0xE6: case 0xE7: case 0xEB:
      return (p + 1 <= cap) ? static_cast<u8> (p + 1) : 0;

    /* CALL/JMP rel32. */
    case 0xE8: case 0xE9:
      return (p + 4 <= cap) ? static_cast<u8> (p + 4) : 0;

    /* MOV r64/r32/r16, imm. */
    case 0xB8: case 0xB9: case 0xBA: case 0xBB: case 0xBC: case 0xBD: case 0xBE: case 0xBF: {
      const usize imm = (has_rex && (rex & 0x08u)) ? 8u : (has_66 ? 2u : 4u);
      return (p + imm <= cap) ? static_cast<u8> (p + imm) : 0;
    }

    default: {
      /* Fallback: ModR/M single-byte opcode. */
      const usize next = parse_modrm (p);
      return next ? static_cast<u8> (next) : 0;
    }
  }
}

/** Deterministic fallback length for well-known VM-exit reasons when bytes are unavailable. */
inline u8 fallback_exit_instr_len (u32 exit_reason) noexcept
{
  switch (exit_reason) {
    case 1:  return 2; /* CPUID (0F A2) */
    case 2:  return 2; /* MSR_READ (0F 32) */
    case 3:  return 2; /* MSR_WRITE (0F 30) */
    case 6:  return 3; /* HYPERCALL (0F 01 C1 / 0F 01 D9) */
    case 11: return 3; /* XSETBV (0F 01 D1) */
    case 14: return 1; /* HLT (F4) */
    default: return 0;
  }
}

} // namespace hp::vmm
