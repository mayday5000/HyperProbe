/**
 * @file    GdbStub.hpp
 * @brief   Freestanding GDB Remote Serial Protocol (RSP) packet codec and
 *          session state machine for Ring -1 debugging over COM2 / debugcon.
 *
 * Host-testable with pluggable I/O and memory callbacks; zero heap allocation.
 * Supports: ?, qSupported, g, G, m, M, c, s, Z0, z0, k.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#pragma once
#include <kstd/base.hpp>

namespace hp::gdb {

using kstd::u16;
using kstd::u32;
using kstd::u64;
using kstd::u8;
using kstd::usize;

/** Minimal register view matching x86-64 GDB 'g'/'G' packet order (17 qwords + 7 dwords). */
struct RegFile {
  u64 rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp;
  u64 r8, r9, r10, r11, r12, r13, r14, r15;
  u64 rip;
  u32 eflags, cs, ss, ds, es, fs, gs;
};

enum class Action : u8 {
  Stay = 0,     /**< remain in stub waiting for next packet */
  Continue = 1, /**< 'c' or 'k' -> resume guest */
  Step = 2,     /**< 's' -> arm single-step (MTF / TF) and resume */
};

struct BreakpointSlot {
  u64  addr      = 0;
  u8   orig_byte = 0;
  bool active    = false;
};

struct MemHooks {
  bool (*read) (void *ctx, u64 addr, u8 *out, usize len) noexcept = nullptr;
  bool (*write) (void *ctx, u64 addr, const u8 *in, usize len) noexcept = nullptr;
  void *ctx = nullptr;
};

inline constexpr usize kMaxBreakpoints = 16;
inline constexpr usize kMaxPacketBuf   = 1024;

/** Compute 8-bit RSP checksum (sum of payload bytes mod 256). */
constexpr u8 rsp_checksum (const char *payload, usize len) noexcept
{
  u8 sum = 0;
  for (usize i = 0; i < len; ++i) sum = static_cast<u8> (sum + static_cast<u8> (payload[i]));
  return sum;
}

inline int hex_nibble (char c) noexcept
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

inline char to_hex (u8 nib) noexcept
{
  constexpr char kHex[] = "0123456789abcdef";
  return kHex[nib & 0xFu];
}

/** Frame payload into `$<payload>#<cc>` in @p out; returns length or 0 if too small. */
inline usize rsp_frame (const char *payload, usize payload_len, char *out, usize out_cap) noexcept
{
  if (!out || payload_len + 4 >= out_cap) return 0;
  usize p = 0;
  out[p++] = '$';
  for (usize i = 0; i < payload_len; ++i) out[p++] = payload[i];
  const u8 cs = rsp_checksum (payload, payload_len);
  out[p++] = '#';
  out[p++] = to_hex (static_cast<u8> (cs >> 4));
  out[p++] = to_hex (static_cast<u8> (cs & 0xFu));
  out[p]   = '\0';
  return p;
}

/** Validate and extract payload from `$<payload>#<cc>`. Returns payload length or -1 if invalid. */
inline int rsp_unframe (const char *pkt, usize pkt_len, char *payload_out, usize payload_cap) noexcept
{
  if (!pkt || !payload_out || pkt_len < 4) return -1;
  usize start = 0;
  while (start < pkt_len && pkt[start] != '$') ++start;
  if (start >= pkt_len) return -1;
  usize hash = start + 1;
  while (hash < pkt_len && pkt[hash] != '#') ++hash;
  if (hash + 2 >= pkt_len) return -1;

  const int hi = hex_nibble (pkt[hash + 1]);
  const int lo = hex_nibble (pkt[hash + 2]);
  if (hi < 0 || lo < 0) return -1;
  const u8 want = static_cast<u8> ((hi << 4) | lo);

  const usize plen = hash - (start + 1);
  if (plen >= payload_cap) return -1;

  const u8 got = rsp_checksum (pkt + start + 1, plen);
  if (got != want) return -1;

  for (usize i = 0; i < plen; ++i) payload_out[i] = pkt[start + 1 + i];
  payload_out[plen] = '\0';
  return static_cast<int> (plen);
}

class Session {
public:
  constexpr Session () noexcept = default;

  void reset () noexcept
  {
    for (usize i = 0; i < kMaxBreakpoints; ++i) bp_[i] = BreakpointSlot{};
  }

  usize active_breakpoints () const noexcept
  {
    usize n = 0;
    for (usize i = 0; i < kMaxBreakpoints; ++i)
      if (bp_[i].active) ++n;
    return n;
  }

  /**
   * @brief Process one decoded RSP command payload and write the unframed
   *        reply payload into @p reply_out (null-terminated).
   */
  Action handle_command (const char *cmd, usize cmd_len, RegFile &regs, const MemHooks &mem,
                         char *reply_out, usize reply_cap) noexcept
  {
    if (!reply_out || reply_cap < 8) return Action::Stay;
    reply_out[0] = '\0';
    if (!cmd || cmd_len == 0) return Action::Stay;

    const auto set_str = [&] (const char *s) noexcept {
      usize i = 0;
      while (s[i] && i + 1 < reply_cap) { reply_out[i] = s[i]; ++i; }
      reply_out[i] = '\0';
    };

    if (cmd[0] == '?') {
      set_str ("S05");
      return Action::Stay;
    }

    if (cmd_len >= 10 && cmd[0] == 'q' && cmd[1] == 'S' && cmd[2] == 'u') {
      set_str ("PacketSize=3ff;swbreak+");
      return Action::Stay;
    }

    if (cmd[0] == 'g' && cmd_len == 1) {
      encode_regs (regs, reply_out, reply_cap);
      return Action::Stay;
    }

    if (cmd[0] == 'G') {
      set_str (decode_regs (cmd + 1, cmd_len - 1, regs) ? "OK" : "E01");
      return Action::Stay;
    }

    if (cmd[0] == 'm') {
      u64 addr = 0, len = 0;
      if (!parse_two_hex (cmd + 1, cmd_len - 1, ',', addr, len) || len > 256 || !mem.read) {
        set_str ("E01");
        return Action::Stay;
      }
      u8 buf[256]{};
      if (!mem.read (mem.ctx, addr, buf, static_cast<usize> (len))) {
        set_str ("E14");
        return Action::Stay;
      }
      usize pos = 0;
      for (usize i = 0; i < static_cast<usize> (len) && pos + 2 < reply_cap; ++i) {
        reply_out[pos++] = to_hex (static_cast<u8> (buf[i] >> 4));
        reply_out[pos++] = to_hex (static_cast<u8> (buf[i] & 0xFu));
      }
      reply_out[pos] = '\0';
      return Action::Stay;
    }

    if (cmd[0] == 'M') {
      /* M<addr>,<len>:<hexbytes> */
      usize colon = 0;
      while (colon < cmd_len && cmd[colon] != ':') ++colon;
      u64 addr = 0, len = 0;
      if (colon >= cmd_len || !parse_two_hex (cmd + 1, colon - 1, ',', addr, len) ||
          len > 256 || !mem.write || (cmd_len - colon - 1) < len * 2) {
        set_str ("E01");
        return Action::Stay;
      }
      u8 buf[256]{};
      for (usize i = 0; i < static_cast<usize> (len); ++i) {
        const int hi = hex_nibble (cmd[colon + 1 + i * 2]);
        const int lo = hex_nibble (cmd[colon + 1 + i * 2 + 1]);
        if (hi < 0 || lo < 0) { set_str ("E01"); return Action::Stay; }
        buf[i] = static_cast<u8> ((hi << 4) | lo);
      }
      set_str (mem.write (mem.ctx, addr, buf, static_cast<usize> (len)) ? "OK" : "E14");
      return Action::Stay;
    }

    if ((cmd[0] == 'Z' || cmd[0] == 'z') && cmd_len > 3 && cmd[1] == '0' && cmd[2] == ',') {
      u64 addr = 0, kind = 0;
      if (!parse_two_hex (cmd + 3, cmd_len - 3, ',', addr, kind)) {
        set_str ("E01");
        return Action::Stay;
      }
      const bool ok = (cmd[0] == 'Z') ? add_bp (addr, mem) : remove_bp (addr, mem);
      set_str (ok ? "OK" : "E02");
      return Action::Stay;
    }

    if (cmd[0] == 'c') return Action::Continue;
    if (cmd[0] == 's') return Action::Step;
    if (cmd[0] == 'k' || cmd[0] == 'D') {
      set_str ("OK");
      return Action::Continue;
    }

    /* Unknown command: empty reply per RSP spec. */
    reply_out[0] = '\0';
    return Action::Stay;
  }

private:
  BreakpointSlot bp_[kMaxBreakpoints]{};

  static bool parse_hex_u64 (const char *s, usize len, u64 &out) noexcept
  {
    if (len == 0) return false;
    u64 v = 0;
    for (usize i = 0; i < len; ++i) {
      const int n = hex_nibble (s[i]);
      if (n < 0) return false;
      v = (v << 4) | u64 (n);
    }
    out = v;
    return true;
  }

  static bool parse_two_hex (const char *s, usize len, char sep, u64 &a, u64 &b) noexcept
  {
    usize mid = 0;
    while (mid < len && s[mid] != sep) ++mid;
    if (mid == 0 || mid + 1 >= len) return false;
    return parse_hex_u64 (s, mid, a) && parse_hex_u64 (s + mid + 1, len - mid - 1, b);
  }

  static void append_le (char *out, usize cap, usize &pos, u64 val, usize bytes) noexcept
  {
    for (usize i = 0; i < bytes && pos + 2 < cap; ++i) {
      const u8 b = static_cast<u8> ((val >> (i * 8)) & 0xFFu);
      out[pos++] = to_hex (static_cast<u8> (b >> 4));
      out[pos++] = to_hex (static_cast<u8> (b & 0xFu));
    }
  }

  static bool read_le (const char *in, usize len, usize &pos, u64 &val, usize bytes) noexcept
  {
    if (pos + bytes * 2 > len) return false;
    u64 v = 0;
    for (usize i = 0; i < bytes; ++i) {
      const int hi = hex_nibble (in[pos++]);
      const int lo = hex_nibble (in[pos++]);
      if (hi < 0 || lo < 0) return false;
      v |= u64 ((hi << 4) | lo) << (i * 8);
    }
    val = v;
    return true;
  }

  static void encode_regs (const RegFile &r, char *out, usize cap) noexcept
  {
    usize p = 0;
    const u64 q[17] = {r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
                       r.r8,  r.r9,  r.r10, r.r11, r.r12, r.r13, r.r14, r.r15, r.rip};
    for (u64 v : q) append_le (out, cap, p, v, 8);
    const u32 d[7] = {r.eflags, r.cs, r.ss, r.ds, r.es, r.fs, r.gs};
    for (u32 v : d) append_le (out, cap, p, v, 4);
    out[p] = '\0';
  }

  static bool decode_regs (const char *in, usize len, RegFile &r) noexcept
  {
    usize p = 0;
    u64  *q[17] = {&r.rax, &r.rbx, &r.rcx, &r.rdx, &r.rsi, &r.rdi, &r.rbp, &r.rsp,
                   &r.r8,  &r.r9,  &r.r10, &r.r11, &r.r12, &r.r13, &r.r14, &r.r15, &r.rip};
    for (u64 *dst : q) {
      if (!read_le (in, len, p, *dst, 8)) return false;
    }
    u32 *d[7] = {&r.eflags, &r.cs, &r.ss, &r.ds, &r.es, &r.fs, &r.gs};
    for (u32 *dst : d) {
      u64 tmp = 0;
      if (!read_le (in, len, p, tmp, 4)) return false;
      *dst = static_cast<u32> (tmp);
    }
    return true;
  }

  bool add_bp (u64 addr, const MemHooks &mem) noexcept
  {
    if (!mem.read || !mem.write) return false;
    for (usize i = 0; i < kMaxBreakpoints; ++i) {
      if (bp_[i].active && bp_[i].addr == addr) return true;
    }
    for (usize i = 0; i < kMaxBreakpoints; ++i) {
      if (!bp_[i].active) {
        u8 orig = 0;
        const u8 int3 = 0xCCu;
        if (!mem.read (mem.ctx, addr, &orig, 1)) return false;
        if (!mem.write (mem.ctx, addr, &int3, 1)) return false;
        bp_[i] = BreakpointSlot{addr, orig, true};
        return true;
      }
    }
    return false;
  }

  bool remove_bp (u64 addr, const MemHooks &mem) noexcept
  {
    if (!mem.write) return false;
    for (usize i = 0; i < kMaxBreakpoints; ++i) {
      if (bp_[i].active && bp_[i].addr == addr) {
        const bool ok = mem.write (mem.ctx, addr, &bp_[i].orig_byte, 1);
        bp_[i].active = false;
        return ok;
      }
    }
    return false;
  }
};

} // namespace hp::gdb
