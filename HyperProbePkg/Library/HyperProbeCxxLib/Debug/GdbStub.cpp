/**
 * @file    GdbStub.cpp
 * @brief   Firmware transport glue binding hp::gdb::Session to COM2 (0x2F8)
 *          or QEMU debugcon (0xE9) for live Ring -1 guest debugging.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#include "GdbStub.hpp"
#include "../Runtime/HpCxxBridge.hpp"
extern "C" {
#include <HyperProbe/MemView.h>
}

namespace hp::gdb {
namespace {

constexpr UINT16 kCom2Port     = 0x2F8u;
constexpr UINT16 kDebugconPort = 0x0E9u;

constinit Session g_session{};
constinit bool    g_com2_init = false;

void com2_init () noexcept
{
  if (g_com2_init) return;
  HpOut8 (kCom2Port + 1, 0x00);
  HpOut8 (kCom2Port + 3, 0x80);
  HpOut8 (kCom2Port + 0, 0x01); /* 115200 baud */
  HpOut8 (kCom2Port + 1, 0x00);
  HpOut8 (kCom2Port + 3, 0x03); /* 8N1 */
  HpOut8 (kCom2Port + 2, 0xC7);
  g_com2_init = true;
}

void put_ch (bool use_debugcon, char c) noexcept
{
  if (use_debugcon) {
    HpOut8 (kDebugconPort, static_cast<UINT8> (c));
    return;
  }
  com2_init ();
  for (UINTN t = 0; t < 100000; ++t) {
    if (HpIn8 (kCom2Port + 5) & 0x20) break;
    HpPause ();
  }
  HpOut8 (kCom2Port, static_cast<UINT8> (c));
}

bool get_ch (bool use_debugcon, char &c) noexcept
{
  if (use_debugcon) return false; /* debugcon is output-only */
  com2_init ();
  if ((HpIn8 (kCom2Port + 5) & 0x01) == 0) return false;
  c = static_cast<char> (HpIn8 (kCom2Port));
  return true;
}

bool mem_read_hook (void *ctx, u64 addr, u8 *out, usize len) noexcept
{
  auto *acc = static_cast<HP_MEM_ACCESSOR *> (ctx);
  if (!acc || !acc->ReadPhys) return false;
  return acc->ReadPhys (acc, addr, out, len) != FALSE;
}

bool mem_write_hook (void *, u64 addr, const u8 *in, usize len) noexcept
{
  return HpSafeCopy (reinterpret_cast<void *> (static_cast<kstd::uptr> (addr)), in, len) != FALSE;
}

void copy_from_guest (const HP_GUEST_STATE &g, RegFile &r) noexcept
{
  r.rax = g.Gpr.Rax; r.rbx = g.Gpr.Rbx; r.rcx = g.Gpr.Rcx; r.rdx = g.Gpr.Rdx;
  r.rsi = g.Gpr.Rsi; r.rdi = g.Gpr.Rdi; r.rbp = g.Gpr.Rbp; r.rsp = g.Gpr.Rsp;
  r.r8  = g.Gpr.R8;  r.r9  = g.Gpr.R9;  r.r10 = g.Gpr.R10; r.r11 = g.Gpr.R11;
  r.r12 = g.Gpr.R12; r.r13 = g.Gpr.R13; r.r14 = g.Gpr.R14; r.r15 = g.Gpr.R15;
  r.rip = g.Rip;
  r.eflags = static_cast<u32> (g.Rflags);
  r.cs = g.Cs; r.ss = g.Ss; r.ds = g.Ds; r.es = g.Es; r.fs = g.Fs; r.gs = g.Gs;
}

void copy_to_guest (const RegFile &r, HP_GUEST_STATE &g) noexcept
{
  g.Gpr.Rax = r.rax; g.Gpr.Rbx = r.rbx; g.Gpr.Rcx = r.rcx; g.Gpr.Rdx = r.rdx;
  g.Gpr.Rsi = r.rsi; g.Gpr.Rdi = r.rdi; g.Gpr.Rbp = r.rbp; g.Gpr.Rsp = r.rsp;
  g.Gpr.R8  = r.r8;  g.Gpr.R9  = r.r9;  g.Gpr.R10 = r.r10; g.Gpr.R11 = r.r11;
  g.Gpr.R12 = r.r12; g.Gpr.R13 = r.r13; g.Gpr.R14 = r.r14; g.Gpr.R15 = r.r15;
  g.Rip    = r.rip;
  g.Rflags = (g.Rflags & ~0xFFFFFFFFull) | r.eflags;
}

void send_packet (bool use_debugcon, const char *payload) noexcept
{
  char  frame[kMaxPacketBuf];
  usize plen = 0;
  while (payload[plen]) ++plen;
  const usize flen = rsp_frame (payload, plen, frame, sizeof (frame));
  for (usize i = 0; i < flen; ++i) put_ch (use_debugcon, frame[i]);
}

} // namespace

/** Enter the serial GDB stub loop; returns Action::Step or Action::Continue. */
Action run_stub (HP_GUEST_STATE &guest, HP_MEM_ACCESSOR *mem_acc, bool use_debugcon) noexcept
{
  RegFile regs{};
  copy_from_guest (guest, regs);
  MemHooks hooks{&mem_read_hook, &mem_write_hook, mem_acc};

  send_packet (use_debugcon, "S05");
  if (use_debugcon) return Action::Continue;

  char pkt[kMaxPacketBuf];
  char cmd[kMaxPacketBuf];
  char reply[kMaxPacketBuf];

  for (;;) {
    usize n = 0;
    char  c = 0;
    /* Wait for '$' start-of-packet. */
    for (;;) {
      if (!get_ch (false, c)) { HpPause (); continue; }
      if (c == '$') { pkt[n++] = c; break; }
      if (c == 0x03) { send_packet (false, "S02"); }
    }
    /* Read until '#cc'. */
    usize after_hash = 0;
    bool  saw_hash   = false;
    while (n + 1 < sizeof (pkt)) {
      if (!get_ch (false, c)) { HpPause (); continue; }
      pkt[n++] = c;
      if (saw_hash) {
        if (++after_hash >= 2) break;
      } else if (c == '#') {
        saw_hash = true;
      }
    }
    pkt[n] = '\0';

    const int clen = rsp_unframe (pkt, n, cmd, sizeof (cmd));
    if (clen < 0) {
      put_ch (false, '-');
      continue;
    }
    put_ch (false, '+');

    const Action act = g_session.handle_command (cmd, static_cast<usize> (clen), regs, hooks, reply, sizeof (reply));
    if (reply[0] != '\0' || act == Action::Stay) send_packet (false, reply);
    if (act != Action::Stay) {
      copy_to_guest (regs, guest);
      return act;
    }
  }
}

} // namespace hp::gdb
