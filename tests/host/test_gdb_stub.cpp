/**
 * @file    test_gdb_stub.cpp
 * @brief   Host tests for freestanding GDB Remote Serial Protocol (RSP)
 *          packet framing, checksum validation, x86-64 register read/write,
 *          memory access, software INT3 breakpoint save/restore, and step/resume.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"

#include "Debug/GdbStub.hpp"

#include <cstring>
#include <string>
#include <vector>

using namespace hp::gdb;

namespace {

struct MockMem {
  std::vector<u8> ram;
  u64             base = 0x100000ull;

  static bool read (void *ctx, u64 addr, u8 *out, usize len) noexcept
  {
    auto *m = static_cast<MockMem *> (ctx);
    if (addr < m->base || (addr - m->base) + len > m->ram.size ()) return false;
    std::memcpy (out, m->ram.data () + (addr - m->base), len);
    return true;
  }

  static bool write (void *ctx, u64 addr, const u8 *in, usize len) noexcept
  {
    auto *m = static_cast<MockMem *> (ctx);
    if (addr < m->base || (addr - m->base) + len > m->ram.size ()) return false;
    std::memcpy (m->ram.data () + (addr - m->base), in, len);
    return true;
  }
};

} // namespace

TEST_CASE("RSP framing and unframing validates checksums and rejects corrupt packets") {
  char framed[64]{};
  char payload[64]{};

  const usize flen = rsp_frame("S05", 3, framed, sizeof(framed));
  CHECK(flen == 7);
  CHECK(std::string(framed) == "$S05#b8");

  const int plen = rsp_unframe(framed, flen, payload, sizeof(payload));
  CHECK(plen == 3);
  CHECK(std::string(payload) == "S05");

  /* Flip checksum -> must reject. */
  framed[flen - 1] = '0';
  CHECK(rsp_unframe(framed, flen, payload, sizeof(payload)) == -1);
  CHECK(rsp_unframe("$abc#z", 6, payload, sizeof(payload)) == -1);
  CHECK(rsp_unframe("", 0, payload, sizeof(payload)) == -1);
}

TEST_CASE("GDB session handles register round-trip, memory read/write, INT3 breakpoints, and stepping") {
  Session s;
  RegFile regs{};
  regs.rax    = 0x1122334455667788ull;
  regs.rip    = 0xFFFFFFFF81000000ull;
  regs.eflags = 0x00000246u;
  regs.cs     = 0x10u;

  MockMem  mem{std::vector<u8>(64, 0x90u), 0x100000ull};
  mem.ram[0] = 0x55;
  mem.ram[1] = 0x48;
  mem.ram[2] = 0x89;
  mem.ram[3] = 0xE5;
  MemHooks hooks{&MockMem::read, &MockMem::write, &mem};

  char reply[1024]{};
  CHECK(s.handle_command("?", 1, regs, hooks, reply, sizeof(reply)) == Action::Stay);
  CHECK(std::string(reply) == "S05");

  CHECK(s.handle_command("qSupported", 10, regs, hooks, reply, sizeof(reply)) == Action::Stay);
  CHECK(std::string(reply).find("swbreak+") != std::string::npos);

  /* Read all registers ('g'), then write them back ('G') into a cleared RegFile. */
  CHECK(s.handle_command("g", 1, regs, hooks, reply, sizeof(reply)) == Action::Stay);
  std::string g_cmd = std::string("G") + reply;
  RegFile     regs2{};
  CHECK(s.handle_command(g_cmd.c_str(), g_cmd.size(), regs2, hooks, reply, sizeof(reply)) == Action::Stay);
  CHECK(std::string(reply) == "OK");
  CHECK(regs2.rax == regs.rax);
  CHECK(regs2.rip == regs.rip);
  CHECK(regs2.eflags == regs.eflags);
  CHECK(regs2.cs == regs.cs);

  /* Memory read ('m') & write ('M'). */
  CHECK(s.handle_command("m100000,4", 9, regs, hooks, reply, sizeof(reply)) == Action::Stay);
  CHECK(std::string(reply) == "554889e5");
  CHECK(s.handle_command("M100004,2:cafe", 14, regs, hooks, reply, sizeof(reply)) == Action::Stay);
  CHECK(std::string(reply) == "OK");
  CHECK(mem.ram[4] == 0xCA);
  CHECK(mem.ram[5] == 0xFE);

  /* Out-of-bounds memory read returns E14 cleanly. */
  CHECK(s.handle_command("mdeadbeef,4", 11, regs, hooks, reply, sizeof(reply)) == Action::Stay);
  CHECK(std::string(reply) == "E14");

  /* Software INT3 breakpoint install ('Z0') and restore ('z0'). */
  CHECK(s.handle_command("Z0,100000,1", 11, regs, hooks, reply, sizeof(reply)) == Action::Stay);
  CHECK(std::string(reply) == "OK");
  CHECK(mem.ram[0] == 0xCC);
  CHECK(s.active_breakpoints() == 1);

  CHECK(s.handle_command("z0,100000,1", 11, regs, hooks, reply, sizeof(reply)) == Action::Stay);
  CHECK(std::string(reply) == "OK");
  CHECK(mem.ram[0] == 0x55);
  CHECK(s.active_breakpoints() == 0);

  /* Single-step ('s') and continue ('c'). */
  CHECK(s.handle_command("s", 1, regs, hooks, reply, sizeof(reply)) == Action::Step);
  CHECK(s.handle_command("c", 1, regs, hooks, reply, sizeof(reply)) == Action::Continue);
}
