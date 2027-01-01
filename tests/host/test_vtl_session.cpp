/**
 * @file    test_vtl_session.cpp
 * @brief   Host ASan/UBSan tests for HyperProbe v118 VTL 0 / VTL 1 detection
 *          (Nested L0 & Bare-Metal L1), implicit interrupt-driven VTL return,
 *          Windows Session Manager (Session 0 / Session #) CR3 correlation,
 *          unified timeline, and VTL/Session breakpoints.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"

#include "Ui/NtStructs.hpp"
#include "Ui/UiModel.hpp"
#include "Vmm/VtlSessionTracker.hpp"

#include <string>

using namespace hp::vmm;

TEST_CASE("TLFS hypercall decoder extracts call code, fast flag, and rep count from RCX") {
  const u64 enter_fast = u64(kHvCallEnterVtl) | (1ull << 16);
  const auto a = decode_hv_hypercall(enter_fast);
  CHECK(a.call_code == 0x0011u);
  CHECK(a.fast);
  CHECK(is_hv_vtl_hypercall(enter_fast));

  const u64 ret_vtl = u64(kHvCallReturnFromVtl) | (3ull << 32);
  const auto b = decode_hv_hypercall(ret_vtl);
  CHECK(b.call_code == 0x0012u);
  CHECK_FALSE(b.fast);
  CHECK(b.rep_count == 3u);
  CHECK(is_hv_vtl_hypercall(ret_vtl));

  CHECK_FALSE(is_hv_vtl_hypercall(0x0001u));
}

TEST_CASE("Nested L0 tracks VTL 0 -> 1 -> 0 hypercalls and implicit ISR EPTP preemption") {
  VtlSessionEngine eng;
  eng.set_mode(VtlMode::NestedL0);
  eng.breakpoints().break_vtl1 = true;
  eng.breakpoints().break_vtl0 = true;

  u64 cr3 = 0x1A0000ull, rip = 0xFFFFF80000100000ull, rsp = 0xFFFF800000001000ull;
  u64 rfl = 0x246ull, eptp = 0x2000001Eull;

  /* 1. HvCallEnterVtl (0x0011) -> VTL 1, fires VTL 1 breakpoint. */
  auto r1 = eng.on_hv_hypercall(kHvCallEnterVtl, cr3, rip, rsp, rfl, eptp);
  CHECK(r1.handled);
  CHECK(r1.transitioned);
  CHECK(r1.new_vtl == 1);
  CHECK(r1.should_break);
  CHECK(eng.vtl_detected());
  CHECK(eng.current_vtl() == 1);
  CHECK(eng.enter_vtl1_count() == 1);

  /* 2. HvCallReturnFromVtl (0x0012) -> VTL 0, fires VTL 0 breakpoint. */
  u64 vtl1_cr3 = 0x3B0000ull, vtl1_eptp = 0x4000001Eull;
  auto r2 = eng.on_hv_hypercall(kHvCallReturnFromVtl, vtl1_cr3, rip, rsp, rfl, vtl1_eptp);
  CHECK(r2.handled);
  CHECK(r2.new_vtl == 0);
  CHECK(r2.should_break);
  CHECK(eng.current_vtl() == 0);
  CHECK(eng.return_vtl0_count() == 1);

  /* 3. Re-enter VTL 1, then simulate external interrupt preempting back to VTL 0 EPTP. */
  (void)eng.on_hv_hypercall(kHvCallEnterVtl, cr3, rip, rsp, rfl, eptp);
  CHECK(eng.current_vtl() == 1);
  auto r3 = eng.on_context_update(cr3, eptp, rip, /*after_ext_intr=*/true);
  CHECK(r3.handled);
  CHECK(r3.new_vtl == 0);
  CHECK(r3.should_break);
  CHECK(eng.current_vtl() == 0);
  CHECK(eng.implicit_isr_return_count() == 1);
}

TEST_CASE("Bare-Metal L1 swaps dual VTL 0 / VTL 1 architectural contexts on 0x0011 / 0x0012") {
  VtlSessionEngine eng;
  eng.set_mode(VtlMode::BareMetalL1);

  VtlContext v1{};
  v1.cr3    = 0x990000ull;
  v1.rip    = 0xFFFFF80111223344ull;
  v1.rsp    = 0xFFFF900000008000ull;
  v1.rflags = 0x202ull;
  v1.eptp   = 0x5500001Eull;
  v1.valid  = true;
  eng.seed_vtl_context(1, v1);

  u64 cr3 = 0x110000ull, rip = 0xFFFFF80000001000ull, rsp = 0xFFFF800000004000ull;
  u64 rfl = 0x246ull, eptp = 0x2200001Eull;

  /* Enter VTL 1 -> guest registers switch to VTL 1 context. */
  auto r1 = eng.on_hv_hypercall(kHvCallEnterVtl, cr3, rip, rsp, rfl, eptp);
  CHECK(r1.handled);
  CHECK(cr3 == v1.cr3);
  CHECK(rip == v1.rip);
  CHECK(eptp == v1.eptp);

  /* Return to VTL 0 -> original VTL 0 context restored. */
  auto r2 = eng.on_hv_hypercall(kHvCallReturnFromVtl, cr3, rip, rsp, rfl, eptp);
  CHECK(r2.handled);
  CHECK(cr3 == 0x110000ull);
  CHECK(rip == 0xFFFFF80000001000ull);
  CHECK(eptp == 0x2200001Eull);
}

TEST_CASE("Windows Session Manager CR3 correlation, Session 0 -> 1 timeline, and Session breakpoints") {
  VtlSessionEngine eng;
  eng.breakpoints().break_session0       = true;
  eng.breakpoints().break_session_custom = true;
  eng.breakpoints().break_session_id     = 1;

  CHECK_FALSE(eng.session_detected());

  /* Register Windows Session 0 (smss.exe) and Session 1 (winlogon.exe / explorer.exe) + Session 4. */
  CHECK(eng.register_windows_process(0x101000ull, 0, 320, "smss.exe"));
  CHECK(eng.session_detected());
  CHECK(eng.current_session_id() == 0);
  CHECK(std::string(eng.current_session_proc()) == "smss.exe");

  CHECK(eng.register_windows_process(0x202000ull, 1, 612, "winlogon.exe"));
  CHECK(eng.register_windows_process(0x303000ull, 1, 1480, "explorer.exe"));
  CHECK(eng.register_windows_process(0x404000ull, 4, 2200, "rdpclip.exe"));
  CHECK(eng.tracked_process_count() == 4);

  /* CR3 switch into Session 1 (explorer.exe, with PCID low bits masked cleanly). */
  auto s1 = eng.on_cr3_load(0x303000ull | 0x05ull, 0xFFFFF80000500000ull);
  CHECK(s1.matched);
  CHECK(s1.transitioned);
  CHECK(s1.session_id == 1);
  CHECK(s1.should_break);
  CHECK(eng.session_0_to_1_count() == 1);
  CHECK(std::string(eng.current_session_proc()) == "explorer.exe");

  /* Correlated VTL 1 call while inside Session 1 (Credential Guard lsaiso.exe). */
  u64 cr3 = 0x303000ull, rip = 0xFFFFF80000600000ull, rsp = 0, rfl = 0, eptp = 0x2000001Eull;
  (void)eng.on_hv_hypercall(kHvCallEnterVtl, cr3, rip, rsp, rfl, eptp);
  CHECK(eng.timeline_count() == 2);
  const auto *ev = eng.timeline_at(1);
  REQUIRE(ev != nullptr);
  CHECK(ev->kind == TimelineKind::EnterVtl1);
  CHECK(ev->vtl == 1);
  CHECK(ev->has_session);
  CHECK(ev->session_id == 1);

  /* Switch back to Session 0 -> triggers Session 0 breakpoint. */
  auto s0 = eng.on_cr3_load(0x101000ull, 0xFFFFF80000700000ull);
  CHECK(s0.transitioned);
  CHECK(s0.session_id == 0);
  CHECK(s0.should_break);

  /* Arm custom Session 4 breakpoint and switch into Session 4. */
  eng.breakpoints().break_session_id = 4;
  auto s4 = eng.on_cr3_load(0x404000ull, 0xFFFFF80000800000ull);
  CHECK(s4.transitioned);
  CHECK(s4.session_id == 4);
  CHECK(s4.should_break);
}

TEST_CASE("Break spec parsers, NtStructs _MM_SESSION_SPACE, and UiModel VTL/Session breaks") {
  bool b0 = false, b1 = false, bs0 = false, bsc = false, bsa = false;
  u32  sid = 0;

  CHECK(VtlSessionEngine::parse_vtl_spec("vtl:0", b0, b1));
  CHECK((b0 && !b1));
  CHECK(VtlSessionEngine::parse_vtl_spec("vtl:1", b0, b1));
  CHECK((!b0 && b1));
  CHECK(VtlSessionEngine::parse_vtl_spec("vtl:any", b0, b1));
  CHECK((b0 && b1));
  CHECK_FALSE(VtlSessionEngine::parse_vtl_spec("vtl:2", b0, b1));

  CHECK(VtlSessionEngine::parse_session_spec("session:0", bs0, bsc, bsa, sid));
  CHECK((bs0 && !bsc && !bsa));
  CHECK(VtlSessionEngine::parse_session_spec("session:7", bs0, bsc, bsa, sid));
  CHECK((!bs0 && bsc && sid == 7));
  CHECK(VtlSessionEngine::parse_session_spec("session:any", bs0, bsc, bsa, sid));
  CHECK(bsa);
  CHECK_FALSE(VtlSessionEngine::parse_session_spec("session:bad", bs0, bsc, bsa, sid));

  /* NT struct catalog includes _MM_SESSION_SPACE and _EPROCESS.Session. */
  const auto *mm_sess = hp::ui::nt_struct_by_name("_MM_SESSION_SPACE");
  REQUIRE(mm_sess != nullptr);
  CHECK(mm_sess->field_count >= 1);
  CHECK(std::string(mm_sess->fields[0].name) == "SessionId");

  /* UI Session model supports VTL 0/1 and Session 0/# break-on-entry. */
  hp::ui::Session ui;
  ui.play();
  ui.set_vtl_break(1, true);
  CHECK(ui.enter_vtl(1, 0xFFFFF80010000000ull, "vmcall"));
  CHECK(ui.state() == hp::ui::RunState::Stopped);
  CHECK(ui.vtl() == 1);

  ui.play();
  ui.set_session_break(3, true);
  CHECK_FALSE(ui.enter_session(2, 0xFFFFF80020000000ull, "mov cr3, rax"));
  CHECK(ui.enter_session(3, 0xFFFFF80030000000ull, "mov cr3, rax"));
  CHECK(ui.state() == hp::ui::RunState::Stopped);
  CHECK(ui.session_id() == 3);
}
