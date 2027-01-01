/**
 * @file    UiModel.hpp
 * @brief   Host-testable model of the graphical UI controls.
 *
 * Covers the tab set, the full ring legend (-3..3), Play/Stop, and
 * per-ring breakpoints. Disassembly, watch, and command panels live in
 * DisasmView.hpp so this file stays the session shell.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::ui {

enum class Tab : kstd::u8 {
  Overview = 0,
  Boot,
  Cpu,
  Kernel,
  Memory,
  Smm,
  Breakpoints,
  Settings,
  Log,
  Disasm,
  Count
};

constexpr const char *tab_name(Tab t) noexcept
{
  switch (t) {
    case Tab::Overview: return "Overview";
    case Tab::Boot: return "Boot";
    case Tab::Cpu: return "CPU";
    case Tab::Kernel: return "Kernel";
    case Tab::Memory: return "Memory";
    case Tab::Smm: return "SMM/Platform";
    case Tab::Breakpoints: return "Breakpoints";
    case Tab::Settings: return "Settings";
    case Tab::Log: return "Log";
    case Tab::Disasm: return "Disasm";
    case Tab::Count: return "";
  }
  return "";
}

/**
 * Privilege rings used by the legend and by break-on-entry.
 *
 *   -3  management engine / PSP
 *   -2  system management mode
 *   -1  hypervisor
 *    0  kernel
 *    1  unused / driver (x86 ring 1)
 *    2  unused / driver (x86 ring 2)
 *    3  user
 */
enum class Ring : kstd::i8 {
  MePsp = -3,
  Smm = -2,
  Hypervisor = -1,
  Kernel = 0,
  Driver1 = 1,
  Driver2 = 2,
  User = 3
};

constexpr kstd::i8 kRingMin = -3;
constexpr kstd::i8 kRingMax = 3;
constexpr kstd::usize kRingCount = 7;

constexpr const char *ring_label(Ring r) noexcept
{
  switch (r) {
    case Ring::MePsp: return "Ring -3";
    case Ring::Smm: return "Ring -2";
    case Ring::Hypervisor: return "Ring -1";
    case Ring::Kernel: return "Ring 0";
    case Ring::Driver1: return "Ring 1";
    case Ring::Driver2: return "Ring 2";
    case Ring::User: return "Ring 3";
  }
  return "Ring ?";
}

/** Map a ring to a 0..6 index. Out of range returns kRingCount. */
constexpr kstd::usize ring_index(Ring r) noexcept
{
  const kstd::i8 v = static_cast<kstd::i8>(r);
  if (v < kRingMin || v > kRingMax) return kRingCount;
  return static_cast<kstd::usize>(v - kRingMin);
}

enum class RunState : kstd::u8 { Stopped = 0, Running };

struct BreakRule {
  Ring ring = Ring::Kernel;
  bool enabled = false;
  bool break_on_entry = false;
};

struct AsmStep {
  kstd::u64 address = 0;
  kstd::u8 length = 0;
  char text[48] = {};
};

/**
 * @brief Session state for the tabbed UI.
 *
 * Play is F5, Stop is F6. A breakpoint armed for a ring fires when that
 * ring is entered.
 */
class Session {
public:
  constexpr Tab tab() const noexcept { return tab_; }
  constexpr void select(Tab t) noexcept { if (t < Tab::Count) tab_ = t; }

  constexpr Ring ring() const noexcept { return ring_; }
  constexpr void set_ring(Ring r) noexcept { ring_ = r; }

  constexpr RunState state() const noexcept { return state_; }
  constexpr void play() noexcept { state_ = RunState::Running; }
  constexpr void stop() noexcept { state_ = RunState::Stopped; }

  constexpr void set_break(Ring r, bool on_entry) noexcept
  {
    const kstd::usize i = ring_index(r);
    if (i >= kRingCount) return;
    BreakRule &rule = rules_[i];
    rule.ring = r;
    rule.enabled = on_entry;
    rule.break_on_entry = on_entry;
  }

  constexpr bool should_break(Ring entered) const noexcept
  {
    const kstd::usize i = ring_index(entered);
    if (i >= kRingCount) return false;
    return rules_[i].enabled && rules_[i].break_on_entry;
  }

  /**
   * @brief Enter a ring. If a break-on-entry rule is armed, stop and
   *        record the first instruction as an assembly step.
   */
  constexpr bool enter_ring(Ring entered, kstd::u64 first_ip, const char *insn) noexcept
  {
    ring_ = entered;
    if (!should_break(entered)) return false;
    state_ = RunState::Stopped;
    (void)add_step(first_ip, 1, insn);
    return true;
  }

  /* ---- VTL 0 / VTL 1 and Windows Session # tracking & breakpoints ---- */
  constexpr bool vtl_detected() const noexcept { return vtl_detected_; }
  constexpr kstd::u8 vtl() const noexcept { return vtl_; }
  constexpr void set_vtl_break(kstd::u8 level, bool on) noexcept
  {
    if (level == 0) break_vtl0_ = on;
    else if (level == 1) break_vtl1_ = on;
  }
  constexpr bool should_break_vtl(kstd::u8 level) const noexcept
  {
    return (level == 0 && break_vtl0_) || (level == 1 && break_vtl1_);
  }
  constexpr bool enter_vtl(kstd::u8 level, kstd::u64 ip, const char *insn) noexcept
  {
    if (level > 1) return false;
    vtl_detected_ = true;
    vtl_ = level;
    if (!should_break_vtl(level)) return false;
    state_ = RunState::Stopped;
    (void)add_step(ip, 3, insn);
    return true;
  }

  constexpr bool session_detected() const noexcept { return session_detected_; }
  constexpr kstd::u32 session_id() const noexcept { return session_id_; }
  constexpr void set_session_break(kstd::u32 sid, bool on) noexcept
  {
    if (sid == 0) {
      break_session0_ = on;
    } else {
      break_session_custom_ = on;
      break_session_target_ = sid;
    }
  }
  constexpr bool should_break_session(kstd::u32 sid) const noexcept
  {
    return (sid == 0 && break_session0_) || (break_session_custom_ && sid == break_session_target_);
  }
  constexpr bool enter_session(kstd::u32 sid, kstd::u64 ip, const char *insn) noexcept
  {
    session_detected_ = true;
    session_id_ = sid;
    if (!should_break_session(sid)) return false;
    state_ = RunState::Stopped;
    (void)add_step(ip, 3, insn);
    return true;
  }

  constexpr kstd::usize trace_count() const noexcept { return trace_n_; }
  /**
   * @brief Append one decoded instruction. @p length is the byte length.
   *        Returns false when the trace is full.
   */
  constexpr bool add_step(kstd::u64 ip, kstd::u8 length, const char *insn) noexcept
  {
    if (trace_n_ >= kTraceCap) return false;
    push_step(ip, length, insn);
    return true;
  }

  /**
   * @brief Append one step from raw bytes. The firmware records the byte
   *        count; the host disassembles with Capstone. Returns false when
   *        the trace is full or the buffer is empty.
   */
  constexpr bool add_step_bytes(kstd::u64 ip, const kstd::u8 *bytes, kstd::usize len) noexcept
  {
    if (bytes == nullptr || len == 0) return false;
    return add_step(ip, static_cast<kstd::u8>(len), "raw");
  }

  const AsmStep &step(kstd::usize i) const noexcept
  {
    static const AsmStep kEmpty{};
    if (i >= trace_n_) return kEmpty;
    return trace_[i];
  }

private:
  constexpr void push_step(kstd::u64 ip, kstd::u8 length, const char *insn) noexcept
  {
    AsmStep &s = trace_[trace_n_++];
    s.address = ip;
    s.length = length;
    kstd::usize i = 0;
    if (insn != nullptr) {
      for (; insn[i] != '\0' && i + 1 < sizeof(s.text); ++i) {
        s.text[i] = insn[i];
      }
    }
    s.text[i] = '\0';
  }

  static constexpr kstd::usize kTraceCap = 16;
  Tab tab_ = Tab::Boot;
  Ring ring_ = Ring::Hypervisor;
  RunState state_ = RunState::Stopped;
  bool vtl_detected_ = false;
  kstd::u8 vtl_ = 0;
  bool break_vtl0_ = false;
  bool break_vtl1_ = false;
  bool session_detected_ = false;
  kstd::u32 session_id_ = 0;
  bool break_session0_ = false;
  bool break_session_custom_ = false;
  kstd::u32 break_session_target_ = 1;
  BreakRule rules_[kRingCount]{};
  AsmStep trace_[kTraceCap]{};
  kstd::usize trace_n_ = 0;
};

} // namespace hp::ui
