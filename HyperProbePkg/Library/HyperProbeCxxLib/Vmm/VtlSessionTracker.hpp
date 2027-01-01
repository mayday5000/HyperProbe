/**
 * @file    VtlSessionTracker.hpp
 * @brief   Host-testable VTL 0 / VTL 1 (Microsoft Hypervisor TLFS) and Windows
 *          Session Manager (Session 0 / Session #) tracker with:
 *            - Fast hypercall target VTL decoding (RDX[3:0] when RCX[16]=1)
 *            - Dual-vendor shadow SLAT/ASID async VTL 1 -> 0 preemption tracking
 *              (Intel EPTP / AMD nCR3 + ASID on L1 -> L2 entry)
 *            - O(1) 256-slot open-addressing hash map for CR3 & ~0xFFFULL -> SessionId
 *            - 32-entry correlation timeline & VTL/Session breakpoint engine
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#pragma once
#include <kstd/base.hpp>

namespace hp::vmm {

using kstd::u16;
using kstd::u32;
using kstd::u64;
using kstd::u8;
using kstd::usize;

/** Microsoft Hypervisor TLFS VTL hypercall codes (RCX[15:0]). */
inline constexpr u16 kHvCallEnterVtl      = 0x0011u; /**< VTL 0 -> target VTL (1 or RDX[3:0]) */
inline constexpr u16 kHvCallReturnFromVtl = 0x0012u; /**< VTL 1 -> VTL 0 */

/** Hyper-V CPUID enlightenment leaves. */
inline constexpr u32 kHvCpuidFeatures       = 0x40000003u;
inline constexpr u32 kHvCpuidRecommend      = 0x40000004u;
inline constexpr u32 kHvCpuidNestedFeatures = 0x4000000Au; /**< eVMCS / eVMCB enlightenment leaf */
inline constexpr u32 kHvFeatAccessVsm       = 1u << 26;

enum class VtlMode : u8 {
  Disabled = 0,
  NestedL0 = 1,
  BareMetalL1 = 2,
};

struct HvHypercallInput {
  u16  call_code = 0;
  bool fast      = false;
  u16  var_head  = 0;
  u16  rep_count = 0;
};

/** Decode Microsoft Hypervisor TLFS hypercall input register RCX. */
constexpr HvHypercallInput decode_hv_hypercall (u64 rcx) noexcept
{
  HvHypercallInput out{};
  out.call_code = static_cast<u16> (rcx & 0xFFFFull);
  out.fast      = ((rcx >> 16) & 1ull) != 0;
  out.var_head  = static_cast<u16> ((rcx >> 17) & 0x1FFull);
  out.rep_count = static_cast<u16> ((rcx >> 32) & 0xFFFull);
  return out;
}

constexpr bool is_hv_vtl_hypercall (u64 rcx) noexcept
{
  const u16 code = static_cast<u16> (rcx & 0xFFFFull);
  return code == kHvCallEnterVtl || code == kHvCallReturnFromVtl;
}

/** Saved per-VTL architectural context (used in Bare-Metal L1 dual-VTL mode). */
struct VtlContext {
  u64  cr3    = 0;
  u64  rip    = 0;
  u64  rsp    = 0;
  u64  rflags = 0;
  u64  eptp   = 0;
  bool valid  = false;
};

enum class TimelineKind : u8 {
  None = 0,
  EnterVtl1,
  ReturnVtl0,
  ImplicitIsrReturnVtl0,
  SessionSwitch,
};

struct TimelineEvent {
  u64          seq         = 0;
  TimelineKind kind        = TimelineKind::None;
  u8           vtl         = 0;
  u32          session_id  = 0;
  bool         has_session = false;
  u64          cr3         = 0;
  u64          rip         = 0;
  char         proc[16]{};
};

struct SessionEntry {
  u64  cr3        = 0; /**< PCID-masked CR3 & ~0xFFFULL */
  u32  session_id = 0;
  u64  pid        = 0;
  char name[16]{};
  bool occupied   = false;
};

struct VtlSessionBreakpoints {
  bool break_vtl0           = false;
  bool break_vtl1           = false;
  bool break_session0       = false;
  bool break_session_custom = false;
  bool break_session_any    = false;
  u32  break_session_id     = 1;

  constexpr bool should_break_vtl (u8 entered_vtl) const noexcept
  {
    if (entered_vtl == 0) return break_vtl0;
    if (entered_vtl == 1) return break_vtl1;
    return false;
  }

  constexpr bool should_break_session (u32 entered_session_id) const noexcept
  {
    if (break_session_any) return true;
    if (entered_session_id == 0 && break_session0) return true;
    if (break_session_custom && entered_session_id == break_session_id) return true;
    return false;
  }
};

struct VtlSwitchResult {
  bool        handled      = false;
  bool        transitioned = false;
  bool        should_break = false;
  u8          new_vtl      = 0;
  const char *break_reason = nullptr;
};

struct SessionSwitchResult {
  bool        matched      = false;
  bool        transitioned = false;
  bool        should_break = false;
  u32         session_id   = 0;
  const char *break_reason = nullptr;
};

/**
 * @brief Unified, zero-allocation VTL 0/1 + Windows Session # tracker &
 *        breakpoint engine with O(1) 256-slot CR3 hash map.
 */
class VtlSessionEngine {
public:
  static constexpr usize kHashCap     = 256; /* power of 2 for O(1) open addressing */
  static constexpr usize kTimelineCap = 32;

  constexpr VtlSessionEngine () noexcept = default;

  void reset () noexcept { *this = VtlSessionEngine{}; }

  void    set_mode (VtlMode m) noexcept { mode_ = m; }
  VtlMode mode () const noexcept { return mode_; }

  bool vtl_detected () const noexcept { return vtl_detected_; }
  u8   current_vtl () const noexcept { return current_vtl_; }
  u64  enter_vtl1_count () const noexcept { return enter_vtl1_count_; }
  u64  return_vtl0_count () const noexcept { return return_vtl0_count_; }
  u64  implicit_isr_return_count () const noexcept { return implicit_isr_return_count_; }
  u64  vtl0_slat_root () const noexcept { return vtl0_slat_root_; }
  u64  vtl1_slat_root () const noexcept { return vtl1_slat_root_; }
  u32  vtl0_asid () const noexcept { return vtl0_asid_; }
  u32  vtl1_asid () const noexcept { return vtl1_asid_; }

  bool        windows_detected () const noexcept { return windows_detected_; }
  bool        session_detected () const noexcept { return session_detected_; }
  u32         current_session_id () const noexcept { return current_session_id_; }
  const char *current_session_proc () const noexcept { return current_session_proc_; }
  u64         session_switch_count () const noexcept { return session_switch_count_; }
  u64         session_0_to_1_count () const noexcept { return session_0_to_1_count_; }
  usize       tracked_process_count () const noexcept { return proc_count_; }

  VtlSessionBreakpoints       &breakpoints () noexcept { return bp_; }
  const VtlSessionBreakpoints &breakpoints () const noexcept { return bp_; }

  const VtlContext &vtl_context (u8 vtl) const noexcept { return vtl == 1 ? vtl1_ctx_ : vtl0_ctx_; }
  void seed_vtl_context (u8 vtl, const VtlContext &ctx) noexcept
  {
    if (vtl == 1) vtl1_ctx_ = ctx;
    else          vtl0_ctx_ = ctx;
  }

  /**
   * @brief Process a Microsoft Hypervisor TLFS VTL hypercall (0x0011 or 0x0012).
   *
   * For fast hypercalls (RCX[16] == 1), extracts target VTL from RDX[3:0].
   */
  VtlSwitchResult on_hv_hypercall (u64 rcx, u64 &cr3, u64 &rip, u64 &rsp, u64 &rflags, u64 &eptp,
                                   u64 rdx = 1) noexcept
  {
    VtlSwitchResult res{};
    if (mode_ == VtlMode::Disabled) return res;

    const HvHypercallInput in = decode_hv_hypercall (rcx);
    if (in.call_code != kHvCallEnterVtl && in.call_code != kHvCallReturnFromVtl) return res;

    res.handled   = true;
    vtl_detected_ = true;

    if (in.call_code == kHvCallEnterVtl) {
      const u8 target_vtl = in.fast ? static_cast<u8> (rdx & 0xFull) : 1u;
      vtl0_ctx_           = VtlContext{cr3, rip, rsp, rflags, eptp, true};
      if (mode_ == VtlMode::BareMetalL1 && target_vtl == 1 && vtl1_ctx_.valid) {
        cr3    = vtl1_ctx_.cr3;
        rip    = vtl1_ctx_.rip;
        rsp    = vtl1_ctx_.rsp;
        rflags = vtl1_ctx_.rflags;
        eptp   = vtl1_ctx_.eptp;
      }
      res.transitioned = (current_vtl_ != target_vtl) || (enter_vtl1_count_ == 0);
      current_vtl_     = target_vtl;
      awaiting_vtl1_slat_ = (target_vtl == 1);
      ++enter_vtl1_count_;
      push_timeline (TimelineKind::EnterVtl1, target_vtl, cr3, rip);

      res.new_vtl = target_vtl;
      if (bp_.should_break_vtl (target_vtl)) {
        res.should_break = true;
        res.break_reason = (target_vtl == 1) ? "VTL 1 entry (HvCallEnterVtl)" : "VTL 0 entry (HvCallEnterVtl)";
      }
      return res;
    }

    /* HvCallReturnFromVtl (0x0012): VTL 1 -> VTL 0 */
    vtl1_ctx_           = VtlContext{cr3, rip, rsp, rflags, eptp, true};
    awaiting_vtl1_slat_ = false;
    if (mode_ == VtlMode::BareMetalL1 && vtl0_ctx_.valid) {
      cr3    = vtl0_ctx_.cr3;
      rip    = vtl0_ctx_.rip;
      rsp    = vtl0_ctx_.rsp;
      rflags = vtl0_ctx_.rflags;
      eptp   = vtl0_ctx_.eptp;
    }
    res.transitioned = (current_vtl_ != 0) || (return_vtl0_count_ == 0);
    current_vtl_     = 0;
    ++return_vtl0_count_;
    push_timeline (TimelineKind::ReturnVtl0, 0, cr3, rip);

    res.new_vtl = 0;
    if (bp_.should_break_vtl (0)) {
      res.should_break = true;
      res.break_reason = "VTL 0 return (HvCallReturnFromVtl)";
    }
    return res;
  }

  /**
   * @brief Unified L1 -> L2 entry hook (Intel VMLAUNCH/VMRESUME or AMD VMRUN).
   *
   * Learns VTL0_EPTP/nCR3 (+ ASID on AMD) and VTL1_EPTP/nCR3 (+ ASID on AMD),
   * and detects asynchronous interrupt-driven VTL 1 -> 0 preemptions whenever
   * L1 resumes L2 with VTL 0's SLAT root or ASID without HvCallReturnFromVtl.
   */
  VtlSwitchResult on_l1_to_l2_entry (u64 slat_root, u32 asid, u64 guest_cr3, u64 rip) noexcept
  {
    VtlSwitchResult res{};
    if (slat_root == 0) return res;

    /* 1. First observed L2 SLAT root is VTL 0. */
    if (vtl0_slat_root_ == 0) {
      vtl0_slat_root_ = slat_root;
      if (asid != 0) vtl0_asid_ = asid;
      return res;
    }

    /* 2. After HvCallEnterVtl (0x0011), learn the distinct SLAT root/ASID as VTL 1. */
    if (awaiting_vtl1_slat_ && slat_root != vtl0_slat_root_) {
      vtl1_slat_root_     = slat_root;
      if (asid != 0) vtl1_asid_ = asid;
      awaiting_vtl1_slat_ = false;
      vtl_detected_       = true;
      current_vtl_        = 1;
      return res;
    }

    /* 3. Asynchronous ISR preemption: currently in VTL 1, but L1 resumes L2 with VTL 0 EPTP/nCR3 or ASID. */
    const bool back_to_vtl0_slat = (slat_root == vtl0_slat_root_);
    const bool back_to_vtl0_asid = (asid != 0 && vtl0_asid_ != 0 && vtl1_asid_ != 0 &&
                                    vtl0_asid_ != vtl1_asid_ && asid == vtl0_asid_);
    if (current_vtl_ == 1 && (back_to_vtl0_slat || back_to_vtl0_asid)) {
      current_vtl_        = 0;
      awaiting_vtl1_slat_ = false;
      ++implicit_isr_return_count_;
      push_timeline (TimelineKind::ImplicitIsrReturnVtl0, 0, guest_cr3, rip);
      res.handled      = true;
      res.transitioned = true;
      res.new_vtl      = 0;
      if (bp_.should_break_vtl (0)) {
        res.should_break = true;
        res.break_reason = "VTL 0 async ISR preemption (shadow EPTP/nCR3)";
      }
      return res;
    }

    /* 4. Resume back into VTL 1 via shadow SLAT/ASID match (e.g. after ISR completes). */
    const bool enter_vtl1_slat = (vtl1_slat_root_ != 0 && slat_root == vtl1_slat_root_);
    const bool enter_vtl1_asid = (asid != 0 && vtl1_asid_ != 0 && vtl1_asid_ != vtl0_asid_ && asid == vtl1_asid_);
    if (current_vtl_ == 0 && (enter_vtl1_slat || enter_vtl1_asid)) {
      vtl_detected_ = true;
      current_vtl_  = 1;
      ++enter_vtl1_count_;
      push_timeline (TimelineKind::EnterVtl1, 1, guest_cr3, rip);
      res.handled      = true;
      res.transitioned = true;
      res.new_vtl      = 1;
      if (bp_.should_break_vtl (1)) {
        res.should_break = true;
        res.break_reason = "VTL 1 resume (shadow EPTP/nCR3)";
      }
    }
    return res;
  }

  /** Detect implicit interrupt-driven VTL 1 -> VTL 0 preemption on direct CR3/EPTP update. */
  VtlSwitchResult on_context_update (u64 cr3, u64 eptp, u64 rip, bool after_ext_intr) noexcept
  {
    VtlSwitchResult res{};
    if (!vtl_detected_ || current_vtl_ != 1 || !after_ext_intr) return res;

    const bool ept_matches_vtl0 = (vtl0_ctx_.valid && vtl0_ctx_.eptp != 0 && eptp == vtl0_ctx_.eptp &&
                                   (!vtl1_ctx_.valid || eptp != vtl1_ctx_.eptp));
    const bool cr3_matches_vtl0 = (vtl0_ctx_.valid && vtl0_ctx_.cr3 != 0 && cr3 == vtl0_ctx_.cr3 &&
                                   (!vtl1_ctx_.valid || cr3 != vtl1_ctx_.cr3));

    if (ept_matches_vtl0 || cr3_matches_vtl0) {
      current_vtl_ = 0;
      ++implicit_isr_return_count_;
      push_timeline (TimelineKind::ImplicitIsrReturnVtl0, 0, cr3, rip);
      res.handled      = true;
      res.transitioned = true;
      res.new_vtl      = 0;
      if (bp_.should_break_vtl (0)) {
        res.should_break = true;
        res.break_reason = "VTL 0 implicit ISR preemption";
      }
    }
    return res;
  }

  /** O(1) insert/update of CR3 & ~0xFFFULL -> SessionId in 256-slot open-addressing hash map. */
  bool register_windows_process (u64 cr3, u32 session_id, u64 pid, const char *image_name) noexcept
  {
    const u64 norm_cr3 = cr3 & ~0xFFFull;
    if (norm_cr3 == 0) return false;
    windows_detected_ = true;

    const usize start = hash_slot (norm_cr3);
    for (usize probe = 0; probe < kHashCap; ++probe) {
      SessionEntry &e = hash_table_[(start + probe) & (kHashCap - 1)];
      if (!e.occupied) {
        e.cr3        = norm_cr3;
        e.session_id = session_id;
        e.pid        = pid;
        copy_name (e.name, image_name);
        e.occupied   = true;
        ++proc_count_;
        note_session_manager (session_id, e.name);
        return true;
      }
      if (e.cr3 == norm_cr3) {
        e.session_id = session_id;
        e.pid        = pid;
        copy_name (e.name, image_name);
        note_session_manager (session_id, e.name);
        return true;
      }
    }

    /* Table completely full (256 distinct processes): evict direct hash slot cleanly. */
    SessionEntry &ev = hash_table_[start];
    ev.cr3        = norm_cr3;
    ev.session_id = session_id;
    ev.pid        = pid;
    copy_name (ev.name, image_name);
    ev.occupied   = true;
    note_session_manager (session_id, ev.name);
    return true;
  }

  /** O(1) hash lookup for CR3 & ~0xFFFULL (returns nullptr on miss). */
  const SessionEntry *lookup_cr3 (u64 cr3) const noexcept
  {
    const u64 norm_cr3 = cr3 & ~0xFFFull;
    if (norm_cr3 == 0) return nullptr;
    const usize start = hash_slot (norm_cr3);
    for (usize probe = 0; probe < kHashCap; ++probe) {
      const SessionEntry &e = hash_table_[(start + probe) & (kHashCap - 1)];
      if (!e.occupied) return nullptr;
      if (e.cr3 == norm_cr3) return &e;
    }
    return nullptr;
  }

  /** Called on CR3-load VM-exit or L1->L2 entry to correlate guest CR3 with Windows Session #. */
  SessionSwitchResult on_cr3_load (u64 cr3, u64 rip) noexcept
  {
    SessionSwitchResult res{};
    const u64 norm_cr3 = cr3 & ~0xFFFull;
    const SessionEntry *e = lookup_cr3 (norm_cr3);
    if (!e) return res;

    res.matched    = true;
    res.session_id = e->session_id;
    copy_name (current_session_proc_, e->name);

    const bool first = !session_detected_;
    const u32  prev  = current_session_id_;
    session_detected_   = true;
    current_session_id_ = e->session_id;

    if (first || prev != e->session_id) {
      res.transitioned = true;
      ++session_switch_count_;
      if (!first && prev == 0 && e->session_id == 1) ++session_0_to_1_count_;
      push_timeline (TimelineKind::SessionSwitch, current_vtl_, norm_cr3, rip);

      if (bp_.should_break_session (e->session_id)) {
        res.should_break = true;
        res.break_reason = (e->session_id == 0) ? "Windows Session 0 entry" : "Windows Session # entry";
      }
    }
    return res;
  }

  usize timeline_count () const noexcept { return tl_count_; }

  const TimelineEvent *timeline_at (usize idx) const noexcept
  {
    if (idx >= tl_count_) return nullptr;
    const usize start = (tl_count_ < kTimelineCap) ? 0 : (tl_head_ % kTimelineCap);
    return &timeline_[(start + idx) % kTimelineCap];
  }

  static bool parse_vtl_spec (const char *spec, bool &brk0, bool &brk1) noexcept
  {
    brk0 = false;
    brk1 = false;
    if (!spec || spec[0] == '\0' || ieq (spec, "off")) return true;
    if (ieq (spec, "vtl:0") || ieq (spec, "0")) { brk0 = true; return true; }
    if (ieq (spec, "vtl:1") || ieq (spec, "1")) { brk1 = true; return true; }
    if (ieq (spec, "vtl:any") || ieq (spec, "any")) { brk0 = true; brk1 = true; return true; }
    return false;
  }

  static bool parse_session_spec (const char *spec, bool &brk0, bool &brk_custom, bool &brk_any, u32 &sid) noexcept
  {
    brk0       = false;
    brk_custom = false;
    brk_any    = false;
    if (!spec || spec[0] == '\0' || ieq (spec, "off")) return true;
    if (ieq (spec, "session:any") || ieq (spec, "any")) { brk_any = true; return true; }

    const char *p = spec;
    if ((p[0] == 's' || p[0] == 'S') && (p[1] == 'e' || p[1] == 'E') &&
        (p[2] == 's' || p[2] == 'S') && (p[3] == 's' || p[3] == 'S') &&
        (p[4] == 'i' || p[4] == 'I') && (p[5] == 'o' || p[5] == 'O') &&
        (p[6] == 'n' || p[6] == 'N') && p[7] == ':') {
      p += 8;
    }
    if (*p < '0' || *p > '9') return false;
    u32 val = 0;
    while (*p >= '0' && *p <= '9') {
      val = val * 10u + static_cast<u32> (*p - '0');
      if (val > 65535u) return false;
      ++p;
    }
    if (*p != '\0') return false;
    if (val == 0) brk0 = true;
    else { brk_custom = true; sid = val; }
    return true;
  }

private:
  VtlMode               mode_                      = VtlMode::NestedL0;
  bool                  vtl_detected_              = false;
  u8                    current_vtl_               = 0;
  bool                  awaiting_vtl1_slat_        = false;
  u64                   vtl0_slat_root_            = 0;
  u64                   vtl1_slat_root_            = 0;
  u32                   vtl0_asid_                 = 0;
  u32                   vtl1_asid_                 = 0;
  VtlContext            vtl0_ctx_{};
  VtlContext            vtl1_ctx_{};
  u64                   enter_vtl1_count_          = 0;
  u64                   return_vtl0_count_         = 0;
  u64                   implicit_isr_return_count_ = 0;

  bool                  windows_detected_          = false;
  bool                  session_detected_          = false;
  u32                   current_session_id_        = 0;
  char                  current_session_proc_[16]{};
  u64                   session_switch_count_      = 0;
  u64                   session_0_to_1_count_      = 0;
  SessionEntry          hash_table_[kHashCap]{};
  usize                 proc_count_                = 0;

  VtlSessionBreakpoints bp_{};
  TimelineEvent         timeline_[kTimelineCap]{};
  usize                 tl_head_                   = 0;
  usize                 tl_count_                  = 0;
  u64                   tl_seq_                    = 0;

  static constexpr usize hash_slot (u64 norm_cr3) noexcept
  {
    const u64 pfn = norm_cr3 >> 12;
    return static_cast<usize> (((pfn * 0x9E3779B97F4A7C15ull) >> 56) & (kHashCap - 1));
  }

  static char lower_c (char c) noexcept { return (c >= 'A' && c <= 'Z') ? static_cast<char> (c + 32) : c; }

  static bool ieq (const char *a, const char *b) noexcept
  {
    while (*a && *b) {
      if (lower_c (*a) != lower_c (*b)) return false;
      ++a; ++b;
    }
    return *a == '\0' && *b == '\0';
  }

  static void copy_name (char (&dst)[16], const char *src) noexcept
  {
    usize i = 0;
    if (src) {
      while (src[i] && i < 15) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
  }

  void note_session_manager (u32 sid, const char *name) noexcept
  {
    if (!session_detected_ && (ieq (name, "smss.exe") || ieq (name, "csrss.exe") ||
                               ieq (name, "wininit.exe") || ieq (name, "winlogon.exe") ||
                               ieq (name, "userinit.exe") || ieq (name, "explorer.exe") ||
                               ieq (name, "lsaiso.exe") || ieq (name, "services.exe") ||
                               ieq (name, "lsass.exe"))) {
      session_detected_   = true;
      current_session_id_ = sid;
      copy_name (current_session_proc_, name);
    }
  }

  void push_timeline (TimelineKind kind, u8 vtl, u64 cr3, u64 rip) noexcept
  {
    TimelineEvent &ev = timeline_[tl_head_ % kTimelineCap];
    ev.seq         = ++tl_seq_;
    ev.kind        = kind;
    ev.vtl         = vtl;
    ev.session_id  = current_session_id_;
    ev.has_session = session_detected_;
    ev.cr3         = cr3;
    ev.rip         = rip;
    copy_name (ev.proc, current_session_proc_);
    tl_head_ = (tl_head_ + 1) % kTimelineCap;
    if (tl_count_ < kTimelineCap) ++tl_count_;
  }
};

} // namespace hp::vmm
