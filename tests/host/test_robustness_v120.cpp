/**
 * @file    test_robustness_v120.cpp
 * @brief   Host ASan/UBSan regression suite for HyperProbe v120 hardening:
 *            - Dual-vendor CR3/CR4 access decoding (Intel VMX vs AMD SVM)
 *            - NestedVirt x HideHypervisor MSR read/write policy
 *            - 4 KiB SLAT host-private page cloaking (EPT & NPT + split reuse)
 *            - Multi-vCPU NestedVirtState L1 HSAVE shadowing & SpinLock-guarded
 *              VtlSessionEngine operations
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "third_party/doctest.h"

#include <Vmm/NestedVirt.hpp>
#include <Vmm/SlatTables.hpp>
#include <Vmm/VmmPolicy.hpp>
#include <Vmm/VtlSessionTracker.hpp>
#include <kstd/sync.hpp>

using namespace hp::vmm;

namespace {

struct TestPtArena {
  static constexpr usize kMaxPts = 8;
  alignas(4096) u64 pts[kMaxPts][IdentitySlat::kEntries]{};
  usize next = 0;
};

u64 *alloc_test_pt (void *ctx, u64 &out_pa) noexcept
{
  auto *a = static_cast<TestPtArena *> (ctx);
  if (!a || a->next >= TestPtArena::kMaxPts) return nullptr;
  const usize idx = a->next++;
  out_pa = 0x10000000ull + u64 (idx) * 4096ull;
  return a->pts[idx];
}

} // namespace

TEST_CASE ("v120 dual-vendor CR3/CR4 access decoding (Intel VT-x & AMD SVM)")
{
  // Intel VT-x: MOV to CR3 from RBX (cr=3, type=0, gpr=3) -> 0x0303
  const auto vmx_wr_cr3 = decode_cr_access (false, 28, (3ull << 8) | (0ull << 4) | 3ull);
  CHECK (vmx_wr_cr3.valid);
  CHECK (vmx_wr_cr3.cr_num == 3);
  CHECK (vmx_wr_cr3.is_write);
  CHECK (vmx_wr_cr3.gpr_idx == 3);

  // Intel VT-x: MOV from CR4 into R12 (cr=4, type=1, gpr=12)
  const auto vmx_rd_cr4 = decode_cr_access (false, 28, (12ull << 8) | (1ull << 4) | 4ull);
  CHECK (vmx_rd_cr4.valid);
  CHECK (vmx_rd_cr4.cr_num == 4);
  CHECK_FALSE (vmx_rd_cr4.is_write);
  CHECK (vmx_rd_cr4.gpr_idx == 12);

  // Intel VT-x: CLTS (type=2) is not MOV-to/from-CR
  const auto vmx_clts = decode_cr_access (false, 28, (2ull << 4));
  CHECK_FALSE (vmx_clts.valid);

  // AMD-V SVM: MOV to CR3 from RDI (exit_code = 0x13, exit_info1 = bit63 | 7)
  const auto svm_wr_cr3 = decode_cr_access (true, 0x13, (1ull << 63) | 7ull);
  CHECK (svm_wr_cr3.valid);
  CHECK (svm_wr_cr3.cr_num == 3);
  CHECK (svm_wr_cr3.is_write);
  CHECK (svm_wr_cr3.gpr_idx == 7);

  // AMD-V SVM: MOV from CR4 into RDX (exit_code = 0x04, even without bit 63 set on TCG)
  const auto svm_rd_cr4 = decode_cr_access (true, 0x04, 2ull);
  CHECK (svm_rd_cr4.valid);
  CHECK (svm_rd_cr4.cr_num == 4);
  CHECK_FALSE (svm_rd_cr4.is_write);
  CHECK (svm_rd_cr4.gpr_idx == 2);

  // AMD-V SVM: LMSW/CLTS on CR0 (exit_code = 0x10, bit 63 == 0) rejected cleanly
  const auto svm_lmsw = decode_cr_access (true, 0x10, 0ull);
  CHECK_FALSE (svm_lmsw.valid);

  // Non-CR SVM exit code rejected cleanly
  CHECK_FALSE (decode_cr_access (true, 0x72, (1ull << 63) | 0ull).valid);
}

TEST_CASE ("v120 NestedVirt x HideHypervisor MSR read/write policy")
{
  using namespace policy_msr;
  const u64 efer_with_svme = 0x0D01ull | kEferSvmeBit;
  u64 out = 0;

  // 1. HideHypervisor=true, NestedVirt=false -> hide VMX/SVM MSRs & clear feature bits
  CHECK (decide_msr_read (kIa32Efer, true, false, efer_with_svme, 0, out) == MsrAction::EmulateValue);
  CHECK ((out & kEferSvmeBit) == 0);
  CHECK (decide_msr_read (kIa32VmxFirst, true, false, efer_with_svme, 0, out) == MsrAction::InjectGp);
  CHECK (decide_msr_read (kAmdVmHsavePa, true, false, efer_with_svme, 0, out) == MsrAction::InjectGp);
  CHECK (decide_msr_read (kIa32FeatureControl, true, false, efer_with_svme, 0x5ull, out) == MsrAction::EmulateValue);
  CHECK ((out & kFeatCtrlVmxOutSmx) == 0);
  CHECK (decide_msr_write (kIa32FeatureControl, true, false) == MsrAction::InjectGp);
  CHECK (decide_msr_write (kAmdVmHsavePa, true, false) == MsrAction::InjectGp);

  // 2. HideHypervisor=true, NestedVirt=true -> L1 hvix64/hvax64 sees VMX/SVM MSRs, writes shadowed
  CHECK (decide_msr_read (kIa32Efer, true, true, efer_with_svme, 0, out) == MsrAction::EmulateValue);
  CHECK ((out & kEferSvmeBit) != 0);
  CHECK (decide_msr_read (kIa32VmxFirst, true, true, efer_with_svme, 0, out) == MsrAction::Passthrough);
  CHECK (decide_msr_read (kAmdVmHsavePa, true, true, efer_with_svme, 0, out) == MsrAction::Passthrough);
  CHECK (decide_msr_read (kIa32FeatureControl, true, true, efer_with_svme, 0x0ull, out) == MsrAction::EmulateValue);
  CHECK ((out & (kFeatCtrlLockBit | kFeatCtrlVmxOutSmx)) == (kFeatCtrlLockBit | kFeatCtrlVmxOutSmx));
  CHECK (decide_msr_write (kIa32FeatureControl, true, true) == MsrAction::EmulateValue);
  CHECK (decide_msr_write (kAmdVmHsavePa, true, true) == MsrAction::EmulateValue);

  // 3. Unrelated MSR passes through cleanly
  CHECK (decide_msr_read (0x1B, true, true, efer_with_svme, 0, out) == MsrAction::Passthrough);
  CHECK (decide_msr_write (0x1B, true, true) == MsrAction::Passthrough);
}

TEST_CASE ("v120 4 KiB SLAT host-private page cloaking (EPT & NPT + split PT reuse)")
{
  for (bool is_ept : {true, false}) {
    static IdentitySlat slat;
    SlatSplitPool pool{};
    TestPtArena   arena{};

    if (is_ept) (void)build_ept_identity (slat, 0x02000000ull);
    else        (void)build_npt_identity (slat, 0x02000000ull);

    const u64 dummy_pa = 0x00800000ull;

    // Cloak a 4-page host-private stack span at 0x00401000..0x00404FFF
    CHECK (slat_cloak_host_pages (slat, pool, is_ept, 0x00401000ull, 4, dummy_pa, &alloc_test_pt, &arena) == 4);
    // Cloak a 1-page VMCB/VMCS span inside the SAME 2 MiB window (0x00410000)
    CHECK (slat_cloak_host_pages (slat, pool, is_ept, 0x00410000ull, 1, dummy_pa, &alloc_test_pt, &arena) == 1);
    // Only ONE 4 KiB PT must have been split for the entire 0x00400000..0x005FFFFF 2 MiB window
    CHECK (pool.count == 1);
    CHECK (arena.next == 1);

    const u64 *pt = pool.find (0x00401000ull);
    CHECK (pt != nullptr);
    if (!pt) continue;

    // Every cloaked page redirects to dummy_pa (preserving sub-page offset)
    for (u64 p = 0; p < 4; ++p) {
      u64 hpa = 0;
      const u64 gpa = 0x00401000ull + p * 4096ull + 0x123ull;
      CHECK (slat_translate_gpa (slat, gpa, is_ept, hpa, pt));
      CHECK (hpa == dummy_pa + 0x123ull);
    }
    {
      u64 hpa = 0;
      CHECK (slat_translate_gpa (slat, 0x00410456ull, is_ept, hpa, pt));
      CHECK (hpa == dummy_pa + 0x456ull);
    }

    // Immediately adjacent OS pages & guest-shared pages stay 100% identity-mapped
    for (u64 uncloaked : {0x00400789ull, 0x00405000ull, 0x00420000ull}) {
      u64 hpa = 0;
      CHECK (slat_translate_gpa (slat, uncloaked, is_ept, hpa, pt));
      CHECK (hpa == uncloaked);
    }

    // Cloak another span in a DIFFERENT 2 MiB window (0x00602000) -> allocates second PT
    CHECK (slat_cloak_host_pages (slat, pool, is_ept, 0x00602000ull, 2, dummy_pa, &alloc_test_pt, &arena) == 2);
    CHECK (pool.count == 2);
    const u64 *pt2 = pool.find (0x00602000ull);
    CHECK (pt2 != nullptr);
    if (!pt2) continue;
    u64 hpa2 = 0;
    CHECK (slat_translate_gpa (slat, 0x00603100ull, is_ept, hpa2, pt2));
    CHECK (hpa2 == dummy_pa + 0x100ull);
  }
}

TEST_CASE ("v120 multi-vCPU L1 HSAVE shadowing, reflection aggregation & SpinLock-guarded tracker")
{
  NestedVirtState cpus[4]{};
  VtlSessionEngine eng{};
  kstd::SpinLock   lock{};

  // Per-vCPU L1 HSAVE shadowing never cross-contaminates vCPUs
  cpus[0].set_l1_hsave_pa (0x20001000ull);
  cpus[1].set_l1_hsave_pa (0x20002000ull);
  CHECK (cpus[0].l1_hsave_pa () == 0x20001000ull);
  CHECK (cpus[1].l1_hsave_pa () == 0x20002000ull);

  // SpinLock-guarded VTL + Session mutations on vCPU 1 (non-BSP)
  {
    kstd::SpinLockGuard lk (lock);
    eng.set_mode (VtlMode::NestedL0);
    CHECK (eng.register_windows_process (0x1AA000ull | 0x55ull, 1, 888, "winlogon.exe"));
    CHECK (cpus[1].on_vmxon (0x30000000ull) == 0);
    CHECK (cpus[1].on_vmptrld (0x30001000ull) == 0);
    CHECK (cpus[1].on_vmwrite (u32 (hp::vmx::Field::EptPointer), 0x4000001Eull) == 0);
    CHECK (cpus[1].on_vmwrite (u32 (hp::vmx::Field::GuestCr3), 0x1AA000ull) == 0);
    CHECK (cpus[1].on_vmwrite (u32 (hp::vmx::Field::GuestRip), 0xFFFFF80012340000ull) == 0);
    CHECK (cpus[1].on_vmwrite (u32 (hp::vmx::Field::HostRip), 0xFFFFF80099990000ull) == 0);
    const auto ent = cpus[1].on_vmx_l1_to_l2_entry (true, eng);
    CHECK (ent.ok);
    CHECK (ent.session_result.matched);
    CHECK (ent.session_result.session_id == 1);
  }

  // Simulate multi-vCPU aggregation (vCPU 0 is NOT in L2, vCPU 1 IS in L2)
  bool any_l2 = false;
  for (const auto &c : cpus) {
    if (c.in_l2 ()) any_l2 = true;
  }
  CHECK_FALSE (cpus[0].in_l2 ());
  CHECK (cpus[1].in_l2 ());
  CHECK (any_l2);

  // Reflect on vCPU 1 -> sum across vCPUs increments cleanly
  u64 l1_rip = 0, l1_rsp = 0, l1_cr3 = 0;
  CHECK (cpus[1].reflect_vmx_exit_to_l1 (18, 0, 3, 0x1AA000ull, 0xFFFFF80012340000ull,
                                         0x1000ull, 0x202ull, 0, l1_rip, l1_rsp, l1_cr3));
  u64 total_refl = 0;
  for (const auto &c : cpus) total_refl += c.reflected_exits ();
  CHECK (total_refl == 1);
}
