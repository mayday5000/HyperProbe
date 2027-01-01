/**
 * @file    test_nested_virt.cpp
 * @brief   Host ASan/UBSan tests for HyperProbe v119 dual-vendor L0 Nested
 *          Hyper-V support:
 *            1. Intel VT-x L0 (VMCS12, VMXON..VMRESUME, fast RDX[3:0] VMCALL
 *               reflection without L2 RIP advance, shadow VTL0/VTL1 EPTP async
 *               ISR preemption detection, and HvEnlightenedVmcs page parsing).
 *            2. AMD-V SVM L0 (VMCB12/eVMCB GPA-in-RAX, VMRUN interception,
 *               shadow nCR3 + ASID async VTL preemption, VMCB02 Clean Bits 4/5
 *               clearing, and VMMCALL reflection without L2 RIP advance).
 *            3. Zero-PDB Windows KPCR (GS_BASE) -> CurrentThread -> ApcState.Process
 *               -> EPROCESS.Session -> _MM_SESSION_SPACE.SessionId walk via real
 *               HpNtResolveCurrentSession + HpPageWalk over a 4-level page table,
 *               plus 200-CR3 PCID-masked stress test of the O(1) hash map.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"

#include "Vmm/NestedVirt.hpp"

#include <cstring>
#include <string>
#include <vector>

extern "C" {
#include <HyperProbe/MemView.h>
#include <HyperProbe/WinIntrospect.h>
}

/* Host stubs for MemView.c / WinIntrospect.c symbols used in test_nested_virt. */
extern "C" {
HP_GLOBAL gBs{};
EFI_BOOT_SERVICES *gHpBS = nullptr;
static hp::vmm::VtlSessionEngine *g_test_engine = nullptr;

VOID *HpAlloc (UINTN Size) { return std::malloc (static_cast<size_t> (Size)); }
VOID  HpFree (VOID *P) { std::free (P); }

VOID HpMemSet (VOID *Dst, UINT8 Val, UINTN Len) { std::memset (Dst, Val, static_cast<size_t> (Len)); }
VOID HpMemCopy (VOID *Dst, CONST VOID *Src, UINTN Len) { std::memcpy (Dst, Src, static_cast<size_t> (Len)); }
VOID HpStrCpyA (CHAR8 *Dst, UINTN DstSize, CONST CHAR8 *Src)
{
  if (!Dst || DstSize == 0) return;
  UINTN i = 0;
  for (; Src && Src[i] && i + 1 < DstSize; ++i) Dst[i] = Src[i];
  Dst[i] = '\0';
}
VOID HpPrint (CONST CHAR8 *, ...) {}
BOOLEAN HpSafeCopy (VOID *Dst, CONST VOID *Src, UINTN Len)
{
  if (!Dst || !Src) return FALSE;
  std::memcpy (Dst, Src, static_cast<size_t> (Len));
  return TRUE;
}
BOOLEAN HpSlatTranslateGpa (UINT64 Gpa, UINT64 *OutHpa)
{
  if (!OutHpa) return FALSE;
  *OutHpa = Gpa;
  return TRUE;
}
BOOLEAN HpVtlRegisterWindowsProcess (UINT64 Cr3, UINT32 SessionId, UINT64 Pid, CONST CHAR8 *ImageName)
{
  if (!g_test_engine) return FALSE;
  return g_test_engine->register_windows_process (Cr3, SessionId, Pid, ImageName) ? TRUE : FALSE;
}
} // extern "C"

using namespace hp::vmm;

TEST_CASE("Intel VT-x L0 nested VMCS12 lifecycle, fast VMCALL reflection, and shadow EPTP async preemption") {
  NestedVirtState  nv;
  VtlSessionEngine eng;
  eng.set_mode(VtlMode::NestedL0);
  eng.breakpoints().break_vtl0 = true;
  eng.breakpoints().break_vtl1 = true;

  const u64 kVtl0Eptp = 0x000000001000001Eull;
  const u64 kVtl1Eptp = 0x000000002000001Eull;
  const u64 kL1HostRip = 0xFFFFF800CAFE0000ull;
  const u64 kL1HostRsp = 0xFFFF8000CAFE8000ull;
  const u64 kL1HostCr3 = 0x0000000000100000ull;
  const u64 kL2Rip     = 0xFFFFF80100001234ull;
  const u64 kL2Cr3     = 0x0000000030300000ull;

  /* 1. L1 Hyper-V initializes VMXON, VMCLEAR, VMPTRLD, and VMCS12 fields. */
  CHECK(nv.on_vmxon(0x40000000ull) == 0);
  CHECK(nv.on_vmclear(0x40001000ull) == 0);
  CHECK(nv.on_vmptrld(0x40001000ull) == 0);
  CHECK(nv.on_vmptrst() == 0x40001000ull);

  using hp::vmx::Field;
  CHECK(nv.on_vmwrite(u32(Field::EptPointer), kVtl0Eptp) == 0);
  CHECK(nv.on_vmwrite(u32(Field::GuestCr3), kL2Cr3) == 0);
  CHECK(nv.on_vmwrite(u32(Field::GuestRip), kL2Rip) == 0);
  CHECK(nv.on_vmwrite(u32(Field::GuestRsp), 0xFFFF800000002000ull) == 0);
  CHECK(nv.on_vmwrite(u32(Field::HostRip), kL1HostRip) == 0);
  CHECK(nv.on_vmwrite(u32(Field::HostRsp), kL1HostRsp) == 0);
  CHECK(nv.on_vmwrite(u32(Field::HostCr3), kL1HostCr3) == 0);

  /* 2. L1 VMLAUNCH enters L2 in VTL 0 -> L0 learns VTL0_EPTP. */
  auto e0 = nv.on_vmx_l1_to_l2_entry(/*is_launch=*/true, eng);
  CHECK(e0.ok);
  CHECK(nv.in_l2());
  CHECK(eng.vtl0_slat_root() == kVtl0Eptp);

  /* 3. L2 executes fast HvCallEnterVtl (0x0011 | (1<<16), RDX = 1). */
  u64 cr3 = kL2Cr3, rip = kL2Rip, rsp = 0xFFFF800000002000ull, rfl = 0x246ull, eptp = kVtl0Eptp;
  const u64 fast_enter = u64(kHvCallEnterVtl) | (1ull << 16);
  auto vr = eng.on_hv_hypercall(fast_enter, cr3, rip, rsp, rfl, eptp, /*rdx=*/1);
  CHECK(vr.handled);
  CHECK(vr.new_vtl == 1);
  CHECK(vr.should_break);

  /* Reflect VMCALL (18) to L1 VMCS12: L2 RIP MUST NOT be advanced! */
  u64 out_rip = 0, out_rsp = 0, out_cr3 = 0;
  CHECK(nv.reflect_vmx_exit_to_l1(18, 0, 3, cr3, kL2Rip, rsp, rfl, 0, out_rip, out_rsp, out_cr3));
  CHECK_FALSE(nv.in_l2());
  CHECK(nv.vmcs12().guest_rip == kL2Rip); /* preserved verbatim for hvix64.exe */
  CHECK(nv.vmcs12().exit_reason == 18u);
  CHECK(out_rip == kL1HostRip);
  CHECK(out_rsp == kL1HostRsp);
  CHECK(out_cr3 == kL1HostCr3);
  CHECK(nv.reflected_exits() == 1);

  /* 4. L1 hvix64.exe writes VTL1_EPTP and executes VMRESUME -> L0 learns VTL1_EPTP. */
  CHECK(nv.on_vmwrite(u32(Field::EptPointer), kVtl1Eptp) == 0);
  auto e1 = nv.on_vmx_l1_to_l2_entry(/*is_launch=*/false, eng);
  CHECK(e1.ok);
  CHECK(eng.vtl1_slat_root() == kVtl1Eptp);
  CHECK(eng.current_vtl() == 1);

  /* 5. Asynchronous ISR preemption: L1 flips VMCS12 back to VTL0_EPTP and VMRESUMEs WITHOUT 0x0012! */
  CHECK(nv.reflect_vmx_exit_to_l1(1, 0, 0, cr3, kL2Rip + 0x40, rsp, rfl, 0, out_rip, out_rsp, out_cr3));
  CHECK(nv.on_vmwrite(u32(Field::EptPointer), kVtl0Eptp) == 0);
  auto e2 = nv.on_vmx_l1_to_l2_entry(/*is_launch=*/false, eng);
  CHECK(e2.ok);
  CHECK(e2.vtl_result.handled);
  CHECK(e2.vtl_result.new_vtl == 0);
  CHECK(e2.vtl_result.should_break);
  CHECK(eng.current_vtl() == 0);
  CHECK(eng.implicit_isr_return_count() == 1);
}

TEST_CASE("Intel Enlightened VMCS (eVMCS) 4 KiB page sync extracts EPT_POINTER, GUEST_CR3, and GS_BASE") {
  NestedVirtState nv;
  std::vector<u8> page(evmcs::kPageSize, 0);

  auto wr64 = [&] (usize off, u64 v) {
    for (usize i = 0; i < 8; ++i) page[off + i] = static_cast<u8>((v >> (i * 8)) & 0xFFu);
  };
  wr64(evmcs::kEptPointer,  0x000000008800001Eull);
  wr64(evmcs::kGuestCr3,    0x0000000044556000ull);
  wr64(evmcs::kGuestGsBase, 0xFFFFF80077880000ull);
  wr64(evmcs::kGuestRip,    0xFFFFF80012345678ull);
  wr64(evmcs::kGuestRsp,    0xFFFF800000009000ull);
  wr64(evmcs::kHostRip,     0xFFFFF80099990000ull);

  CHECK(nv.sync_from_evmcs_page(page.data(), page.size()));
  CHECK(nv.vmcs12().ept_pointer == 0x000000008800001Eull);
  CHECK(nv.vmcs12().guest_cr3 == 0x0000000044556000ull);
  CHECK(nv.vmcs12().guest_gs_base == 0xFFFFF80077880000ull);
  CHECK(nv.vmcs12().guest_rip == 0xFFFFF80012345678ull);
  CHECK(nv.vmcs12().host_rip == 0xFFFFF80099990000ull);
}

TEST_CASE("AMD-V SVM L0 nested VMCB12/eVMCB, shadow nCR3+ASID preemption, and VMCB02 Clean Bits clearing") {
  NestedVirtState  nv;
  VtlSessionEngine eng;
  eng.set_mode(VtlMode::NestedL0);
  eng.breakpoints().break_vtl0 = true;

  alignas(4096) hp::svm::Vmcb vmcb12{};
  alignas(4096) hp::svm::Vmcb vmcb02{};
  vmcb02.control.vmcb_clean = ~0ull; /* all clean bits initially set */

  /* 1. L1 hvax64.exe runs VMRUN (0x80) for VTL 0 (nCR3 = 0x100000, ASID = 1). */
  vmcb12.control.ncr3       = 0x00100000ull;
  vmcb12.control.guest_asid = 1u;
  vmcb12.state.cr3          = 0x00500000ull;
  vmcb12.state.gs.base      = 0xFFFFF80011000000ull;
  vmcb12.state.rip          = 0xFFFFF80022000000ull;
  vmcb12.state.rsp          = 0xFFFF800000004000ull;

  auto s0 = nv.on_svm_vmrun(0x50000000ull, vmcb12, 0xFFFFF800AABB0003ull, 0xFFFF8000AABB8000ull,
                            0x00090000ull, &vmcb02, eng);
  CHECK(s0.ok);
  CHECK(nv.in_l2());
  CHECK(eng.vtl0_slat_root() == 0x00100000ull);
  CHECK(eng.vtl0_asid() == 1u);
  /* Clean bits 4 (NP), 5 (CRx), and 2 (ASID) MUST be cleared on context change! */
  CHECK((vmcb02.control.vmcb_clean & hp::svm::clean::Np) == 0);
  CHECK((vmcb02.control.vmcb_clean & hp::svm::clean::Crx) == 0);
  CHECK((vmcb02.control.vmcb_clean & hp::svm::clean::Asid) == 0);
  CHECK(vmcb02.control.tlb_control == 3u);

  /* 2. L2 executes VMMCALL (0x81) HvCallEnterVtl (0x0011) -> reflect to L1 VMCB12 without advancing RIP. */
  u64 cr3 = vmcb12.state.cr3, rip = vmcb12.state.rip, rsp = vmcb12.state.rsp, rfl = 0x246ull, ncr3 = vmcb12.control.ncr3;
  auto vr = eng.on_hv_hypercall(kHvCallEnterVtl, cr3, rip, rsp, rfl, ncr3, 1);
  CHECK(vr.handled);
  CHECK(vr.new_vtl == 1);

  u64 l1_rip = 0, l1_rsp = 0, l1_cr3 = 0;
  CHECK(nv.reflect_svm_exit_to_l1(u64(hp::svm::Exit::Vmmcall), 0, 0, cr3, rip, rsp, rfl, 0, vmcb12.state.gs.base,
                                  &vmcb12, l1_rip, l1_rsp, l1_cr3));
  CHECK_FALSE(nv.in_l2());
  CHECK(vmcb12.control.exit_code == 0x81ull);
  CHECK(vmcb12.state.rip == 0xFFFFF80022000000ull); /* L2 RIP NOT advanced */
  CHECK(l1_rip == 0xFFFFF800AABB0003ull);

  /* 3. L1 VMRUNs VTL 1 (nCR3 = 0x200000, ASID = 2) -> L0 learns VTL1 nCR3 + ASID and clears clean bits again. */
  vmcb02.control.vmcb_clean = ~0ull;
  vmcb12.control.ncr3       = 0x00200000ull;
  vmcb12.control.guest_asid = 2u;
  auto s1 = nv.on_svm_vmrun(0x50001000ull, vmcb12, 0xFFFFF800AABB0003ull, 0xFFFF8000AABB8000ull,
                            0x00090000ull, &vmcb02, eng);
  CHECK(s1.ok);
  CHECK(eng.vtl1_slat_root() == 0x00200000ull);
  CHECK(eng.vtl1_asid() == 2u);
  CHECK((vmcb02.control.vmcb_clean & hp::svm::clean::Np) == 0);

  /* 4. Async ISR preemption: L1 VMRUNs VTL 0 (nCR3 = 0x100000, ASID = 1) WITHOUT 0x0012! */
  CHECK(nv.reflect_svm_exit_to_l1(u64(hp::svm::Exit::Intr), 0, 0, cr3, rip + 0x10, rsp, rfl, 0, vmcb12.state.gs.base,
                                  &vmcb12, l1_rip, l1_rsp, l1_cr3));
  vmcb12.control.ncr3       = 0x00100000ull;
  vmcb12.control.guest_asid = 1u;
  auto s2 = nv.on_svm_vmrun(0x50000000ull, vmcb12, 0xFFFFF800AABB0003ull, 0xFFFF8000AABB8000ull,
                            0x00090000ull, &vmcb02, eng);
  CHECK(s2.ok);
  CHECK(s2.vtl_result.handled);
  CHECK(s2.vtl_result.new_vtl == 0);
  CHECK(s2.vtl_result.should_break);
  CHECK(eng.current_vtl() == 0);
  CHECK(eng.implicit_isr_return_count() == 1);
}

TEST_CASE("Zero-PDB KPCR (GS_BASE) walk via real HpNtResolveCurrentSession + 200-CR3 O(1) hash map") {
  VtlSessionEngine eng;
  g_test_engine = &eng;

  /* Build a 64 KiB simulated guest physical RAM with a 4-level x86-64 page table mapping
     VA 0xFFFFF80000000000..+0x4000 -> PA 0x4000..0x7FFF:
       PA 0x0000: PML4, PA 0x1000: PDPT, PA 0x2000: PD, PA 0x3000: PT
       PA 0x4000: _KPCR, PA 0x5000: _KTHREAD, PA 0x6000: _EPROCESS, PA 0x7000: _MM_SESSION_SPACE. */
  std::vector<u8> ram(64 * 1024, 0);
  auto wr64 = [&] (usize pa, u64 v) { std::memcpy(ram.data() + pa, &v, 8); };
  auto wr32 = [&] (usize pa, u32 v) { std::memcpy(ram.data() + pa, &v, 4); };

  const u64 kBaseVa = 0xFFFFF80000000000ull; /* pml4[496], pdpt[0], pd[0], pt[0..3] */
  wr64(0x0000 + 496 * 8, 0x1000ull | 0x3ull);
  wr64(0x1000 +   0 * 8, 0x2000ull | 0x3ull);
  wr64(0x2000 +   0 * 8, 0x3000ull | 0x3ull);
  for (usize i = 0; i < 4; ++i) wr64(0x3000 + i * 8, (0x4000ull + i * 0x1000ull) | 0x3ull);

  const u64 kKpcrVa   = kBaseVa + 0x0000ull;
  const u64 kThreadVa = kBaseVa + 0x1000ull;
  const u64 kEprocVa  = kBaseVa + 0x2000ull;
  const u64 kSessVa   = kBaseVa + 0x3000ull;

  /* Wire KPCR.CurrentThread (+0x188) -> KTHREAD.ApcState.Process (+0xB8) -> EPROCESS -> _MM_SESSION_SPACE. */
  wr64(0x4000 + 0x188, kThreadVa);
  wr64(0x5000 + 0x0B8, kEprocVa);
  wr64(0x6000 + 0x028, 0x00000000ABCD1000ull | 0x123ull); /* DTB with PCID low bits */
  wr64(0x6000 + 0x440, 1480ull);                          /* UniqueProcessId */
  wr64(0x6000 + 0x558, kSessVa);                          /* EPROCESS.Session */
  std::memcpy(ram.data() + 0x6000 + 0x5A8, "explorer.exe", 13);
  wr32(0x7000 + 0x008, 1u);                               /* _MM_SESSION_SPACE.SessionId = 1 */

  HP_MEM_ACCESSOR acc{};
  acc.Ctx = &ram;
  acc.ReadPhys = [] (HP_MEM_ACCESSOR *Self, UINT64 Pa, VOID *Buf, UINTN Len) -> BOOLEAN {
    auto *r = static_cast<std::vector<u8> *>(Self->Ctx);
    if (Pa + Len > r->size()) return FALSE;
    std::memcpy(Buf, r->data() + Pa, static_cast<size_t>(Len));
    return TRUE;
  };

  HP_PAGING_MODE pm{FALSE, TRUE, TRUE};
  UINT64 dtb = 0, pid = 0;
  UINT32 sid = 99;
  CHAR8  name[16]{};

  CHECK(HpNtResolveCurrentSession(&acc, 0x0000ull, &pm, kKpcrVa, &dtb, &sid, &pid, name) == EFI_SUCCESS);
  CHECK(dtb == 0x00000000ABCD1000ull); /* PCID bits masked cleanly */
  CHECK(sid == 1u);
  CHECK(pid == 1480ull);
  CHECK(std::string(name) == "explorer.exe");

  /* Verify auto-inserted into O(1) hash map and matches even with a different PCID in bits [11:0]. */
  const auto *hit = eng.lookup_cr3(0x00000000ABCD1000ull | 0xFFFull);
  REQUIRE(hit != nullptr);
  CHECK(hit->session_id == 1u);
  CHECK(std::string(hit->name) == "explorer.exe");

  /* Stress test O(1) 256-slot hash map with 200 distinct CR3s + PCID bits. */
  for (u32 i = 1; i <= 200; ++i) {
    const u64 cr3_with_pcid = (u64(0x10000 + i) << 12) | (i & 0xFFFu);
    CHECK(eng.register_windows_process(cr3_with_pcid, i % 5, 1000 + i, "proc.exe"));
  }
  for (u32 i = 1; i <= 200; ++i) {
    const u64 query_cr3 = (u64(0x10000 + i) << 12) | ((i * 7) & 0xFFFu);
    const auto *e = eng.lookup_cr3(query_cr3);
    REQUIRE(e != nullptr);
    CHECK(e->session_id == (i % 5));
  }
  g_test_engine = nullptr;
}
