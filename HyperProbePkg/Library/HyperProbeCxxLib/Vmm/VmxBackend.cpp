/**
 * @file    VmxBackend.cpp
 * @brief   Intel VT-x backend implementation: per-CPU VMXON/VMCS/MSR+IO bitmaps
 *          in EfiRuntimeServicesData, live GDT segment decoding (all Base/Limit/
 *          AccessRights + fallback host GDT/TSS when UEFI leaves TR==0),
 *          dynamic >4 GiB EPT + 4 KiB host-page cloaking, and VMLAUNCH in place.
 *
 * Module:  HyperProbeCxxLib/Vmm
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#include "VmxBackend.hpp"
#include "SegmentDesc.hpp"
#include "SlatTables.hpp"
#include "VmcsBuilder.hpp"

namespace hp::host {
void   init_host_idt (HP_U16 code_selector) noexcept;
HP_DTR host_idtr () noexcept;
} // namespace hp::host

namespace hp::vmm {

inline constexpr bool kVmxLaunchEnabled = true;

void register_vcpu_stack (u32 cpu_idx, u64 stack_lo, u64 stack_hi) noexcept;
void set_active_slat (IdentitySlat *slat, bool is_ept) noexcept;
void cloak_active_slat_host_spans () noexcept;
u64  discover_max_phys_bytes () noexcept;

namespace {

constexpr u32 kMsrFeatureControl = 0x3A;
constexpr u32 kMsrIa32Pat        = 0x277;
constexpr u32 kMsrIa32Efer       = 0xC0000080;
constexpr u32 kMsrFsBase         = 0xC0000100;
constexpr u32 kMsrGsBase         = 0xC0000101;
constexpr u32 kMsrSysenterCs     = 0x174;
constexpr u32 kMsrSysenterEsp    = 0x175;
constexpr u32 kMsrSysenterEip    = 0x176;
constexpr u32 kPreemptTicks      = 0x100000u;

struct VmxCpuState {
  HP_U64 vmxon_pa       = 0;
  HP_U64 vmcs_pa        = 0;
  u64    msr_bitmap_pa  = 0;
  u64    io_bitmap_a_pa = 0;
  u64    io_bitmap_b_pa = 0;
  u64    host_stack_top = 0;
  u64    eptp           = 0;
  HostGdtTss *fallback_gdt = nullptr;
  bool   vmxon_active   = false;
};

constinit VmxCpuState   g_vmx_cpus[kMaxCpus]{};
constinit IdentitySlat *g_ept_slat = nullptr;
constinit u64           g_eptp     = 0;

u16 read_cs () noexcept { u16 s; __asm__ __volatile__ ("mov %%cs, %0" : "=r"(s)); return s; }
u16 read_ss () noexcept { u16 s; __asm__ __volatile__ ("mov %%ss, %0" : "=r"(s)); return s; }
u16 read_ds () noexcept { u16 s; __asm__ __volatile__ ("mov %%ds, %0" : "=r"(s)); return s; }
u16 read_es () noexcept { u16 s; __asm__ __volatile__ ("mov %%es, %0" : "=r"(s)); return s; }
u16 read_fs () noexcept { u16 s; __asm__ __volatile__ ("mov %%fs, %0" : "=r"(s)); return s; }
u16 read_gs () noexcept { u16 s; __asm__ __volatile__ ("mov %%gs, %0" : "=r"(s)); return s; }
u16 read_ldtr () noexcept { u16 s; __asm__ __volatile__ ("sldt %0" : "=r"(s)); return s; }

u64 vmx_read_field (vmx::Field f) noexcept
{
  HP_U64 val = 0;
  HpAsmVmRead (u64 (f), &val);
  return val;
}

} // namespace

Result<> VmxBackend::probe (const HP_CPU_INFO &c) const noexcept
{
  if (c.Vendor != HpCpuIntel || !c.VmxSupported) return fail (Status::unsupported);
  if (c.VmxLockedOff) {
    HP_ERR ("VT-x disabled and locked by firmware (IA32_FEATURE_CONTROL)\n");
    return fail (Status::access_denied);
  }
  if (!c.VmxEpt || !c.VmxUnrestricted) {
    HP_ERR ("VT-x without EPT/unrestricted guest is not supported\n");
    return fail (Status::unsupported);
  }

  const u64 basic = HpRdmsr (vmx::msr::Basic);
  if (((basic >> 50) & 0xF) != 6) {
    HP_WARN ("VMCS memory type is not WB (IA32_VMX_BASIC[53:50]=%u)\n", u32 ((basic >> 50) & 0xF));
  }
  HP_INFO ("VMX: VMCS rev 0x%x size %u, TRUE ctls %s\n",
           u32 (basic & 0x7FFFFFFF), u32 ((basic >> 32) & 0x1FFF),
           (basic & kstd::bit (55)) ? "yes" : "no");
  return {};
}

Result<> VmxBackend::enable (Vcpu &v) noexcept
{
  if (v.index >= kMaxCpus) return fail (Status::invalid_argument);
  VmxCpuState &st = g_vmx_cpus[v.index];

  /* 1. Verify / lock IA32_FEATURE_CONTROL (SDM 23.7). */
  u64 fc = HpAsmReadMsr (kMsrFeatureControl);
  if ((fc & 1ull) == 0) {
    fc |= (1ull | (1ull << 2)); /* lock + enable VMX outside SMX */
    HpAsmWriteMsr (kMsrFeatureControl, fc);
  } else if ((fc & (1ull << 2)) == 0) {
    return fail (Status::access_denied);
  }

  /* 2. Honour CR0/CR4 fixed bits and set CR4.VMXE (bit 13). */
  u64 cr0 = (HpAsmReadCr0 () | HpAsmReadMsr (vmx::msr::Cr0Fixed0)) & HpAsmReadMsr (vmx::msr::Cr0Fixed1);
  u64 cr4 = ((HpAsmReadCr4 () | kstd::bit (13)) | HpAsmReadMsr (vmx::msr::Cr4Fixed0)) &
            HpAsmReadMsr (vmx::msr::Cr4Fixed1);
  HpAsmWriteCr0 (cr0);
  HpAsmWriteCr4 (cr4);

  /* 3. Allocate persistent EfiRuntimeServicesData pages (survive ExitBootServices). */
  auto *vmxon = static_cast<u32 *> (kstd::runtime_page_alloc (1));
  auto *vmcs  = static_cast<u32 *> (kstd::runtime_page_alloc (1));
  auto *msrbm = static_cast<u8 *> (kstd::runtime_page_alloc (1));
  auto *iobma = static_cast<u8 *> (kstd::runtime_page_alloc (1));
  auto *iobmb = static_cast<u8 *> (kstd::runtime_page_alloc (1));
  auto *stack = static_cast<u8 *> (kstd::runtime_page_alloc (4));
  if (!vmxon || !vmcs || !msrbm || !iobma || !iobmb || !stack) return fail (Status::no_memory);

  HpMemSet (vmxon, 0, 4096);
  HpMemSet (vmcs,  0, 4096);
  HpMemSet (msrbm, 0, 4096);
  HpMemSet (iobma, 0, 4096);
  HpMemSet (iobmb, 0, 4096);
  HpMemSet (stack, 0, 4 * 4096);

  /* Intercept PS/2 data port (0x60) and VMware backdoor (0x5658) in IoBitmapA. */
  bitmap_set_io_port (iobma, 4096, 0x0060u);
  if (gBs.Config.VmwareBackdoor) bitmap_set_io_port (iobma, 4096, VMWARE_BDOOR_PORT);

  /* Trap IA32_FEATURE_CONTROL read/write when hiding or virtualising nested VMX;
     trap IA32_VMX_* capability MSRs only when hiding without NestedVirt. */
  vmx_bitmap_set_msr (msrbm, kMsrFeatureControl, gBs.Config.HideHypervisor || gBs.Config.NestedVirt, true);
  if (gBs.Config.HideHypervisor && !gBs.Config.NestedVirt) {
    for (u32 m = 0x480u; m <= 0x491u; ++m) vmx_bitmap_set_msr (msrbm, m, true, true);
  }

  const u32 rev_id = static_cast<u32> (HpAsmReadMsr (vmx::msr::Basic) & 0x7FFFFFFFull);
  vmxon[0] = rev_id;
  vmcs[0]  = rev_id;

  st.vmxon_pa       = reinterpret_cast<u64> (vmxon);
  st.vmcs_pa        = reinterpret_cast<u64> (vmcs);
  st.msr_bitmap_pa  = reinterpret_cast<u64> (msrbm);
  st.io_bitmap_a_pa = reinterpret_cast<u64> (iobma);
  st.io_bitmap_b_pa = reinterpret_cast<u64> (iobmb);
  st.host_stack_top = reinterpret_cast<u64> (stack + 4 * 4096 - 16);
  register_vcpu_stack (v.index, reinterpret_cast<u64> (stack), reinterpret_cast<u64> (stack + 4 * 4096));

  if (HpAsmVmxOn (&st.vmxon_pa) != 0) return fail (Status::device_error);
  st.vmxon_active = true;

  if (HpAsmVmClear (&st.vmcs_pa) != 0) return fail (Status::device_error);
  if (HpAsmVmPtrLd (&st.vmcs_pa) != 0) return fail (Status::device_error);

  v.arch = vmcs;
  return {};
}

Result<> VmxBackend::launch (Vcpu &v) noexcept
{
  using vmx::Field;
  if (v.index >= kMaxCpus) return fail (Status::invalid_argument);
  VmxCpuState &st = g_vmx_cpus[v.index];
  if (!st.vmxon_active || v.arch == nullptr) return fail (Status::invalid_argument);

  /* Build shared dynamic >4 GiB EPT identity map (once on BSP). */
  if (g_ept_slat == nullptr) {
    g_ept_slat = static_cast<IdentitySlat *> (kstd::runtime_page_alloc (sizeof (IdentitySlat) / 4096));
    if (!g_ept_slat) return fail (Status::no_memory);
    const u64 max_pa = discover_max_phys_bytes ();
    g_eptp = build_ept_identity (*g_ept_slat, reinterpret_cast<u64> (g_ept_slat), max_pa, 0xC0000000ull,
                                 gBs.Cpu.VmxEpt1G != 0);
    set_active_slat (g_ept_slat, true);
  }
  if (gBs.Config.HideHypervisor) cloak_active_slat_host_spans ();
  st.eptp = g_eptp;

  /* UEFI often leaves TR == 0; Intel SDM §26.3.1.2 requires a valid busy 64-bit TSS.
     Allocate as guest-shared runtime page so SLAT cloaking never hides the guest GDTR/TSS. */
  u16 tr = HpAsmStr ();
  if ((tr & 0xFFF8u) == 0) {
    auto *gt = static_cast<HostGdtTss *> (kstd::runtime_shared_page_alloc (1));
    if (!gt) return fail (Status::no_memory);
    gt->init (reinterpret_cast<u64> (&gt->tss[0]));
    HP_DTR new_gdtr{sizeof (gt->gdt) - 1u, reinterpret_cast<HP_U64> (&gt->gdt[0])};
    HpAsmLgdt (&new_gdtr);
    HpAsmReloadSegments (HostGdtTss::kCodeSel, HostGdtTss::kDataSel);
    HpAsmLtr (HostGdtTss::kTssSel);
    st.fallback_gdt = gt;
    tr = HostGdtTss::kTssSel;
  }

  HP_DTR gdtr{}, idtr{};
  HpAsmSgdt (&gdtr);
  HpAsmSidt (&idtr);
  const auto *gdt_ptr = reinterpret_cast<const u8 *> (static_cast<kstd::uptr> (gdtr.Base));

  const DecodedSegment seg_cs   = decode_gdt_segment (gdt_ptr, gdtr.Limit, read_cs (), false);
  const DecodedSegment seg_ss   = decode_gdt_segment (gdt_ptr, gdtr.Limit, read_ss (), false);
  const DecodedSegment seg_ds   = decode_gdt_segment (gdt_ptr, gdtr.Limit, read_ds (), false);
  const DecodedSegment seg_es   = decode_gdt_segment (gdt_ptr, gdtr.Limit, read_es (), false);
  const DecodedSegment seg_fs   = decode_gdt_segment (gdt_ptr, gdtr.Limit, read_fs (), false);
  const DecodedSegment seg_gs   = decode_gdt_segment (gdt_ptr, gdtr.Limit, read_gs (), false);
  const DecodedSegment seg_ldtr = decode_gdt_segment (gdt_ptr, gdtr.Limit, read_ldtr (), true);
  DecodedSegment       seg_tr   = decode_gdt_segment (gdt_ptr, gdtr.Limit, tr, true);
  /* Ensure TR access rights report Busy 64-bit TSS (type 0xB, P=1). */
  if (seg_tr.valid) seg_tr.vmx_ar = (seg_tr.vmx_ar & ~0xFu) | 0xBu;

  hp::host::init_host_idt (seg_cs.selector);
  const HP_DTR host_idtr = hp::host::host_idtr ();

  const u64 basic     = HpAsmReadMsr (vmx::msr::Basic);
  const bool use_true = (basic & kstd::bit (55)) != 0;
  const u64 pin_cap   = HpAsmReadMsr (use_true ? vmx::msr::TruePinbasedCtls : vmx::msr::PinbasedCtls);
  const u64 proc_cap  = HpAsmReadMsr (use_true ? vmx::msr::TrueProcbasedCtls : vmx::msr::ProcbasedCtls);
  const u64 proc2_cap = HpAsmReadMsr (vmx::msr::ProcbasedCtls2);
  const u64 exit_cap  = HpAsmReadMsr (use_true ? vmx::msr::TrueExitCtls : vmx::msr::ExitCtls);
  const u64 entry_cap = HpAsmReadMsr (use_true ? vmx::msr::TrueEntryCtls : vmx::msr::EntryCtls);

  const u64 cr0          = HpAsmReadCr0 ();
  const u64 cr3          = HpAsmReadCr3 ();
  const u64 cr4          = HpAsmReadCr4 ();
  const u64 efer         = HpAsmReadMsr (kMsrIa32Efer);
  const u64 pat          = HpAsmReadMsr (kMsrIa32Pat);
  const u64 fs_base      = HpAsmReadMsr (kMsrFsBase);
  const u64 gs_base      = HpAsmReadMsr (kMsrGsBase);
  const u64 sysenter_cs  = HpAsmReadMsr (kMsrSysenterCs);
  const u64 sysenter_esp = HpAsmReadMsr (kMsrSysenterEsp);
  const u64 sysenter_eip = HpAsmReadMsr (kMsrSysenterEip);

  u32 proc_want = vmx::proc::UseIoBitmaps | vmx::proc::UseMsrBitmaps | vmx::proc::ActivateSecondary;
  if (gBs.Config.NestedVirt || HpStrICmpA (gBs.Config.BreakSession, "off") != 0) {
    proc_want |= vmx::proc::Cr3LoadExiting;
  }

  vmx::VmcsBuilder b;
  b.control (Field::PinControls,   vmx::pin::NmiExiting, pin_cap)
   .control (Field::ProcControls,  proc_want, proc_cap)
   .control (Field::ProcControls2, vmx::proc2::EnableEpt | vmx::proc2::EnableVpid |
                                   vmx::proc2::UnrestrictedGuest | vmx::proc2::EnableRdtscp |
                                   vmx::proc2::EnableInvpcid | vmx::proc2::EnableXsaves, proc2_cap)
   .control (Field::ExitControls,  vmx::exitc::HostAddrSpaceSize | vmx::exitc::SaveEfer | vmx::exitc::LoadEfer, exit_cap)
   .control (Field::EntryControls, vmx::entry::Ia32eModeGuest | vmx::entry::LoadEfer, entry_cap)
   .set (Field::Vpid, u64 (v.index + 1))
   .set (Field::EptPointer, st.eptp)
   .set (Field::IoBitmapA, st.io_bitmap_a_pa)
   .set (Field::IoBitmapB, st.io_bitmap_b_pa)
   .set (Field::MsrBitmap, st.msr_bitmap_pa)
   .set (Field::VmcsLinkPointer, ~0ull)
   .set (Field::ExceptionBitmap, 0)
   /* Hide CR4.VMXE from guest reads. */
   .set (Field::Cr4GuestHostMask, kstd::bit (13))
   .set (Field::Cr4ReadShadow, cr4 & ~kstd::bit (13))
   /* Guest state: CRs, MSRs, tables, and full decoded segments (SDM §26.3.1.2). */
   .set (Field::GuestCr0, cr0)
   .set (Field::GuestCr3, cr3)
   .set (Field::GuestCr4, cr4)
   .set (Field::GuestIa32Efer, efer)
   .set (Field::GuestIa32Pat, pat)
   .set (Field::GuestDr7, 0x400)
   .set (Field::GuestGdtrBase, gdtr.Base)
   .set (Field::GuestGdtrLimit, gdtr.Limit)
   .set (Field::GuestIdtrBase, idtr.Base)
   .set (Field::GuestIdtrLimit, idtr.Limit)
   .set (Field::GuestCsSel,   seg_cs.selector)
   .set (Field::GuestCsBase,  seg_cs.base)
   .set (Field::GuestCsLimit, seg_cs.limit)
   .set (Field::GuestCsAr,    seg_cs.vmx_ar)
   .set (Field::GuestSsSel,   seg_ss.selector)
   .set (Field::GuestSsBase,  seg_ss.base)
   .set (Field::GuestSsLimit, seg_ss.limit)
   .set (Field::GuestSsAr,    seg_ss.vmx_ar)
   .set (Field::GuestDsSel,   seg_ds.selector)
   .set (Field::GuestDsBase,  seg_ds.base)
   .set (Field::GuestDsLimit, seg_ds.limit)
   .set (Field::GuestDsAr,    seg_ds.vmx_ar)
   .set (Field::GuestEsSel,   seg_es.selector)
   .set (Field::GuestEsBase,  seg_es.base)
   .set (Field::GuestEsLimit, seg_es.limit)
   .set (Field::GuestEsAr,    seg_es.vmx_ar)
   .set (Field::GuestFsSel,   seg_fs.selector)
   .set (Field::GuestFsBase,  fs_base)
   .set (Field::GuestFsLimit, seg_fs.limit)
   .set (Field::GuestFsAr,    seg_fs.vmx_ar)
   .set (Field::GuestGsSel,   seg_gs.selector)
   .set (Field::GuestGsBase,  gs_base)
   .set (Field::GuestGsLimit, seg_gs.limit)
   .set (Field::GuestGsAr,    seg_gs.vmx_ar)
   .set (Field::GuestLdtrSel,   seg_ldtr.selector)
   .set (Field::GuestLdtrBase,  seg_ldtr.base)
   .set (Field::GuestLdtrLimit, seg_ldtr.limit)
   .set (Field::GuestLdtrAr,    seg_ldtr.vmx_ar)
   .set (Field::GuestTrSel,   seg_tr.selector)
   .set (Field::GuestTrBase,  seg_tr.base)
   .set (Field::GuestTrLimit, seg_tr.limit)
   .set (Field::GuestTrAr,    seg_tr.vmx_ar)
   .set (Field::GuestSysenterCs,  sysenter_cs)
   .set (Field::GuestSysenterEsp, sysenter_esp)
   .set (Field::GuestSysenterEip, sysenter_eip)
   .set (Field::GuestActivityState, 0)
   .set (Field::GuestInterruptibility, 0)
   /* Host state */
   .set (Field::HostCr0, cr0)
   .set (Field::HostCr3, cr3)
   .set (Field::HostCr4, cr4)
   .set (Field::HostIa32Efer, efer)
   .set (Field::HostIa32Pat, pat)
   .set (Field::HostCsSel, seg_cs.selector & 0xF8u)
   .set (Field::HostSsSel, seg_ss.selector & 0xF8u)
   .set (Field::HostDsSel, seg_ds.selector & 0xF8u)
   .set (Field::HostEsSel, seg_es.selector & 0xF8u)
   .set (Field::HostFsSel, seg_fs.selector & 0xF8u)
   .set (Field::HostGsSel, seg_gs.selector & 0xF8u)
   .set (Field::HostTrSel, seg_tr.selector & 0xF8u)
   .set (Field::HostTrBase, seg_tr.base)
   .set (Field::HostGdtrBase, gdtr.Base)
   .set (Field::HostIdtrBase, host_idtr.Base)
   .set (Field::HostFsBase, fs_base)
   .set (Field::HostGsBase, gs_base)
   .set (Field::HostSysenterCs,  sysenter_cs)
   .set (Field::HostSysenterEsp, sysenter_esp)
   .set (Field::HostSysenterEip, sysenter_eip)
   .set (Field::HostRsp, st.host_stack_top)
   .set (Field::HostRip, reinterpret_cast<u64> (&HpAsmVmxExitStub));

  KSTD_TRY (b.commit ());

  const u8 status = HpAsmVmxLaunchHere ();
  if (status != 0) {
    const u64 err = vmx_read_field (Field::VmInstructionError);
    HP_ERR ("VMLAUNCH failed on CPU %u: status=%u vm-instr-err=%lu\n", v.index, status, err);
    return fail (Status::device_error);
  }

  return {};
}

void VmxBackend::read_state (Vcpu &v, HP_GUEST_STATE &s) noexcept
{
  using vmx::Field;
  s = HP_GUEST_STATE{};
  if (v.gprs) s.Gpr = *v.gprs;
  s.Gpr.Rsp   = vmx_read_field (Field::GuestRsp);
  s.Rip       = vmx_read_field (Field::GuestRip);
  s.Rflags    = vmx_read_field (Field::GuestRflags);
  s.Cr0       = vmx_read_field (Field::GuestCr0);
  s.Cr3       = vmx_read_field (Field::GuestCr3);
  s.Cr4       = vmx_read_field (Field::GuestCr4);
  s.Efer      = vmx_read_field (Field::GuestIa32Efer);
  s.Dr7       = vmx_read_field (Field::GuestDr7);
  s.GdtrBase  = vmx_read_field (Field::GuestGdtrBase);
  s.GdtrLimit = static_cast<u16> (vmx_read_field (Field::GuestGdtrLimit));
  s.IdtrBase  = vmx_read_field (Field::GuestIdtrBase);
  s.IdtrLimit = static_cast<u16> (vmx_read_field (Field::GuestIdtrLimit));
  s.Cs        = static_cast<u16> (vmx_read_field (Field::GuestCsSel));
  s.Ss        = static_cast<u16> (vmx_read_field (Field::GuestSsSel));
  s.Tr        = static_cast<u16> (vmx_read_field (Field::GuestTrSel));
  s.FsBase    = vmx_read_field (Field::GuestFsBase);
  s.GsBase    = vmx_read_field (Field::GuestGsBase);
  s.Cpl       = static_cast<u8> (s.Cs & 3u);
}

void VmxBackend::write_state (Vcpu &v, const HP_GUEST_STATE &s) noexcept
{
  using vmx::Field;
  if (v.gprs) *v.gprs = s.Gpr;
  HpAsmVmWrite (u64 (Field::GuestRsp),      s.Gpr.Rsp);
  HpAsmVmWrite (u64 (Field::GuestRip),      s.Rip);
  HpAsmVmWrite (u64 (Field::GuestRflags),   s.Rflags);
  HpAsmVmWrite (u64 (Field::GuestCr3),      s.Cr3);
  HpAsmVmWrite (u64 (Field::GuestGsBase),   s.GsBase);
  HpAsmVmWrite (u64 (Field::GuestIa32Efer), s.Efer);
}

void VmxBackend::advance_rip (Vcpu &, const HP_EXIT_INFO &e) noexcept
{
  using vmx::Field;
  const u64 len = e.InstrLen ? u64 (e.InstrLen) : vmx_read_field (Field::ExitInstrLen);
  const u64 rip = vmx_read_field (Field::GuestRip);
  HpAsmVmWrite (u64 (Field::GuestRip), rip + len);

  const u64 intr = vmx_read_field (Field::GuestInterruptibility);
  if (intr & 3ull) HpAsmVmWrite (u64 (Field::GuestInterruptibility), intr & ~3ull);
}

void VmxBackend::inject (Vcpu &, const Event &ev) noexcept
{
  using vmx::Field;
  const u32 info = u32 (ev.vector) | (u32 (kstd::to_underlying (ev.type)) << 8) |
                   (ev.has_error ? u32 (kstd::bit (11)) : 0u) | u32 (kstd::bit (31));
  HpAsmVmWrite (u64 (Field::EntryIntrInfo), info);
  if (ev.has_error) HpAsmVmWrite (u64 (Field::EntryExceptionError), ev.error);
}

void VmxBackend::set_single_step (Vcpu &, bool on) noexcept
{
  using vmx::Field;
  u64 ctls = vmx_read_field (Field::ProcControls);
  if (on) ctls |= vmx::proc::MonitorTrapFlag;
  else    ctls &= ~u64 (vmx::proc::MonitorTrapFlag);
  HpAsmVmWrite (u64 (Field::ProcControls), ctls);
}

void VmxBackend::set_exception_intercept (Vcpu &, u8 vec, bool on) noexcept
{
  using vmx::Field;
  if (vec >= 32) return;
  u64 bm = vmx_read_field (Field::ExceptionBitmap);
  if (on) bm |= kstd::bit (vec);
  else    bm &= ~kstd::bit (vec);
  HpAsmVmWrite (u64 (Field::ExceptionBitmap), bm);
}

void VmxBackend::arm_poll_timer (Vcpu &) noexcept
{
  HpAsmVmWrite (u64 (vmx::Field::PreemptionTimer), kPreemptTicks);
}

Exit VmxBackend::normalise (u64 reason) noexcept
{
  using vmx::Exit;

  switch (Exit (reason & 0xFFFF)) {
    case Exit::ExceptionNmi:      return vmm::Exit::Exception;
    case Exit::ExtInterrupt:      return vmm::Exit::ExtInterrupt;
    case Exit::TripleFault:       return vmm::Exit::TripleFault;
    case Exit::Init:              return vmm::Exit::Init;
    case Exit::Sipi:              return vmm::Exit::Sipi;
    case Exit::Cpuid:             return vmm::Exit::Cpuid;
    case Exit::Hlt:               return vmm::Exit::Hlt;
    case Exit::Vmcall:            return vmm::Exit::Hypercall;
    case Exit::Vmclear:
    case Exit::Vmlaunch:
    case Exit::Vmptrld:
    case Exit::Vmptrst:
    case Exit::Vmread:
    case Exit::Vmresume:
    case Exit::Vmwrite:
    case Exit::Vmxoff:
    case Exit::Vmxon:
    case Exit::Vmfunc:            return vmm::Exit::VmInstr;
    case Exit::CrAccess:          return vmm::Exit::CrAccess;
    case Exit::Io:                return vmm::Exit::Io;
    case Exit::Rdmsr:             return vmm::Exit::MsrRead;
    case Exit::Wrmsr:             return vmm::Exit::MsrWrite;
    case Exit::InvalidGuestState: return vmm::Exit::InvalidState;
    case Exit::Mtf:               return vmm::Exit::Mtf;
    case Exit::EptViolation:
    case Exit::EptMisconfig:      return vmm::Exit::Npf;
    case Exit::PreemptionTimer:   return vmm::Exit::PreemptTimer;
    case Exit::Xsetbv:            return vmm::Exit::Xsetbv;
    default:                      return vmm::Exit::Unknown;
  }
}

} // namespace hp::vmm
