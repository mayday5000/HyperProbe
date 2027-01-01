/**
 * @file    SvmBackend.cpp
 * @brief   AMD SVM backend implementation: per-CPU EFER.SVME + VM_HSAVE_PA +
 *          VMCB/MSRPM/IOPM/host-stack in EfiRuntimeServicesData, live GDT +
 *          VMSAVE seeding, dynamic >4 GiB NPT, HpAsmSvmLaunchHere blue-pill
 *          entry, and NRIPS-less x86-64 instruction-length RIP advancement.
 *
 * Module:  HyperProbeCxxLib/Vmm
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#include "SvmBackend.hpp"
#include "InstrLen.hpp"
#include "SegmentDesc.hpp"
#include "SlatTables.hpp"

namespace hp::vmm {

inline constexpr bool kSvmLaunchEnabled = true;

void register_vcpu_stack (u32 cpu_idx, u64 stack_lo, u64 stack_hi) noexcept;
void set_active_slat (IdentitySlat *slat, bool is_ept) noexcept;
void cloak_active_slat_host_spans () noexcept;
u64  discover_max_phys_bytes () noexcept;

namespace {

constexpr u32 kMsrIa32Pat      = 0x277;
constexpr u64 kDefaultPatValue = 0x0007040600070406ull;

struct SvmCpuState {
  svm::Vmcb *guest_vmcb     = nullptr;
  svm::Vmcb *host_vmcb      = nullptr;
  void      *hsave          = nullptr;
  u8        *msrpm          = nullptr;
  u8        *iopm           = nullptr;
  u64        host_stack_top = 0;
  u64        ncr3           = 0;
  HP_GPRS    gprs{};
};

constinit SvmCpuState   g_svm_cpus[kMaxCpus]{};
constinit IdentitySlat *g_npt_slat = nullptr;
constinit u64           g_ncr3     = 0;

u16 read_cs () noexcept { u16 s; __asm__ __volatile__ ("mov %%cs, %0" : "=r"(s)); return s; }
u16 read_ss () noexcept { u16 s; __asm__ __volatile__ ("mov %%ss, %0" : "=r"(s)); return s; }
u16 read_ds () noexcept { u16 s; __asm__ __volatile__ ("mov %%ds, %0" : "=r"(s)); return s; }
u16 read_es () noexcept { u16 s; __asm__ __volatile__ ("mov %%es, %0" : "=r"(s)); return s; }

void fill_svm_seg (svm::Segment &dst, const DecodedSegment &src) noexcept
{
  dst.selector = src.selector;
  dst.attrib   = src.svm_attrib;
  dst.limit    = src.limit;
  dst.base     = src.base;
}

} // namespace

Result<> SvmBackend::probe (const HP_CPU_INFO &c) const noexcept
{
  if (c.Vendor != HpCpuAmd || !c.SvmSupported) return fail (Status::unsupported);
  if (c.SvmDisabledByBios) {
    HP_ERR ("SVM disabled by firmware (VM_CR.SVMDIS)\n");
    return fail (Status::access_denied);
  }
  if (!c.SvmNpt) {
    HP_ERR ("SVM without nested paging is not supported\n");
    return fail (Status::unsupported);
  }
  if (!c.SvmNrips) HP_WARN ("no NRIPS: using freestanding x86-64 instruction-length decoder\n");
  return {};
}

Result<> SvmBackend::enable (Vcpu &v) noexcept
{
  if (v.index >= kMaxCpus) return fail (Status::invalid_argument);
  SvmCpuState &st = g_svm_cpus[v.index];

  /* 1. Verify VM_CR.SVMDIS (bit 4) is clear and set EFER.SVME (bit 12). */
  if (HpAsmReadMsr (svm::MsrVmCr) & kstd::bit (4)) return fail (Status::access_denied);
  HpAsmWriteMsr (svm::MsrEfer, HpAsmReadMsr (svm::MsrEfer) | svm::EferSvme);

  /* 2. Allocate persistent EfiRuntimeServicesData pages (survive ExitBootServices). */
  auto *hsave = kstd::runtime_page_alloc (1);
  auto *gvmcb = static_cast<svm::Vmcb *> (kstd::runtime_page_alloc (1));
  auto *hvmcb = static_cast<svm::Vmcb *> (kstd::runtime_page_alloc (1));
  auto *msrpm = static_cast<u8 *> (kstd::runtime_page_alloc (2));
  auto *iopm  = static_cast<u8 *> (kstd::runtime_page_alloc (3));
  auto *stack = static_cast<u8 *> (kstd::runtime_page_alloc (4));
  if (!hsave || !gvmcb || !hvmcb || !msrpm || !iopm || !stack) return fail (Status::no_memory);

  HpMemSet (hsave, 0, 4096);
  HpMemSet (gvmcb, 0, sizeof (svm::Vmcb));
  HpMemSet (hvmcb, 0, sizeof (svm::Vmcb));
  HpMemSet (msrpm, 0, 2 * 4096);
  HpMemSet (iopm,  0, 3 * 4096);
  HpMemSet (stack, 0, 4 * 4096);

  /* Program IOPM: intercept PS/2 data port (0x60) and optional VMware backdoor (0x5658). */
  bitmap_set_io_port (iopm, 3 * 4096, 0x0060u);
  if (gBs.Config.VmwareBackdoor) bitmap_set_io_port (iopm, 3 * 4096, VMWARE_BDOOR_PORT);

  /* Program MSRPM: protect EFER.SVME on writes; hide EFER/VM_CR reads only when hiding without NestedVirt;
     always intercept VM_HSAVE_PA so L1 writes are safely shadowed without clobbering L0 HSAVE. */
  const bool hide_svm_msrs = gBs.Config.HideHypervisor && !gBs.Config.NestedVirt;
  svm_bitmap_set_msr (msrpm, svm::MsrEfer, hide_svm_msrs, true);
  svm_bitmap_set_msr (msrpm, svm::MsrVmCr, hide_svm_msrs, true);
  svm_bitmap_set_msr (msrpm, svm::MsrVmHsavePa, true, true);

  HpAsmWriteMsr (svm::MsrVmHsavePa, reinterpret_cast<u64> (hsave));

  st.hsave          = hsave;
  st.guest_vmcb     = gvmcb;
  st.host_vmcb      = hvmcb;
  st.msrpm          = msrpm;
  st.iopm           = iopm;
  st.host_stack_top = reinterpret_cast<u64> (stack + 4 * 4096 - 16);
  register_vcpu_stack (v.index, reinterpret_cast<u64> (stack), reinterpret_cast<u64> (stack + 4 * 4096));

  v.arch = gvmcb;
  v.gprs = &st.gprs;
  return {};
}

Result<> SvmBackend::launch (Vcpu &v) noexcept
{
  if (v.index >= kMaxCpus) return fail (Status::invalid_argument);
  SvmCpuState &st = g_svm_cpus[v.index];
  svm::Vmcb *vm   = vmcb (v);
  if (!vm || !st.host_vmcb) return fail (Status::invalid_argument);

  /* Build shared dynamic >4 GiB NPT identity map (once on BSP). */
  if (g_npt_slat == nullptr) {
    g_npt_slat = static_cast<IdentitySlat *> (kstd::runtime_page_alloc (sizeof (IdentitySlat) / 4096));
    if (!g_npt_slat) return fail (Status::no_memory);
    const u64 max_pa = discover_max_phys_bytes ();
    g_ncr3 = build_npt_identity (*g_npt_slat, reinterpret_cast<u64> (g_npt_slat), max_pa, 0xC0000000ull, true);
    set_active_slat (g_npt_slat, false);
  }
  if (gBs.Config.HideHypervisor) cloak_active_slat_host_spans ();
  st.ncr3 = g_ncr3;

  /* 1. Seed hidden state (FS/GS/TR/LDTR/KernelGsBase/STAR/LSTAR/SYSENTER) via live VMSAVE. */
  HpAsmVmsave (reinterpret_cast<HP_U64> (vm));

  /* 2. Populate VMCB control area (APM Vol. 2 Table B-1). */
  if (gBs.Config.NestedVirt || HpStrICmpA (gBs.Config.BreakSession, "off") != 0) {
    vm->control.intercept_cr |= static_cast<u32> (kstd::bit (19)); /* CR3 write intercept (bit 16+3) */
  }
  vm->control.intercept_misc1 = svm::misc1::Cpuid | svm::misc1::Ioio | svm::misc1::Msr |
                                svm::misc1::Shutdown | svm::misc1::Nmi | svm::misc1::Init;
  vm->control.intercept_misc2 = svm::misc2::Vmrun | svm::misc2::Vmmcall | svm::misc2::Xsetbv;
  vm->control.iopm_base_pa    = reinterpret_cast<u64> (st.iopm);
  vm->control.msrpm_base_pa   = reinterpret_cast<u64> (st.msrpm);
  vm->control.guest_asid      = v.index + 1;
  vm->control.tlb_control     = 1; /* flush all on first VMRUN */
  vm->control.np_enable       = 1;
  vm->control.ncr3            = st.ncr3;
  vm->control.vmcb_clean      = 0;

  /* 3. Decode live GDT segments into VMCB state-save area (APM §15.5.1). */
  HP_DTR gdtr{}, idtr{};
  HpAsmSgdt (&gdtr);
  HpAsmSidt (&idtr);
  const auto *gdt_ptr = reinterpret_cast<const u8 *> (static_cast<kstd::uptr> (gdtr.Base));

  fill_svm_seg (vm->state.cs, decode_gdt_segment (gdt_ptr, gdtr.Limit, read_cs (), false));
  fill_svm_seg (vm->state.ss, decode_gdt_segment (gdt_ptr, gdtr.Limit, read_ss (), false));
  fill_svm_seg (vm->state.ds, decode_gdt_segment (gdt_ptr, gdtr.Limit, read_ds (), false));
  fill_svm_seg (vm->state.es, decode_gdt_segment (gdt_ptr, gdtr.Limit, read_es (), false));

  vm->state.gdtr.base  = gdtr.Base;
  vm->state.gdtr.limit = gdtr.Limit;
  vm->state.idtr.base  = idtr.Base;
  vm->state.idtr.limit = idtr.Limit;

  const u64 pat = HpAsmReadMsr (kMsrIa32Pat);
  vm->state.cr0    = HpAsmReadCr0 ();
  vm->state.cr3    = HpAsmReadCr3 ();
  vm->state.cr4    = HpAsmReadCr4 ();
  vm->state.dr6    = 0xFFFF0FF0ull;
  vm->state.dr7    = 0x0400ull;
  vm->state.efer   = HpAsmReadMsr (svm::MsrEfer) | svm::EferSvme;
  vm->state.g_pat  = pat ? pat : kDefaultPatValue;
  vm->state.rflags = HpAsmReadRflags ();
  vm->state.cpl    = 0;

  /* 4. Blue-pill in place: switches host loop onto st.host_stack_top, returns 0 as guest. */
  const u8 status = HpAsmSvmLaunchHere (reinterpret_cast<HP_U64> (vm),
                                        reinterpret_cast<HP_U64> (st.host_vmcb),
                                        &st.gprs,
                                        st.host_stack_top);
  return status == 0 ? Result<>{} : fail (Status::device_error);
}

void SvmBackend::read_state (Vcpu &v, HP_GUEST_STATE &s) noexcept
{
  s = HP_GUEST_STATE{};
  svm::Vmcb *vm = vmcb (v);

  if (!vm) return;
  if (v.gprs) s.Gpr = *v.gprs;
  const auto &st = vm->state;

  s.Gpr.Rax      = st.rax;
  s.Gpr.Rsp      = st.rsp;
  s.Rip          = st.rip;
  s.Rflags       = st.rflags;
  s.Cr0          = st.cr0;
  s.Cr2          = st.cr2;
  s.Cr3          = st.cr3;
  s.Cr4          = st.cr4;
  s.Efer         = st.efer;
  s.Dr7          = st.dr7;
  s.Cpl          = st.cpl;
  s.GdtrBase     = st.gdtr.base;
  s.GdtrLimit    = u16 (st.gdtr.limit);
  s.IdtrBase     = st.idtr.base;
  s.IdtrLimit    = u16 (st.idtr.limit);
  s.Cs           = st.cs.selector;
  s.Ss           = st.ss.selector;
  s.Ds           = st.ds.selector;
  s.Es           = st.es.selector;
  s.Fs           = st.fs.selector;
  s.Gs           = st.gs.selector;
  s.Tr           = st.tr.selector;
  s.Ldtr         = st.ldtr.selector;
  s.FsBase       = st.fs.base;
  s.GsBase       = st.gs.base;
  s.KernelGsBase = st.kernel_gs_base;
  s.Lstar        = st.lstar;
  s.Star         = st.star;
  s.Fmask        = st.sfmask;
  s.SysenterEip  = st.sysenter_eip;
}

void SvmBackend::write_state (Vcpu &v, const HP_GUEST_STATE &s) noexcept
{
  svm::Vmcb *vm = vmcb (v);

  if (!vm) return;
  if (v.gprs) *v.gprs = s.Gpr;
  vm->state.rax     = s.Gpr.Rax;
  vm->state.rsp     = s.Gpr.Rsp;
  vm->state.rip     = s.Rip;
  vm->state.rflags  = s.Rflags;
  vm->state.gs.base = s.GsBase;
  const u64 new_efer = s.Efer | svm::EferSvme;
  if (vm->state.cr3 != s.Cr3 || vm->state.efer != new_efer) {
    vm->state.cr3               = s.Cr3;
    vm->state.efer              = new_efer;
    vm->control.vmcb_clean     &= ~svm::clean::Crx;
    vm->control.tlb_control     = 3; /* flush guest ASID TLB entries */
  }
}

void SvmBackend::advance_rip (Vcpu &v, const HP_EXIT_INFO &e) noexcept
{
  svm::Vmcb *vm = vmcb (v);

  if (!vm) return;
  if (vm->control.nrip != 0 && vm->control.nrip != vm->state.rip) {
    vm->state.rip = vm->control.nrip;
    return;
  }
  if (e.InstrLen != 0) {
    vm->state.rip += e.InstrLen;
    return;
  }

  /* NRIPS absent (e.g. QEMU TCG): try DecodeAssists bytes, then guest RIP bytes, then fallback table. */
  u8 len = 0;
  if (vm->control.num_bytes_fetched > 0 && vm->control.num_bytes_fetched <= 15) {
    len = decode_x64_instr_len (vm->control.guest_instr_bytes, vm->control.num_bytes_fetched);
  }
  if (len == 0 && vm->state.rip != 0) {
    u8 code[15]{};
    if (HpSafeCopy (code, reinterpret_cast<const void *> (static_cast<kstd::uptr> (vm->state.rip)), sizeof (code))) {
      len = decode_x64_instr_len (code, sizeof (code));
    }
  }
  if (len == 0) len = fallback_exit_instr_len (u32 (e.Reason));
  vm->state.rip += len;
}

void SvmBackend::inject (Vcpu &v, const Event &ev) noexcept
{
  svm::Vmcb *vm = vmcb (v);

  if (!vm) return;
  vm->control.event_inj = u64 (ev.vector) | (u64 (kstd::to_underlying (ev.type)) << 8) |
                          (ev.has_error ? kstd::bit (11) : 0) | kstd::bit (31) |
                          (u64 (ev.error) << 32);
}

void SvmBackend::set_single_step (Vcpu &v, bool on) noexcept
{
  svm::Vmcb *vm = vmcb (v);

  if (!vm) return;
  if (on) vm->state.rflags |= kstd::bit (8);
  else    vm->state.rflags &= ~kstd::bit (8);
  set_exception_intercept (v, 1, on);
}

void SvmBackend::set_exception_intercept (Vcpu &v, u8 vector, bool on) noexcept
{
  svm::Vmcb *vm = vmcb (v);

  if (!vm || vector >= 32) return;
  if (on) vm->control.intercept_exceptions |= u32 (kstd::bit (vector));
  else    vm->control.intercept_exceptions &= ~u32 (kstd::bit (vector));
  vm->control.vmcb_clean &= ~kstd::bit (0);
}

void SvmBackend::arm_poll_timer (Vcpu &v) noexcept
{
  svm::Vmcb *vm = vmcb (v);
  if (!vm) return;
  vm->control.pause_filter_threshold = 4096;
  vm->control.pause_filter_count     = 64;
  vm->control.vmcb_clean &= ~kstd::bit (0);
}

Exit SvmBackend::normalise (u64 code) noexcept
{
  using svm::Exit;

  if (code <= 0x01F) return vmm::Exit::CrAccess;
  if (code >= u64 (Exit::ExceptionBase) && code < u64 (Exit::ExceptionBase) + 32) return vmm::Exit::Exception;
  switch (code) {
    case u64 (Exit::Intr):     return vmm::Exit::ExtInterrupt;
    case u64 (Exit::Nmi):      return vmm::Exit::Nmi;
    case u64 (Exit::Init):     return vmm::Exit::Init;
    case u64 (Exit::Cpuid):    return vmm::Exit::Cpuid;
    case u64 (Exit::Hlt):      return vmm::Exit::Hlt;
    case u64 (Exit::Ioio):     return vmm::Exit::Io;
    case u64 (Exit::Msr):      return vmm::Exit::MsrRead;
    case u64 (Exit::Shutdown): return vmm::Exit::TripleFault;
    case u64 (Exit::Vmrun):    return vmm::Exit::VmInstr;
    case u64 (Exit::Vmmcall):  return vmm::Exit::Hypercall;
    case u64 (Exit::Xsetbv):   return vmm::Exit::Xsetbv;
    case u64 (Exit::Npf):      return vmm::Exit::Npf;
    case u64 (Exit::Invalid):  return vmm::Exit::InvalidState;
    default:                   return vmm::Exit::Unknown;
  }
}

} // namespace hp::vmm
