/**
 * @file    VmmCore.cpp
 * @brief   VMM lifecycle and policy: per-CPU SMP Vcpu[64] management,
 *          EFI_MP_SERVICES_PROTOCOL AP bring-up, dynamic UEFI memory-map
 *          ceiling discovery, CPUID/I/O/MSR/CR/XSETBV/MARK_EVENT policy,
 *          EPT/NPT guest memory translation, live Ring -1 break-in (UI /
 *          DebugConsole / GDB RSP stub), clean devirtualization, and
 *          in-guest live VMM self-test (--smoke-vmm).
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Context: HpVmm* C API: UEFI app (BSP). Hp*ExitHandler: VMX root / SVM host.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#include "ExitDispatch.hpp"
#include "NestedVirt.hpp"
#include "SlatTables.hpp"
#include "SvmBackend.hpp"
#include "VmmPolicy.hpp"
#include "VmxBackend.hpp"
#include "VtlSessionTracker.hpp"
#include "../Debug/GdbStub.hpp"
#include <kstd/sync.hpp>
extern "C" {
#include <HyperProbe/MemView.h>
#include <HyperProbe/Ui.h>
#include <HyperProbe/WinIntrospect.h>
}

namespace hp::gdb {
Action run_stub (HP_GUEST_STATE &guest, HP_MEM_ACCESSOR *mem_acc, bool use_debugcon) noexcept;
} // namespace hp::gdb

constexpr kstd::u32 kGprCount = 16;
constexpr kstd::u32 kGprSize  = 8;
static_assert (sizeof (HP_GPRS) == kGprCount * kGprSize, "HP_GPRS must be 16 qwords");
static_assert (__builtin_offsetof (HP_GPRS, Rax) == 0x00 && __builtin_offsetof (HP_GPRS, Rcx) == 0x08 &&
                   __builtin_offsetof (HP_GPRS, Rsp) == 0x20 && __builtin_offsetof (HP_GPRS, Rdi) == 0x38 &&
                   __builtin_offsetof (HP_GPRS, R8) == 0x40 && __builtin_offsetof (HP_GPRS, R15) == 0x78,
               "HP_GPRS layout must match the push order in VmxAsm.nasm / SvmAsm.nasm");

/* Minimal PI Spec 1.7 §13.4 EFI_MP_SERVICES_PROTOCOL binary layout (works in standalone & EDK2). */
typedef VOID (EFIAPI *HP_AP_PROCEDURE) (VOID *ProcedureArgument);
typedef struct _HP_MP_SERVICES_PROTOCOL HP_MP_SERVICES_PROTOCOL;
struct _HP_MP_SERVICES_PROTOCOL {
  EFI_STATUS (EFIAPI *GetNumberOfProcessors) (HP_MP_SERVICES_PROTOCOL *This, UINTN *NumberOfProcessors,
                                              UINTN *NumberOfEnabledProcessors);
  VOID *GetProcessorInfo;
  EFI_STATUS (EFIAPI *StartupAllAPs) (HP_MP_SERVICES_PROTOCOL *This, HP_AP_PROCEDURE Procedure,
                                      BOOLEAN SingleThread, EFI_EVENT WaitEvent, UINTN TimeoutInMicroSeconds,
                                      VOID *ProcedureArgument, UINTN **FailedCpuList);
  VOID *StartupThisAP;
  VOID *SwitchBSP;
  VOID *EnableDisableAP;
  EFI_STATUS (EFIAPI *WhoAmI) (HP_MP_SERVICES_PROTOCOL *This, UINTN *ProcessorNumber);
};

/* EFI_MP_SERVICES_PROTOCOL_GUID: 3FDDA605-A76E-4F46-AD29-12F4531B3D08 */
static EFI_GUID gHpMpServicesGuid = {
  0x3FDDA605u, 0xA76Eu, 0x4F46u, {0xAD, 0x29, 0x12, 0xF4, 0x53, 0x1B, 0x3D, 0x08}
};

namespace hp::vmm {
namespace {

constexpr u32 kCpuidLeafBasic        = 1;
constexpr u32 kCpuidLeafExtended     = 0x80000001;
constexpr u32 kCpuidHvVendor         = 0x40000000;
constexpr u32 kCpuidHvInterface      = 0x40000001;
constexpr u32 kCpuidHvLeafMax        = 0x400000FF;

constexpr u32 kCpuidEcxVmxBit        = 5;
constexpr u32 kCpuidEcxSvmBit        = 2;
constexpr u32 kCpuidEcxHypervisorBit = 31;

constexpr u32 kVendorEbx             = 0x65707948u; /* "Hype" */
constexpr u32 kVendorEcx             = 0x6F725072u; /* "rPro" */
constexpr u32 kVendorEdx             = 0x20206562u; /* "be  " */

constexpr u32 kIoFailAllOnes         = 0xFFFFFFFFu;
constexpr u32 kIoByteMask            = 0xFFu;
constexpr u32 kPs2DataPort           = 0x60;

constexpr u32 kVmresumeFailStatus    = 2;
constexpr u32 kVmcsInstrError        = 0x4400;
constexpr u32 kObserverCapacity      = 8;

struct StackSpan {
  u64 lo = 0;
  u64 hi = 0;
};

constinit kstd::static_vector<ExitObserver *, kObserverCapacity> g_observers;
constinit VmxBackend         g_vmx;
constinit SvmBackend         g_svm;
constinit Vcpu               g_vcpus[kMaxCpus]{};
constinit StackSpan          g_vcpu_stacks[kMaxCpus]{};
constinit u32                g_active_vcpus    = 1;
constinit bool               g_active_is_svm   = false;
constinit IdentitySlat      *g_active_slat     = nullptr;
constinit bool               g_active_slat_ept = false;
constinit SlatSplitPool      g_slat_split_pool{};
constinit u64                g_slat_dummy_pa   = 0;
constinit HP_PS2_DETECTOR    g_ps2{};
constinit HP_SERIAL_DETECTOR g_serial{};
constinit bool               g_detectors_ready = false;
constinit kstd::SpinLock     g_break_lock{};
constinit kstd::SpinLock     g_vtl_lock{};
constinit kstd::SpinLock     g_slat_lock{};
constinit VtlSessionEngine   g_vtl_session{};
constinit NestedVirtState    g_nested_cpus[kMaxCpus]{};
constinit EvmcsMode          g_evmcs_mode      = EvmcsMode::Disable;

/** Caller must hold g_vtl_lock (or run single-threaded pre-launch). */
void sync_vtl_session_snapshot_locked () noexcept
{
  bool any_l2    = false;
  u64  sum_refl  = 0;
  const u32 cpus = g_active_vcpus < kMaxCpus ? g_active_vcpus : kMaxCpus;
  for (u32 i = 0; i < cpus; ++i) {
    if (g_nested_cpus[i].in_l2 ()) any_l2 = true;
    sum_refl += g_nested_cpus[i].reflected_exits ();
  }

  gHpVtlSession.VtlDetected            = g_vtl_session.vtl_detected () ? TRUE : FALSE;
  gHpVtlSession.CurrentVtl             = g_vtl_session.current_vtl ();
  gHpVtlSession.VsmMode                = static_cast<UINT8> (g_vtl_session.mode ());
  gHpVtlSession.WindowsDetected        = g_vtl_session.windows_detected () ? TRUE : FALSE;
  gHpVtlSession.SessionDetected        = g_vtl_session.session_detected () ? TRUE : FALSE;
  gHpVtlSession.CurrentSessionId       = g_vtl_session.current_session_id ();
  HpStrCpyA (gHpVtlSession.SessionProcess, sizeof (gHpVtlSession.SessionProcess),
             g_vtl_session.current_session_proc ());
  gHpVtlSession.VtlEnterCount          = g_vtl_session.enter_vtl1_count ();
  gHpVtlSession.VtlReturnCount         = g_vtl_session.return_vtl0_count ();
  gHpVtlSession.VtlImplicitReturnCount = g_vtl_session.implicit_isr_return_count ();
  gHpVtlSession.SessionSwitchCount     = g_vtl_session.session_switch_count ();
  gHpVtlSession.Session0To1Count       = g_vtl_session.session_0_to_1_count ();
  gHpVtlSession.NestedActive           = gBs.Config.NestedVirt;
  gHpVtlSession.InL2Guest              = any_l2 ? TRUE : FALSE;
  gHpVtlSession.Vtl0SlatRoot           = g_vtl_session.vtl0_slat_root ();
  gHpVtlSession.Vtl1SlatRoot           = g_vtl_session.vtl1_slat_root ();
  gHpVtlSession.Vtl0Asid               = g_vtl_session.vtl0_asid ();
  gHpVtlSession.Vtl1Asid               = g_vtl_session.vtl1_asid ();
  gHpVtlSession.ReflectedHypercalls    = sum_refl;
  const auto &bp                       = g_vtl_session.breakpoints ();
  gHpVtlSession.BreakVtl0              = bp.break_vtl0 ? TRUE : FALSE;
  gHpVtlSession.BreakVtl1              = bp.break_vtl1 ? TRUE : FALSE;
  gHpVtlSession.BreakSession0          = bp.break_session0 ? TRUE : FALSE;
  gHpVtlSession.BreakSessionCustom     = bp.break_session_custom ? TRUE : FALSE;
  gHpVtlSession.BreakSessionAny        = bp.break_session_any ? TRUE : FALSE;
  gHpVtlSession.BreakSessionId         = bp.break_session_id;
}

u64 *alloc_runtime_slat_pt (void *, u64 &out_pa) noexcept
{
  auto *pt = static_cast<u64 *> (kstd::runtime_page_alloc (1));
  if (!pt) return nullptr;
  HpMemSet (pt, 0, 4096);
  out_pa = reinterpret_cast<u64> (pt);
  return pt;
}

void init_detectors () noexcept
{
  if (g_detectors_ready) return;
  HP_HOTKEY hk;

  if (HpHotkeyParse (gBs.Config.Hotkey, &hk)) HpPs2DetectorInit (&g_ps2, &hk);
  HpSerialDetectorInit (&g_serial, gBs.Config.SerialEscape);
  g_detectors_ready = true;
}

const char *select (const HP_CPU_INFO &cpu, HP_VMM_BACKEND want) noexcept
{
  if ((want == HpVmmAuto || want == HpVmmSvm) && g_svm.probe (cpu)) return SvmBackend::kName;
  if ((want == HpVmmAuto || want == HpVmmVmx) && g_vmx.probe (cpu)) return VmxBackend::kName;
  return nullptr;
}

/** O(N_active) lock-free per-CPU lookup from the current host stack pointer. */
Vcpu &current_vcpu () noexcept
{
  u64 sp = 0;
  __asm__ __volatile__ ("mov %%rsp, %0" : "=r"(sp));
  for (u32 i = 0; i < g_active_vcpus && i < kMaxCpus; ++i) {
    if (sp >= g_vcpu_stacks[i].lo && sp < g_vcpu_stacks[i].hi) return g_vcpus[i];
  }
  return g_vcpus[0];
}

struct ApStartCtx {
  HP_MP_SERVICES_PROTOCOL *mp;
  bool                     use_svm;
  volatile u32             ok_count;
  volatile u32             fail_count;
};

VOID EFIAPI ap_vmm_start_cb (VOID *Arg)
{
  auto *ctx = static_cast<ApStartCtx *> (Arg);
  if (!ctx || !ctx->mp) return;
  UINTN idx = 0;
  if (EFI_ERROR (ctx->mp->WhoAmI (ctx->mp, &idx)) || idx == 0 || idx >= kMaxCpus) return;

  Vcpu &v = g_vcpus[idx];
  v       = Vcpu{};
  v.index = static_cast<u32> (idx);

  Result<> r = ctx->use_svm ? g_svm.enable (v) : g_vmx.enable (v);
  if (r) r = ctx->use_svm ? g_svm.launch (v) : g_vmx.launch (v);

  if (r) __atomic_add_fetch (&ctx->ok_count, 1u, __ATOMIC_RELAXED);
  else   __atomic_add_fetch (&ctx->fail_count, 1u, __ATOMIC_RELAXED);
}

} // namespace

void register_vcpu_stack (u32 cpu_idx, u64 stack_lo, u64 stack_hi) noexcept
{
  if (cpu_idx < kMaxCpus) {
    g_vcpu_stacks[cpu_idx] = StackSpan{stack_lo, stack_hi};
    if (cpu_idx + 1 > g_active_vcpus) g_active_vcpus = cpu_idx + 1;
  }
}

void set_active_slat (IdentitySlat *slat, bool is_ept) noexcept
{
  g_active_slat     = slat;
  g_active_slat_ept = is_ept;
}

void cloak_active_slat_host_spans () noexcept
{
  kstd::SpinLockGuard lk (g_slat_lock);
  if (!g_active_slat || !gBs.Config.HideHypervisor) return;

  /* Allocate one guest-readable zero decoy page (excluded from cloaking). */
  if (g_slat_dummy_pa == 0) {
    void *dummy = kstd::runtime_shared_page_alloc (1);
    if (!dummy) return;
    HpMemSet (dummy, 0, 4096);
    g_slat_dummy_pa = reinterpret_cast<u64> (dummy);
  }

  /* Cloak every HostPrivate runtime span at 4 KiB granularity (splits covering 2 MiB PDEs). */
  const UINTN span_count = HpRuntimeSpanCount ();
  for (UINTN i = 0; i < span_count; ++i) {
    HP_RUNTIME_SPAN span{};
    if (!HpRuntimeSpanGet (i, &span) || !span.HostPrivate || span.Pages == 0) continue;
    (void)slat_cloak_host_pages (*g_active_slat, g_slat_split_pool, g_active_slat_ept,
                                 span.BasePa, span.Pages, g_slat_dummy_pa,
                                 &alloc_runtime_slat_pt, nullptr);
  }
}

u64 discover_max_phys_bytes () noexcept
{
  u64 max_pa = IdentitySlat::kMappedSize;
  if (!gHpBS || !gHpRt.BootServices) return max_pa;

  UINTN  map_sz = 0, key = 0, desc_sz = 0;
  UINT32 ver = 0;
  gHpBS->GetMemoryMap (&map_sz, nullptr, &key, &desc_sz, &ver);
  if (map_sz == 0 || desc_sz == 0) return max_pa;

  map_sz += desc_sz * 8;
  auto *map = static_cast<UINT8 *> (HpAlloc (map_sz));
  if (!map) return max_pa;

  if (!EFI_ERROR (gHpBS->GetMemoryMap (&map_sz, reinterpret_cast<EFI_MEMORY_DESCRIPTOR *> (map), &key, &desc_sz, &ver))) {
    const UINTN count = map_sz / desc_sz;
    for (UINTN i = 0; i < count; ++i) {
      const auto *d   = reinterpret_cast<const EFI_MEMORY_DESCRIPTOR *> (map + i * desc_sz);
      const u64   end = d->PhysicalStart + d->NumberOfPages * 4096ull;
      if (end > max_pa && end <= (512ull << 30)) max_pa = end;
    }
  }
  HpFree (map);
  return max_pa;
}

void ap_virtualize_self (u32 cpu_index) noexcept
{
  if (cpu_index == 0 || cpu_index >= kMaxCpus) return;
  Vcpu &v = g_vcpus[cpu_index];
  v       = Vcpu{};
  v.index = cpu_index;
  Result<> r = g_active_is_svm ? g_svm.enable (v) : g_vmx.enable (v);
  if (r) (void)(g_active_is_svm ? g_svm.launch (v) : g_vmx.launch (v));
}

bool add_exit_observer (ExitObserver *o) noexcept
{
  return o && g_observers.push_back (o);
}

void notify_exit (const Vcpu &v, const HP_EXIT_INFO &e) noexcept
{
  for (ExitObserver *o : g_observers) o->on_exit (v, e);
}

void enter_debugger (Vcpu &v, const char *why) noexcept
{
  /* Serialize simultaneous break-ins across vCPUs via RAII SpinLockGuard. */
  kstd::SpinLockGuard lk (g_break_lock);

  v.in_debugger = true;
  HP_INFO ("break-in on vCPU %u: %s (rip=%lx cr3=%lx)\n", v.index, why, v.cached.Rip, v.cached.Cr3);
  for (ExitObserver *o : g_observers) o->on_break (v, why);

  /* Publish frozen guest state to runtime context for DebugConsole / UI / Introspect. */
  gHpGuestState      = v.cached;
  gHpRt.GuestValid   = TRUE;
  gHpRt.GuestCpl     = v.cached.Cpl;
  gHpRt.GuestPaging  = (v.cached.Cr0 & CR0_PG) != 0;
  gHpRt.GuestMode    = (v.cached.Efer & EFER_LME) ? "long" : ((v.cached.Cr0 & 1) ? "protected" : "real");

  HP_MEM_ACCESSOR guest_acc{};
  HpGuestMemAccessorInit (&guest_acc);

  /* 1. Optional GDB Remote Serial Protocol stub (COM2 / debugcon). */
  if (HpStrICmpA (gBs.Config.GdbStub, "com2") == 0 || HpStrICmpA (gBs.Config.GdbStub, "debugcon") == 0) {
    const bool dbgcon = (HpStrICmpA (gBs.Config.GdbStub, "debugcon") == 0);
    const hp::gdb::Action act = hp::gdb::run_stub (v.cached, &guest_acc, dbgcon);
    if (act == hp::gdb::Action::Step) {
      v.single_stepping = true;
      if (g_active_is_svm) g_svm.set_single_step (v, true);
      else                 g_vmx.set_single_step (v, true);
    }
    if (g_active_is_svm) g_svm.write_state (v, v.cached);
    else                 g_vmx.write_state (v, v.cached);
  } else if (HpStrCmpA (why, "fatal") != 0 && gBs.Config.LogSinks != 0) {
    /* 2. Interactive Ring -1 console break-in (skipped only for headless fatal crash). */
    const HP_CONSOLE_RESULT cr = HpDebugConsole (&gBs.Config, why);
    v.cached = gHpGuestState;
    if (cr == HpConsoleSingleStep) {
      v.single_stepping = true;
      if (g_active_is_svm) g_svm.set_single_step (v, true);
      else                 g_vmx.set_single_step (v, true);
    } else if (cr == HpConsoleDevirt) {
      v.devirt_requested = true;
    }
    if (g_active_is_svm) g_svm.write_state (v, v.cached);
    else                 g_vmx.write_state (v, v.cached);
  }

  gHpRt.GuestValid = FALSE;
  v.in_debugger    = false;
}

void emulate_cpuid (HP_GUEST_STATE &s) noexcept
{
  const u32 leaf = static_cast<u32> (s.Gpr.Rax);
  const u32 sub  = static_cast<u32> (s.Gpr.Rcx);
  UINT32 a = 0, b = 0, c = 0, d = 0;

  HpCpuid (leaf, sub, &a, &b, &c, &d);

  if (leaf == kCpuidLeafBasic) {
    if (!gBs.Config.NestedVirt) c &= ~static_cast<u32> (kstd::bit (kCpuidEcxVmxBit));
    if (gBs.Config.HideHypervisor) c &= ~static_cast<u32> (kstd::bit (kCpuidEcxHypervisorBit));
    else                           c |= static_cast<u32> (kstd::bit (kCpuidEcxHypervisorBit));
  } else if (leaf == kCpuidLeafExtended) {
    if (!gBs.Config.NestedVirt) c &= ~static_cast<u32> (kstd::bit (kCpuidEcxSvmBit));
  } else if (leaf == kHvCpuidNestedFeatures && g_evmcs_mode == EvmcsMode::Disable) {
    /* Disable Enlightened VMCS/VMCB (CPUID 0x4000000A) so L1 hvix64/hvax64 uses standard VMREAD/VMWRITE. */
    a = 0;
    b = 0;
    c = 0;
    d = 0;
  } else if (leaf >= kCpuidHvVendor && leaf <= kCpuidHvLeafMax && !gBs.Config.HideHypervisor) {
    const bool vmwareHandled = gBs.Config.VmwareCpuidLeaves && HpVmwareCpuidLeaf (leaf, &a, &b, &c, &d);
    if (!vmwareHandled) {
      if (leaf == kCpuidHvVendor) {
        a = (g_vtl_session.mode () == VtlMode::BareMetalL1) ? kHvCpuidRecommend : kCpuidHvInterface;
        b = kVendorEbx;
        c = kVendorEcx;
        d = kVendorEdx;
      } else if (leaf == kCpuidHvInterface) {
        a = b = c = d = 0;
      } else if (leaf == kHvCpuidFeatures && g_vtl_session.mode () == VtlMode::BareMetalL1) {
        /* Advertise VSM / VTL enlightenment in Bare-Metal L1 mode (Microsoft TLFS). */
        a = (1u << 11);         /* AccessVpIndex */
        b = (1u << 16);         /* AccessVsm (PartitionPrivilegeMask bit 48) */
        c = 0;
        d = kHvFeatAccessVsm;
      } else if (leaf == kHvCpuidRecommend && g_vtl_session.mode () == VtlMode::BareMetalL1) {
        a = (1u << 0) | (1u << 1); /* UseHypercallForAddressSpaceSwitch | LocalFlush */
        b = 0x00000FFFu;           /* spinlock retries */
        c = d = 0;
      }
    }
  }

  s.Gpr.Rax = a;
  s.Gpr.Rbx = b;
  s.Gpr.Rcx = c;
  s.Gpr.Rdx = d;
}

bool handle_io (HP_GUEST_STATE &s, const HP_EXIT_INFO &e) noexcept
{
  init_detectors ();

  if (e.Port == VMWARE_BDOOR_PORT && e.IoIn && gBs.Config.VmwareBackdoor) {
    if (!HpVmwareBackdoorHandle (&s.Gpr, s.Cpl, TRUE)) s.Gpr.Rax = kIoFailAllOnes;
    return false;
  }

  if (e.Port == kPs2DataPort && e.IoIn) {
    const UINT8 sc = HpIn8 (kPs2DataPort);
    s.Gpr.Rax = (s.Gpr.Rax & ~static_cast<UINT64> (kIoByteMask)) | sc;
    return HpPs2DetectorFeed (&g_ps2, sc);
  }

  /* Pass through other intercepted I/O ports cleanly. */
  if (e.IoIn) {
    if (e.IoSize == 1)      s.Gpr.Rax = (s.Gpr.Rax & ~0xFFull) | HpIn8 (e.Port);
    else if (e.IoSize == 2) s.Gpr.Rax = (s.Gpr.Rax & ~0xFFFFull) | HpIn16 (e.Port);
    else                    s.Gpr.Rax = HpIn32 (e.Port);
  } else {
    if (e.IoSize == 1)      HpOut8 (e.Port, static_cast<UINT8> (s.Gpr.Rax));
    else if (e.IoSize == 2) HpOut16 (e.Port, static_cast<UINT16> (s.Gpr.Rax));
    else                    HpOut32 (e.Port, static_cast<UINT32> (s.Gpr.Rax));
  }

  return false;
}

bool handle_msr (Vcpu &v, HP_GUEST_STATE &s, bool is_write) noexcept
{
  const u32 msr = static_cast<u32> (s.Gpr.Rcx);
  const bool hide   = gBs.Config.HideHypervisor != FALSE;
  const bool nested = gBs.Config.NestedVirt != FALSE;

  if (!is_write) {
    /* Shadowed L1 AMD VM_HSAVE_PA in nested mode. */
    if (msr == MSR_AMD_VM_HSAVE_PA && nested) {
      const u64 val = g_nested_cpus[v.index < kMaxCpus ? v.index : 0].l1_hsave_pa ();
      s.Gpr.Rax = val & 0xFFFFFFFFull;
      s.Gpr.Rdx = val >> 32;
      return true;
    }

    UINT64 host_val = 0;
    if (msr == MSR_IA32_FEATURE_CONTROL) {
      if (!HpSafeRdmsr (msr, &host_val)) return false;
    }

    u64 emu_val = 0;
    const MsrAction act = decide_msr_read (msr, hide, nested, s.Efer, host_val, emu_val);
    if (act == MsrAction::InjectGp) return false;
    if (act == MsrAction::EmulateValue) {
      s.Gpr.Rax = emu_val & 0xFFFFFFFFull;
      s.Gpr.Rdx = emu_val >> 32;
      return true;
    }

    UINT64 val = 0;
    if (!HpSafeRdmsr (msr, &val)) return false;
    s.Gpr.Rax = val & 0xFFFFFFFFull;
    s.Gpr.Rdx = val >> 32;
    return true;
  }

  const u64 val       = (s.Gpr.Rax & 0xFFFFFFFFull) | (s.Gpr.Rdx << 32);
  const MsrAction act = decide_msr_write (msr, hide, nested);
  if (act == MsrAction::InjectGp) return false;
  if (act == MsrAction::EmulateValue) {
    if (msr == MSR_IA32_EFER) {
      /* Preserve EFER.SVME on AMD host while applying guest LME/NXE/SCE bits. */
      s.Efer = g_active_is_svm ? (val | EFER_SVME) : val;
    } else if (msr == MSR_AMD_VM_HSAVE_PA && nested) {
      /* Shadow L1's HSAVE_PA without clobbering L0 HyperProbe's physical HSAVE_PA. */
      g_nested_cpus[v.index < kMaxCpus ? v.index : 0].set_l1_hsave_pa (val);
    }
    return true;
  }
  return HpSafeWrmsr (msr, val) != FALSE;
}

bool handle_cr_access (Vcpu &v, HP_GUEST_STATE &s, const HP_EXIT_INFO &e) noexcept
{
  const CrAccessDecoded dec = decode_cr_access (g_active_is_svm, e.NativeCode, e.Qual1);
  if (!dec.valid) return true;

  UINT64 *gprs = &s.Gpr.Rax;
  auto *svm_vm = g_active_is_svm ? static_cast<hp::svm::Vmcb *> (v.arch) : nullptr;

  if (dec.cr_num == 3 && dec.is_write) { /* MOV to CR3 */
    const u64 new_cr3 = gprs[dec.gpr_idx];
    if (!g_active_is_svm) {
      HpAsmVmWrite (u64 (hp::vmx::Field::GuestCr3), new_cr3);
    } else if (svm_vm != nullptr) {
      svm_vm->state.cr3           = new_cr3;
      svm_vm->control.vmcb_clean &= ~hp::svm::clean::Crx;
      svm_vm->control.tlb_control = 3;
    }
    s.Cr3 = new_cr3;
    return true;
  }
  if (dec.cr_num == 3 && !dec.is_write) { /* MOV from CR3 */
    gprs[dec.gpr_idx] = s.Cr3;
    return true;
  }
  if (dec.cr_num == 4 && dec.is_write) { /* MOV to CR4 */
    const u64 want = gprs[dec.gpr_idx];
    if (!g_active_is_svm) {
      HpAsmVmWrite (u64 (hp::vmx::Field::Cr4ReadShadow), want & ~kstd::bit (13));
      HpAsmVmWrite (u64 (hp::vmx::Field::GuestCr4), want | kstd::bit (13));
    } else if (svm_vm != nullptr) {
      svm_vm->state.cr4           = want;
      svm_vm->control.vmcb_clean &= ~hp::svm::clean::Crx;
    }
    s.Cr4 = want;
    return true;
  }
  if (dec.cr_num == 4 && !dec.is_write) { /* MOV from CR4 */
    gprs[dec.gpr_idx] = g_active_is_svm ? s.Cr4 : (s.Cr4 & ~kstd::bit (13));
    return true;
  }
  return true;
}

bool handle_xsetbv (HP_GUEST_STATE &s) noexcept
{
  const u32 idx = static_cast<u32> (s.Gpr.Rcx);
  if (idx != 0) return false;
  const u64 xcr0 = (s.Gpr.Rax & 0xFFFFFFFFull) | (s.Gpr.Rdx << 32);
  if ((xcr0 & 1ull) == 0) return false; /* bit 0 (x87) must always be set */
  HpAsmXsetbv (idx, xcr0);
  s.Xcr0 = xcr0;
  return true;
}

void handle_mark_event (Vcpu &v, u64 event_code) noexcept
{
  HP_INFO ("guest milestone 0x%lx on vCPU %u\n", event_code, v.index);
  if (event_code == HP_EVENT_BOOT_OK) {
    v.boot_ok_seen = true;
    if (gHpRT && gHpRT->SetVariable) HpBootCounterClear ();
  }
}

const char *handle_vtl_hypercall (Vcpu &v, HP_GUEST_STATE &s, const HP_EXIT_INFO &e,
                                  bool &handled, bool &reflected_to_l1) noexcept
{
  reflected_to_l1 = false;
  u64 cr3  = s.Cr3;
  u64 rip  = s.Rip;
  u64 rsp  = s.Gpr.Rsp;
  u64 rfl  = s.Rflags;
  u64 eptp = g_active_slat ? reinterpret_cast<u64> (g_active_slat) : 0;

  VtlSwitchResult r{};
  {
    kstd::SpinLockGuard lk (g_vtl_lock);
    r = g_vtl_session.on_hv_hypercall (s.Gpr.Rcx, cr3, rip, rsp, rfl, eptp, s.Gpr.Rdx);
  }
  handled = r.handled;
  if (!r.handled) return nullptr;

  /* True L0 Nested mode: when L2 executes VMCALL/VMMCALL, reflect to L1 (VMCS12/VMCB12)
     WITHOUT advancing L2 RIP so L1 hvix64/hvax64 executes the actual EPT/NPT swap. */
  NestedVirtState &nv = g_nested_cpus[v.index < kMaxCpus ? v.index : 0];
  if (v.in_l2_guest && nv.in_l2 ()) {
    u64 l1_rip = 0, l1_rsp = 0, l1_cr3 = 0;
    bool ok = false;
    if (g_active_is_svm) {
      svm::Vmcb *vmcb12 = nullptr;
      UINT64 hpa = 0;
      if (HpSlatTranslateGpa (nv.active_vmcb12_pa (), &hpa)) {
        vmcb12 = reinterpret_cast<svm::Vmcb *> (static_cast<kstd::uptr> (hpa));
      }
      ok = nv.reflect_svm_exit_to_l1 (u64 (hp::svm::Exit::Vmmcall), e.Qual1, e.Qual2,
                                      s.Cr3, s.Rip, s.Gpr.Rsp, s.Rflags, s.Gpr.Rax, s.GsBase,
                                      vmcb12, l1_rip, l1_rsp, l1_cr3);
    } else {
      ok = nv.reflect_vmx_exit_to_l1 (u32 (hp::vmx::Exit::Vmcall), e.Qual1, e.InstrLen,
                                      s.Cr3, s.Rip, s.Gpr.Rsp, s.Rflags, s.GsBase,
                                      l1_rip, l1_rsp, l1_cr3);
    }
    if (ok) {
      v.in_l2_guest   = false;
      reflected_to_l1 = true;
      s.Rip           = l1_rip;
      s.Gpr.Rsp       = l1_rsp;
      if (l1_cr3 != 0) s.Cr3 = l1_cr3;
      kstd::SpinLockGuard lk (g_vtl_lock);
      sync_vtl_session_snapshot_locked ();
      return r.should_break ? r.break_reason : nullptr;
    }
  }

  s.Cr3     = cr3;
  s.Rip     = rip;
  s.Gpr.Rsp = rsp;
  s.Rflags  = rfl;
  v.pending_ext_intr = false;
  {
    kstd::SpinLockGuard lk (g_vtl_lock);
    sync_vtl_session_snapshot_locked ();
  }
  return r.should_break ? r.break_reason : nullptr;
}

bool handle_nested_vm_instr (Vcpu &v, HP_GUEST_STATE &s, const HP_EXIT_INFO &e,
                             bool &skip_rip_advance, const char *&brk_why) noexcept
{
  skip_rip_advance = false;
  brk_why          = nullptr;
  if (!gBs.Config.NestedVirt || s.Cpl != 0) return false;

  NestedVirtState &nv = g_nested_cpus[v.index < kMaxCpus ? v.index : 0];
  HP_MEM_ACCESSOR guest_acc{};
  HpGuestMemAccessorInit (&guest_acc);

  if (g_active_is_svm && e.NativeCode == u64 (hp::svm::Exit::Vmrun)) {
    /* AMD L0 Nested SVM: RAX holds GPA of L1's VMCB12 / eVMCB12. */
    const u64 vmcb12_gpa = s.Gpr.Rax;
    hp::svm::Vmcb vmcb12{};
    if (!guest_acc.ReadPhys (&guest_acc, vmcb12_gpa, &vmcb12, sizeof (vmcb12))) return false;
    auto *vmcb02 = static_cast<hp::svm::Vmcb *> (v.arch);
    const u64 l1_next_rip = s.Rip + (e.InstrLen ? e.InstrLen : 3u);
    NestedEntryOutcome out{};
    {
      kstd::SpinLockGuard lk (g_vtl_lock);
      out = nv.on_svm_vmrun (vmcb12_gpa, vmcb12, l1_next_rip, s.Gpr.Rsp, s.Cr3, vmcb02, g_vtl_session);
    }
    if (!out.ok) return false;

    v.in_l2_guest    = true;
    skip_rip_advance = true;
    s.Cr3            = out.l2_cr3;
    s.Rip            = out.l2_rip;
    s.Gpr.Rsp        = out.l2_rsp;
    s.Rflags         = out.l2_rflags;
    s.GsBase         = out.l2_gs_base;

    /* If L2 CR3 missed the O(1) hash map and GS_BASE is a kernel KPCR, resolve SessionId automatically. */
    if (!out.session_result.matched && out.l2_gs_base >= 0xFFFF800000000000ULL) {
      HP_PAGING_MODE pm{ (s.Cr4 & CR4_LA57) != 0, (s.Efer & EFER_NXE) != 0, (s.Cr0 & CR0_WP) != 0 };
      if (!EFI_ERROR (HpNtResolveCurrentSession (&guest_acc, out.l2_cr3, &pm, out.l2_gs_base,
                                                 nullptr, nullptr, nullptr, nullptr))) {
        kstd::SpinLockGuard lk (g_vtl_lock);
        out.session_result = g_vtl_session.on_cr3_load (out.l2_cr3, out.l2_rip);
      }
    }
    {
      kstd::SpinLockGuard lk (g_vtl_lock);
      sync_vtl_session_snapshot_locked ();
    }
    if (out.vtl_result.should_break)          brk_why = out.vtl_result.break_reason;
    else if (out.session_result.should_break) brk_why = out.session_result.break_reason;
    return true;
  }

  if (!g_active_is_svm) {
    using hp::vmx::Exit;
    const Exit code = Exit (e.NativeCode & 0xFFFFu);
    u8 vmx_status = 0;
    if (code == Exit::Vmxon)        vmx_status = nv.on_vmxon (s.Gpr.Rcx);
    else if (code == Exit::Vmxoff)  vmx_status = nv.on_vmxoff ();
    else if (code == Exit::Vmclear) vmx_status = nv.on_vmclear (s.Gpr.Rcx);
    else if (code == Exit::Vmptrld) vmx_status = nv.on_vmptrld (s.Gpr.Rcx);
    else if (code == Exit::Vmptrst) { s.Gpr.Rax = nv.on_vmptrst (); vmx_status = 0; }
    else if (code == Exit::Vmwrite) vmx_status = nv.on_vmwrite (static_cast<u32> (s.Gpr.Rcx), s.Gpr.Rdx);
    else if (code == Exit::Vmread) {
      u64 val = 0;
      vmx_status = nv.on_vmread (static_cast<u32> (s.Gpr.Rcx), val);
      if (vmx_status == 0) s.Gpr.Rdx = val;
    } else if (code == Exit::Vmlaunch || code == Exit::Vmresume) {
      if (g_evmcs_mode == EvmcsMode::Parse && nv.active_vmcs12_pa () != 0) {
        u8 page[evmcs::kPageSize]{};
        if (guest_acc.ReadPhys (&guest_acc, nv.active_vmcs12_pa (), page, sizeof (page))) {
          nv.sync_from_evmcs_page (page, sizeof (page));
        }
      }
      NestedEntryOutcome out{};
      {
        kstd::SpinLockGuard lk (g_vtl_lock);
        out = nv.on_vmx_l1_to_l2_entry (code == Exit::Vmlaunch, g_vtl_session);
      }
      if (!out.ok) {
        s.Rflags = (s.Rflags & ~0x41ull) | 0x40ull; /* ZF=1 VMfailValid */
        return true;
      }
      v.in_l2_guest    = true;
      skip_rip_advance = true;
      s.Cr3            = out.l2_cr3;
      s.Rip            = out.l2_rip;
      s.Gpr.Rsp        = out.l2_rsp;
      s.Rflags         = out.l2_rflags;
      s.GsBase         = out.l2_gs_base;
      if (!out.session_result.matched && out.l2_gs_base >= 0xFFFF800000000000ULL) {
        HP_PAGING_MODE pm{ (s.Cr4 & CR4_LA57) != 0, (s.Efer & EFER_NXE) != 0, (s.Cr0 & CR0_WP) != 0 };
        if (!EFI_ERROR (HpNtResolveCurrentSession (&guest_acc, out.l2_cr3, &pm, out.l2_gs_base,
                                                   nullptr, nullptr, nullptr, nullptr))) {
          kstd::SpinLockGuard lk (g_vtl_lock);
          out.session_result = g_vtl_session.on_cr3_load (out.l2_cr3, out.l2_rip);
        }
      }
      {
        kstd::SpinLockGuard lk (g_vtl_lock);
        sync_vtl_session_snapshot_locked ();
      }
      if (out.vtl_result.should_break)          brk_why = out.vtl_result.break_reason;
      else if (out.session_result.should_break) brk_why = out.session_result.break_reason;
      return true;
    } else {
      return false;
    }

    /* Update RFLAGS.CF/ZF per SDM §31.2: 0 -> CF=0,ZF=0; 1 -> CF=1; 2 -> ZF=1. */
    s.Rflags &= ~0x41ull;
    if (vmx_status == 1)      s.Rflags |= 0x01ull;
    else if (vmx_status == 2) s.Rflags |= 0x40ull;
    {
      kstd::SpinLockGuard lk (g_vtl_lock);
      sync_vtl_session_snapshot_locked ();
    }
    return true;
  }

  return false;
}

const char *handle_cr3_session_check (Vcpu &v, const HP_GUEST_STATE &s) noexcept
{
  const u64 eptp = g_active_slat ? reinterpret_cast<u64> (g_active_slat) : 0;
  VtlSwitchResult vr{};
  SessionSwitchResult sr{};
  {
    kstd::SpinLockGuard lk (g_vtl_lock);
    vr = g_vtl_session.on_context_update (s.Cr3, eptp, s.Rip, v.pending_ext_intr);
    sr = g_vtl_session.on_cr3_load (s.Cr3, s.Rip);
  }
  v.pending_ext_intr = false;

  if (!sr.matched && s.Cpl == 0 && s.GsBase >= 0xFFFF800000000000ULL) {
    HP_MEM_ACCESSOR guest_acc{};
    HpGuestMemAccessorInit (&guest_acc);
    HP_PAGING_MODE pm{ (s.Cr4 & CR4_LA57) != 0, (s.Efer & EFER_NXE) != 0, (s.Cr0 & CR0_WP) != 0 };
    if (!EFI_ERROR (HpNtResolveCurrentSession (&guest_acc, s.Cr3, &pm, s.GsBase,
                                               nullptr, nullptr, nullptr, nullptr))) {
      kstd::SpinLockGuard lk (g_vtl_lock);
      sr = g_vtl_session.on_cr3_load (s.Cr3, s.Rip);
    }
  }
  {
    kstd::SpinLockGuard lk (g_vtl_lock);
    sync_vtl_session_snapshot_locked ();
  }

  if (vr.should_break) return vr.break_reason;
  if (sr.should_break) return sr.break_reason;
  return nullptr;
}

bool poll_serial_break () noexcept
{
  init_detectors ();
  CHAR8 ch;

  while (HpSerialGetc (&ch)) {
    if (HpSerialDetectorFeed (&g_serial, ch)) return true;
  }
  return false;
}

} // namespace hp::vmm

extern "C" {

HP_GUEST_STATE gHpGuestState{};

VOID HpVtlApplyConfig (CONST HP_CONFIG *Cfg)
{
  using namespace hp::vmm;
  if (!Cfg) return;
  kstd::SpinLockGuard lk (g_vtl_lock);
  if (HpStrICmpA (Cfg->VsmMode, "off") == 0)      g_vtl_session.set_mode (VtlMode::Disabled);
  else if (HpStrICmpA (Cfg->VsmMode, "l1") == 0)  g_vtl_session.set_mode (VtlMode::BareMetalL1);
  else                                            g_vtl_session.set_mode (VtlMode::NestedL0);

  g_evmcs_mode = (HpStrICmpA (Cfg->EvmcsMode, "parse") == 0) ? EvmcsMode::Parse : EvmcsMode::Disable;

  auto &bp = g_vtl_session.breakpoints ();
  VtlSessionEngine::parse_vtl_spec (Cfg->BreakVtl, bp.break_vtl0, bp.break_vtl1);
  VtlSessionEngine::parse_session_spec (Cfg->BreakSession, bp.break_session0, bp.break_session_custom,
                                        bp.break_session_any, bp.break_session_id);
  sync_vtl_session_snapshot_locked ();
}

VOID HpVtlSetBreakpoint (INT32 Vtl, BOOLEAN On)
{
  kstd::SpinLockGuard lk (hp::vmm::g_vtl_lock);
  auto &bp = hp::vmm::g_vtl_session.breakpoints ();
  if (Vtl == 0)      bp.break_vtl0 = (On != FALSE);
  else if (Vtl == 1) bp.break_vtl1 = (On != FALSE);
  else if (Vtl < 0)  bp.break_vtl0 = bp.break_vtl1 = (On != FALSE);
  hp::vmm::sync_vtl_session_snapshot_locked ();
}

VOID HpSessionSetBreakpoint (UINT32 SessionId, BOOLEAN On)
{
  kstd::SpinLockGuard lk (hp::vmm::g_vtl_lock);
  auto &bp = hp::vmm::g_vtl_session.breakpoints ();
  if (SessionId == 0) {
    bp.break_session0 = (On != FALSE);
  } else {
    bp.break_session_custom = (On != FALSE);
    bp.break_session_id     = SessionId;
  }
  hp::vmm::sync_vtl_session_snapshot_locked ();
}

VOID HpSessionSetAnyBreakpoint (BOOLEAN On)
{
  kstd::SpinLockGuard lk (hp::vmm::g_vtl_lock);
  hp::vmm::g_vtl_session.breakpoints ().break_session_any = (On != FALSE);
  hp::vmm::sync_vtl_session_snapshot_locked ();
}

BOOLEAN HpVtlRegisterWindowsProcess (UINT64 Cr3, UINT32 SessionId, UINT64 Pid, CONST CHAR8 *ImageName)
{
  kstd::SpinLockGuard lk (hp::vmm::g_vtl_lock);
  const bool ok = hp::vmm::g_vtl_session.register_windows_process (Cr3, SessionId, Pid, ImageName);
  hp::vmm::sync_vtl_session_snapshot_locked ();
  return ok ? TRUE : FALSE;
}

VOID HpVtlPrintStatus (VOID)
{
  using namespace hp::vmm;
  kstd::SpinLockGuard lk (g_vtl_lock);
  sync_vtl_session_snapshot_locked ();
  const auto &e  = g_vtl_session;
  const auto &bp = e.breakpoints ();
  HpPrint ("VTL / Windows Session Tracker (mode=%s)\n",
           e.mode () == VtlMode::BareMetalL1 ? "Bare-Metal L1" : (e.mode () == VtlMode::NestedL0 ? "Nested L0" : "off"));
  HpPrint ("  VTL      : %s (current=VTL %u, enter1=%lu, ret0=%lu, isr_ret0=%lu)\n",
           e.vtl_detected () ? "ACTIVE" : "not detected", e.current_vtl (),
           e.enter_vtl1_count (), e.return_vtl0_count (), e.implicit_isr_return_count ());
  HpPrint ("  Session  : %s (current=Session %u, proc=%s, switches=%lu, s0->s1=%lu, tracked=%lu)\n",
           e.session_detected () ? "ACTIVE" : "waiting for Session Manager",
           e.current_session_id (), e.current_session_proc ()[0] ? e.current_session_proc () : "-",
           e.session_switch_count (), e.session_0_to_1_count (), static_cast<UINT64> (e.tracked_process_count ()));
  HpPrint ("  Breaks   : VTL0=%s VTL1=%s Sess0=%s Sess#%u=%s SessAny=%s\n",
           bp.break_vtl0 ? "ON" : "off", bp.break_vtl1 ? "ON" : "off",
           bp.break_session0 ? "ON" : "off", bp.break_session_id,
           bp.break_session_custom ? "ON" : "off", bp.break_session_any ? "ON" : "off");
  HpPrint ("  L0 Nested: enabled=%u evmcs=%s in_l2=%u vtl0_slat=%lx(asid=%u) vtl1_slat=%lx(asid=%u) reflected=%lu\n",
           gBs.Config.NestedVirt, g_evmcs_mode == EvmcsMode::Parse ? "parse" : "disable",
           gHpVtlSession.InL2Guest, gHpVtlSession.Vtl0SlatRoot, gHpVtlSession.Vtl0Asid,
           gHpVtlSession.Vtl1SlatRoot, gHpVtlSession.Vtl1Asid, gHpVtlSession.ReflectedHypercalls);
}

BOOLEAN HpSlatTranslateGpa (UINT64 Gpa, UINT64 *OutHpa)
{
  if (!OutHpa) return FALSE;
  if (!hp::vmm::g_active_slat) {
    *OutHpa = Gpa;
    return TRUE;
  }
  kstd::u64 hpa = 0;
  if (!hp::vmm::slat_translate_gpa (*hp::vmm::g_active_slat, Gpa, hp::vmm::g_active_slat_ept, hpa)) return FALSE;
  *OutHpa = hpa;
  return TRUE;
}

CONST CHAR8 *HpVmmSelectBackend (CONST HP_CPU_INFO *Cpu, HP_VMM_BACKEND Want)
{
  return Cpu ? hp::vmm::select (*Cpu, Want) : nullptr;
}

VOID HpVmmReportCapabilities (CONST HP_CPU_INFO *Cpu)
{
  const char *name = HpVmmSelectBackend (Cpu, HpVmmAuto);

  HpPrint ("VMM      : backend %s\n", name ? name : "NONE (no usable VT-x/EPT or SVM/NPT)");
  if (Cpu->HypervisorPresent) {
    HpPrint ("           nested under '%s' - enable VT-x/EPT or AMD-V/RVI (VMware) or nested=1 (KVM)\n",
             Cpu->HypervisorVendor);
  }
  HpPrint ("           status: live VT-x & SVM launch, SMP, 4 KiB SLAT cloaking, VTL/Session, L0 Nested, clean devirt\n");
}

UINT64 HpVmmHypercall (UINT64 Fn, UINT64 Arg1, UINT64 Arg2)
{
  return hp::vmm::g_active_is_svm ? HpAsmVmmcall (Fn, Arg1, Arg2) : HpAsmVmcall (Fn, Arg1, Arg2);
}

EFI_STATUS HpVmmStart (HP_CONFIG *Cfg, CONST HP_CPU_INFO *Cpu)
{
  if (!Cfg || !Cpu) return EFI_INVALID_PARAMETER;
  const char *name = HpVmmSelectBackend (Cpu, Cfg->Backend);

  if (!name) return EFI_UNSUPPORTED;
  const bool use_svm        = (name == hp::vmm::SvmBackend::kName);
  hp::vmm::g_active_is_svm  = use_svm;
  hp::vmm::g_active_vcpus   = 1;

  HP_INFO ("VMM backend %s selected (all_cpus=%u)\n", name, Cfg->AllCpus);

  hp::vmm::Vcpu &bsp = hp::vmm::g_vcpus[0];
  bsp                = hp::vmm::Vcpu{};
  bsp.index          = 0;

  auto r = use_svm ? hp::vmm::g_svm.enable (bsp) : hp::vmm::g_vmx.enable (bsp);
  if (!r) return hp::to_efi (r.error ());
  r = use_svm ? hp::vmm::g_svm.launch (bsp) : hp::vmm::g_vmx.launch (bsp);
  if (!r) return hp::to_efi (r.error ());

  /* Optional SMP bring-up via EFI_MP_SERVICES_PROTOCOL when AllCpus is set. */
  if (Cfg->AllCpus && gHpBS && gHpRt.BootServices) {
    HP_MP_SERVICES_PROTOCOL *mp = nullptr;
    if (!EFI_ERROR (gHpBS->LocateProtocol (&gHpMpServicesGuid, nullptr, reinterpret_cast<VOID **> (&mp))) && mp) {
      UINTN total = 1, enabled = 1;
      if (!EFI_ERROR (mp->GetNumberOfProcessors (mp, &total, &enabled)) && enabled > 1) {
        hp::vmm::ApStartCtx actx{mp, use_svm, 0, 0};
        mp->StartupAllAPs (mp, hp::vmm::ap_vmm_start_cb, TRUE, nullptr, 0, &actx, nullptr);
        HP_INFO ("SMP VMM AP launch: %u ok, %u failed (of %lu enabled)\n", actx.ok_count, actx.fail_count, enabled - 1);
        gHpRt.VcpuCount = 1u + actx.ok_count;
        if (Cfg->HideHypervisor) hp::vmm::cloak_active_slat_host_spans ();
      }
    }
  }

  gHpUiTelemetry.VmmActive = TRUE;
  return EFI_SUCCESS;
}

UINTN HpVmmRunLiveSelfTest (VOID)
{
  UINTN failed = 0;

  /* 1. Launch the VMM on BSP in place (only BSP to keep smoke deterministic on TCG). */
  HP_CONFIG cfg = gBs.Config;
  cfg.AllCpus        = FALSE;
  cfg.HideHypervisor = FALSE;
  EFI_STATUS st = HpVmmStart (&cfg, &gBs.Cpu);
  if (EFI_ERROR (st)) {
    HP_ERR ("vmm-selftest: HpVmmStart failed (0x%lx)\n", st);
    return 1;
  }

  /* 2. Verify CPUID 0x40000000 returns "HyperProbe  " from inside the virtualized guest. */
  UINT32 a = 0, b = 0, c = 0, d = 0;
  HpCpuid (0x40000000u, 0, &a, &b, &c, &d);
  if (b != hp::vmm::kVendorEbx || c != hp::vmm::kVendorEcx || d != hp::vmm::kVendorEdx) {
    HP_ERR ("vmm-selftest: CPUID 0x40000000 mismatch (%08x %08x %08x)\n", b, c, d);
    failed++;
  }

  /* 3. Verify HP_HC_PING hypercall returns 0x42530001. */
  const UINT64 pong = HpVmmHypercall (HP_HC_PING, 0, 0);
  if (pong != 0x42530001ULL) {
    HP_ERR ("vmm-selftest: HP_HC_PING returned 0x%lx (expected 0x42530001)\n", pong);
    failed++;
  }

  /* 3b. Verify live Microsoft Hyper-V TLFS fast VTL 0 -> 1 -> 0 hypercall interception (0x0011|(1<<16), RDX=1). */
  hp::vmm::g_vtl_session.reset ();
  hp::vmm::g_vtl_session.set_mode (hp::vmm::VtlMode::NestedL0);
  (void)HpVmmHypercall (0, hp::vmm::kHvCallEnterVtl | (1ULL << 16), 1);
  if (!gHpVtlSession.VtlDetected || gHpVtlSession.CurrentVtl != 1 || gHpVtlSession.VtlEnterCount != 1) {
    HP_ERR ("vmm-selftest: fast HvCallEnterVtl (0x0011) tracking failed (det=%u vtl=%u cnt=%lu)\n",
            gHpVtlSession.VtlDetected, gHpVtlSession.CurrentVtl, gHpVtlSession.VtlEnterCount);
    failed++;
  }
  (void)HpVmmHypercall (0, hp::vmm::kHvCallReturnFromVtl, 0);
  if (gHpVtlSession.CurrentVtl != 0 || gHpVtlSession.VtlReturnCount != 1) {
    HP_ERR ("vmm-selftest: HvCallReturnFromVtl (0x0012) tracking failed (vtl=%u cnt=%lu)\n",
            gHpVtlSession.CurrentVtl, gHpVtlSession.VtlReturnCount);
    failed++;
  }

  /* 4. Cleanly devirtualize via HP_HC_DEVIRT and verify we return to bare Ring 0. */
  (void)HpVmmHypercall (HP_HC_DEVIRT, 0, 0);
  if (hp::vmm::g_active_is_svm && (HpRdmsr (MSR_IA32_EFER) & EFER_SVME) != 0) {
    HP_ERR ("vmm-selftest: EFER.SVME still set after HP_HC_DEVIRT\n");
    failed++;
  }

  return failed;
}

HP_U8 HP_ASMCALL HpVmxExitHandler (void *Gprs)
{
  using namespace hp::vmm;
  namespace vmx = hp::vmx;
  Vcpu &v = current_vcpu ();
  v.gprs  = static_cast<HP_GPRS *> (Gprs);

  HP_EXIT_INFO e{};
  HP_U64 reason = 0, qual = 0, ilen = 0, gpa = 0, gla = 0, intr = 0, ierr = 0;
  HpAsmVmRead (u64 (vmx::Field::ExitReason),           &reason);
  HpAsmVmRead (u64 (vmx::Field::ExitQualification),    &qual);
  HpAsmVmRead (u64 (vmx::Field::ExitInstrLen),         &ilen);
  HpAsmVmRead (u64 (vmx::Field::GuestPhysicalAddress), &gpa);
  HpAsmVmRead (u64 (vmx::Field::GuestLinearAddress),   &gla);
  HpAsmVmRead (u64 (vmx::Field::ExitIntrInfo),         &intr);
  HpAsmVmRead (u64 (vmx::Field::ExitIntrError),        &ierr);

  e.NativeCode  = reason;
  e.Reason      = static_cast<HP_EXIT_REASON> (VmxBackend::normalise (reason));
  e.Qual1       = qual;
  e.InstrLen    = static_cast<UINT8> (ilen);
  e.GuestPhys   = gpa;
  e.GuestLinear = gla;
  e.Vector      = static_cast<UINT8> (intr & 0xFFu);
  e.ErrorCode   = static_cast<UINT32> (ierr);

  if (e.Reason == HP_EXIT_IO) {
    e.Port     = static_cast<UINT16> ((qual >> 16) & 0xFFFFu);
    e.IoSize   = static_cast<UINT8> ((qual & 7u) + 1u);
    e.IoIn     = ((qual >> 3) & 1u) != 0;
    e.IoString = ((qual >> 4) & 1u) != 0;
    e.IoRep    = ((qual >> 5) & 1u) != 0;
  }

  const bool keep = Dispatcher<VmxBackend>::dispatch (g_vmx, v, e);
  if (keep) return 1;
  return v.devirt_requested ? 2 : 0;
}

void HP_ASMCALL HpVmxResumeFailed (HP_U64 Status)
{
  HP_U64 err = 0;

  if (Status == hp::vmm::kVmresumeFailStatus) HpAsmVmRead (hp::vmm::kVmcsInstrError, &err);
  HpCrashRecordWrite (0, 0xFE, err, 0, 0, HpAsmReadCr2 (), HpAsmReadCr3 (), Status, "VMRESUME failed");
  HP_ERR ("VMRESUME/devirt stop: status %lu, VM-instruction error %lu (SDM 31.4)\n", Status, err);
  kstd::panic ("VMX root stopped");
}

HP_U8 HP_ASMCALL HpSvmExitHandler (void *Gprs)
{
  using namespace hp::vmm;
  namespace svm = hp::svm;
  Vcpu &v  = current_vcpu ();
  v.gprs   = static_cast<HP_GPRS *> (Gprs);
  auto *vm = static_cast<svm::Vmcb *> (v.arch);
  if (!vm) return 0;

  HP_EXIT_INFO e{};
  e.NativeCode = vm->control.exit_code;
  e.Reason     = static_cast<HP_EXIT_REASON> (SvmBackend::normalise (vm->control.exit_code));
  e.Qual1      = vm->control.exit_info1;
  e.Qual2      = vm->control.exit_info2;

  if (e.Reason == HP_EXIT_MSR_READ && (e.Qual1 & 1ull) != 0) e.Reason = HP_EXIT_MSR_WRITE;
  if (e.Reason == HP_EXIT_IO) {
    e.IoIn     = (e.Qual1 & 1ull) != 0;
    e.IoString = ((e.Qual1 >> 2) & 1ull) != 0;
    e.IoRep    = ((e.Qual1 >> 3) & 1ull) != 0;
    e.IoSize   = (e.Qual1 & (1ull << 6)) ? 4 : ((e.Qual1 & (1ull << 5)) ? 2 : 1);
    e.Port     = static_cast<UINT16> ((e.Qual1 >> 16) & 0xFFFFu);
  } else if (e.Reason == HP_EXIT_NPF) {
    e.GuestPhys = e.Qual2;
  } else if (e.Reason == HP_EXIT_EXCEPTION) {
    e.Vector    = static_cast<UINT8> (e.NativeCode - u64 (svm::Exit::ExceptionBase));
    e.ErrorCode = static_cast<UINT32> (e.Qual1);
  }

  const bool keep = Dispatcher<SvmBackend>::dispatch (g_svm, v, e);
  if (keep) return 1;
  return v.devirt_requested ? 2 : 0;
}

} // extern "C"

template class hp::vmm::Dispatcher<hp::vmm::VmxBackend>;
template class hp::vmm::Dispatcher<hp::vmm::SvmBackend>;
