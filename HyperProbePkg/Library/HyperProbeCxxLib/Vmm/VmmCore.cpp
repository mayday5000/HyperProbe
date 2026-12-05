/**
 * @file    VmmCore.cpp
 * @brief   VMM lifecycle and policy: backend selection, the C API from Vmm.h,
 *          CPUID/I/O policy, observers, and the asm-facing exit entry points.
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Context: HpVmm* C API: UEFI app (BSP). Hp*ExitHandler: VMX root / SVM host.
 *
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#include "ExitDispatch.hpp"
#include "SvmBackend.hpp"
#include "VmxBackend.hpp"

// The VM-exit trampolines (Arch/X64/VmxAsm.nasm, SvmAsm.nasm) push/store the guest GPRs so that
// the stack *is* a HP_GPRS; pin the offsets the asm relies on.
static_assert (sizeof (HP_GPRS) == 16 * 8, "HP_GPRS must be 16 qwords");
static_assert (__builtin_offsetof (HP_GPRS, Rax) == 0x00 && __builtin_offsetof (HP_GPRS, Rcx) == 0x08 &&
                   __builtin_offsetof (HP_GPRS, Rsp) == 0x20 && __builtin_offsetof (HP_GPRS, Rdi) == 0x38 &&
                   __builtin_offsetof (HP_GPRS, R8) == 0x40 && __builtin_offsetof (HP_GPRS, R15) == 0x78,
               "HP_GPRS layout must match the push order in VmxAsm.nasm / SvmAsm.nasm");

namespace hp::vmm {
namespace {

// constinit: no dynamic initialisation (no CRT; see CxxRuntime.cpp).
constinit kstd::static_vector<ExitObserver *, 8> g_observers;
constinit VmxBackend g_vmx;
constinit SvmBackend g_svm;
constinit HP_PS2_DETECTOR g_ps2{};
constinit HP_SERIAL_DETECTOR g_serial{};
constinit bool g_detectors_ready = false;

/// Lazily arm the break-in detectors from the config (first exit).
void init_detectors () noexcept
{
  if (g_detectors_ready) return;
  HP_HOTKEY hk;
  if (HpHotkeyParse (gBs.Config.Hotkey, &hk)) HpPs2DetectorInit (&g_ps2, &hk);
  HpSerialDetectorInit (&g_serial, gBs.Config.SerialEscape);
  g_detectors_ready = true;
}

/// Which backend matches @p want on this CPU. Order: SVM first (primary dev box is AMD).
const char *select (const HP_CPU_INFO &cpu, HP_VMM_BACKEND want) noexcept
{
  if ((want == HpVmmAuto || want == HpVmmSvm) && g_svm.probe (cpu)) return SvmBackend::kName;
  if ((want == HpVmmAuto || want == HpVmmVmx) && g_vmx.probe (cpu)) return VmxBackend::kName;
  return nullptr;
}

} // namespace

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
  // TODO(phase 3): NMI-IPI rendezvous of the other vCPUs, runtime UI on the
  // raw-framebuffer/serial backend, resume. Host interrupts re-enabled (STGI /
  // host IDT) while parked here.
  v.in_debugger = true;
  HP_INFO ("break-in on vCPU %u: %s\n", v.index, why);
  for (ExitObserver *o : g_observers) o->on_break (v, why);
  v.in_debugger = false;
}

void emulate_cpuid (HP_GUEST_STATE &s) noexcept
{
  const u32 leaf = u32 (s.Gpr.Rax), sub = u32 (s.Gpr.Rcx);
  UINT32 a, b, c, d;
  HpCpuid (leaf, sub, &a, &b, &c, &d);
  if (leaf == 1) {
    c &= ~u32 (kstd::bit (5)); // CPUID.1:ECX[5] VMX - hide (no nesting offered)
    if (gBs.Config.HideHypervisor)
      c &= ~u32 (kstd::bit (31)); // ECX[31] "hypervisor present"
    else
      c |= u32 (kstd::bit (31));
  } else if (leaf == 0x80000001) {
    c &= ~u32 (kstd::bit (2)); // CPUID.80000001h:ECX[2] SVM - hide
  } else if (leaf >= 0x40000000 && leaf <= 0x400000FF && !gBs.Config.HideHypervisor) {
    if (!(gBs.Config.VmwareCpuidLeaves && HpVmwareCpuidLeaf (leaf, &a, &b, &c, &d))) {
      if (leaf == 0x40000000) {
        a = 0x40000001;
        b = 0x746F6F42;
        c = 0x706F6353;
        d = 0x20202065;
      } // "HyperProbe   "
      else if (leaf == 0x40000001) {
        a = b = c = d = 0;
      } // not "Hv#1"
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
    if (!HpVmwareBackdoorHandle (&s.Gpr, s.Cpl, TRUE)) s.Gpr.Rax = 0xFFFFFFFF;
    return false;
  }
  if (e.Port == 0x60 && e.IoIn) { // PS/2 data port: perform the real read, then snoop
    const UINT8 sc = HpIn8 (0x60);
    s.Gpr.Rax = (s.Gpr.Rax & ~0xFFull) | sc;
    return HpPs2DetectorFeed (&g_ps2, sc);
  }
  return false; // TODO(phase 2): pass-through for other trapped ports, string/rep I/O
}

bool poll_serial_break () noexcept
{
  init_detectors ();
  CHAR8 ch;
  while (HpSerialGetc (&ch))
    if (HpSerialDetectorFeed (&g_serial, ch)) return true;
  return false;
}

} // namespace hp::vmm

// ============================ C API (Vmm.h) =================================
extern "C" {

CONST CHAR8 *HpVmmSelectBackend (CONST HP_CPU_INFO *Cpu, HP_VMM_BACKEND Want)
{
  return Cpu ? hp::vmm::select (*Cpu, Want) : nullptr;
}

VOID HpVmmReportCapabilities (CONST HP_CPU_INFO *Cpu)
{
  const char *name = HpVmmSelectBackend (Cpu, HpVmmAuto);
  HpPrint ("VMM      : backend %s\n", name ? name : "NONE (no usable VT-x/EPT or SVM/NPT)");
  if (Cpu->HypervisorPresent)
    HpPrint ("           nested under '%s' - enable 'Virtualize VT-x/EPT or AMD-V/RVI' (VMware) or nested=1 (KVM)\n",
             Cpu->HypervisorVendor);
  HpPrint ("           status: phase-1 skeleton - guest boots without virtualization\n");
}

EFI_STATUS HpVmmStart (HP_CONFIG *Cfg, CONST HP_CPU_INFO *Cpu)
{
  const char *name = HpVmmSelectBackend (Cpu, Cfg->Backend);
  if (!name) return EFI_UNSUPPORTED;
  HP_INFO ("VMM backend %s selected (all_cpus=%u)\n", name, Cfg->AllCpus);
  // TODO(phase 2), docs/DESIGN.md section 3 steps 7-8:
  //  1. host area in EfiRuntimeServicesData (image copy, per-CPU stacks, GDT/TSS/IDT, CR3)
  //  2. EPT/NPT identity map with MTRR types; hide host pages
  //  3. EFI_MP_SERVICES_PROTOCOL.StartupAllAPs -> backend.enable() + launch() on each CPU
  //  4. return here as the guest; HpBootTarget() then runs virtualised
  return EFI_UNSUPPORTED;
}

// --- asm-facing entry points (HpAsm.h) ---------------------------------------
/**
 * @brief  VT-x exit entry, called by HpAsmVmxExitStub with the saved GPRs.
 * @return 1 = VMRESUME, 0 = devirtualise. Context: VMX root, IF=0.
 * TODO(phase 2): locate the Vcpu (per-CPU GS base), VMREAD exit info, dispatch.
 */
HP_U8 HP_ASMCALL HpVmxExitHandler (void *Gprs)
{
  (void)Gprs;
  return 0;
}

/** @brief VMRESUME/VMLAUNCH failed: log VM-instruction error (0x4400) and panic. */
void HP_ASMCALL HpVmxResumeFailed (HP_U64 Status)
{
  HP_U64 err = 0;
  if (Status == 2) HpAsmVmRead (0x4400, &err);
  HP_ERR ("VMRESUME failed: status %lu, VM-instruction error %lu (SDM 31.4)\n", Status, err);
  kstd::panic ("VMRESUME failed");
}

/** @brief SVM exit entry, called by HpAsmSvmRunLoop. TODO(phase 2): dispatch via Dispatcher<SvmBackend>. */
HP_U8 HP_ASMCALL HpSvmExitHandler (void *Gprs)
{
  (void)Gprs;
  return 0;
}

} // extern "C"

// Explicit instantiation: type-checks both dispatchers in every build even
// before phase 2 wires them to the exit handlers above.
template class hp::vmm::Dispatcher<hp::vmm::VmxBackend>;
template class hp::vmm::Dispatcher<hp::vmm::SvmBackend>;
