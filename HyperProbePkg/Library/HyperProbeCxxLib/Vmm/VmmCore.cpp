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
constexpr kstd::u32 kGprCount = 16;
constexpr kstd::u32 kGprSize = 8;
static_assert (sizeof (HP_GPRS) == kGprCount * kGprSize, "HP_GPRS must be 16 qwords");
static_assert (__builtin_offsetof (HP_GPRS, Rax) == 0x00 && __builtin_offsetof (HP_GPRS, Rcx) == 0x08 &&
                   __builtin_offsetof (HP_GPRS, Rsp) == 0x20 && __builtin_offsetof (HP_GPRS, Rdi) == 0x38 &&
                   __builtin_offsetof (HP_GPRS, R8) == 0x40 && __builtin_offsetof (HP_GPRS, R15) == 0x78,
               "HP_GPRS layout must match the push order in VmxAsm.nasm / SvmAsm.nasm");

namespace hp::vmm {
namespace {

/* CPUID and VM-exit constants. File-local; no prefix. */
constexpr u32 kCpuidLeafBasic        = 1;
constexpr u32 kCpuidLeafExtended     = 0x80000001;
constexpr u32 kCpuidHvVendor         = 0x40000000;
constexpr u32 kCpuidHvInterface      = 0x40000001;
constexpr u32 kCpuidHvLeafMax        = 0x400000FF;

constexpr u32 kCpuidEcxVmxBit        = 5;    /* ECX[5]  = VMX */
constexpr u32 kCpuidEcxSvmBit        = 2;    /* ECX[2]  = SVM */
constexpr u32 kCpuidEcxHypervisorBit = 31;   /* ECX[31] = hypervisor present */

/* "HyperProbe   " packed little-endian into EBX, ECX, EDX. */
constexpr u32 kVendorEbx             = 0x746F6F42;  /* "Boot" */
constexpr u32 kVendorEcx             = 0x706F6353;  /* "Scop" */
constexpr u32 kVendorEdx             = 0x20202065;  /* "e   " */

constexpr u32 kIoFailAllOnes         = 0xFFFFFFFFu;
constexpr u32 kIoByteMask            = 0xFFu;
constexpr u32 kPs2DataPort           = 0x60;

constexpr u32 kVmresumeFailStatus    = 2;
constexpr u32 kVmcsInstrError        = 0x4400;  /* VM-instruction error field */
constexpr u32 kObserverCapacity      = 8;


// constinit: no dynamic initialisation (no CRT; see CxxRuntime.cpp).
constinit kstd::static_vector<ExitObserver *, kObserverCapacity> g_observers;
constinit VmxBackend g_vmx;
constinit SvmBackend g_svm;
constinit HP_PS2_DETECTOR g_ps2{};
constinit HP_SERIAL_DETECTOR g_serial{};
constinit bool g_detectors_ready = false;

/// Lazily arm the break-in detectors from the config (first exit).
/**
 * @brief Init_detectors.
 *
 */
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

/**
 * @brief Add exit observer.
 *
 * @param o
 * @return
 */
bool add_exit_observer (ExitObserver *o) noexcept
{
  return o && g_observers.push_back (o);
}

/**
 * @brief Notify exit.
 *
 * @param v
 * @param e
 */
void notify_exit (const Vcpu &v, const HP_EXIT_INFO &e) noexcept
{
  for (ExitObserver *o : g_observers) o->on_exit (v, e);
}

/**
 * @brief Enter debugger.
 *
 * @param v
 * @param why
 */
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

/**
 * @brief Emulate a CPUID instruction for the guest.
 *
 * Hides VT-x and SVM when nesting is not offered, and optionally presents
 * a hypervisor vendor leaf. The real CPUID is executed first, then the
 * result is filtered according to configuration.
 *
 * Spec: Intel SDM Vol. 2A, CPUID instruction; AMD APM Vol. 3, CPUID.
 *
 * @param s  Guest general-purpose register state (Rax/Rcx are inputs).
 */
void emulate_cpuid(HP_GUEST_STATE &s) noexcept
{
    const u32 leaf = static_cast<u32>(s.Gpr.Rax);
    const u32 sub  = static_cast<u32>(s.Gpr.Rcx);

    UINT32 a = 0;
    UINT32 b = 0;
    UINT32 c = 0;
    UINT32 d = 0;

    /* Execute the real CPUID on the host. */
    HpCpuid(leaf, sub, &a, &b, &c, &d);

    if (leaf == kCpuidLeafBasic) {
        /* Hide VMX (ECX[5]) -- nesting is not offered. */
        c &= ~static_cast<u32>(kstd::bit(kCpuidEcxVmxBit));

        /* Hypervisor present bit (ECX[31]). */
        if (gBs.Config.HideHypervisor) {
            c &= ~static_cast<u32>(kstd::bit(kCpuidEcxHypervisorBit));
        } else {
            c |= static_cast<u32>(kstd::bit(kCpuidEcxHypervisorBit));
        }
    } else if (leaf == kCpuidLeafExtended) {
        /* Hide SVM (ECX[2]). */
        c &= ~static_cast<u32>(kstd::bit(kCpuidEcxSvmBit));
    } else if (leaf >= kCpuidHvVendor && leaf <= kCpuidHvLeafMax && !gBs.Config.HideHypervisor) {
        /* Hypervisor vendor leaves. Prefer VMware compatibility if enabled. */
        const bool vmwareHandled = gBs.Config.VmwareCpuidLeaves &&
                                   HpVmwareCpuidLeaf(leaf, &a, &b, &c, &d);

        if (!vmwareHandled) {
            if (leaf == kCpuidHvVendor) {
                /* Maximum leaf and vendor string "HyperProbe   ". */
                a = kCpuidHvInterface;
                b = kVendorEbx;   /* "Boot" */
                c = kVendorEcx;   /* "Scop" */
                d = kVendorEdx;   /* "e   " */
            } else if (leaf == kCpuidHvInterface) {
                /* Not the Microsoft "Hv#1" signature. */
                a = b = c = d = 0;
            }
        }
    }

    s.Gpr.Rax = a;
    s.Gpr.Rbx = b;
    s.Gpr.Rcx = c;
    s.Gpr.Rdx = d;
}

/**
 * @brief Handle io.
 *
 * @param s
 * @param e
 * @return
 */
bool handle_io (HP_GUEST_STATE &s, const HP_EXIT_INFO &e) noexcept
{
  init_detectors ();

  if (e.Port == VMWARE_BDOOR_PORT && e.IoIn && gBs.Config.VmwareBackdoor) {
    if (!HpVmwareBackdoorHandle (&s.Gpr, s.Cpl, TRUE)) s.Gpr.Rax = kIoFailAllOnes;
    return false;
  }

  if (e.Port == 0x60 && e.IoIn) { // PS/2 data port: perform the real read, then snoop
    const UINT8 sc = HpIn8(kPs2DataPort);

    s.Gpr.Rax = (s.Gpr.Rax & ~static_cast<UINT64>(kIoByteMask)) | sc;
    return HpPs2DetectorFeed (&g_ps2, sc);
  }

  return false; // TODO(phase 2): pass-through for other trapped ports, string/rep I/O
}

/**
 * @brief Poll serial break.
 *
 * @return
 */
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

/**
 * @brief Vmm report capabilities.
 *
 * @param Cpu
 */
VOID HpVmmReportCapabilities (CONST HP_CPU_INFO *Cpu)
{
  const char *name = HpVmmSelectBackend (Cpu, HpVmmAuto);

  HpPrint ("VMM      : backend %s\n", name ? name : "NONE (no usable VT-x/EPT or SVM/NPT)");

  if (Cpu->HypervisorPresent)
    HpPrint ("           nested under '%s' - enable 'Virtualize VT-x/EPT or AMD-V/RVI' (VMware) or nested=1 (KVM)\n",
             Cpu->HypervisorVendor);

  HpPrint ("           status: phase-1 skeleton - guest boots without virtualization\n");
}

/**
 * @brief Vmm start.
 *
 * @param Cfg
 * @param Cpu
 * @return
 */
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

  if (Status == kVmresumeFailStatus) HpAsmVmRead(kVmcsInstrError, &err);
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
