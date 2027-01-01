/**
 * @file    HostCpu.cpp
 * @brief   Host CPU environment for VMX root / SVM host: 32-vector host IDT,
 *          SMP-safe static __hp_extable RIP fix-up (#GP/#PF for HpAsmSafeRdmsr,
 *          HpAsmSafeWrmsr, HpAsmSafeRead64, HpAsmSafeCopy), crash telemetry,
 *          and AP virtualization entry.
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Context: UEFI app (init) and Ring -1 host exceptions (interrupts off).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#include "../Runtime/HpCxxBridge.hpp"
#include <kstd/sync.hpp>

namespace hp::vmm {
void ap_virtualize_self (kstd::u32 cpu_index) noexcept;
} // namespace hp::vmm

namespace hp::host {

struct ExceptionFrame {
  HP_U64 rax, rcx, rdx, rbx, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15;
  HP_U64 vector, error;
  HP_U64 rip, cs, rflags, rsp, ss;
};
static_assert (__builtin_offsetof (ExceptionFrame, vector) == 15 * 8);
static_assert (__builtin_offsetof (ExceptionFrame, rip) == 17 * 8);

#pragma pack(push, 1)
struct IdtEntry64 {
  HP_U16 offset_low;
  HP_U16 selector;
  HP_U8  ist;
  HP_U8  type_attr;
  HP_U16 offset_mid;
  HP_U32 offset_high;
  HP_U32 zero;
};
#pragma pack(pop)
static_assert (sizeof (IdtEntry64) == 16);

namespace {
constinit IdtEntry64     g_host_idt[32]{};
constinit HP_DTR         g_host_idtr{};
constinit bool           g_host_idt_ready = false;
constinit kstd::SpinLock g_idt_lock{};
} // namespace

/** Build a 32-vector 64-bit host IDT pointing at ExceptionStubs.nasm (SMP-safe one-time init). */
void init_host_idt (HP_U16 code_selector) noexcept
{
  if (__atomic_load_n (&g_host_idt_ready, __ATOMIC_ACQUIRE)) return;
  kstd::SpinLockGuard lk (g_idt_lock);
  if (g_host_idt_ready) return;

  for (unsigned i = 0; i < 32; ++i) {
    const HP_U64 addr = HpAsmExceptionStubTable[i];
    g_host_idt[i].offset_low  = static_cast<HP_U16> (addr & 0xFFFFu);
    g_host_idt[i].selector    = code_selector;
    g_host_idt[i].ist         = 0;
    g_host_idt[i].type_attr   = 0x8Eu; /* Present | DPL0 | 64-bit Interrupt Gate */
    g_host_idt[i].offset_mid  = static_cast<HP_U16> ((addr >> 16) & 0xFFFFu);
    g_host_idt[i].offset_high = static_cast<HP_U32> (addr >> 32);
    g_host_idt[i].zero        = 0;
  }
  g_host_idtr.Limit = sizeof (g_host_idt) - 1;
  g_host_idtr.Base  = reinterpret_cast<HP_U64> (&g_host_idt[0]);
  __atomic_store_n (&g_host_idt_ready, true, __ATOMIC_RELEASE);
}

HP_DTR host_idtr () noexcept { return g_host_idtr; }

/**
 * @brief 100% SMP-reentrant RAII guard that temporarily activates g_host_idtr
 *        using a stack-local saved HP_DTR (no shared mutable IDTR global).
 *        Skips LIDT completely when this CPU is already running on g_host_idtr.
 */
class [[nodiscard]] ScopedSafeProbeIdt {
public:
  ScopedSafeProbeIdt () noexcept
  {
    rflags_ = HpAsmReadRflags ();
    HpAsmCli ();
    HP_U16 cs = 0;
    __asm__ __volatile__ ("mov %%cs, %0" : "=r"(cs));
    init_host_idt (cs);
    HpAsmSidt (&saved_);
    if (saved_.Base != g_host_idtr.Base || saved_.Limit != g_host_idtr.Limit) {
      HpAsmLidt (&g_host_idtr);
      swapped_ = true;
    }
  }

  ~ScopedSafeProbeIdt ()
  {
    if (swapped_ && saved_.Base != 0) HpAsmLidt (&saved_);
    if (rflags_ & (1ull << 9)) HpAsmSti ();
  }

  ScopedSafeProbeIdt (const ScopedSafeProbeIdt &) = delete;
  ScopedSafeProbeIdt &operator= (const ScopedSafeProbeIdt &) = delete;

private:
  HP_U64 rflags_  = 0;
  HP_DTR saved_{};
  bool   swapped_ = false;
};

/** Look up @p rip in the static read-only __hp_extable (SMP-safe, zero mutable state). */
HP_U64 lookup_extable (HP_U64 rip) noexcept
{
  for (const HP_EXTABLE_ENTRY *e = HpAsmExTableStart; e < HpAsmExTableEnd; ++e) {
    if (e->FaultRip == rip) return e->ResumeRip;
  }
  return 0;
}

} // namespace hp::host

extern "C" {

BOOLEAN HpSafeRdmsr (UINT32 Index, UINT64 *OutVal)
{
  if (!OutVal) return FALSE;
  hp::host::ScopedSafeProbeIdt guard;
  HP_U64 v = 0;
  const HP_U8 ok = HpAsmSafeRdmsr (Index, &v);
  if (ok) *OutVal = v;
  return ok ? TRUE : FALSE;
}

BOOLEAN HpSafeWrmsr (UINT32 Index, UINT64 Val)
{
  hp::host::ScopedSafeProbeIdt guard;
  const HP_U8 ok = HpAsmSafeWrmsr (Index, Val);
  return ok ? TRUE : FALSE;
}

BOOLEAN HpSafeCopy (VOID *Dst, CONST VOID *Src, UINTN Len)
{
  if (Len == 0) return TRUE;
  if (!Dst || !Src) return FALSE;
  hp::host::ScopedSafeProbeIdt guard;
  const HP_U8 ok = HpAsmSafeCopy (Dst, Src, static_cast<HP_U64> (Len));
  return ok ? TRUE : FALSE;
}

void HP_ASMCALL HpHostExceptionHandler (void *Frame)
{
  auto *f = static_cast<hp::host::ExceptionFrame *> (Frame);

  /* SMP-safe static __hp_extable fix-up for #GP (13) and #PF (14). */
  if (f->vector == 13 || f->vector == 14) {
    const HP_U64 resume = hp::host::lookup_extable (f->rip);
    if (resume != 0) {
      f->rip = resume;
      return;
    }
  }

  HpCrashRecordWrite (0, f->vector, f->error, f->rip, f->rsp,
                      HpAsmReadCr2 (), HpAsmReadCr3 (), 0, "unexpected host exception");
  HP_ERR ("host exception %lu err=%lx rip=%lx rsp=%lx cr2=%lx\n",
          f->vector, f->error, f->rip, f->rsp, HpAsmReadCr2 ());
  kstd::panic ("unexpected host exception");
}

void HP_ASMCALL HpApEntry (HP_U64 CpuIndex)
{
  HP_INFO ("AP %lu entered 64-bit host trampoline\n", CpuIndex);
  hp::vmm::ap_virtualize_self (static_cast<kstd::u32> (CpuIndex));
  for (;;) {
    HpAsmCli ();
    __asm__ __volatile__ ("hlt");
  }
}

} // extern "C"
