/**
 * @file    CxxRuntime.cpp
 * @brief   Minimal freestanding C++ runtime for HyperProbe: allocation hooks for
 *          kstd, global operator new/delete, and the __cxa ABI stubs a
 *          -fno-exceptions -fno-rtti program still references.
 *
 * Module:  HyperProbeCxxLib/Runtime
 * Context: UEFI app (boot services available) for allocation; panic is safe
 *          in any context.
 *
 * Global constructors: HyperProbe has **no CRT and no constructor runner**.
 * Neither EDK2's UefiApplicationEntryPoint nor the standalone PE link walks
 * .init_array/.ctors. The rule is therefore "no dynamic initialisation":
 * every global must be constinit/constexpr-constructible with a trivial
 * destructor. `make check-ctors` fails the build if any C++ object carries an
 * .init_array/.ctors/.fini_array section (docs/CODING.md "Globals").
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#include "HpCxxBridge.hpp"

namespace {
constinit HP_CRASH_RECORD g_crash_record{};
} // namespace

extern "C" VOID HpCrashRecordWrite (UINT32 CpuIndex, UINT64 Vector, UINT64 ErrorCode, UINT64 Rip, UINT64 Rsp,
                                    UINT64 Cr2, UINT64 Cr3, UINT64 LastExit, CONST CHAR8 *Msg)
{
  g_crash_record.Magic          = HP_CRASH_MAGIC;
  g_crash_record.CpuIndex       = CpuIndex;
  g_crash_record.Vector         = Vector;
  g_crash_record.ErrorCode      = ErrorCode;
  g_crash_record.Rip            = Rip;
  g_crash_record.Rsp            = Rsp;
  g_crash_record.Cr2            = Cr2;
  g_crash_record.Cr3            = Cr3;
  g_crash_record.LastExitReason = LastExit;
  HpStrCpyA (g_crash_record.Message, sizeof (g_crash_record.Message), Msg ? Msg : "");
}

extern "C" CONST HP_CRASH_RECORD *HpCrashRecordGet (VOID)
{
  return (g_crash_record.Magic == HP_CRASH_MAGIC) ? &g_crash_record : nullptr;
}

namespace kstd {

/**
 * @brief  Fatal error: record structured crash telemetry, log, then halt this CPU.
 */
[[noreturn]] void panic (const char *msg) noexcept
{
  HpCrashRecordWrite (0, 0xFF, 0, 0, 0, HpAsmReadCr2 (), HpAsmReadCr3 (), 0, msg);
  HP_ERR ("PANIC: %s\n", msg);

  for (;;) {
    HpAsmCli ();
    __asm__ __volatile__ ("hlt");
  }
}

void *pool_alloc (usize n) noexcept
{
  return HpAlloc (n);
}

void pool_free (void *p) noexcept
{
  if (p) HpFree (p);
}

void *page_alloc (usize pages) noexcept
{
  return HpAllocPages (pages);
}

void *runtime_page_alloc (usize pages) noexcept
{
  return HpAllocRuntimePages (pages);
}

void *runtime_shared_page_alloc (usize pages) noexcept
{
  return HpAllocSharedRuntimePages (pages);
}

void page_free (void *p, usize pages) noexcept
{
  if (p) HpFreePages (p, pages);
}

void *dma_alloc (usize pages) noexcept
{
  return HpAllocPagesBelow4G (pages);
}

void dma_free (void *p, usize pages) noexcept
{
  if (p) HpFreePages (p, pages);
}

} // namespace kstd

// ---- global new/delete: route to the pool; never throw (returns nullptr) ----
void *operator new (kstd::usize n)
{
  return kstd::pool_alloc (n);
}

void *operator new[] (kstd::usize n)
{
  return kstd::pool_alloc (n);
}

void operator delete (void *p) noexcept
{
  kstd::pool_free (p);
}

void operator delete[] (void *p) noexcept
{
  kstd::pool_free (p);
}

void operator delete (void *p, kstd::usize) noexcept
{
  kstd::pool_free (p);
}

void operator delete[] (void *p, kstd::usize) noexcept
{
  kstd::pool_free (p);
}

extern "C" {
/// Called if a pure virtual function is invoked (object under construction/destruction).
[[noreturn]] void __cxa_pure_virtual ()
{
  kstd::panic ("pure virtual call");
}
/// atexit registration: HyperProbe never exits through a C++ runtime; ignore.
int __cxa_atexit (void (*) (void *), void *, void *)
{
  return 0;
}
/// DSO handle referenced by __cxa_atexit registrations.
void *__dso_handle = nullptr;
}
