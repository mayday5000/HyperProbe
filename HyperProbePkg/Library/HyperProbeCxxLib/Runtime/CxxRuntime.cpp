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
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#include "HpCxxBridge.hpp"

namespace kstd {

/**
 * @brief  Fatal error: log, then halt this CPU.
 * Context: any; does not allocate. TODO(phase 3): route to the runtime UI's
 *          panic screen and the NV-variable post-mortem log (ShadeBIOS idea).
 */
[[noreturn]] void panic (const char *msg) noexcept
{
  HP_ERR ("PANIC: %s\n", msg);

  for (;;) {
    HpAsmCli ();
    __asm__ __volatile__ ("hlt");
  }
}

// Allocation backends. Phase 1: UEFI pool/pages via the C helpers (boot
// services). TODO(phase 2): switch to the host arena after ExitBootServices.
void *pool_alloc (usize n) noexcept
{
  return HpAlloc (n);
}

/**
 * @brief Pool free.
 *
 * @param p
 */
void pool_free (void *p) noexcept
{
  if (p) HpFree (p);
}

void *page_alloc (usize pages) noexcept
{
  return HpAllocPages (pages);
}

/**
 * @brief Page free.
 *
 * @param p
 * @param pages
 */
void page_free (void *p, usize pages) noexcept
{
  if (p) HpFreePages (p, pages);
}

void *dma_alloc (usize pages) noexcept
{
  return HpAllocPagesBelow4G (pages);
}

/**
 * @brief Dma free.
 *
 * @param p
 * @param pages
 */
void dma_free (void *p, usize pages) noexcept
{
  if (p) HpFreePages (p, pages);
}

} // namespace kstd

// ---- global new/delete: route to the pool; never throw (returns nullptr) ----
/**
 * @brief New.
 *
 * @param n
 * @return
 */
void *operator new (kstd::usize n)
{
  return kstd::pool_alloc (n);
}

void *operator new[] (kstd::usize n)
{
  return kstd::pool_alloc (n);
}

/**
 * @brief Delete.
 *
 * @param p
 * @return
 */
void operator delete (void *p) noexcept
{
  kstd::pool_free (p);
}

void operator delete[] (void *p) noexcept
{
  kstd::pool_free (p);
}

/**
 * @brief Delete.
 *
 * @param p
 * @param kstd::usize
 * @return
 */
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
/**
 * @brief __cxa_atexit.
 *
 * @param )
 * @param void
 * @param void
 * @return
 */
int __cxa_atexit (void (*) (void *), void *, void *)
{
  return 0;
}
/// DSO handle referenced by __cxa_atexit registrations.
void *__dso_handle = nullptr;
}
