/**
 * @file    support.cpp
 * @brief   Host-side implementations of the kstd hooks (panic, allocators)
 *          and minimal HpSPrint bridge so kstd, parsers, and UiFacade can be
 *          unit-tested under ASan/UBSan without UEFI Boot Services.
 *
 * Module:  tests/host
 * Context: Linux/WSL host process (hosted libc), never firmware.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#include <kstd/kstd.hpp>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>

namespace kstd {

[[noreturn]] void panic (const char *msg) noexcept
{
  std::fprintf (stderr, "kstd::panic: %s\n", msg);
  std::abort ();
}

void *pool_alloc (usize n) noexcept
{
  return std::malloc (n);
}

void pool_free (void *p) noexcept
{
  std::free (p);
}

void *page_alloc (usize pages) noexcept
{
  return std::aligned_alloc (4096, pages * 4096);
}

void *runtime_page_alloc (usize pages) noexcept
{
  return std::aligned_alloc (4096, pages * 4096);
}

void *runtime_shared_page_alloc (usize pages) noexcept
{
  return std::aligned_alloc (4096, pages * 4096);
}

void page_free (void *p, usize) noexcept
{
  std::free (p);
}

void *dma_alloc (usize pages) noexcept
{
  return std::aligned_alloc (4096, pages * 4096);
}

void dma_free (void *p, usize) noexcept
{
  std::free (p);
}

} // namespace kstd

extern "C" {

size_t HpSPrint (char *Buf, size_t Size, const char *Fmt, ...)
{
  if (Buf == nullptr || Size == 0) return 0;
  va_list ap;
  va_start (ap, Fmt);
  int n = std::vsnprintf (Buf, Size, Fmt, ap);
  va_end (ap);
  return n < 0 ? 0 : static_cast<size_t> (n);
}

} // extern "C"
