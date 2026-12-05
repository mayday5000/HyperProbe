/**
 * @file    support.cpp
 * @brief   Host-side implementations of the kstd hooks (panic, allocators)
 *          so kstd and the parsers can be unit-tested under ASan/UBSan.
 *
 * Module:  tests/host
 * Context: Linux/WSL host process (hosted libc), never firmware.
 *
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#include <kstd/kstd.hpp>
#include <cstdio>
#include <cstdlib>

namespace kstd {
/// Host panic: print and abort so the test runner reports the crash location.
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
