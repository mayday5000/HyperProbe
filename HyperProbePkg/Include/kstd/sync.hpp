/**
 * @file    sync.hpp
 * @brief   SpinLock + SpinLockGuard (RAII) and a generic scope_exit.
 *
 * Module:  kstd
 * Context: any CPU context. Spin locks in VMX root must be short and must
 *          never be taken by code that can be re-entered from NMI; see the
 *          NMI-safe ring buffer in containers.hpp for that case.
 *          Architecture guards (InterruptGuard, ScopedCr3, FpuStateGuard,
 *          ScopedVmcs) live in HyperProbe/Cxx/ArchGuards.hpp because they need
 *          the asm layer.
 *
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "base.hpp"

namespace kstd {

/** @brief Test-and-test-and-set spin lock using GCC atomics; PAUSE in the spin loop. */
class SpinLock {
public:
  void lock () noexcept
  {
    for (;;) {
      if (!__atomic_exchange_n (&v_, 1u, __ATOMIC_ACQUIRE)) return;
      while (__atomic_load_n (&v_, __ATOMIC_RELAXED)) cpu_relax ();
    }
  }
  bool try_lock () noexcept { return !__atomic_exchange_n (&v_, 1u, __ATOMIC_ACQUIRE); }
  void unlock () noexcept { __atomic_store_n (&v_, 0u, __ATOMIC_RELEASE); }

  /// PAUSE (F3 90): spin-wait hint, SDM Vol. 2B "PAUSE". Avoids memory-order
  /// violation flushes and is a pause-loop-exit point for an outer hypervisor.
  static void cpu_relax () noexcept
  {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause ();
#endif
  }

private:
  u32 v_ = 0;
};

/** @brief RAII lock holder (std::lock_guard equivalent). */
template <class L> class [[nodiscard]] LockGuard {
public:
  explicit LockGuard (L &l) noexcept : l_ (l) { l_.lock (); }
  ~LockGuard () { l_.unlock (); }
  LockGuard (const LockGuard &) = delete;
  LockGuard &operator= (const LockGuard &) = delete;

private:
  L &l_;
};
using SpinLockGuard = LockGuard<SpinLock>;

/** @brief Run a callable at scope exit unless dismiss()ed (rollback helper). */
template <class F> class [[nodiscard]] scope_exit {
public:
  explicit scope_exit (F f) noexcept : f_ (move (f)) {}
  ~scope_exit ()
  {
    if (armed_) f_ ();
  }
  void dismiss () noexcept { armed_ = false; }
  scope_exit (const scope_exit &) = delete;
  scope_exit &operator= (const scope_exit &) = delete;

private:
  F f_;
  bool armed_ = true;
};

} // namespace kstd
