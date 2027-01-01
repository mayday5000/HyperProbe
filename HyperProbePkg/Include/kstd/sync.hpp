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
 * SPDX-License-Identifier: GPL-3.0-only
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

/**
 * @brief One-shot latch for multi-CPU synchronization.
 *
 * Each CPU calls count_down() once; the last CPU to reach zero releases
 * every waiter. Used to synchronize the stages of enabling and disabling
 * virtualization across all application processors.
 *
 * Memory ordering: the release store that reaches zero synchronizes with
 * the acquire load in wait().
 */
class Latch {
public:
    explicit Latch(u32 count) noexcept : count_(count) {}

    void count_down() noexcept
    {
        const u32 prev = __atomic_fetch_sub(&count_, 1u, __ATOMIC_ACQ_REL);

        if (prev == 1) {
            /* Last arriver: wake any waiters (in this firmware we spin). */
        }
    }

    void wait() noexcept
    {
        while (__atomic_load_n(&count_, __ATOMIC_ACQUIRE) != 0) {
            SpinLock::cpu_relax();
        }
    }

private:
    u32 count_;
};

/**
 * @brief Reusable barrier for multi-phase parallel algorithms.
 *
 * Every participating CPU must arrive before any is allowed to leave.
 * After the last arrival the barrier resets for the next phase.
 */
class Barrier {
public:
    explicit Barrier(u32 parties) noexcept
        : parties_(parties), arrived_(0), phase_(0) {}

    void arrive_and_wait() noexcept
    {
        const u32 myPhase = __atomic_load_n(&phase_, __ATOMIC_ACQUIRE);
        const u32 prev = __atomic_fetch_add(&arrived_, 1u, __ATOMIC_ACQ_REL);

        if (prev + 1 == parties_) {
            /* Last arriver resets the counter and advances the phase. */
            __atomic_store_n(&arrived_, 0u, __ATOMIC_RELAXED);
            __atomic_store_n(&phase_, myPhase + 1, __ATOMIC_RELEASE);
        } else {
            while (__atomic_load_n(&phase_, __ATOMIC_ACQUIRE) == myPhase) {
                SpinLock::cpu_relax();
            }
        }
    }

private:
    const u32 parties_;
    u32 arrived_;
    u32 phase_;
};

/**
 * @brief Cooperative stop token for application processors.
 *
 * A simple atomic flag that worker CPUs poll. The BSP sets the flag when
 * virtualization is being torn down.
 */
class StopToken {
public:
    void request_stop() noexcept
    {
        __atomic_store_n(&stop_, 1u, __ATOMIC_RELEASE);
    }

    bool stop_requested() const noexcept
    {
        return __atomic_load_n(&stop_, __ATOMIC_ACQUIRE) != 0;
    }

private:
    u32 stop_ = 0;
};

} // namespace kstd
