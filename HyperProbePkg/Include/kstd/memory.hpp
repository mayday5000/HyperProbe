/**
 * @file    memory.hpp
 * @brief   kstd::unique_ptr with custom deleters (pool / page / DMA) and a
 *          placement-new based allocation front end.
 *
 * Module:  kstd
 * Context: allocation is only legal where the matching backend is: pool and
 *          page allocations map to UEFI boot services before ExitBootServices
 *          and to HyperProbe's own host arena afterwards (VMX root / SVM host).
 *          The backend functions are provided by the embedding program
 *          (firmware: Library/HyperProbeCxxLib/CxxRuntime.cpp; host tests:
 *          tests/host/support.cpp).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "base.hpp"

namespace kstd {

// --- allocation backends (implemented by the embedding program) -----------
/// Byte-granular allocation (UEFI pool / host arena). Returns nullptr on failure.
void *pool_alloc (usize bytes) noexcept;
void pool_free (void *p) noexcept;
/// 4 KiB page allocation (boot-services scratch).
void *page_alloc (usize pages) noexcept;
void page_free (void *p, usize pages) noexcept;
/// Persistent 4 KiB page allocation (EfiRuntimeServicesData: survives ExitBootServices, host-private).
void *runtime_page_alloc (usize pages) noexcept;
/// Persistent 4 KiB page allocation shared with guest (survives ExitBootServices, NOT SLAT-cloaked).
void *runtime_shared_page_alloc (usize pages) noexcept;
/// Physically contiguous, below-4G, uncached-capable buffer for device DMA.
void *dma_alloc (usize pages) noexcept;
void dma_free (void *p, usize pages) noexcept;

// --- deleters -------------------------------------------------------------
/// Destroys a T allocated with make_pooled().
template <class T> struct pool_delete {
  void operator() (T *p) const noexcept
  {
    if (p) {
      p->~T ();
      pool_free (p);
    }
  }
};
/// Frees @c pages 4 KiB pages; T must be trivially destructible (hardware structures).
template <class T> struct page_delete {
  usize pages = 1;

  void operator() (T *p) const noexcept
  {
    static_assert (is_trivially_destructible_v<T>);
    page_free (p, pages);
  }
};
template <class T> struct dma_delete {
  usize pages = 1;

  void operator() (T *p) const noexcept
  {
    static_assert (is_trivially_destructible_v<T>);
    dma_free (p, pages);
  }
};

/**
 * @brief  Single-owner smart pointer. Move-only. The deleter is stored by
 *         value (empty deleters cost nothing thanks to [[no_unique_address]]).
 */
template <class T, class D = pool_delete<T>> class unique_ptr {
public:
  constexpr unique_ptr () noexcept = default;

  constexpr unique_ptr (nullptr_t) noexcept {}
  constexpr explicit unique_ptr (T *p, D d = D{}) noexcept : p_ (p), d_ (d) {}
  unique_ptr (const unique_ptr &) = delete;
  unique_ptr &operator= (const unique_ptr &) = delete;
  constexpr unique_ptr (unique_ptr &&o) noexcept : p_ (exchange (o.p_, nullptr)), d_ (o.d_) {}
  constexpr unique_ptr &operator= (unique_ptr &&o) noexcept
  {
    if (this != &o) {
      reset (exchange (o.p_, nullptr));
      d_ = o.d_;
    }

    return *this;
  }

  ~unique_ptr () { reset (); }

  constexpr T *get () const noexcept { return p_; }
  constexpr T *operator->() const noexcept { return p_; }
  constexpr T &operator* () const noexcept { return *p_; }
  constexpr explicit operator bool () const noexcept { return p_ != nullptr; }
  /// Give up ownership without freeing.
  constexpr T *release () noexcept { return exchange (p_, nullptr); }
  /// Free the current object (if any) and take ownership of @p p.
  void reset (T *p = nullptr) noexcept
  {
    T *old = exchange (p_, p);

    if (old) d_ (old);
  }

  const D &get_deleter () const noexcept { return d_; }

private:
  T *p_ = nullptr;

  [[no_unique_address]] D d_{};
};

/// Allocate + construct from the pool. Returns an empty pointer on OOM.
template <class T, class... A> unique_ptr<T> make_pooled (A &&...a) noexcept
{
  void *m = pool_alloc (sizeof (T));

  if (!m) return {};
  return unique_ptr<T> (::new (m) T (forward<A> (a)...));
}

/// Allocate zeroed, page-aligned hardware structure(s) (VMCS, VMCB, EPT PML4...).
template <class T> unique_ptr<T, page_delete<T>> make_pages (usize pages = (sizeof (T) + 4095) / 4096) noexcept
{
  void *m = page_alloc (pages);

  if (!m) return {};
  for (usize i = 0; i < pages * 4096; ++i) static_cast<u8 *> (m)[i] = 0;
  return unique_ptr<T, page_delete<T>> (static_cast<T *> (m), page_delete<T>{pages});
}

} // namespace kstd
