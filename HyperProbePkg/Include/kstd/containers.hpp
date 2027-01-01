/**
 * @file    containers.hpp
 * @brief   Fixed-capacity containers: static_vector<T,N> and ring_buffer<T,N>.
 *
 * Module:  kstd
 * Context: any; no allocation — capacity is a template parameter so the
 *          storage lives inside the owning object (per-vCPU area, host BSS).
 *          ring_buffer is single-producer/single-consumer safe when T is
 *          trivially copyable (used for the Ring -1 log and SMN trace).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "base.hpp"
#include "span.hpp"

namespace kstd {

/** @brief Fixed-size aggregate array (std::array subset) usable in consteval tables. */
template <class T, usize N> struct array {
  T elems[N];

  constexpr T &operator[] (usize i) noexcept { return elems[i]; }
  constexpr const T &operator[] (usize i) const noexcept { return elems[i]; }
  static constexpr usize size () noexcept { return N; }
  constexpr T *begin () noexcept { return elems; }
  constexpr T *end () noexcept { return elems + N; }
  constexpr const T *begin () const noexcept { return elems; }
  constexpr const T *end () const noexcept { return elems + N; }
};

/** @brief Vector with inline storage for at most N elements. push_back fails (false) when full. */
template <class T, usize N> class static_vector {
public:
  constexpr static_vector () noexcept = default;

  static_vector (const static_vector &) = delete;
  static_vector &operator= (const static_vector &) = delete;
  // Conditionally trivial destructor (C++20): a static_vector of trivially
  // destructible T can be a constinit global without registering an atexit
  // destructor (there is no CRT to run one; see docs/CODING.md "globals").
  ~static_vector ()
    requires is_trivially_destructible_v<T>
  = default;
  ~static_vector ()
    requires (!is_trivially_destructible_v<T>)
  {
    clear ();
  }

  constexpr usize size () const noexcept { return n_; }
  static constexpr usize capacity () noexcept { return N; }
  constexpr bool empty () const noexcept { return n_ == 0; }
  constexpr bool full () const noexcept { return n_ == N; }

  T *data () noexcept { return reinterpret_cast<T *> (storage_); }
  const T *data () const noexcept { return reinterpret_cast<const T *> (storage_); }
  T *begin () noexcept { return data (); }
  T *end () noexcept { return data () + n_; }
  const T *begin () const noexcept { return data (); }
  const T *end () const noexcept { return data () + n_; }
  T &operator[] (usize i) noexcept
  {
    KSTD_ASSERT (i < n_);
    return data ()[i];
  }

  const T &operator[] (usize i) const noexcept
  {
    KSTD_ASSERT (i < n_);
    return data ()[i];
  }

  /// Append; returns false (and does nothing) when the vector is full.
  template <class... A> bool emplace_back (A &&...a) noexcept
  {
    if (n_ == N) return false;
    ::new (static_cast<void *> (data () + n_)) T (forward<A> (a)...);
    ++n_;
    return true;
  }

  bool push_back (const T &v) noexcept { return emplace_back (v); }
  void pop_back () noexcept
  {
    KSTD_ASSERT (n_);
    data ()[--n_].~T ();
  }

  void clear () noexcept
  {
    while (n_) pop_back ();
  }

  span<T> as_span () noexcept { return {data (), n_}; }
  span<const T> as_span () const noexcept { return {data (), n_}; }

private:
  // NOLINTNEXTLINE(bugprone-sizeof-expression): T may itself be a pointer type (static_vector<Observer*>).
  alignas (T) unsigned char storage_[sizeof (T) * N]{}; // value-initialised: constant-initialisable (constinit)
  usize n_ = 0;
};

/**
 * @brief Overwriting ring buffer (newest N kept). N must be a power of two so
 *        index wrap is a mask. push never fails; old entries are dropped and
 *        counted in dropped().
 */
template <class T, usize N> class ring_buffer {
  static_assert (is_pow2 (N), "ring_buffer capacity must be a power of two");
  static_assert (is_trivially_copyable_v<T>, "ring_buffer stores trivially copyable records");

public:
  /// Producer side (e.g. VM-exit handler). O(1), no locks, no allocation.
  void push (const T &v) noexcept
  {
    u64 h = __atomic_load_n (&head_, __ATOMIC_RELAXED);

    buf_[h & (N - 1)] = v;
    __atomic_store_n (&head_, h + 1, __ATOMIC_RELEASE);
  }
  /// Number of records currently retrievable (<= N).
  usize size () const noexcept
  {
    u64 h = __atomic_load_n (&head_, __ATOMIC_ACQUIRE);

    return h < N ? usize (h) : N;
  }

  u64 total () const noexcept { return __atomic_load_n (&head_, __ATOMIC_ACQUIRE); }
  u64 dropped () const noexcept
  {
    u64 t = total ();

    return t > N ? t - N : 0;
  }
  /// i-th oldest retained record (0 = oldest).
  const T &at (usize i) const noexcept
  {
    u64 h = total ();
    u64 first = h > N ? h - N : 0;

    KSTD_ASSERT (i < size ());
    return buf_[(first + i) & (N - 1)];
  }
  /// Copy up to out.size() newest records, oldest first. Returns count copied.
  usize copy_newest (span<T> out) const noexcept
  {
    usize n = min (size (), out.size ()), sz = size ();

    for (usize i = 0; i < n; ++i) out[i] = at (sz - n + i);
    return n;
  }

private:
  T buf_[N]{};
  u64 head_ = 0;
};

} // namespace kstd
