/**
 * @file    optional.hpp
 * @brief   kstd::optional<T> — value-or-nothing without heap or exceptions.
 *
 * Module:  kstd
 * Context: any.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "base.hpp"

namespace kstd {

struct nullopt_t {
  explicit constexpr nullopt_t (int) {}
};
inline constexpr nullopt_t nullopt{0};

/**
 * @brief  Holds a T or nothing. Storage is an in-place union; T's destructor
 *         runs exactly once. value() on an empty optional panics (bug, not input).
 */
template <class T> class optional {
public:
  constexpr optional () noexcept : dummy_ (), has_ (false) {}
  constexpr optional (nullopt_t) noexcept : dummy_ (), has_ (false) {}
  constexpr optional (const T &v) : v_ (v), has_ (true) {}
  constexpr optional (T &&v) : v_ (move (v)), has_ (true) {}
  constexpr optional (const optional &o) : dummy_ (), has_ (false)
  {
    if (o.has_) emplace (o.v_);
  }

  constexpr optional (optional &&o) noexcept : dummy_ (), has_ (false)
  {
    if (o.has_) emplace (move (o.v_));
  }

  constexpr optional &operator= (optional o) noexcept
  {
    reset ();

    if (o.has_) emplace (move (o.v_));
    return *this;
  }

  constexpr ~optional ()
    requires is_trivially_destructible_v<T>
  = default; // constinit-friendly
  constexpr ~optional ()
    requires (!is_trivially_destructible_v<T>)
  {
    reset ();
  }

  /// Construct the value in place, destroying any previous one.
  template <class... A> constexpr T &emplace (A &&...a)
  {
    reset ();
    ::new (static_cast<void *> (&v_)) T (forward<A> (a)...);
    has_ = true;
    return v_;
  }

  constexpr void reset () noexcept
  {
    if (has_) {
      v_.~T ();
      has_ = false;
    }
  }

  constexpr bool has_value () const noexcept { return has_; }
  constexpr explicit operator bool () const noexcept { return has_; }
  constexpr T &value () noexcept
  {
    KSTD_ASSERT (has_);
    return v_;
  }

  constexpr const T &value () const noexcept
  {
    KSTD_ASSERT (has_);
    return v_;
  }

  constexpr T &operator* () noexcept { return value (); }
  constexpr const T &operator* () const noexcept { return value (); }
  constexpr T *operator->() noexcept { return &value (); }
  constexpr const T *operator->() const noexcept { return &value (); }
  constexpr T value_or (T d) const { return has_ ? v_ : d; }

private:
  union {
    T v_;

    char dummy_;
  };
  bool has_;
};

} // namespace kstd
