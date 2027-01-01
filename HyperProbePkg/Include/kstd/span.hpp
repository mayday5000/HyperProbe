/**
 * @file    span.hpp
 * @brief   kstd::span<T> — non-owning, bounds-checked view over contiguous memory.
 *
 * Module:  kstd
 * Context: any (no allocation). Parsers (PE, BTF, SMRAM) take spans so every
 *          read is range-checked against the buffer they were given.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "base.hpp"

namespace kstd {

/** @brief View over @c size() elements starting at @c data(). Never owns. */
template <class T> class span {
public:
  constexpr span () noexcept = default;

  constexpr span (T *p, usize n) noexcept : p_ (p), n_ (n) {}
  template <usize N> constexpr span (T (&a)[N]) noexcept : p_ (a), n_ (N) {}

  constexpr T *data () const noexcept { return p_; }
  constexpr usize size () const noexcept { return n_; }
  constexpr bool empty () const noexcept { return n_ == 0; }
  constexpr T *begin () const noexcept { return p_; }
  constexpr T *end () const noexcept { return p_ + n_; }

  /// Checked element access (panics on overflow — a parser bug, not input error).
  constexpr T &operator[] (usize i) const noexcept
  {
    KSTD_ASSERT (i < n_);
    return p_[i];
  }

  /**
   * @brief  Sub-view [off, off+cnt). Returns an empty span when out of range
   *         instead of asserting, so untrusted offsets just fail parsing.
   */
  constexpr span subspan (usize off, usize cnt = ~usize{0}) const noexcept
  {
    if (off > n_) return {};
    usize rem = n_ - off;

    return span (p_ + off, cnt > rem ? rem : cnt);
  }

  constexpr span first (usize cnt) const noexcept { return subspan (0, cnt); }

private:
  T *p_ = nullptr;
  usize n_ = 0;
};

using bytes = span<const u8>; ///< read-only byte view (the common case)
using bytes_mut = span<u8>;

/**
 * @brief  Read a little-endian trivially-copyable value at byte offset @p off.
 * @return false when [off, off+sizeof(V)) is not inside @p b (no partial read).
 * Byte-wise copy: safe for unaligned guest/firmware structures.
 */
template <trivially_copyable V> constexpr bool read_le (bytes b, usize off, V &out) noexcept
{
  if (off > b.size () || b.size () - off < sizeof (V)) return false;
  u8 tmp[sizeof (V)];

  for (usize i = 0; i < sizeof (V); ++i) tmp[i] = b.data ()[off + i];
  out = bit_cast<V> (tmp);
  return true;
}

} // namespace kstd
