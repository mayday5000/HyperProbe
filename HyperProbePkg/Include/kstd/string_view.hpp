/**
 * @file    string_view.hpp
 * @brief   kstd::string_view — non-owning ASCII string slice + parse helpers
 *          used by the config / [break] rule parsers and the debugger.
 *
 * Module:  kstd
 * Context: any (no allocation).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "base.hpp"
#include "optional.hpp"

namespace kstd {

/** @brief (pointer, length) view over chars; not NUL-terminated in general. */
class string_view {
public:
  static constexpr usize npos = ~usize{0};

  constexpr string_view () noexcept = default;

  constexpr string_view (const char *p, usize n) noexcept : p_ (p), n_ (n) {}
  /// From a NUL-terminated C string (nullptr -> empty).
  constexpr string_view (const char *z) noexcept : p_ (z), n_ (0)
  {
    if (z)
      while (z[n_]) ++n_;
  }

  constexpr const char *data () const noexcept { return p_; }
  constexpr usize size () const noexcept { return n_; }
  constexpr bool empty () const noexcept { return n_ == 0; }
  constexpr char operator[] (usize i) const noexcept
  {
    KSTD_ASSERT (i < n_);
    return p_[i];
  }

  constexpr const char *begin () const noexcept { return p_; }
  constexpr const char *end () const noexcept { return p_ + n_; }

  constexpr string_view substr (usize pos, usize cnt = npos) const noexcept
  {
    if (pos > n_) return {};
    usize r = n_ - pos;

    return {p_ + pos, cnt > r ? r : cnt};
  }

  constexpr usize find (char c, usize from = 0) const noexcept
  {
    for (usize i = from; i < n_; ++i)
      if (p_[i] == c) return i;
    return npos;
  }

  constexpr bool starts_with (string_view s) const noexcept { return n_ >= s.n_ && substr (0, s.n_) == s; }
  constexpr bool ends_with (string_view s) const noexcept { return n_ >= s.n_ && substr (n_ - s.n_) == s; }

  /// Strip ASCII blanks (space, tab, CR, LF) on both ends.
  constexpr string_view trim () const noexcept
  {
    usize b = 0, e = n_;

    while (b < e && is_blank (p_[b])) ++b;
    while (e > b && is_blank (p_[e - 1])) --e;
    return {p_ + b, e - b};
  }
  /// Remove one pair of surrounding double quotes if present ("x" -> x).
  constexpr string_view unquote () const noexcept
  {
    return (n_ >= 2 && p_[0] == '"' && p_[n_ - 1] == '"') ? string_view{p_ + 1, n_ - 2} : *this;
  }
  /// Case-insensitive ASCII equality.
  constexpr bool iequals (string_view o) const noexcept
  {
    if (n_ != o.n_) return false;
    for (usize i = 0; i < n_; ++i)
      if (lower (p_[i]) != lower (o.p_[i])) return false;
    return true;
  }

  friend constexpr bool operator== (string_view a, string_view b) noexcept
  {
    if (a.n_ != b.n_) return false;
    for (usize i = 0; i < a.n_; ++i)
      if (a.p_[i] != b.p_[i]) return false;
    return true;
  }

  /**
   * @brief  Split at the first @p sep: returns head, and sets @p rest to the
   *         tail after the separator (empty when @p sep is absent).
   */
  constexpr string_view split_first (char sep, string_view &rest) const noexcept
  {
    usize i = find (sep);

    if (i == npos) {
      rest = {};
      return *this;
    }

    rest = substr (i + 1);
    return substr (0, i);
  }

private:
  static constexpr bool is_blank (char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
  static constexpr char lower (char c) noexcept { return (c >= 'A' && c <= 'Z') ? char (c + 32) : c; }
  const char *p_ = "";
  usize n_ = 0;
};

/**
 * @brief  Parse an unsigned integer: decimal, or hex with a 0x/0X prefix.
 * @return nullopt on empty input, a bad digit or overflow.
 */
constexpr optional<u64> parse_u64 (string_view s) noexcept
{
  s = s.trim ();

  if (s.empty ()) return nullopt;
  u64 base = 10, v = 0;

  if (s.size () > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    base = 16;
    s = s.substr (2);
  }

  for (char c : s) {
    u64 d;

    if (c >= '0' && c <= '9')
      d = u64 (c) - u64 ('0');
    else if (base == 16 && c >= 'a' && c <= 'f')
      d = u64 (c) - u64 ('a') + 10;
    else if (base == 16 && c >= 'A' && c <= 'F')
      d = u64 (c) - u64 ('A') + 10;
    else
      return nullopt;

    if (v > (~u64{0} - d) / base) return nullopt; // overflow
    v = v * base + d;
  }

  return v;
}

/// Copy @p s into a fixed char buffer, always NUL-terminating (truncates).
template <usize N> constexpr void copy_to (char (&dst)[N], string_view s) noexcept
{
  usize n = s.size () < N - 1 ? s.size () : N - 1;

  for (usize i = 0; i < n; ++i) dst[i] = s[i];
  dst[n] = 0;
}

} // namespace kstd
