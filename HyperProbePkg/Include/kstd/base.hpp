/**
 * @file    base.hpp
 * @brief   kstd core: fixed-width types, move/forward, type traits, concepts,
 *          bit_cast, min/max — the freestanding subset HyperProbe needs.
 *
 * Module:  kstd (HyperProbe's in-house freestanding C++ support library)
 * Context: header-only; usable in the UEFI app, in VMX root / SVM host
 *          (no allocation, no exceptions, no RTTI) and in host unit tests.
 *
 * Rules (see docs/CODING.md):
 *  - no hosted standard library headers in firmware builds; only the
 *    compiler-provided freestanding C headers are allowed (<stdint.h>-level);
 *  - everything is constexpr/noexcept where possible;
 *  - no global objects with non-trivial constructors (there is no CRT to run
 *    them; `make check-ctors` enforces this).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once

namespace kstd {

// ---------------------------------------------------------------- types ----
using u8 = __UINT8_TYPE__;     ///< 8-bit unsigned
using u16 = __UINT16_TYPE__;   ///< 16-bit unsigned
using u32 = __UINT32_TYPE__;   ///< 32-bit unsigned
using u64 = __UINT64_TYPE__;   ///< 64-bit unsigned
using i8 = __INT8_TYPE__;      ///< 8-bit signed
using i16 = __INT16_TYPE__;    ///< 16-bit signed
using i32 = __INT32_TYPE__;    ///< 32-bit signed
using i64 = __INT64_TYPE__;    ///< 64-bit signed
using usize = __SIZE_TYPE__;   ///< size_t equivalent
using uptr = __UINTPTR_TYPE__; ///< uintptr_t equivalent
using nullptr_t = decltype (nullptr);

// --------------------------------------------------------------- traits ----
template <class T> struct remove_reference {
  using type = T;
};
template <class T> struct remove_reference<T &> {
  using type = T;
};
template <class T> struct remove_reference<T &&> {
  using type = T;
};
template <class T> using remove_reference_t = typename remove_reference<T>::type;

template <class T> struct remove_cv {
  using type = T;
};
template <class T> struct remove_cv<const T> {
  using type = T;
};
template <class T> struct remove_cv<volatile T> {
  using type = T;
};
template <class T> struct remove_cv<const volatile T> {
  using type = T;
};
template <class T> using remove_cvref_t = typename remove_cv<remove_reference_t<T>>::type;

template <class A, class B> inline constexpr bool is_same_v = false;
template <class A> inline constexpr bool is_same_v<A, A> = true;

template <bool B, class T, class F> struct conditional {
  using type = T;
};
template <class T, class F> struct conditional<false, T, F> {
  using type = F;
};
template <bool B, class T, class F> using conditional_t = typename conditional<B, T, F>::type;

/// Compiler builtins give us the traits that cannot be written portably.
template <class T> inline constexpr bool is_trivially_copyable_v = __is_trivially_copyable (T);
template <class T> inline constexpr bool is_trivially_destructible_v = __has_trivial_destructor (T);
template <class T> inline constexpr bool is_enum_v = __is_enum (T);
template <class T> struct underlying_type {
  using type = __underlying_type (T);
};
template <class T> using underlying_type_t = typename underlying_type<T>::type;

// ------------------------------------------------------------- concepts ----
template <class A, class B>
concept same_as = is_same_v<A, B> && is_same_v<B, A>;
template <class T> inline constexpr bool is_integral_raw_v = false;
template <> inline constexpr bool is_integral_raw_v<bool> = true;
template <> inline constexpr bool is_integral_raw_v<char> = true;
template <> inline constexpr bool is_integral_raw_v<signed char> = true;
template <> inline constexpr bool is_integral_raw_v<unsigned char> = true;
template <> inline constexpr bool is_integral_raw_v<char16_t> = true;
template <> inline constexpr bool is_integral_raw_v<wchar_t> = true;
template <> inline constexpr bool is_integral_raw_v<short> = true;
template <> inline constexpr bool is_integral_raw_v<unsigned short> = true;
template <> inline constexpr bool is_integral_raw_v<int> = true;
template <> inline constexpr bool is_integral_raw_v<unsigned> = true;
template <> inline constexpr bool is_integral_raw_v<long> = true;
template <> inline constexpr bool is_integral_raw_v<unsigned long> = true;
template <> inline constexpr bool is_integral_raw_v<long long> = true;
template <> inline constexpr bool is_integral_raw_v<unsigned long long> = true;
template <class T>
concept integral = is_integral_raw_v<typename remove_cv<T>::type>;
template <class T>
concept unsigned_integral = integral<T> && (T (0) < T (-1));
template <class T>
concept trivially_copyable = is_trivially_copyable_v<T>;
template <class F, class... A>
concept invocable = requires (F f, A... a) { f (a...); };

// ------------------------------------------------------------- utility ----
/// std::move equivalent.
template <class T> constexpr remove_reference_t<T> &&move (T &&t) noexcept
{
  return static_cast<remove_reference_t<T> &&> (t);
}
/// std::forward equivalent.
template <class T> constexpr T &&forward (remove_reference_t<T> &t) noexcept
{
  return static_cast<T &&> (t);
}

template <class T> constexpr T &&forward (remove_reference_t<T> &&t) noexcept
{
  return static_cast<T &&> (t);
}

/// std::exchange equivalent: assign @p nv to @p obj and return the old value.
template <class T, class U = T> constexpr T exchange (T &obj, U &&nv) noexcept
{
  T old = move (obj);

  obj = forward<U> (nv);
  return old;
}

template <class T> constexpr void swap (T &a, T &b) noexcept
{
  T t = move (a);

  a = move (b);
  b = move (t);
}

template <class T> constexpr const T &min (const T &a, const T &b) noexcept
{
  return b < a ? b : a;
}

template <class T> constexpr const T &max (const T &a, const T &b) noexcept
{
  return a < b ? b : a;
}

/// Convert a scoped enum to its underlying integer.
template <class E>
  requires is_enum_v<E>
constexpr underlying_type_t<E> to_underlying (E e) noexcept
{
  return static_cast<underlying_type_t<E>> (e);
}

/**
 * @brief  Reinterpret the object representation of @p from as @p To.
 * @pre    sizeof(To) == sizeof(From); both trivially copyable.
 * Uses __builtin_bit_cast (GCC >= 11, clang >= 9) so it is constexpr and has
 * no aliasing UB — the only sanctioned way to type-pun in HyperProbe C++.
 */
template <class To, class From>
  requires (sizeof (To) == sizeof (From) && trivially_copyable<To> && trivially_copyable<From>)
constexpr To bit_cast (const From &from) noexcept
{
#if defined(__has_builtin)
#  if __has_builtin(__builtin_bit_cast)
  return __builtin_bit_cast (To, from);
#  else
  To to{};
  __builtin_memcpy (&to, &from, sizeof (To));
  return to;
#  endif
#elif defined(__GNUC__) && __GNUC__ >= 11
  return __builtin_bit_cast (To, from);
#else
  To to{};
  __builtin_memcpy (&to, &from, sizeof (To));
  return to;
#endif
}

/// Bit helpers used by the VMCS/VMCB/EPT tables.
constexpr u64 bit (unsigned n) noexcept
{
  return u64{1} << n;
}

constexpr u64 bits (unsigned hi, unsigned lo) noexcept
{
  return (hi >= 63 ? ~u64{0} : (bit (hi + 1) - 1)) & ~(bit (lo) - 1);
}

constexpr bool is_pow2 (u64 v) noexcept
{
  return v && !(v & (v - 1));
}

constexpr u64 align_down (u64 v, u64 a) noexcept
{
  return v & ~(a - 1);
}

constexpr u64 align_up (u64 v, u64 a) noexcept
{
  return (v + a - 1) & ~(a - 1);
}

/// Fatal-error hook. Firmware builds route it to HpPanic(); host tests abort().
[[noreturn]] void panic (const char *msg) noexcept;

/// Lightweight assertion that never compiles away in DEBUG and costs nothing in release.
#if defined(KSTD_NDEBUG)
#define KSTD_ASSERT(c) ((void)0)
#else
#define KSTD_ASSERT(c) ((c) ? (void)0 : ::kstd::panic ("assert: " #c " @ " __FILE__))
#endif

} // namespace kstd

// ------------------------------------------------------- placement new ----
// Firmware builds have no <new>; host tests do. KSTD_FREESTANDING selects.
#if defined(KSTD_FREESTANDING)
inline void *operator new (kstd::usize, void *p) noexcept
{
  return p;
}

inline void *operator new[] (kstd::usize, void *p) noexcept
{
  return p;
}

inline void operator delete (void *, void *) noexcept {}
inline void operator delete[] (void *, void *) noexcept {}
#else
#include <new>
#endif
