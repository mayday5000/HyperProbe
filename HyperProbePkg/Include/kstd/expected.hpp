/**
 * @file    expected.hpp
 * @brief   kstd::expected<T,E> / Result<T> — error handling without exceptions.
 *
 * Module:  kstd
 * Context: any. Every fallible HyperProbe C++ function returns Result<T>
 *          (or expected<T, SpecificError>) instead of throwing; the C ABI
 *          boundary converts Status to EFI_STATUS (see HpCxxBridge.hpp).
 *
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "base.hpp"

namespace kstd {

/**
 * @brief Project-wide error codes. Numbering is private; the bridge maps them
 *        to EFI_STATUS (UEFI spec 2.10, Appendix D "Status Codes").
 */
enum class Status : u8 {
  ok = 0,
  invalid_argument, ///< bad caller input / malformed config      -> EFI_INVALID_PARAMETER
  out_of_range,     ///< offset/length outside a buffer           -> EFI_BAD_BUFFER_SIZE
  unsupported,      ///< feature not present on this CPU/platform -> EFI_UNSUPPORTED
  not_found,        ///<                                          -> EFI_NOT_FOUND
  no_memory,        ///<                                          -> EFI_OUT_OF_RESOURCES
  busy,             ///< e.g. SMU mailbox owned by someone else   -> EFI_NOT_READY
  timeout,          ///< bounded poll expired                     -> EFI_TIMEOUT
  access_denied,    ///< locked by firmware (FEATURE_CONTROL, VM_CR)-> EFI_ACCESS_DENIED
  device_error,     ///< VMfailValid/VMfailInvalid, SMU error     -> EFI_DEVICE_ERROR
  not_implemented,  ///< TODO(phase N) stub                       -> EFI_UNSUPPORTED
};

/// Human-readable name for logs and the UI.
constexpr const char *to_string (Status s) noexcept
{
  switch (s) {
    case Status::ok: return "ok";
    case Status::invalid_argument: return "invalid argument";
    case Status::out_of_range: return "out of range";
    case Status::unsupported: return "unsupported";
    case Status::not_found: return "not found";
    case Status::no_memory: return "out of memory";
    case Status::busy: return "busy";
    case Status::timeout: return "timeout";
    case Status::access_denied: return "access denied";
    case Status::device_error: return "device error";
    case Status::not_implemented: return "not implemented";
  }

  return "?";
}

/// Wrapper used to construct the error alternative unambiguously.
template <class E> struct unexpected {
  E error;

  constexpr explicit unexpected (E e) : error (e) {}
};

/**
 * @brief  Either a T (success) or an E (error). E must be trivially copyable.
 * Accessing value() on an error panics — callers check has_value()/operator bool.
 */
template <class T, class E = Status> class [[nodiscard]] expected {
public:
  constexpr expected (const T &v) : v_ (v), ok_ (true) {}
  constexpr expected (T &&v) : v_ (move (v)), ok_ (true) {}
  constexpr expected (unexpected<E> u) : e_ (u.error), ok_ (false) {}
  constexpr expected (const expected &o) : ok_ (o.ok_)
  {
    if (ok_)
      ::new (&v_) T (o.v_);
    else
      e_ = o.e_;
  }

  constexpr expected (expected &&o) noexcept : ok_ (o.ok_)
  {
    if (ok_)
      ::new (&v_) T (move (o.v_));
    else
      e_ = o.e_;
  }

  expected &operator= (const expected &) = delete;
  constexpr ~expected ()
  {
    if (ok_) v_.~T ();
  }

  constexpr bool has_value () const noexcept { return ok_; }
  constexpr explicit operator bool () const noexcept { return ok_; }
  constexpr T &value () noexcept
  {
    KSTD_ASSERT (ok_);
    return v_;
  }

  constexpr const T &value () const noexcept
  {
    KSTD_ASSERT (ok_);
    return v_;
  }

  constexpr T &operator* () noexcept { return value (); }
  constexpr T *operator->() noexcept { return &value (); }
  constexpr E error () const noexcept
  {
    KSTD_ASSERT (!ok_);
    return e_;
  }

  constexpr T value_or (T d) const { return ok_ ? v_ : d; }

private:
  union {
    T v_;
    E e_;
  };
  bool ok_;
};

/// Specialisation for functions that return nothing on success.
template <class E> class [[nodiscard]] expected<void, E> {
public:
  constexpr expected () noexcept : e_ (), ok_ (true) {}
  constexpr expected (unexpected<E> u) noexcept : e_ (u.error), ok_ (false) {}
  constexpr bool has_value () const noexcept { return ok_; }
  constexpr explicit operator bool () const noexcept { return ok_; }
  constexpr E error () const noexcept
  {
    KSTD_ASSERT (!ok_);
    return e_;
  }

private:
  E e_;
  bool ok_;
};

template <class T = void> using Result = expected<T, Status>;

/// Shorthand: `return fail(Status::timeout);`
constexpr unexpected<Status> fail (Status s) noexcept
{
  return unexpected<Status> (s);
}

/// Propagate an error from a Result-returning expression (no exceptions).
#define KSTD_TRY(expr)                                                                                                 \
  do {                                                                                                                 \
    auto &&kstd_try_r_ = (expr);                                                                                       \

    if (!kstd_try_r_) return ::kstd::fail (kstd_try_r_.error ());                                                      \
  } while (0)

} // namespace kstd
