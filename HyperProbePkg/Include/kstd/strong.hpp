/**
 * @file    strong.hpp
 * @brief   Strong address types: Gpa, Gva, Hpa, Hva (+ Gfn/Hfn helpers).
 *
 * Module:  kstd
 * Context: any. Mixing a guest-physical address with a host-virtual one is
 *          the classic hypervisor bug; these types make it a compile error.
 *          Conversions happen only through explicit translation functions
 *          (EPT/NPT walk, guest page-table walk, host identity map).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "base.hpp"

namespace kstd {

/** @brief Tagged 64-bit address. Tag is an empty struct; arithmetic stays within one space. */
template <class Tag> class address {
public:
  constexpr address () noexcept = default;

  constexpr explicit address (u64 v) noexcept : v_ (v) {}
  constexpr u64 raw () const noexcept { return v_; }

  constexpr address operator+ (u64 off) const noexcept { return address (v_ + off); }
  constexpr address operator- (u64 off) const noexcept { return address (v_ - off); }
  constexpr u64 operator- (address o) const noexcept { return v_ - o.v_; }
  constexpr address &operator+= (u64 off) noexcept
  {
    v_ += off;
    return *this;
  }
  // Explicit comparisons: operator<=> would need <compare>, a hosted header.
  constexpr bool operator== (const address &o) const noexcept { return v_ == o.v_; }
  constexpr bool operator!= (const address &o) const noexcept { return v_ != o.v_; }
  constexpr bool operator< (const address &o) const noexcept { return v_ < o.v_; }
  constexpr bool operator<= (const address &o) const noexcept { return v_ <= o.v_; }
  constexpr bool operator> (const address &o) const noexcept { return v_ > o.v_; }
  constexpr bool operator>= (const address &o) const noexcept { return v_ >= o.v_; }

  constexpr address page_base (u64 page = 4096) const noexcept { return address (align_down (v_, page)); }
  constexpr u64 page_offset (u64 page = 4096) const noexcept { return v_ & (page - 1); }
  constexpr u64 frame () const noexcept { return v_ >> 12; } ///< 4 KiB frame number

private:
  u64 v_ = 0;
};

struct gpa_tag {};
struct gva_tag {};
struct hpa_tag {};
struct hva_tag {};

using Gpa = address<gpa_tag>; ///< guest-physical (input to EPT/NPT)
using Gva = address<gva_tag>; ///< guest-virtual (input to the guest's CR3 walk)
using Hpa = address<hpa_tag>; ///< host-physical (EPT/NPT output, VMCS pointers)
using Hva = address<hva_tag>; ///< host-virtual (what HyperProbe dereferences)

/// HyperProbe's host runs identity-mapped, so Hpa<->Hva is a cast — but an explicit one.
constexpr Hva to_hva_identity (Hpa p) noexcept
{
  return Hva (p.raw ());
}

constexpr Hpa to_hpa_identity (Hva v) noexcept
{
  return Hpa (v.raw ());
}

template <class T> T *as_ptr (Hva v) noexcept
{
  return reinterpret_cast<T *> (static_cast<uptr> (v.raw ()));
}

} // namespace kstd
