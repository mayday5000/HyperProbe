/**
 * @file    VmcsBuilder.hpp
 * @brief   Builder for the initial VMCS contents: collects (field, value)
 *          pairs, validates them, then commits with VMWRITE in one pass.
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Context: UEFI app on the target CPU, after VMXON + VMPTRLD.
 * Why:     The SDM's VM-entry checks (ch. 27) fail with an opaque "invalid
 *          guest state" exit. Building the VMCS as data first lets us print
 *          the whole set in the debugger and diff it against known-good
 *          snapshots (course lesson: dump the VMCS before VMLAUNCH).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "VmxDefs.hpp"
#include "../Runtime/HpCxxBridge.hpp"

namespace hp::vmx {

/** @brief Fluent VMCS builder. Capacity is static: no allocation. */
class VmcsBuilder {
public:
  struct Entry {
    Field field;
    u64 value;
  };

  /// Queue a field. Chaining: b.set(Field::GuestRip, rip).set(...).
  VmcsBuilder &set (Field f, u64 v) noexcept
  {
    if (!entries_.emplace_back (Entry{f, v})) overflow_ = true;
    return *this;
  }
  /// Queue a control field filtered through its capability MSR (SDM A.3).
  VmcsBuilder &control (Field f, u32 desired, u64 cap_msr_value) noexcept
  {
    return set (f, adjust_controls (desired, cap_msr_value));
  }

  /**
   * @brief  VMWRITE every queued field into the current VMCS.
   * @return Status::device_error with the failing field logged when a VMWRITE
   *         reports VMfail (read VM-instruction error 0x4400 for the reason).
   */
  Result<> commit () const noexcept
  {
    if (overflow_) return fail (Status::out_of_range);
    for (const Entry &e : entries_) {
      if (HpAsmVmWrite (u64 (e.field), e.value) != 0) {
        HP_ERR ("VMWRITE field 0x%x failed\n", u32 (e.field));
        return fail (Status::device_error);
      }
    }

    return {};
  }

  kstd::span<const Entry> entries () const noexcept { return entries_.as_span (); }

private:
  kstd::static_vector<Entry, 96> entries_;
  bool overflow_ = false;
};

} // namespace hp::vmx
