/**
 * @file    ArchGuards.hpp
 * @brief   RAII guards over CPU state: InterruptGuard, ScopedCr3,
 *          FpuStateGuard (XSAVE), ScopedVmcs (VMPTRLD).
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Context: ring 0 host code (UEFI app or VMX root / SVM host). Each guard
 *          restores the previous state in its destructor, so early returns
 *          via KSTD_TRY can never leak IF=0, a foreign CR3, or a stale VMCS.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "../Runtime/HpCxxBridge.hpp"

namespace hp::arch {

using kstd::u64;

/** @brief Disable interrupts for the scope; restore RFLAGS.IF (bit 9) afterwards. */
class [[nodiscard]] InterruptGuard {
public:
  InterruptGuard () noexcept : was_enabled_ ((HpAsmReadRflags () & (1u << 9)) != 0) { HpAsmCli (); }
  ~InterruptGuard ()
  {
    if (was_enabled_) HpAsmSti ();
  }

  InterruptGuard (const InterruptGuard &) = delete;
  InterruptGuard &operator= (const InterruptGuard &) = delete;

private:
  bool was_enabled_;
};

/**
 * @brief Temporarily switch to another address space (e.g. walk guest memory
 *        through a guest CR3 mapped by the host). Interrupts must already be
 *        off — the guard asserts nothing can run on the foreign CR3.
 */
class [[nodiscard]] ScopedCr3 {
public:
  explicit ScopedCr3 (u64 cr3) noexcept : old_ (HpAsmReadCr3 ()) { HpAsmWriteCr3 (cr3); }
  ~ScopedCr3 () { HpAsmWriteCr3 (old_); }
  ScopedCr3 (const ScopedCr3 &) = delete;
  ScopedCr3 &operator= (const ScopedCr3 &) = delete;

private:
  u64 old_;
};

/**
 * @brief Save/restore extended state around host code that uses SSE/AVX.
 *        Host C/C++ on the exit path is built -mgeneral-regs-only, so this is
 *        needed only for deliberate FP/SIMD use (e.g. UI blits, PM-table floats).
 * @pre   @p area is 64-byte aligned and >= CPUID.(EAX=0Dh,ECX=0).EBX bytes.
 */
class [[nodiscard]] FpuStateGuard {
public:
  FpuStateGuard (void *area, u64 mask) noexcept : area_ (area), mask_ (mask) { HpAsmXsave (area_, mask_); }
  ~FpuStateGuard () { HpAsmXrstor (area_, mask_); }
  FpuStateGuard (const FpuStateGuard &) = delete;
  FpuStateGuard &operator= (const FpuStateGuard &) = delete;

private:
  void *area_;
  u64 mask_;
};

/**
 * @brief Make a VMCS current for the scope (VMPTRLD) and restore the previous
 *        current-VMCS pointer afterwards. Reading the old pointer is gated.
 *        with VMPTRST (needs an asm wrapper) — today it just reloads @p prev.
 */
class [[nodiscard]] ScopedVmcs {
public:
  ScopedVmcs (u64 vmcs_pa, u64 prev_pa) noexcept : prev_ (prev_pa) { ok_ = HpAsmVmPtrLd (&vmcs_pa) == 0; }
  ~ScopedVmcs ()
  {
    if (ok_ && prev_) HpAsmVmPtrLd (&prev_);
  }

  bool ok () const noexcept { return ok_; }
  ScopedVmcs (const ScopedVmcs &) = delete;
  ScopedVmcs &operator= (const ScopedVmcs &) = delete;

private:
  u64 prev_;
  bool ok_ = false;
};

} // namespace hp::arch
