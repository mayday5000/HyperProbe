/**
 * @file    SvmBackend.hpp
 * @brief   AMD SVM backend (CRTP, satisfies vmm::ArchBackend). Primary
 *          target: the author's Ryzen AI (Strix Point) machine.
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Requirements: SVM + NPT; NRIPS strongly preferred (otherwise RIP advance
 *          needs a decoder). Phase-2 design (llm.asm surgeon as a readable
 *          MIT reference, ideas only, with its weaknesses fixed):
 *  - EFER.SVME + VM_HSAVE_PA per CPU; guest VMCB + host VMCB per vCPU.
 *  - Long host work runs after STGI with a host IDT (NMIs not held off).
 *  - NPT identity map with gPAT types; stealth breakpoints use two NPT roots
 *    (hyper-reV idea) because NPT has no execute-only pages.
 *  - IOPM: 0x60/0x64, COM1, 0x5658/0x5659, FADT SMI_CMD port. MSRPM: EFER
 *    (hide SVME), LSTAR/STAR writes (boot-stage marker), VM_CR, HSAVE_PA.
 *  - INIT intercepted (redirect as #SX); SIPI cannot be intercepted on AMD,
 *    so ICR writes are trapped (x2APIC MSR 0x830, xAPIC page via NPT).
 *
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include "Backend.hpp"
#include "SvmDefs.hpp"

namespace hp::vmm {

class SvmBackend : public BackendBase<SvmBackend> {
public:
  static constexpr const char *kName = "AMD SVM";

  /// @return unsupported (not AMD / no SVM / no NPT), access_denied (VM_CR.SVMDIS).
  Result<> probe (const HP_CPU_INFO &c) const noexcept;

  Result<> enable (Vcpu &v) noexcept; ///< EFER.SVME, HSAVE, VMCB alloc. TODO(phase 2)
  Result<> launch (Vcpu &v) noexcept; ///< HpAsmSvmRunLoop in place. TODO(phase 2)
  void read_state (Vcpu &v, HP_GUEST_STATE &s) noexcept;
  void write_state (Vcpu &v, const HP_GUEST_STATE &s) noexcept;
  /// RIP := VMCB.NRIP (offset 0C8h) when NRIPS is present.
  void advance_rip (Vcpu &v, const HP_EXIT_INFO &e) noexcept;
  /// VMCB EVENTINJ (0A8h): vector | type<<8 | EV<<11 | V<<31 | error<<32 (APM 15.20).
  void inject (Vcpu &v, const Event &ev) noexcept;
  /// RFLAGS.TF + #DB intercept (AMD has no MTF).
  void set_single_step (Vcpu &v, bool on) noexcept;
  void set_exception_intercept (Vcpu &v, u8 vector, bool on) noexcept;
  /// No preemption timer on AMD: TODO(phase 2) PAUSE filter / periodic INTR intercept.
  void arm_poll_timer (Vcpu &v) noexcept;
  /// VMCB EXITCODE -> vendor-neutral Exit.
  static Exit normalise (u64 code) noexcept;

private:
  static svm::Vmcb *vmcb (Vcpu &v) noexcept { return static_cast<svm::Vmcb *> (v.arch); }
};

static_assert (ArchBackend<SvmBackend>);

} // namespace hp::vmm
