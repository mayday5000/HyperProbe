/**
 * @file    HostCpu.cpp
 * @brief   Host CPU environment for VMX root / SVM host: exception handling
 *          (with RIP fix-up for safe MSR probing). Host GDT/TSS/IDT/CR3
 *          construction is TODO(phase 2).
 *
 * Module:  HyperProbeCxxLib/Vmm
 * Context: host exceptions only, interrupts off.
 *
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#include "../Runtime/HpCxxBridge.hpp"

namespace hp::host {

/// Frame layout produced by ExceptionStubs.nasm (low address first).
struct ExceptionFrame {
  HP_U64 rax, rcx, rdx, rbx, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15;
  HP_U64 vector, error;

  HP_U64 rip, cs, rflags, rsp, ss; ///< pushed by the CPU (SDM Vol.3A 6.14.2)
};
static_assert (__builtin_offsetof (ExceptionFrame, vector) == 15 * 8);
static_assert (__builtin_offsetof (ExceptionFrame, rip) == 17 * 8);

} // namespace hp::host

extern "C" void HP_ASMCALL HpHostExceptionHandler (void *Frame)
{
  auto *f = static_cast<hp::host::ExceptionFrame *> (Frame);
  // TODO(phase 2): #GP fix-up table for HpSafeRdmsr; NMI -> break-in rendezvous.
  HP_ERR ("host exception %lu err=%lx rip=%lx rsp=%lx\n", f->vector, f->error, f->rip, f->rsp);
  kstd::panic ("unexpected host exception");
}
