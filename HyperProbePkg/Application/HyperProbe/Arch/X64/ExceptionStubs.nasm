;------------------------------------------------------------------------------
; @file    ExceptionStubs.nasm
; @brief   Host IDT entry stubs (vectors 0-31) and the common exception path
;          for HyperProbe's own IDT in VMX root / SVM host.
;
; Module:  Arch/X64, consumed by Library/HyperProbeCxxLib/Vmm/HostCpu.cpp
; ABI:     Microsoft x64 for the C++ handler call.
; Context: host exceptions only (guest exceptions are VM exits). NMI (2) is the
;          break-in IPI and must not take locks; #GP (13) supports RIP fix-up
;          for probing MSRs; #DF (8) uses IST1 (TSS) so a broken stack still works.
;
; Frame pushed for the handler (HP_HOST_EXCEPTION_FRAME, low -> high):
;   15 GPRs (rax..r15 minus rsp), vector, error code, then the CPU frame
;   RIP, CS, RFLAGS, RSP, SS (SDM Vol.3A 6.14.2, 64-bit mode always pushes SS:RSP).
;
; SPDX-License-Identifier: GPL-3.0-only
; Author:  Damian Andres Ulanowicz
;------------------------------------------------------------------------------
    DEFAULT REL
    SECTION .text

global HpAsmExceptionStubTable
extern HpHostExceptionHandler    ; VOID HP_ASMCALL HpHostExceptionHandler (HP_HOST_EXCEPTION_FRAME *F)

; Vectors that push an error code: #DF 8, #TS 10, #NP 11, #SS 12, #GP 13,
; #PF 14, #AC 17, #CP 21 (SDM Vol.3A table 6-1).
%macro STUB 1
align 16
stub_%1:
%if (%1 == 8) || (%1 == 10) || (%1 == 11) || (%1 == 12) || (%1 == 13) || (%1 == 14) || (%1 == 17) || (%1 == 21)
    push qword %1                ; CPU already pushed the error code
%else
    push qword 0                 ; dummy error code keeps the frame uniform
    push qword %1
%endif
    jmp  exc_common
%endmacro

%assign v 0
%rep 32
    STUB v
%assign v v+1
%endrep

exc_common:
    ; after: [rsp] = vector, [rsp+8] = error code
    push r15
    push r14
    push r13
    push r12
    push r11
    push r10
    push r9
    push r8
    push rdi
    push rsi
    push rbp
    push rbx
    push rdx
    push rcx
    push rax
    mov  rcx, rsp                ; HP_HOST_EXCEPTION_FRAME*
    mov  rbx, rsp                ; rbx is non-volatile: remember the frame
    and  rsp, -16                ; align for the call (frame size is odd/even per vector)
    sub  rsp, 0x20
    call HpHostExceptionHandler  ; may rewrite frame RIP (fix-up) and return
    mov  rsp, rbx
    pop  rax
    pop  rcx
    pop  rdx
    pop  rbx
    pop  rbp
    pop  rsi
    pop  rdi
    pop  r8
    pop  r9
    pop  r10
    pop  r11
    pop  r12
    pop  r13
    pop  r14
    pop  r15
    add  rsp, 16                 ; vector + error code
    iretq

    SECTION .rodata
align 8
; UINT64 HpAsmExceptionStubTable[32] — handler addresses for the host IDT builder.
HpAsmExceptionStubTable:
%assign v 0
%rep 32
    dq stub_ %+ v
%assign v v+1
%endrep
