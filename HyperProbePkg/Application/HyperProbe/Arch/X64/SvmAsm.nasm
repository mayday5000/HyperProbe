;------------------------------------------------------------------------------
; @file    SvmAsm.nasm
; @brief   AMD SVM world switch: VMRUN loop with VMLOAD/VMSAVE, blue-pill
;          in-place launch (HpAsmSvmLaunchHere), clean devirtualization,
;          and CLGI/STGI/INVLPGA/VMSAVE/VMLOAD wrappers.
;
; Module:  Arch/X64, used by Library/HyperProbeCxxLib/Vmm/SvmBackend.cpp
; ABI:     Microsoft x64.
; Context: SVM host (Ring -1). EFER.SVME=1 and VM_HSAVE_PA programmed
;          (AMD APM Vol.2 15.4/15.30.4) before the first VMRUN.
;
; SPDX-License-Identifier: GPL-3.0-only
; Author:  Damian Andres Ulanowicz
;------------------------------------------------------------------------------
    DEFAULT REL
    SECTION .text

global HpAsmClgi, HpAsmStgi, HpAsmVmsave, HpAsmVmload, HpAsmInvlpga
global HpAsmSvmRunLoop, HpAsmSvmLaunchHere
extern HpSvmExitHandler          ; UINT8 HP_ASMCALL HpSvmExitHandler (HP_GPRS *Gprs) ; 1=resume, 2=devirt, 0=stop

HpAsmClgi:  clgi                 ; GIF=0: INTR/NMI/SMI/INIT held pending (APM 15.17)
            ret
HpAsmStgi:  stgi
            ret
HpAsmVmsave:
            mov rax, rcx
            vmsave
            ret
HpAsmVmload:
            mov rax, rcx
            vmload
            ret
; VOID HpAsmInvlpga (UINT64 Va, UINT32 Asid)  ; INVLPGA: RAX=VA, ECX=ASID
HpAsmInvlpga:
            mov rax, rcx
            mov ecx, edx
            invlpga rax, ecx
            ret

;------------------------------------------------------------------------------
; UINT8 HpAsmSvmLaunchHere (UINT64 GuestVmcbPa, UINT64 HostVmcbPa,
;                           HP_GPRS *Gprs, UINT64 HostStackTop)
; Blue-pill in place: saves caller callee-saved registers on caller stack,
; seeds GuestVmcb RSP/RIP/RFLAGS/RAX=0, switches the SVM host loop onto
; HostStackTop, and enters VMRUN. Caller resumes at .guest_resumes returning 0
; *as the virtualized guest*. On clean devirtualization (AL=2 from handler),
; host clears EFER.SVME and jumps directly back to guest RIP/RSP.
;------------------------------------------------------------------------------
HpAsmSvmLaunchHere:
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15

    ; Seed guest GPR save area with live callee-saved registers so guest resumes cleanly.
    mov  [r8 + 0x18], rbx
    mov  [r8 + 0x28], rbp
    mov  [r8 + 0x30], rsi
    mov  [r8 + 0x38], rdi
    mov  [r8 + 0x60], r12
    mov  [r8 + 0x68], r13
    mov  [r8 + 0x70], r14
    mov  [r8 + 0x78], r15

    ; Seed guest VMCB RSP, RIP, RFLAGS, and RAX=0.
    mov  [rcx + 0x5D8], rsp      ; VMCB state.rsp
    lea  rax, [.guest_resumes]
    mov  [rcx + 0x578], rax      ; VMCB state.rip
    pushfq
    pop  rax
    mov  [rcx + 0x570], rax      ; VMCB state.rflags
    xor  eax, eax
    mov  [rcx + 0x5F8], rax      ; VMCB state.rax = 0 (launch success)

    ; Switch to the disjoint per-CPU 16 KiB host stack before entering VMRUN.
    mov  r12, rcx                ; r12 = GuestVmcbPa
    mov  r13, rdx                ; r13 = HostVmcbPa
    mov  r14, r8                 ; r14 = HP_GPRS*
    mov  rsp, r9                 ; 16-byte aligned HostStackTop
    jmp  svm_host_loop

.guest_resumes:
    xor  eax, eax                ; running as the guest now
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rsi
    pop  rdi
    pop  rbp
    pop  rbx
    ret

;------------------------------------------------------------------------------
; VOID HpAsmSvmRunLoop (UINT64 GuestVmcbPa, UINT64 HostVmcbPa, HP_GPRS *Gprs)
;------------------------------------------------------------------------------
HpAsmSvmRunLoop:
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    mov  r12, rcx                ; r12 = guest VMCB PA
    mov  r13, rdx                ; r13 = host VMCB PA
    mov  r14, r8                 ; r14 = HP_GPRS*

svm_host_loop:
    clgi                         ; no interrupts between host VMSAVE and VMRUN
    mov  rax, r13
    vmsave                       ; stash host hidden state
    ; load guest GPRs (HP_GPRS layout, RAX/RSP come from the VMCB)
    mov  rcx, [r14 + 0x08]
    mov  rdx, [r14 + 0x10]
    mov  rbx, [r14 + 0x18]
    mov  rbp, [r14 + 0x28]
    mov  rsi, [r14 + 0x30]
    mov  rdi, [r14 + 0x38]
    mov  r8,  [r14 + 0x40]
    mov  r9,  [r14 + 0x48]
    mov  r10, [r14 + 0x50]
    mov  r11, [r14 + 0x58]
    push r14                     ; keep our pointers on the host stack across VMRUN
    push r13
    push r12
    mov  r12, [r14 + 0x60]
    mov  r13, [r14 + 0x68]
    mov  r15, [r14 + 0x78]
    mov  r14, [r14 + 0x70]
    mov  rax, [rsp]              ; RAX = guest VMCB PA
    vmload
    vmrun                        ; ---- guest runs until #VMEXIT ----
    vmsave                       ; save guest hidden state; RAX restored from HSAVE
    ; store guest GPRs
    xchg r14, [rsp + 16]         ; r14 <- Gprs*, guest r14 parked on stack
    mov  [r14 + 0x08], rcx
    mov  [r14 + 0x10], rdx
    mov  [r14 + 0x18], rbx
    mov  [r14 + 0x28], rbp
    mov  [r14 + 0x30], rsi
    mov  [r14 + 0x38], rdi
    mov  [r14 + 0x40], r8
    mov  [r14 + 0x48], r9
    mov  [r14 + 0x50], r10
    mov  [r14 + 0x58], r11
    mov  [r14 + 0x60], r12
    mov  [r14 + 0x68], r13
    mov  [r14 + 0x78], r15
    mov  rax, [rsp + 16]         ; guest r14
    mov  [r14 + 0x70], rax
    pop  r12
    pop  r13
    add  rsp, 8
    mov  rax, r13
    vmload                       ; restore host hidden state
    stgi                         ; GIF=1: pending NMIs/SMIs delivered to host
    mov  rcx, r14
    mov  r15, rsp
    and  rsp, -16                ; guarantee 16-byte stack alignment before MS x64 call
    sub  rsp, 0x20
    call HpSvmExitHandler
    mov  rsp, r15
    cmp  al, 1
    je   svm_host_loop
    cmp  al, 2
    je   .svm_devirt
    ; Stop / return to HpAsmSvmRunLoop caller.
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rsi
    pop  rdi
    pop  rbp
    pop  rbx
    ret

.svm_devirt:
    ; Clean devirtualization (AL=2): restore guest hidden state, CR3, clear
    ; EFER.SVME, restore RFLAGS & all 16 GPRs, and jump to guest RIP/RSP.
    cli
    mov  rax, r12
    vmload                       ; restore guest FS/GS/TR/LDTR/STAR/LSTAR/KernelGsBase
    mov  rax, [r12 + 0x550]      ; guest CR3
    mov  cr3, rax
    mov  ecx, 0xC0000080         ; MSR_IA32_EFER
    rdmsr
    and  eax, ~(1 << 12)         ; clear EFER.SVME
    wrmsr

    mov  rsi, [r12 + 0x5D8]      ; guest RSP
    mov  rax, [r12 + 0x578]      ; guest RIP
    mov  [rsi - 8], rax
    mov  rax, [r12 + 0x5F8]      ; guest RAX
    mov  [rsi - 16], rax
    mov  rax, [r14 + 0x30]       ; guest RSI
    mov  [rsi - 24], rax
    lea  rsi, [rsi - 24]

    push qword [r12 + 0x570]     ; guest RFLAGS
    popfq

    mov  rcx, [r14 + 0x08]
    mov  rdx, [r14 + 0x10]
    mov  rbx, [r14 + 0x18]
    mov  rbp, [r14 + 0x28]
    mov  rdi, [r14 + 0x38]
    mov  r8,  [r14 + 0x40]
    mov  r9,  [r14 + 0x48]
    mov  r10, [r14 + 0x50]
    mov  r11, [r14 + 0x58]
    mov  r12, [r14 + 0x60]
    mov  r13, [r14 + 0x68]
    mov  r15, [r14 + 0x78]
    mov  r14, [r14 + 0x70]
    mov  rsp, rsi
    pop  rsi
    pop  rax
    ret
