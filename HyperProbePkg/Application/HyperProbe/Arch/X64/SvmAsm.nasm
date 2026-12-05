;------------------------------------------------------------------------------
; @file    SvmAsm.nasm
; @brief   AMD SVM world switch: VMRUN loop with VMLOAD/VMSAVE and GIF handling,
;          plus CLGI/STGI/INVLPGA wrappers.
;
; Module:  Arch/X64, used by Library/HyperProbeCxxLib/Vmm/SvmBackend.cpp
; ABI:     Microsoft x64.
; Context: SVM host (Ring -1). EFER.SVME=1 and VM_HSAVE_PA programmed
;          (AMD APM Vol.2 15.4/15.30.4) before the first VMRUN.
;
; World switch summary (APM Vol.2 15.5.1): VMRUN saves host state to the
; HSAVE area, loads guest state from the VMCB at RAX (physical), runs the
; guest; #VMEXIT restores host state, GIF=0. VMRUN only switches RAX/RSP/RIP/
; RFLAGS and segment/CR state: the other GPRs are ours to save, and FS/GS/TR/
; LDTR hidden state + KernelGsBase/STAR/LSTAR/CSTAR/SFMASK/SYSENTER need
; VMLOAD/VMSAVE (APM 15.5.2).
;
; SPDX-License-Identifier: MIT
; Author:  Damian Andres Ulanowicz
;------------------------------------------------------------------------------
    DEFAULT REL
    SECTION .text

global HpAsmClgi, HpAsmStgi, HpAsmInvlpga, HpAsmSvmRunLoop
extern HpSvmExitHandler          ; UINT8 HP_ASMCALL HpSvmExitHandler (HP_GPRS *Gprs) ; 1=resume

HpAsmClgi:  clgi                 ; GIF=0: INTR/NMI/SMI/INIT held pending (APM 15.17)
            ret
HpAsmStgi:  stgi
            ret
; VOID HpAsmInvlpga (UINT64 Va, UINT32 Asid)  ; INVLPGA: RAX=VA, ECX=ASID
HpAsmInvlpga:
            mov rax, rcx
            mov ecx, edx
            invlpga rax, ecx
            ret

;------------------------------------------------------------------------------
; VOID HpAsmSvmRunLoop (UINT64 GuestVmcbPa, UINT64 HostVmcbPa, HP_GPRS *Gprs)
; Never returns while the guest runs. Gprs is this vCPU's save area (guest
; RAX/RSP live in the VMCB; their slots are synchronised by the C++ side).
;------------------------------------------------------------------------------
HpAsmSvmRunLoop:
    mov  r12, rcx                ; r12 = guest VMCB PA (non-volatile: survives the call)
    mov  r13, rdx                ; r13 = host VMCB PA (holds host FS/GS/TR/... via VMSAVE)
    mov  r14, r8                 ; r14 = HP_GPRS*
.run:
    clgi                         ; no interrupts between host VMSAVE and VMRUN
    mov  rax, r13
    vmsave                       ; implicit operand RAX = VMCB PA; stash host hidden state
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
    vmload    ; implicit operand RAX = VMCB PA
    vmrun                        ; implicit operand RAX = VMCB PA; ---- guest runs until #VMEXIT ----
    vmsave                       ; implicit operand RAX = VMCB PA; RAX is the host's again (restored from HSAVE)
    ; store guest GPRs
    xchg r14, [rsp + 16]         ; r14 <- Gprs*, guest r14 parked on the stack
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
    vmload                       ; implicit operand RAX = VMCB PA; host hidden state back (FS/GS bases for per-CPU data)
    stgi                         ; GIF=1: pending NMIs/SMIs are delivered to the host now
    mov  rcx, r14
    sub  rsp, 0x28               ; shadow space + alignment
    call HpSvmExitHandler
    add  rsp, 0x28
    test al, al
    jnz  .run
    ; TODO(phase 3): devirtualise (restore guest context on the host and return)
.hang:
    cli
    hlt
    jmp .hang
