;------------------------------------------------------------------------------
; @file    VmxAsm.nasm
; @brief   Intel VT-x instruction wrappers and the VM-exit / VM-entry trampoline.
;
; Module:  Arch/X64, used by Library/HyperProbeCxxLib/Vmm/VmxBackend.cpp
; ABI:     Microsoft x64 (see CpuAsm.nasm header).
; Context: VMXON/VMCLEAR/VMPTRLD/VMLAUNCH run in the UEFI app on each CPU
;          (EFI_MP_SERVICES); the exit stub runs in VMX root operation with
;          interrupts disabled (RFLAGS.IF is cleared on every VM exit, SDM 27.5.3).
;
; VMX instruction status convention (SDM Vol.3C 31.2 "Conventions"):
;   CF=1            -> VMfailInvalid (no current VMCS)        -> return 1
;   ZF=1            -> VMfailValid (error in VM-instruction-error field 0x4400) -> return 2
;   CF=0 and ZF=0   -> VMsucceed                              -> return 0
;
; SPDX-License-Identifier: MIT
; Author:  Damian Andres Ulanowicz
;------------------------------------------------------------------------------
    DEFAULT REL
    SECTION .text

global HpAsmVmxOn, HpAsmVmxOff, HpAsmVmClear, HpAsmVmPtrLd
global HpAsmVmRead, HpAsmVmWrite, HpAsmInvEpt, HpAsmInvVpid
global HpAsmVmxLaunchHere, HpAsmVmxExitStub
extern HpVmxExitHandler          ; UINT8 HP_ASMCALL HpVmxExitHandler (HP_GPRS *Gprs)
extern HpVmxResumeFailed         ; VOID  HP_ASMCALL HpVmxResumeFailed (UINT64 Status) - noreturn

; Convert RFLAGS after a VMX instruction into 0/1/2 in EAX.
%macro VMX_STATUS 0
    mov eax, 0
    setz  al                     ; ZF -> 1 ...
    setc  ah                     ; CF -> ah
    shl   al, 1                  ; VMfailValid -> 2
    or    al, ah                 ; VMfailInvalid -> 1
    movzx eax, al
%endmacro

; UINT8 HpAsmVmxOn (UINT64 *VmxonRegionPa)  ; operand is a memory location holding the PA
; Preconditions (SDM 24.7 / 31.5): CR4.VMXE=1, CR0/CR4 fixed bits honoured,
; IA32_FEATURE_CONTROL locked with "VMX outside SMX" (bit 2) set, region
; 4 KiB aligned with the VMCS revision id (IA32_VMX_BASIC[30:0]) in dword 0.
HpAsmVmxOn:
    vmxon [rcx]
    VMX_STATUS
    ret

HpAsmVmxOff:
    vmxoff
    VMX_STATUS
    ret

; UINT8 HpAsmVmClear (UINT64 *VmcsPa)  ; sets launch state = clear (required before VMLAUNCH)
HpAsmVmClear:
    vmclear [rcx]
    VMX_STATUS
    ret

; UINT8 HpAsmVmPtrLd (UINT64 *VmcsPa)  ; makes the VMCS current and active on this CPU
HpAsmVmPtrLd:
    vmptrld [rcx]
    VMX_STATUS
    ret

; UINT8 HpAsmVmRead (UINT64 Field, UINT64 *Value)
HpAsmVmRead:
    vmread rax, rcx              ; VMREAD r/m64, r64: dest=rax, field encoding=rcx
    mov [rdx], rax
    VMX_STATUS
    ret

; UINT8 HpAsmVmWrite (UINT64 Field, UINT64 Value)
HpAsmVmWrite:
    vmwrite rcx, rdx             ; VMWRITE r64, r/m64: field=rcx, value=rdx
    VMX_STATUS
    ret

; UINT8 HpAsmInvEpt (UINT64 Type, VOID *Desc128)   ; type 1 single-context, 2 all-context (SDM 30.3)
HpAsmInvEpt:
    invept rcx, [rdx]
    VMX_STATUS
    ret

; UINT8 HpAsmInvVpid (UINT64 Type, VOID *Desc128)  ; type 0 address, 1 single, 2 all, 3 single-retain-globals
HpAsmInvVpid:
    invvpid rcx, [rdx]
    VMX_STATUS
    ret

;------------------------------------------------------------------------------
; UINT8 HpAsmVmxLaunchHere (VOID)
; "Blue pill" in place (SimpleVisor idea): the caller has already filled the
; VMCS with the *current* CPU state; we write GUEST_RSP/GUEST_RIP so the guest
; resumes right after VMLAUNCH with RAX=0, and return 0 *as the guest*.
; If VMLAUNCH fails we are still in VMX root and return 1/2 (VMX_STATUS).
; TODO(phase 2): set guest RFLAGS from the caller's flags before launching.
;------------------------------------------------------------------------------
HpAsmVmxLaunchHere:
    ; preserve MS-ABI non-volatile registers across the transition
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    mov  rdx, rsp
    mov  ecx, 0x681C             ; VMCS GUEST_RSP (natural width guest-state, SDM App. B.4.3)
    vmwrite rcx, rdx
    lea  rdx, [.guest_resumes]
    mov  ecx, 0x681E             ; VMCS GUEST_RIP
    vmwrite rcx, rdx
    vmlaunch
    ; only reached on failure
    VMX_STATUS
    jmp  .out
.guest_resumes:
    xor  eax, eax                ; running as the guest now
.out:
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
; HpAsmVmxExitStub — VMCS HOST_RIP points here.
; On entry (SDM 27.5): RSP = HOST_RSP (top of this vCPU's host stack, 16-byte
; aligned), RFLAGS = 0x2 (IF=0), segment/CR/MSR state = host fields.
; Guest GPRs other than RSP/RIP are still live in registers: save them in the
; HP_GPRS layout (Rax,Rcx,Rdx,Rbx,Rsp,Rbp,Rsi,Rdi,R8..R15 = offsets 0..0x78).
; Guest RSP lives in the VMCS (0x681C); its slot is a placeholder the C++
; side fills lazily.
; TODO(phase 2): save/restore guest XMM state only when the host handler
; needs it (host C/C++ is built -mgeneral-regs-only; FpuStateGuard otherwise).
;------------------------------------------------------------------------------
HpAsmVmxExitStub:
    push r15                      ; +0x78
    push r14
    push r13
    push r12
    push r11
    push r10
    push r9
    push r8                       ; +0x40
    push rdi
    push rsi
    push rbp
    push rax                      ; +0x20 RSP placeholder (value irrelevant)
    push rbx
    push rdx
    push rcx
    push rax                      ; +0x00
    mov  rcx, rsp                 ; arg0 = HP_GPRS*
    sub  rsp, 0x20                ; MS x64 shadow space; RSP stays 16-byte aligned (16 pushes)
    call HpVmxExitHandler         ; returns AL=1 resume guest, 0 = devirtualise (TODO phase 3)
    add  rsp, 0x20
    test al, al
    jz   .devirt
    pop  rax
    pop  rcx
    pop  rdx
    pop  rbx
    add  rsp, 8                   ; skip RSP placeholder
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
    vmresume                      ; success never returns here
    ; VMRESUME failed: VM-instruction error in VMCS 0x4400 (SDM 31.4 table 31-1)
.devirt:
    VMX_STATUS
    mov  ecx, eax
    sub  rsp, 0x28                ; shadow space + realign (no return address pushed by us)
    call HpVmxResumeFailed        ; noreturn: logs, enters the panic UI
.hang:
    cli
    hlt
    jmp  .hang
