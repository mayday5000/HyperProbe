;------------------------------------------------------------------------------
; @file    CpuAsm.nasm
; @brief   Low-level x86-64 CPU intrinsics for HyperProbe's host side:
;          descriptor tables, control registers, MSRs, XSAVE, flags.
;
; Module:  Arch/X64 (lowest layer: asm -> C -> C++, see docs/CODING.md)
; ABI:     Microsoft x64 for every exported symbol (args RCX, RDX, R8, R9;
;          return RAX; RCX/RDX/R8-R11/RAX volatile). C/C++ declare them with
;          HP_ASMCALL (= __attribute__((ms_abi)) on GCC/clang) in HpAsm.h, so
;          one asm file works for EDK2 GCC5 (SysV default), CLANGPDB and MSVC.
; Context: ring 0 (UEFI app before launch, or VMX root / SVM host after).
; Syntax:  NASM (EDK2's assembler of choice; -f elf64 for GCC, -f win64 for MSVC).
;
; SPDX-License-Identifier: MIT
; Author:  Damian Andres Ulanowicz
;------------------------------------------------------------------------------
    DEFAULT REL
    SECTION .text

global HpAsmLgdt, HpAsmLidt, HpAsmSgdt, HpAsmSidt, HpAsmLtr, HpAsmStr
global HpAsmReadCr0, HpAsmReadCr2, HpAsmReadCr3, HpAsmReadCr4
global HpAsmWriteCr0, HpAsmWriteCr3, HpAsmWriteCr4
global HpAsmReadMsr, HpAsmWriteMsr, HpAsmReadRflags, HpAsmCli, HpAsmSti
global HpAsmXsave, HpAsmXrstor, HpAsmXgetbv, HpAsmReloadSegments

;--- descriptor tables ---------------------------------------------------------
; VOID HpAsmLgdt (CONST HP_DTR *Gdtr)  ; RCX -> {UINT16 Limit; UINT64 Base} packed
HpAsmLgdt:  lgdt [rcx]
            ret
HpAsmLidt:  lidt [rcx]
            ret
HpAsmSgdt:  sgdt [rcx]
            ret
HpAsmSidt:  sidt [rcx]
            ret
; VOID HpAsmLtr (UINT16 Selector) - TSS descriptor must be "available" (type 9),
; LTR marks it busy (SDM Vol.3A 8.2.4). VMX host TR must be a valid TSS (SDM 27.5.2).
HpAsmLtr:   ltr cx
            ret
HpAsmStr:   xor eax, eax
            str ax
            ret

;--- control registers (SDM Vol.3A 2.5) ----------------------------------------
HpAsmReadCr0:  mov rax, cr0
               ret
HpAsmReadCr2:  mov rax, cr2           ; faulting linear address of the last #PF
               ret
HpAsmReadCr3:  mov rax, cr3
               ret
HpAsmReadCr4:  mov rax, cr4
               ret
HpAsmWriteCr0: mov cr0, rcx           ; caller keeps VMX fixed bits (IA32_VMX_CR0_FIXED0/1)
               ret
HpAsmWriteCr3: mov cr3, rcx           ; flushes non-global TLB entries (PCID off)
               ret
HpAsmWriteCr4: mov cr4, rcx           ; CR4.VMXE (bit 13) must stay set while in VMX operation
               ret

;--- MSRs ----------------------------------------------------------------------
; UINT64 HpAsmReadMsr (UINT32 Index)   ; RDMSR: ECX=index -> EDX:EAX. #GP on bad index:
; the host IDT's #GP handler (ExceptionStubs.nasm) fixes up RIP for HpSafeRdmsr.
HpAsmReadMsr:
            rdmsr
            shl rdx, 32
            or  rax, rdx
            ret
; VOID HpAsmWriteMsr (UINT32 Index, UINT64 Value)  ; WRMSR: ECX=index, EDX:EAX=value
HpAsmWriteMsr:
            mov eax, edx              ; low dword  (Value is in RDX per MS ABI)
            shr rdx, 32               ; high dword
            wrmsr
            ret

;--- flags / interrupts --------------------------------------------------------
HpAsmReadRflags:
            pushfq
            pop rax
            ret
HpAsmCli:   cli
            ret
HpAsmSti:   sti
            ret

;--- extended state (SDM Vol.1 13) ---------------------------------------------
; VOID HpAsmXsave (VOID *Area64Aligned, UINT64 Mask)  ; EDX:EAX = requested-feature bitmap
HpAsmXsave:
            mov rax, rdx
            shr rdx, 32
            xsave64 [rcx]
            ret
HpAsmXrstor:
            mov rax, rdx
            shr rdx, 32
            xrstor64 [rcx]
            ret
; UINT64 HpAsmXgetbv (UINT32 Index)  ; XCR0 when Index == 0
HpAsmXgetbv:
            xgetbv
            shl rdx, 32
            or  rax, rdx
            ret

;--- segment reload after LGDT ------------------------------------------------
; VOID HpAsmReloadSegments (UINT16 Cs, UINT16 Ds)
; Far-return trick: CS can only be reloaded by a far control transfer.
HpAsmReloadSegments:
            mov ax, dx
            mov ds, ax
            mov es, ax
            mov ss, ax
            xor eax, eax
            mov fs, ax                ; FS/GS bases are programmed via MSRs, selectors null
            mov gs, ax
            movzx rcx, cx
            lea rax, [.reloaded]
            push rcx                  ; new CS
            push rax                  ; return RIP
            retfq
.reloaded:  ret
