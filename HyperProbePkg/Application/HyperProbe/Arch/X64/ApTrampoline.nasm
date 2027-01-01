;------------------------------------------------------------------------------
; @file    ApTrampoline.nasm
; @brief   SMP AP start-up trampoline: 16-bit real mode -> 32-bit protected ->
;          64-bit long mode, then jump into HyperProbe's C++ HpApEntry.
;
; Module:  Arch/X64
; Context: copied at runtime to a 4 KiB page below 1 MiB (the INIT-SIPI-SIPI
;          vector page, SDM Vol.3A 9.4.4 / 10.6.1); position independent by
;          construction: HostCpu.cpp patches pm32_ptr, lm64_ptr, gdtr+2, and
;          HpApTrampolinePatch before copying to the trampoline page.
;
; SPDX-License-Identifier: GPL-3.0-only
; Author:  Damian Andres Ulanowicz
;------------------------------------------------------------------------------
    SECTION .text
global HpApTrampolineStart, HpApTrampolineEnd, HpApTrampolinePatch

BITS 16
HpApTrampolineStart:
    cli
    cld
    mov   ax, cs                 ; CS = vector << 8, IP = 0 after SIPI
    mov   ds, ax
    ; EBX = physical base of the trampoline page (CS << 4)
    xor   ebx, ebx
    mov   bx, ax
    shl   ebx, 4
    add   ebx, (HpApTrampolinePatch - HpApTrampolineStart)
    ; Load temporary GDT (patched: base = page PA + gdt offset)
    o32 lgdt [cs:(gdtr - HpApTrampolineStart)]
    mov   eax, cr0
    or    eax, 1                 ; CR0.PE
    mov   cr0, eax
    ; Far jump to 32-bit protected mode (offset patched to page PA + pm32 offset)
    db    0x66, 0xEA
pm32_ptr:
    dd    0                      ; patched by HostCpu.cpp
    dw    0x08                   ; 32-bit code selector

BITS 32
pm32:
    mov   ax, 0x10
    mov   ds, ax
    mov   es, ax
    mov   ss, ax
    ; Enable PAE (CR4.PAE, bit 5), load host CR3 from [patch+0], set EFER.LME,
    ; then enable paging (CR0.PG) -> IA-32e compatibility mode (SDM Vol.3A 9.8.5)
    mov   eax, cr4
    or    eax, 1 << 5
    mov   cr4, eax
    mov   eax, [ebx]             ; [patch + 0] = host CR3 (below 4 GiB)
    mov   cr3, eax
    mov   ecx, 0xC0000080
    rdmsr
    or    eax, 1 << 8            ; EFER.LME
    wrmsr
    mov   eax, cr0
    or    eax, 1 << 31           ; CR0.PG
    mov   cr0, eax
    ; Far jump to 64-bit long mode (selector 0x18, offset patched to page PA + lm64 offset)
    db    0xEA
lm64_ptr:
    dd    0                      ; patched by HostCpu.cpp
    dw    0x18                   ; 64-bit code selector (L=1)

BITS 64
lm64:
    mov   ax, 0x10
    mov   ds, ax
    mov   es, ax
    mov   ss, ax
    xor   eax, eax
    mov   fs, ax
    mov   gs, ax
    ; RBX holds physical address of HpApTrampolinePatch (identity-mapped in host CR3)
    mov   rsp, [rbx + 8]         ; +8  per-AP 16-byte aligned host stack top
    mov   rcx, [rbx + 24]        ; +24 MS x64 arg0 = CPU index
    sub   rsp, 0x28              ; shadow space + call alignment
    mov   rax, [rbx + 16]        ; +16 64-bit entry point (HpApEntry)
    test  rax, rax
    jz    .hang
    call  rax
.hang:
    cli
    hlt
    jmp   .hang

align 8
gdt:
    dq 0                         ; 0x00: null
    dq 0x00CF9A000000FFFF        ; 0x08: 32-bit code, base 0, 4 GiB
    dq 0x00CF92000000FFFF        ; 0x10: data
    dq 0x00AF9A000000FFFF        ; 0x18: 64-bit code (L=1)
gdtr:
    dw 4 * 8 - 1
    dd 0                         ; patched: page PA + (gdt - start)

align 8
HpApTrampolinePatch:             ; patch block (filled by HostCpu.cpp before copy)
    dq 0                         ; +0  host CR3
    dq 0                         ; +8  stack top for this AP
    dq 0                         ; +16 64-bit entry point (HpApEntry)
    dq 0                         ; +24 CPU index
HpApTrampolineEnd:
