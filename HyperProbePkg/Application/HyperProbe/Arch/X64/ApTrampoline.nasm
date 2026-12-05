;------------------------------------------------------------------------------
; @file    ApTrampoline.nasm
; @brief   SMP AP start-up trampoline: 16-bit real mode -> 32-bit protected ->
;          64-bit long mode, then jump into HyperProbe's C++ AP entry.
;
; Module:  Arch/X64
; Context: copied at runtime to a 4 KiB page below 1 MiB (the INIT-SIPI-SIPI
;          vector page, SDM Vol.3A 9.4.4 / 10.6.1); position independent by
;          construction: every absolute address is patched into the data
;          block at the end before the copy.
; Status:  TODO(phase 2) — phase 1 uses EFI_MP_SERVICES_PROTOCOL to run code on
;          APs, so this blob is only needed when the *guest* kernel re-starts
;          APs with INIT/SIPI under VT-x without unrestricted guest, or for
;          devirtualise/re-launch flows. It assembles and links today.
;
; SPDX-License-Identifier: MIT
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
    ; load the temporary GDT (patched: base = page PA + gdt offset)
    o32 lgdt [cs:(gdtr - HpApTrampolineStart)]
    mov   eax, cr0
    or    eax, 1                 ; CR0.PE
    mov   cr0, eax
    ; far jump to 32-bit code; the offset is patched with page PA + (pm32 - start)
    db    0x66, 0xEA
pm32_ptr:
    dd    0                      ; patched
    dw    0x08                   ; 32-bit code selector

BITS 32
pm32:
    mov   ax, 0x10
    mov   ds, ax
    mov   es, ax
    mov   ss, ax
    ; enable PAE (CR4.PAE, bit 5), load host CR3, set EFER.LME (MSR C000_0080 bit 8),
    ; then paging (CR0.PG) -> IA-32e mode (SDM Vol.3A 9.8.5)
    mov   eax, cr4
    or    eax, 1 << 5
    mov   cr4, eax
    mov   eax, [ebx]             ; TODO(phase 2): ebx = patch block PA (set before pm32)
    mov   cr3, eax
    mov   ecx, 0xC0000080
    rdmsr
    or    eax, 1 << 8
    wrmsr
    mov   eax, cr0
    or    eax, 1 << 31
    mov   cr0, eax
    ; TODO(phase 2): far jump to 64-bit selector 0x18, load RSP from the patch
    ; block, call HpApEntry (MS x64 ABI) with the CPU index.
.hang:
    hlt
    jmp   .hang

align 8
gdt:
    dq 0                         ; null
    dq 0x00CF9A000000FFFF        ; 0x08: 32-bit code, base 0, 4 GiB
    dq 0x00CF92000000FFFF        ; 0x10: data
    dq 0x00AF9A000000FFFF        ; 0x18: 64-bit code (L=1)
gdtr:
    dw 4 * 8 - 1
    dd 0                         ; patched: page PA + (gdt - start)

align 8
HpApTrampolinePatch:             ; patch block (filled by HostCpu.cpp before the copy)
    dq 0                         ; +0  host CR3
    dq 0                         ; +8  stack top for this AP
    dq 0                         ; +16 64-bit entry point (HpApEntry)
    dq 0                         ; +24 CPU index
HpApTrampolineEnd:
