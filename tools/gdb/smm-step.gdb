# smm-step.gdb - step into SMM under QEMU (q35,smm=on + -s/-gdb).  docs/SMM.md "Stepping".
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#   gdb -q -ex 'target remote :1234' -x tools/gdb/smm-step.gdb   then:  hp-smm-entry 0x7ff00000   (SMBASE from smm_parse.py)
# QEMU gdbstub reads/writes use the SMM address space while the vCPU is in SMM
# (x86_cpu_translate_for_debug -> attrs.secure = HF_SMM), so SMRAM is visible here.
set architecture i386:x86-64
set pagination off
# Connect first (scripts/debug-qemu.sh does: target remote :1234), then source this file.

define hp-smm-entry
  # SMM entry is real-mode-like: CS.base = SMBASE, IP = 0x8000 -> linear SMBASE+0x8000
  hbreak *($arg0 + 0x8000)
  echo [hp] hbreak at SMBASE+0x8000; trigger an SMI (guest: outb 0xB2) and 'continue'\n
end

define hp-smm-state
  # AMD64 save-state map (QEMU 64-bit layout) at SMBASE+0xFE00
  set $ss = $arg0 + 0xfe00
  printf "rev   %08x   smbase %08x\n", *(unsigned int*)($ss+0xfc), *(unsigned int*)($ss+0x100)
  printf "rip   %016lx rflags %08x  efer %016lx\n", *(unsigned long*)($ss+0x178), *(unsigned int*)($ss+0x170), *(unsigned long*)($ss+0xd0)
  printf "cr0   %08x cr3 %016lx cr4 %08x\n", *(unsigned int*)($ss+0x158), *(unsigned long*)($ss+0x150), *(unsigned int*)($ss+0x148)
  printf "rax   %016lx rcx %016lx rdx %016lx rbx %016lx\n", *(unsigned long*)($ss+0x1f8), *(unsigned long*)($ss+0x1f0), *(unsigned long*)($ss+0x1e8), *(unsigned long*)($ss+0x1e0)
  printf "rsp   %016lx rbp %016lx rsi %016lx rdi %016lx\n", *(unsigned long*)($ss+0x1d8), *(unsigned long*)($ss+0x1d0), *(unsigned long*)($ss+0x1c8), *(unsigned long*)($ss+0x1c0)
end

define hp-smm-until-rsm
  # single-step until the next instruction is RSM (0F AA) - i.e. leaving SMM
  while (*(unsigned short*)$pc != 0xaa0f)
    stepi
  end
  x/i $pc
  echo [hp] at RSM\n
end

define hp-smi-handlers
  # source the script produced by:  smm_parse.py smram.bin --base B --gdb handlers.gdb
  source $arg0
end
