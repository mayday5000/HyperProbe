<!-- SPDX-License-Identifier: MIT -->
<!-- Author: Damian Andres Ulanowicz -->
# Roadmap

Status words follow the README: **done** means built and run under QEMU/OVMF on the build box.

## Phase 0: scaffold (done)

EDK2 package, standalone Makefile, NASM/C/C++23 layering with kstd, host tests, Python tools,
QEMU scripts, docs, CI workflow.

## Phase 1: UEFI application (done)

- `hyperprobe.toml` on the ESP, boot targets, default/timeout (saving the default as an NV
  variable is implemented but was not exercised in verification).
- TUI on GOP: tabs, header, Boot/CPU/SMM tabs; serial log sink.
- Chain-loading a guest's UEFI loader (verified with Alpine virt).
- Secure Boot audit (SecureBoot, SetupMode, PK/KEK/db/dbx/MOK) and TPM 2.0 detection; lab keys and
  signing (`scripts/sign.sh`).
- Headless self test with isa-debug-exit; ESP and ISO images.
- Ring -2 tooling under QEMU: SMM flags, TSEG locate, SMRAM dump, SMI handler parse, gdb stop at
  SMI entry.

## Phase 2: hypervisor launch (next)

- SVM: VMCB setup, NPT identity map, VMRUN loop, `#VMEXIT` dispatch. Test under TCG
  `-cpu EPYC,+svm`.
- VT-x: VMCS via `VmcsBuilder`, EPT, VMLAUNCH. Test under KVM nested or VMware.
- MP bring-up (INIT/SIPI interception), hypercall ABI.
- Blue-pill the firmware, then boot the selected target under the hypervisor.

## Phase 3: debugger

- Break-in hotkey and NMI path; `[break]` rules enforced on exits (CR3 writes, MSR_LSTAR, `#BP`,
  EPT/NPT watch).
- Kernel inspection: kallsyms/BTF, tasks, creds, LSM, modules; OS profiles and version detection
  from memory.
- Memory views (guest physical and virtual maps, EPT/NPT permissions).
- Port the UI, config and DebugConsole (command pattern) to C++.

## Phase 4: platform

- SMM level 1 on hardware (SMRR/TSEG locks), Ring -3 (CSME/PSP) panel, level 3 STM (stretch).
- AMD SMU telemetry (ideas from ryzen_smu, reimplemented; GPL code not copied).
- Raw framebuffer UI after ExitBootServices, serial TUI.
- Windows 11 guests: TPM, Secure Boot, VBS/Hyper-V enlightenment trade-offs.
- VMware compatibility (backdoor, CPUID leaves).

## Embedded track (docs/EMBEDDED.md)

| Step | Content | Status |
|---|---|---|
| 0 | target model + validation (`kind`, `arch`, `transport`, `petalinux`) | done (unit-tested) |
| 1 | companion QEMU aarch64/riscv64 (Debian, Buildroot, Yocto, OpenWrt) | in progress: command builder exists, no run yet |
| 1b | PetaLinux on qemu-xilinx (`scripts/run-petalinux-qemu.sh`) | in progress: needs a BSP/project |
| 1c | AMD EDF (Yocto-based PetaLinux successor) via `bitbake`/`runqemu` | planned |
| 2 | U-Boot/FIT/DT views | planned |
| 3 | real boards over UART + JTAG (OpenOCD, xsdb/hw_server for Ultra96), Torizon on Toradex SoMs | planned |
| 4 | LiteX/Verilator simulation in CI | planned |

## Ideas backlog

The llm.asm-inspired self-describing tables, course and hvclass exercise ideas, and starred-project
ideas are tracked with their licence flags in [DESIGN.md](DESIGN.md) §17–§20.
