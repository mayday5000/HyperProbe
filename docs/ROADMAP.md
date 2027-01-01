<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Author: Damian Andres Ulanowicz -->
# Roadmap

Status words follow the README: **done** means built and verified with host ASan/UBSan tests and/or
QEMU/OVMF on the build box.

## Phase 0: scaffold (done)

EDK2 package, standalone Makefile, NASM/C/C++23 layering with `kstd`, host tests, Python tools,
QEMU scripts, docs, CI workflow.

## Phase 1: UEFI application (done)

- `hyperprobe.toml` on the ESP, boot targets, default/timeout, NV crash-loop boot counter.
- 10-tab zensmu UI on GOP, ConOut, raw framebuffer, and DEC 2026 ANSI serial mirror; MVI `UiFacade`
  interactive popups (`F1` Help, `F4` Disasm, `F10` embedded shell, SMRAM analyzer, NT struct
  inspector, FS browser, BIOS picker, Reboot menu, Secure Boot ESP/NVRAM/db/BCD).
- Secure Boot audit (`PK`/`KEK`/`db`/`dbx`/`MOK`/`SBAT`), `EFI_VARIABLE_AUTHENTICATION_2` update
  enforcement, spec-compliant `regf`+`hbin` BCD hive analyzer, lab keys and signing.
- Headless self test with `isa-debug-exit`; ESP and hybrid El Torito ISO images.
- Ring −2 tooling under QEMU: SMM flags, TSEG locate, SMRAM dump, SMI handler parse, gdb stop at
  SMI entry.

## Phase 2: hypervisor launch (done)

- **AMD-V SVM**: live `HpAsmSvmLaunchHere` blue-pill entry, GDT + `VMSAVE` seeding, dynamic >4 GiB
  NPT, NRIPS-less x86-64 instruction-length decoder (`InstrLen.hpp`), `#VMEXIT` dispatch, clean
  `HP_HC_DEVIRT` devirtualization — live-verified under QEMU TCG (`make smoke-vmm`).
- **Intel VT-x**: live `HpAsmVmxLaunchHere` blue-pill entry, full GDT segment decoding + fallback
  64-bit `HostGdtTss` (`SegmentDesc.hpp`), `VmcsBuilder`, dynamic >4 GiB EPT, `VMRESUME` loop.
- **SMP & Runtime Isolation**: `Vcpu[64]` + `EFI_MP_SERVICES_PROTOCOL`, `EfiRuntimeServicesData`
  spans, `ExitBootServices` hook, 4 KiB SLAT host-private page cloaking (`SlatTables.hpp`),
  SMP-reentrant `__hp_extable` safe RDMSR/WRMSR/copy (`HostCpu.cpp`), structured crash telemetry.

## Phase 3: debugger, VTL/Session & L0 Nested Hyper-V (done / core complete)

- Break-in hotkey, PS/2 snoop, serial escape, NMI, `[break]` rules (`ring3..ring_3`, `vtl`,
  `session`), and freestanding GDB Remote Serial Protocol guest stub (`GdbStub.cpp`).
- EPT/NPT `HpGuestMemAccessor`, Linux & Windows guest introspection, zero-PDB `KPCR -> EPROCESS.Session`
  resolution (`HpNtResolveCurrentSession`), O(1) 256-slot PCID-masked `CR3` hash map.
- Microsoft Hypervisor TLFS **VTL 0 / VTL 1** tracking (`VtlSessionTracker.hpp`) and **Dual-Vendor
  L0 Nested Hyper-V** (`NestedVirt.hpp`: Intel `VMCS12`/`eVMCS`, AMD `VMCB12`/`VMCB02`/`eVMCB12`,
  `VMCALL`/`VMMCALL` reflection).
- Automated quality gates: 29 ASan/UBSan host suites (incl. 600-input fuzz corpus), strict `-Werror`
  warnings, and `make check-hygiene` (Doxygen, configs, EDK2 `.inf` sync, SPDX, zero numeric
  `#define`s, docs links, UI font glyph coverage).

## Phase 4: platform & future hardening (in progress / planned)

- SMM protection audit & AMD SMU telemetry (read-only done; guest SMN/ECAM tracing planned).
- Hardware-verified Intel VT-x bare-metal & Windows 11 VBS/HVCI live nested runs (planned).
- IOMMU (`AMD-Vi` / `VT-d`) DMA isolation for host runtime memory (planned).
- Dual-SLAT-root execute-only stealth breakpoints & hardware SMM Transfer Monitor (STM) (planned).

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
