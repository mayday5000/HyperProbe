<!-- SPDX-License-Identifier: MIT -->
<!-- Author: Damian Andres Ulanowicz -->
# <!-- project-name -->HyperProbe<!-- /project-name -->

[![CI](https://github.com/mayday5000/HyperProbe/actions/workflows/ci.yml/badge.svg)](https://github.com/mayday5000/HyperProbe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Status: early development](https://img.shields.io/badge/status-early%20development-orange.svg)
![UEFI x86_64](https://img.shields.io/badge/UEFI-x86__64-informational.svg)

A UEFI-launched thin hypervisor and boot debugger for looking at early boot and Secure Boot on
Linux guests, with Windows later. It is written in C, NASM and freestanding C++23 on EDK2, and it
is developed under QEMU/OVMF.

> **Status: early development (0.1.0-dev).** Phase 1 works: the UEFI application, its
> configuration, the boot UI, the Secure Boot audit, chain-loading a guest OS loader and the QEMU
> Ring -2 tooling. The hypervisor itself (VT-x/SVM launch, break-in into a running kernel) is
> **scaffolded, not working yet**. Every status below comes from the verification run described
> in [Verification](#verification).

![Boot tab rendered on the firmware GOP under QEMU/OVMF](docs/ui-reference/boot-tab-qemu.png)

## Features

Status legend: **verified** means implemented, built and run under QEMU/OVMF on the build box.
**In progress** means code or scaffolding exists but it is incomplete or has not been run.
**Planned** means designed only.

### OS support

| Feature | Status |
|---|---|
| Boot a Linux guest's UEFI loader from an ISO/ESP target in `hyperprobe.toml` (chain-load; the guest runs **without** the hypervisor in phase 1) | **verified** with Alpine Linux virt 3.25 (GRUB → kernel → login prompt), see [Example guest OS images](#example-guest-os-images) |
| Linux guests with Secure Boot via shim (Ubuntu, Debian, Fedora, openSUSE, Rocky) | **in progress**: Secure Boot enforcing with lab keys is verified for HyperProbe itself; booting a shim-signed distro under HyperProbe has not been run |
| Guest OS detection from images (host `hyperprobe detect`: ISO/El Torito EFI, loader role GRUB/shim/systemd-boot, signature, SBAT) | **verified** on the Alpine ISO; kernel-version detection on kernel files is implemented but was not run in this verification |
| Guest OS version detection from memory at break-in (OS profiles) | **in progress**: needs the phase 2 hypervisor |
| Running guests under the hypervisor (VT-x / AMD-V, EPT/NPT) | **in progress**: CPU probe verified (SVM under TCG); VMLAUNCH/VMRUN are stubs |
| Windows 11 guests (TPM 2.0, Secure Boot, VBS) | **planned** |

### Embedded & FPGA

None of these run natively under the x86 hypervisor. They are driven by the host tooling through
companion QEMU, a real board over serial/JTAG, or a simulator. See [docs/EMBEDDED.md](docs/EMBEDDED.md)
and [Embedded / FPGA example OS](#embedded--fpga-example-os).

| Feature | Status |
|---|---|
| Embedded target model in `hyperprobe.toml` (`kind`, `arch`, `transport`) and its validation | implemented, unit-tested (host pytest); no boot run |
| U-Boot payloads (`u-boot.bin`, FIT `image.ub`, `boot.scr`) | **planned** (target kinds parse; no viewer or boot yet) |
| Yocto (poky `qemux86-64`/`qemuarm64`/`qemuriscv64`, BSP layers, `.wic`) | **in progress**: `wic` kind + QEMU raw-disk launch path; not run with a Yocto image |
| PetaLinux (AMD/Xilinx BSPs, qemu-xilinx, Ultra96 over JTAG/serial) | **in progress**: `kind = "petalinux"` is parsed and listed by HyperProbe.efi (seen in the Boot tab under QEMU) and validated by the host tools; [`scripts/run-petalinux-qemu.sh`](docs/EMBEDDED.md#petalinux) has only been dry-run, because there is no BSP on the box |
| Torizon OS (Toradex SoMs, companion QEMU or real board) | **planned** |
| Buildroot, Debian arm64/riscv64 | **in progress**: companion `qemu-system-aarch64/riscv64` command builder exists; not run (no aarch64/riscv64 QEMU on the box) |
| LiteX / VexRiscv simulation | **planned** |

### Debugger and break-in

| Feature | Status |
|---|---|
| `[break]` rule parser (rings, symbols, SMI aliases) | **verified** in firmware by the boot self test (built-in rule set) |
| Enforcing break rules on a running guest, break-in hotkey, kernel inspection (tasks, creds, LSM, modules) | **in progress**: needs the phase 2 hypervisor |
| gdb attach to the firmware under QEMU (`scripts/debug-qemu.sh`) | **verified** |
| Memory visualisation (guest physical/virtual maps) | **in progress** |

### Rings & SMM

| Feature | Status |
|---|---|
| Ring -2 under QEMU: per-vCPU SMM flag, TSEG/SMRAM locate, SMRAM dump, SMI handler list with EDK2 GUID names (`scripts/smram-dump.sh`) | **verified** |
| gdb stop at SMI entry (SMBASE+0x8000) | **verified**; single-step to RSM not exercised |
| SMM level 1 on real hardware (SMRR/TSEG lock audit), Ring -3 (CSME/PSP) panel | **in progress**: code paths exist, not run on hardware |
| SMM level 3 (STM) | **planned** |
| AMD SMU telemetry | **in progress**: bare metal only, not verified |

### Secure Boot and TPM

| Feature | Status |
|---|---|
| Secure Boot state audit (SecureBoot/SetupMode/db/dbx/MOK variables), TPM 2.0 presence | **verified** with OVMF secboot + swtpm |
| Lab key chain: PK/KEK/db, signed `HyperProbe.efi`, enrolled OVMF vars (`scripts/sign.sh all`) | **verified**: enforcing boot passes; an unsigned image is refused ("Access Denied") |
| shim/MOK chain view on a real distro boot | **in progress** |

### UI

| Feature | Status |
|---|---|
| Full-screen TUI on the firmware GOP (tabs, header with ring/stage/BS/SB/VT/vCPU, boot targets) | **verified** (screenshot above) |
| Serial log sink | **verified** (all QEMU runs) |
| Raw framebuffer backend after ExitBootServices, serial TUI backend | **in progress** |

### Tooling

| Feature | Status |
|---|---|
| Builds: standalone gcc/NASM/ld (`make build`) and EDK2 DEBUG/RELEASE (`scripts/build.sh edk2`) | **verified** |
| ESP and hybrid ISO images (`make esp`, `make iso`), headless self test (`make smoke`) | **verified** |
| Example OS downloads with official checksum verification (`scripts/fetch-example-os.sh`) | **verified** (Alpine SHA256, Tiny Core MD5) |
| Host unit tests (doctest with ASan/UBSan, pytest), clang-format, clang-tidy, ruff, shellcheck | **verified** |
| VMware Workstation (nested VT-x, debugStub) | **in progress**: scripts only, not run |
| Windows host scripts (`setup/setup-windows.ps1`, `scripts/run-qemu.ps1`) | **in progress**: `setup-windows.ps1` report mode ran on a Windows 10 desktop (PowerShell 6.2.2). `run-qemu.ps1` parses and shows its help but has not booted anything. PSScriptAnalyzer is not installed |

## Architecture

```mermaid
flowchart TB
  subgraph FW["UEFI firmware (OVMF / real board)"]
    BS["HyperProbe.efi"]
  end
  subgraph App["HyperProbe.efi"]
    ASM["NASM: VMX/SVM entry, trampolines"] --> CGLUE["C (EDK2): config, UI, Secure Boot audit, SMM probe, loaders"]
    CGLUE --> CXX["C++23 (kstd, RAII, strong address types): VMM core, backends, break policy, parsers"]
  end
  BS --> App
  App -->|phase 1: chain-load| Loader["Guest loader: shim / GRUB / systemd-boot"]
  App -.->|phase 2: VMRUN / VMLAUNCH| Guest["Guest kernel under the hypervisor"]
  Host["Host tools: Python + bash"] -->|ESP/ISO, keys, OVMF vars| FW
  Host -->|QMP / gdbstub| QEMU["QEMU: Ring -2 SMRAM tooling"]
```

There are three layers: NASM, then C for the EDK2 glue, then freestanding C++23. There are no
exceptions, no RTTI and no global constructors. See [docs/DESIGN.md](docs/DESIGN.md) and
[docs/CODING.md](docs/CODING.md).

## Quick start

```bash
setup/setup-linux.sh            # report toolchain status (add --install to apt-install the missing pieces)
make build                      # _out/HyperProbe.efi
make test                       # host unit tests
make smoke                      # headless boot + self test in QEMU/OVMF (exit 0 = pass)
make run                        # interactive: serial on stdio, GOP window
```

Toolchain details, EDK2, WSL and Windows: [docs/SETUP.md](docs/SETUP.md).

## Running in QEMU

| Command | What it does |
|---|---|
| `scripts/run-qemu.sh` | AMD path: TCG `-cpu EPYC,+svm` (works without KVM) |
| `scripts/run-qemu.sh vmx` | Intel path: KVM nested VMX (needs `/dev/kvm`) |
| `scripts/run-qemu.sh smm` | `q35,smm=on`, guest RAM shared in `/dev/shm` for SMRAM dumps |
| `scripts/sign.sh all && scripts/run-qemu.sh secureboot` | Secure Boot enforcing with lab keys + swtpm TPM 2.0 |
| `scripts/run-qemu.sh --guest alpine.iso --config config/examples/alpine-virt.toml` | boot a guest ISO through HyperProbe |
| `scripts/debug-qemu.sh` | QEMU paused + gdb with HyperProbe helpers |
| `scripts/smram-dump.sh all` | Ring -2: dump TSEG and list SMI handlers ([docs/SMM.md](docs/SMM.md)) |

## Example guest OS images

`scripts/fetch-example-os.sh list` shows the catalogue. `scripts/fetch-example-os.sh NAME...`
downloads into `images/` and verifies each file against the vendor's checksum file (SHA256; MD5
where that is all upstream publishes), deleting it on a mismatch. Entries marked manual are never
downloaded.

**Status**: *verified* = booted through HyperProbe in QEMU/OVMF on the build box; *expected* = a
standard UEFI x86_64 ISO that HyperProbe should chain-load the same way, not tried; *planned* = not
supported yet. SB = boots with Secure Boot enforcing using the Microsoft UEFI CA keys (via shim).

| OS | Download (official) | Arch | Boot mode | fetch name | Status |
|---|---|---|---|---|---|
| Alpine Linux virt | [alpinelinux.org/downloads](https://alpinelinux.org/downloads/) | x86_64 | UEFI, SB no | `alpine-virt` | **verified** (3.25.0: GRUB → kernel 7.3.7 → login on ttyS0) |
| Tiny Core CorePure64 | [Tiny Core downloads (ibiblio mirror)](https://distro.ibiblio.org/tinycorelinux/downloads.html) | x86_64 | BIOS only (no EFI El Torito entry) | `tinycore-pure64` | not bootable via UEFI (checked: ISO has no EFI image) |
| UEFI Shell (pbatard) | [github.com/pbatard/UEFI-Shell](https://github.com/pbatard/UEFI-Shell/releases) | x86_64, aa64, riscv64 | UEFI, SB no | `uefi-shell` | expected |
| Ubuntu 24.04 LTS server / desktop | [server](https://ubuntu.com/download/server) / [desktop](https://ubuntu.com/download/desktop) | x86_64 | UEFI, SB yes | `ubuntu-24.04-server`, `ubuntu-24.04-desktop` | expected |
| Debian netinst | [debian.org/CD/netinst](https://www.debian.org/CD/netinst/) | x86_64 | UEFI, SB yes | `debian-netinst-amd64` | expected |
| Fedora Server / Workstation | [server](https://fedoraproject.org/server/download) / [workstation](https://fedoraproject.org/workstation/download) | x86_64 | UEFI, SB yes | `fedora-server`, `fedora-workstation` | expected |
| Arch Linux | [archlinux.org/download](https://archlinux.org/download/) | x86_64 | UEFI, SB no (ISO not signed) | `arch` | expected |
| openSUSE Tumbleweed | [get.opensuse.org/tumbleweed](https://get.opensuse.org/tumbleweed/) | x86_64 | UEFI, SB yes | `opensuse-tumbleweed` | expected |
| Rocky Linux 10 (minimal / boot) | [rockylinux.org/download](https://rockylinux.org/download) | x86_64 | UEFI, SB yes (shim; RHEL-compatible kernel) | `rocky-10-minimal`, `rocky-10-boot` | expected |
| Windows 11 | [microsoft.com/software-download/windows11](https://www.microsoft.com/software-download/windows11) | x86_64 | UEFI, SB + TPM 2.0 required | manual | planned |
| Buildroot | [buildroot.org/download](https://buildroot.org/download.html) | x86_64 / aarch64 / riscv64 | built locally (`qemu_x86_64_defconfig`) | manual | expected (x86_64), companion (others) |
| Yocto Project poky `qemux86-64` | [Yocto quick build](https://docs.yoctoproject.org/brief-yoctoprojectqs/index.html) | x86_64 | built locally (`.wic`) | manual | in progress (`wic` kind) |
| Debian arm64 / riscv64 | [arm64](https://cdimage.debian.org/debian-cd/current/arm64/iso-cd/) / [riscv64](https://cdimage.debian.org/debian-cd/current/riscv64/iso-cd/) | aarch64 / riscv64 | companion QEMU (`-M virt` + UEFI) | `debian-netinst-arm64`, `debian-netinst-riscv64` | in progress (companion) |
| U-Boot | [docs.u-boot.org](https://docs.u-boot.org/en/latest/) | ARM / RISC-V / x86 | `u-boot.bin`, FIT, `boot.scr`; U-Boot's UEFI | built locally | planned |

### Embedded / FPGA example OS

None of these runs natively under the x86 hypervisor. The run modes are **companion QEMU**
(arm64/riscv64 or qemu-xilinx), **real board** (the remote backend over serial/JTAG) and **LiteX
sim**. All are planned or in progress. Details and the Toradex-on-QEMU note are in
[docs/EMBEDDED.md](docs/EMBEDDED.md#example-embedded--fpga-operating-systems).

| OS / source | Run mode | fetch |
|---|---|---|
| [Torizon OS](https://www.torizon.io/) ([docs](https://developer.toradex.com/torizon/)) | real board; companion QEMU via a Yocto build of Toradex layers | manual (`torizon`) |
| [Toradex Linux BSP](https://developer.toradex.com/linux-bsp/) ([downloads](https://developer.toradex.com/software/toradex-embedded-software/toradex-download-links-torizon-linux-bsp-wince-and-partner-demo-images/)) | real board; companion QEMU via Yocto | manual |
| [AMD/Xilinx PetaLinux and embedded tools](https://www.xilinx.com/support/download/index.html/content/xilinx/en/downloadNav/embedded-design-tools.html) | companion qemu-xilinx or real board over JTAG (Ultra96), see [PetaLinux](docs/EMBEDDED.md#petalinux) | manual (`petalinux`, AMD account) |
| [Ubuntu for AMD boards](https://ubuntu.com/download/amd) | real board | manual |
| [PYNQ](https://www.pynq.io/boards.html) | real board over serial | manual |
| [Ultra96](https://www.96boards.org/product/ultra96/) | real board over JTAG + UART | manual |
| [Linaro DragonBoard 410c](https://releases.linaro.org/96boards/dragonboard410c/) | real board over serial | manual |
| [RocketBoards](https://rocketboards.org/) | real board over serial/JTAG | manual |
| [LiteX](https://github.com/enjoy-digital/litex) / [Linux-on-LiteX-VexRiscv](https://github.com/litex-hub/linux-on-litex-vexriscv) | LiteX sim (Verilator) or FPGA board | manual |
| [Zephyr](https://docs.zephyrproject.org/latest/develop/getting_started/index.html) | companion QEMU or real board | manual |
| [FreeRTOS](https://www.freertos.org/) | companion QEMU or real board | manual |
| [OpenWrt](https://openwrt.org/downloads) | companion QEMU (armsr/armv8 EFI image) | `openwrt-armsr-armv8` |
| [balenaOS](https://www.balena.io/os) | real board | manual |
| [Raspberry Pi OS](https://www.raspberrypi.com/software/) | real board over serial | `raspios-lite-arm64` |

## Verification

The last full run on the build box (Debian 13, QEMU 10.0.13 TCG, OVMF 2025.02, gcc 14.2, NASM
2.16.03, EDK2 edk2-stable202411) covered: clean standalone and EDK2 DEBUG/RELEASE builds, host
tests, clang-format, clang-tidy, ruff, shellcheck, docs link check, svm and secureboot smoke tests,
an ISO boot, the negative Secure Boot test, `smm` + `smram-dump.sh`, gdb attach and the SMI-entry
stop, and the Alpine boot. The following were **not verified**: KVM/VT-x (no `/dev/kvm` access),
VMware, real hardware, Windows host scripts, the CI run on GitHub, and every embedded boot. The
CI workflow is [.github/workflows/ci.yml](.github/workflows/ci.yml).

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md). Next up is phase 2: launching the guest under SVM/VT-x
with NPT/EPT, then break-in and kernel inspection.

## Project name

The project is **HyperProbe**. The planned public repository is
`github.com/mayday5000/HyperProbe`, which has not been created yet. The display name, repository
slug and owner are recorded in [project.env](project.env). `scripts/set-project-name.sh <Name>
[slug] [owner]` rewrites the README/CONTRIBUTING/SECURITY/CHANGELOG/pyproject/.github URLs and
name markers in one step. Code identifiers (`HyperProbePkg`, `Hp*`/`HP_*`, `hp::`,
`HyperProbe.efi`, `hyperprobe.toml`) also carry the name.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and
[SECURITY.md](SECURITY.md). This is a research and debugging tool. Run it in VMs or on lab machines.

## License

HyperProbe is released under the MIT License, Copyright (c) 2026 Damian Andres Ulanowicz.
The full text is in [LICENSE](LICENSE).

Two third-party components are bundled in the tree: the Terminus font (SIL OFL 1.1; licence
text in [`docs/licenses/OFL-1.1-Terminus.txt`](docs/licenses/OFL-1.1-Terminus.txt)) used for the
firmware UI, and doctest (MIT, host unit tests only). Build and run dependencies, and sources
consulted as ideas only (no code copied), are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
