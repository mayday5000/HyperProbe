# Embedded targets

HyperProbe's debugger and UI are not x86-only ideas. The `[target.*]` table in `hyperprobe.toml`
already describes non-native targets, which are executed by the **host tooling** instead of
HyperProbe.efi. This document sets the phases for that work. Inspiration and test rig:
[mayday5000/UefiSecureVault-Suite](https://github.com/mayday5000/UefiSecureVault-Suite) (MIT, the
author's own project: OVMF + swtpm + Secure Boot keys + isa-debug-exit + pytest).

## Target / transport model

| kind | arch | transport | executed by |
|---|---|---|---|
| `iso`, `efi`, `kernel` | x86_64 | native | HyperProbe.efi (guest under VT-x/SVM) |
| `wic` | any | raw disk image | QEMU via `tools/hyperprobe_tools qemu` |
| `qemu` | aarch64, riscv64 | gdb-remote (`-s`), QMP | host tooling |
| `fit`, `uboot`, `dtb` | ARM/RISC-V | U-Boot payloads | host tooling + board |
| `remote` | e.g. armv7 (Zynq/PetaLinux) | UART + JTAG (OpenOCD) | host tooling |
| `sim` | riscv32 (LiteX/Verilator) | gdb-remote | host tooling |
| `petalinux` | aarch64 (ZynqMP, e.g. Ultra96) | `mode = "qemu"`: qemu-xilinx gdbstub; `mode = "board"`: JTAG (xsdb/hw_server) + UART | host tooling ([PetaLinux](#petalinux)) |

`python3 -m hyperprobe_tools config config/hyperprobe.toml` lists each target with its kind,
architecture and transport.

None of these run natively under the x86 hypervisor: an Arm or RISC-V kernel cannot execute on
an x86 CPU, so HyperProbe.efi only lists them. Status today: the config model and its validation
are implemented and tested; `qemu.py` has a command builder for the aarch64/riscv64 companions,
but no companion boot has been run on the build box yet (it has no `qemu-system-aarch64`), so
every embedded path is **in progress**, not supported.

## Phases

| Phase | Goal | Deliverables |
|---|---|---|
| **0 — model** (done) | Describe embedded targets in the same config | `[target.*]` kinds/arch/transport, validation in `tools/hyperprobe_tools/config.py`, firmware parses and ignores non-native kinds |
| **1 — QEMU companions** | Boot aarch64/riscv64 under QEMU with the same scripts | `qemu.py` aarch64/riscv64 machines (virt + EDK2 ArmVirt/RISC-V firmware), serial/earlycon capture, gdb-remote attach |
| **2 — boot chain view** | Same UI concepts for U-Boot/FIT/DT | DT viewer (FDT parser in C++, host-tested), U-Boot environment panel, FIT image signature view (trust chain like Secure Boot audit) |
| **3 — real boards** | UART + JTAG remote targets | OpenOCD transport, symbol loading (vmlinux/u-boot ELF), BSP profiles (versioned like OS profiles) |
| **4 — simulators / CI** | Hardware-free regression | LiteX/Verilator sim targets, pytest + isa-debug-exit-style exit codes on every transport (UefiSecureVault-Suite pattern) |

## Reused pieces

- Parsers (ELF, DT, profiles) live in `HyperProbeCxxLib` and are host-testable, so the host tooling
  and the firmware share the logic.
- The `[break]` vocabulary maps onto gdb-remote breakpoints for non-native targets
  (`ring0 = "symbol:start_kernel"` works the same way).
- Secure Boot lab tooling (keys, ESL/auth, signing) applies to U-Boot UEFI and EDK2 on ARM.

## Example embedded / FPGA operating systems

How each one would be exercised by HyperProbe's host tooling. "Companion QEMU" means
`qemu-system-aarch64`/`riscv64` (or AMD's qemu-xilinx) driven by the same scripts; "real board"
means the remote backend over serial/JTAG; "LiteX sim" means a Verilator simulation. All are
**planned / in progress**; none has been booted from HyperProbe yet.

| OS / source | Typical arch | How it runs with HyperProbe |
|---|---|---|
| [Torizon OS](https://www.torizon.io/) ([docs](https://developer.toradex.com/torizon/)) | aarch64 (Toradex SoMs) | real board over serial/JTAG; companion QEMU via a Yocto build (below) |
| [Toradex BSP](https://developer.toradex.com/linux-bsp/) ([downloads](https://developer.toradex.com/software/toradex-embedded-software/toradex-download-links-torizon-linux-bsp-wince-and-partner-demo-images/)) | aarch64 / armv7 | real board; companion QEMU via Yocto |
| [AMD/Xilinx PetaLinux and embedded tools](https://www.xilinx.com/support/download/index.html/content/xilinx/en/downloadNav/embedded-design-tools.html) | aarch64 (ZynqMP/Versal), armv7 (Zynq-7000) | companion qemu-xilinx or real board over JTAG; see [PetaLinux](#petalinux) |
| [Ubuntu for AMD boards](https://ubuntu.com/download/amd) | aarch64 | real board; companion QEMU (generic arm64 parts) |
| [PYNQ](https://www.pynq.io/boards.html) | aarch64 / armv7 | real board over serial |
| [Ultra96](https://www.96boards.org/product/ultra96/) | aarch64 (ZU3EG) | real board over JTAG + UART (PetaLinux BSP) |
| [Linaro DragonBoard 410c releases](https://releases.linaro.org/96boards/dragonboard410c/) | aarch64 | real board over serial |
| [RocketBoards (Intel/Altera SoC FPGA)](https://rocketboards.org/) | armv7 / aarch64 | real board over serial/JTAG |
| [LiteX](https://github.com/enjoy-digital/litex) | riscv32 / riscv64 soft cores | LiteX sim (Verilator) or FPGA board |
| [Linux-on-LiteX-VexRiscv](https://github.com/litex-hub/linux-on-litex-vexriscv) | riscv32 | LiteX sim or FPGA board |
| [Zephyr](https://docs.zephyrproject.org/latest/develop/getting_started/index.html) | many (incl. qemu_cortex_a53, qemu_riscv64) | companion QEMU or real board |
| [FreeRTOS](https://www.freertos.org/) | many MCUs; QEMU demos | companion QEMU or real board (JTAG) |
| [OpenWrt](https://openwrt.org/downloads) | aarch64 (armsr/armv8 EFI image), others | companion QEMU (`fetch-example-os.sh openwrt-armsr-armv8`) |
| [balenaOS](https://www.balena.io/os) | aarch64 / armv7 boards | real board over serial |
| [Raspberry Pi OS](https://www.raspberrypi.com/software/) | aarch64 | real board over serial (`fetch-example-os.sh raspios-lite-arm64` downloads the image) |

**Toradex in QEMU.** Toradex's Yocto layers are ordinary Yocto layers (sources on
[git.toradex.com](https://git.toradex.com/), for example
[meta-toradex-bsp-common](https://git.toradex.com/cgit/meta-toradex-bsp-common.git/)). For the
companion path, build Toradex's distro and image recipes for poky's `qemuarm64` machine instead
of a SoM machine. Hardware-specific recipes (GPU, VPU, M4 firmware) will not apply there. This
has not been tried on the build box.

## PetaLinux

PetaLinux is AMD's (formerly Xilinx) Yocto-based tool for building embedded Linux for Zynq-7000,
Zynq UltraScale+ MPSoC (for example Ultra96 and ZCU102), Versal and MicroBlaze designs.

**Status in HyperProbe: in progress.** The target kind, config validation and a wrapper script are
in the tree. Nothing has been booted, because the box has no PetaLinux install or BSP (downloads
need an AMD account).

### Flow

1. Install the PetaLinux tools from the AMD download page (account required) on a supported host,
   then `source <install>/settings.sh`.
2. Create a project from the board BSP (`.bsp`, for example the Avnet Ultra96-V2 or ZCU102 BSP):
   `petalinux-create -t project -s <board>.bsp` (newer releases: `petalinux-create project -s`).
3. Optionally import a hardware design (`.xsa` from Vivado), then `petalinux-config` and
   `petalinux-build`.
4. The artefacts in `<project>/images/linux/` are:
   - `BOOT.BIN`: FSBL + PMU firmware + bitstream + ATF + U-Boot. Create it with
     `petalinux-package --boot`.
   - `image.ub`: FIT image with the kernel, device tree and optionally the initramfs.
   - `boot.scr`: U-Boot script.
   - `rootfs.*`: cpio/ext4/tar root filesystem.
   - `vmlinux` and `u-boot.elf`: symbols for gdb.
5. `petalinux-boot --qemu --kernel` (or `--u-boot`) boots the project on AMD's
   [qemu-xilinx](https://github.com/Xilinx/qemu) fork. On ZynqMP it runs the Cortex-A53 machine
   and a MicroBlaze PMU instance in co-simulation, which is why stock `qemu-system-aarch64` is
   not a drop-in replacement. Newer releases also accept the sub-command form
   (`petalinux-boot qemu --kernel`).
6. On a real board: `petalinux-boot --jtag --u-boot --hw_server-url <host>:3121` loads the images
   through `hw_server`/`xsdb`, and the console is on the board's USB-UART.

### HyperProbe wiring

```toml
[target.ultra96-petalinux-qemu]
kind = "petalinux"
mode = "qemu"            # qemu | board
boot = "kernel"          # kernel | u-boot
project = "~/petalinux/ultra96v2"
qemu_binary = ""         # optional explicit qemu-xilinx binary

[target.ultra96-board]
kind = "petalinux"
mode = "board"
boot = "u-boot"
project = "~/petalinux/ultra96v2"
hw_server = "localhost:3121"
uart = "/dev/ttyUSB1"
```

- `tools/hyperprobe_tools/config.py` validates these keys: `project` or `images` is required,
  `mode`/`boot` must take the values above, and `mode = "board"` needs `uart`. The defaults are
  `arch = "aarch64"` and a transport of `gdb` (qemu) or `uart+jtag` (board).
- HyperProbe.efi recognises `kind = "petalinux"` and lists it as a non-native target.
- `scripts/run-petalinux-qemu.sh [--kernel|--u-boot] [--prebuilt N] [--gdb PORT] [--jtag HOST:PORT] [--dry-run] PROJECT`
  picks the flag or sub-command syntax of the installed `petalinux-boot`. For QEMU it adds
  `--qemu-args "-gdb tcp::PORT"`, so `gdb-multiarch` can attach with `vmlinux` symbols. With
  `--jtag` it boots the board through hw_server. The script is shellcheck-clean and its
  `--dry-run` output was checked. **It has not been run against a real project.**
- `scripts/fetch-example-os.sh` lists PetaLinux as a manual entry and never downloads it: you
  supply the installer and BSP yourself.

### Host requirements

Each PetaLinux release supports a specific list of host distributions, given in
[UG1144](https://docs.amd.com/r/en-US/ug1144-petalinux-tools-reference-guide) under "Installation
Requirements". Check the UG1144 edition that matches your release. The author's Yocto host is
Ubuntu 22.04. Check that release against the UG1144 list before installing; the installer refuses
to run as root.

### PetaLinux → EDF (verified from AMD pages, 2026-12-05)

- AMD's [embedded software downloads page](https://www.amd.com/en/support/downloads/adaptive-socs-and-fpgas/embedded-software.html)
  states that the PetaLinux tools and BSPs "have been superseded by the AMD Embedded Development
  Framework (EDF) Yocto Project based tooling and images first released with the AMD Vivado Design
  Suite version 2025.1". It also says PetaLinux is on a pathway to retirement.
- The [EDF page](https://www.amd.com/en/products/software/adaptive-socs-and-fpgas/embedded-software/embedded-development-framework.html)
  describes EDF as a Yocto-based framework that replaces the PetaLinux tooling and flows. EDF
  releases are named YY.MM; EDF 25.05 goes with Vivado 2025.1.
- An AMD community forum post quotes PetaLinux 2025.2 warning that it is scheduled for deprecation
  in the 2026.2 release. That is a forum source, not a formal notice.
- Classic MicroBlaze is not supported by EDF.

Plan: keep `kind = "petalinux"` for existing projects and add an EDF/Yocto flavour later. For
EDF, the same artefacts come from `bitbake` and run on qemu-xilinx through `runqemu`. Tracked in
[ROADMAP](ROADMAP.md).
