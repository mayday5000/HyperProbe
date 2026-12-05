# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it reaches 1.0.

## [Unreleased]

## [0.1.0-dev] - 2026-12-05

First public preview (phase 1: bootable skeleton). Early development: the hypervisor does not
launch guests yet.

### Changed

- The project is named HyperProbe. The name is applied throughout: the package, binary
  (`HyperProbe.efi`), config (`hyperprobe.toml`), C/C++ prefixes (`Hp*`, `HP_*`, `hp::`), the
  Python package (`hyperprobe_tools`), scripts, CI and docs.

### Added

- `kind = "petalinux"` targets (qemu-xilinx or board over JTAG), `scripts/run-petalinux-qemu.sh`.
- `scripts/fetch-example-os.sh` with checksum verification against vendor checksum files.
- README Features with verified / in progress / planned status, example guest OS tables.
- UEFI application `HyperProbe.efi` built two ways: standalone Makefile (gcc/g++ + NASM + GNU ld)
  and EDK2 (`HyperProbePkg`, GCC5), both with `-Werror`.
- Layered code base: NASM low layer (CPU/VMX/SVM wrappers, VM-exit trampolines, exception stubs,
  AP trampoline), C UEFI glue, freestanding C++23 core library (`HyperProbeCxxLib`) with the in-house
  `kstd` (span, expected/Result, optional, unique_ptr with pool/page/DMA deleters, containers,
  strong address types, RAII guards).
- VT-x and SVM backends behind a compile-time `ArchBackend` concept (CRTP), consteval exit-dispatch
  table, VMCS builder, stage machine, `[break]` rule parser for rings 3/0/-1/-2/-3.
- `hyperprobe.toml` configuration, boot policy (auto boot vs UI with reason), crash-loop counter.
- zensmu-style UI with GOP, EFI console, raw framebuffer and serial backends; header with ring
  context, stage strip and BS/SB/VT/vCPU/OS/exits badges.
- Secure Boot audit (PK/KEK/db/dbx/MOK/SBAT, TPM event log), memory viewer (page walk, hexdump,
  UEFI memory map), guest OS detection, SMM/CSME/PSP status, AMD SMU telemetry (read-only).
- Built-in self test (`[debug] selftest = true`) reporting through QEMU `isa-debug-exit`.
- Python host tooling: ESP (FAT) and hybrid El Torito ISO images, Secure Boot lab keys and signing,
  OVMF variable stores, QEMU launcher and smoke test, SMRAM dump/parse, VMware `.vmx` generator.
- bash and PowerShell wrappers (`scripts/`, `setup/`), gdb scripts, host unit tests (doctest with
  ASan/UBSan) and pytest suites, GitHub Actions workflows.
- Documentation: README, DESIGN, ROADMAP, CODING, SETUP, UI, SMM, EMBEDDED.

[Unreleased]: https://github.com/mayday5000/HyperProbe/compare/v0.1.0-dev...HEAD
[0.1.0-dev]: https://github.com/mayday5000/HyperProbe/releases/tag/v0.1.0-dev
