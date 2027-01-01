<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Author: Damian Andres Ulanowicz -->
# Setup

`setup/setup-linux.sh` reports what is installed and what is missing, and changes nothing by
default. `--install` apt-installs the missing packages and pip-installs the Python tools.
`setup/setup-windows.ps1` is the Windows equivalent (report only unless `-Install`; it has not
been run yet).

## Toolchain status (build box, 2026-12-05)

| Tool | Version | Used for | Status |
|---|---|---|---|
| gcc / g++ | 14.2 | standalone build (`-std=c++23`), host tests with ASan/UBSan | present |
| GNU ld (`i386pep`) | 2.44 | PE32+ link for `HyperProbe.efi` | present |
| NASM | 2.16.03 | `Arch/X64/*.nasm` | present |
| EDK2 | edk2-stable202411 | reference build (`scripts/build.sh edk2 DEBUG|RELEASE`) | cloned at `$EDK2` (default `../edk2`) |
| QEMU | 10.0.13 | `qemu-system-x86_64` TCG; `-cpu EPYC,+svm` | present |
| OVMF | 2025.02 (Debian) | `OVMF_CODE_4M.fd`, `OVMF_CODE_4M.secboot.fd` (SMM) | present |
| swtpm / swtpm-tools | 0.7.1 | TPM 2.0 for the secureboot variant | present |
| sbsigntool | 0.9.4 | signing `HyperProbe.efi` with the lab db key | present |
| python3-virt-firmware | Debian package | writing PK/KEK/db into OVMF vars | present |
| Python | 3.13.5 | `tools/` | present |
| pytest / ruff / shellcheck-py | 9.2.0 / 0.17.6 / 0.11.0 | tests and lint (pip `--user`) | present |
| clang-format / clang-tidy | 19.1.7 | `make format-check`, `make tidy` | present |
| gdb | 16.3 | `scripts/debug-qemu.sh`, SMM stepping | present |
| clang / lld | — | optional CLANGPDB EDK2 toolchain | not installed |
| pwsh + PSScriptAnalyzer | — | Windows scripts lint | not installed |
| act + docker | — | running the GitHub workflow locally | not installed (the CI steps are replicated by hand instead) |
| `/dev/kvm` | — | `vmx` variant (nested VT-x) | no access on the box |
| qemu-system-aarch64 / riscv64 | — | embedded companion QEMU | not installed |

Debian/Ubuntu packages installed by `setup/setup-linux.sh --install`: `build-essential g++
uuid-dev iasl nasm git python3 python3-venv python3-pip qemu-system-x86 ovmf gdb openssl
sbsigntool efitools swtpm swtpm-tools clang-format clang-tidy shellcheck python3-virt-firmware`,
plus pip `pytest ruff`. ESP and ISO images are written by the pure-Python `tools/hyperprobe_tools`,
so mtools and xorriso are not needed. Use the Debian `python3-virt-firmware` package rather than
pip `virt-firmware`: the pip build needs `crypt_r` headers and failed on Debian 13.

## Linux

```bash
setup/setup-linux.sh --install
make build test lint
make smoke
```

## EDK2

```bash
git clone --depth 1 -b edk2-stable202411 https://github.com/tianocore/edk2.git
(cd edk2 && git submodule update --init --depth 1)
make -C edk2/BaseTools -j"$(nproc)"
EDK2=$PWD/edk2 scripts/build.sh edk2 DEBUG     # or RELEASE
```

`scripts/build.sh edk2` links `HyperProbePkg` into a private workspace (`_edk2ws`). The EDK2 tree
itself is never modified.

## WSL2 and Windows

- WSL2 (Ubuntu): same as Linux. TCG works everywhere. Nested KVM in WSL2 requires
  `nestedVirtualization=true` in `.wslconfig` and hardware support.
- Windows: `setup\setup-windows.ps1` reports on QEMU for Windows, NASM, Python and the optional
  Visual Studio/EDK2 MSFT toolchain. `scripts\run-qemu.ps1 -Variant svm|smm|secureboot [-Smoke]`
  boots the image built on Linux/WSL. Status: the `setup-windows.ps1` report ran on the
  author's desktop, and both scripts parse without errors. `run-qemu.ps1` has not booted anything:
  the installed QEMU 3.1-rc2 is too old, and a current build is needed. PSScriptAnalyzer was not
  available.
- VMware Workstation: a VM with "Virtualize Intel VT-x/EPT" enabled is the intended way to run
  the VT-x backend on an Intel host. `scripts/debug-vmware.sh` documents the debugStub settings.
  **Not verified.**

## Running CI locally

`act` needs docker, which the build box does not have. These commands replicate the jobs in
`.github/workflows/ci.yml`:

```bash
make clean build check           # build
EDK2=... scripts/build.sh edk2 DEBUG && EDK2=... scripts/build.sh edk2 RELEASE   # edk2
make test                        # test (doctest + ASan/UBSan, pytest)
make lint tidy                   # lint
make smoke iso                   # smoke
make docs-check                  # docs (lychee for external links runs in CI only)
```
