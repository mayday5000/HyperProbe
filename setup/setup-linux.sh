#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# setup-linux.sh - check (default) or install (--install) the HyperProbe toolchain
# on Debian/Ubuntu or WSL.
#
# Usage: setup/setup-linux.sh [--install]
#   (no args)   report only; changes nothing
#   --install   apt-get the small packages, pip --user the Python dev tools, and clone
#               EDK2 ($EDK2_TAG, ~1 GB with submodules) if it is not present
#
# Based on the setup notes of the Intel/UEFI hypervisor course (WSL Ubuntu,
# build-essential uuid-dev iasl nasm, VS Code Remote-WSL), updated to
# edk2-stable202411, a C++23 compiler, QEMU+OVMF+swtpm for the SMM/Secure Boot
# lab, and the lint/test tools used by CI.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
install=0
case "${1:-}" in
  --install) install=1 ;;
  -h|--help) sed -n '5,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  "") ;;
  *) echo "unknown option '$1'" >&2; exit 2 ;;
esac
edk2_tag="${EDK2_TAG:-edk2-stable202411}"
edk2="${EDK2:-$root/../edk2}"
apt_pkgs=(build-essential g++ uuid-dev iasl nasm git python3 python3-venv python3-pip qemu-system-x86 ovmf
          gdb openssl sbsigntool efitools swtpm swtpm-tools clang-format clang-tidy shellcheck
          python3-virt-firmware)
pip_pkgs=(pytest ruff)   # OVMF VARS enrolment uses apt python3-virt-firmware (pip build needs crypt_r)

ok()   { printf '  \033[32mOK\033[0m   %s\n' "$*"; }
miss() { printf '  \033[33mMISS\033[0m %s\n' "$*"; }
# check LABEL CMD... - print OK/MISS depending on the exit status of CMD.
check() {
  local label="$1"; shift
  if "$@" >/dev/null 2>&1; then ok "$label"; else miss "$label"; fi
}

echo "== host"
uname -a
if grep -qi microsoft /proc/version 2>/dev/null; then
  echo "  running under WSL ($(grep -o 'WSL2' /proc/version || echo WSL1))"
fi

echo "== commands"
for c in gcc g++ ld make nasm iasl python3 git qemu-system-x86_64 gdb sbsign openssl swtpm clang-format shellcheck; do
  check "$c" command -v "$c"
done
check "GNU ld supports i386pep (standalone Makefile build)" sh -c 'ld -V | grep -q i386pep'
check "g++ supports -std=c++23" sh -c 'g++ -std=c++23 -E -x c++ /dev/null'

echo "== firmware"
for f in /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE_4M.secboot.fd /usr/share/OVMF/OVMF_VARS_4M.ms.fd; do
  check "$f" test -f "$f"
done

echo "== virtualization"
if [ -e /dev/kvm ]; then
  check "/dev/kvm readable+writable (needed for the vmx variant)" test -r /dev/kvm -a -w /dev/kvm
  for m in kvm_intel kvm_amd; do
    p="/sys/module/$m/parameters/nested"
    if [ -f "$p" ]; then echo "  $m nested=$(cat "$p")"; fi
  done
else
  miss "/dev/kvm (TCG only: the SVM path via -cpu EPYC,+svm works; VT-x needs KVM nested or VMware)"
fi
if grep -qw svm /proc/cpuinfo; then echo "  CPU: AMD SVM"; fi
if grep -qw vmx /proc/cpuinfo; then echo "  CPU: Intel VMX"; fi

echo "== EDK2 (optional: the standalone 'make' build works without it)"
check "$edk2" test -f "$edk2/edksetup.sh"

echo "== python"
python3 - <<'PY'
import importlib.util
import sys

print("  python", sys.version.split()[0], "(>= 3.8 required)")
for mod, why in (("pytest", "tests"), ("ruff", "lint"), ("pycdlib", "optional"),
                 ("cryptography", "optional"), ("pefile", "optional")):
    state = "OK  " if importlib.util.find_spec(mod) else "--  "
    print("  %s %s (%s)" % (state, mod, why))
PY

if [ $install = 1 ]; then
  echo "== installing"
  sudo apt-get update
  sudo apt-get install -y "${apt_pkgs[@]}"
  python3 -m pip install --user "${pip_pkgs[@]}"
  if [ ! -f "$edk2/edksetup.sh" ]; then
    echo "cloning $edk2_tag into $edk2 (~1 GB)"
    git clone -b "$edk2_tag" --depth 1 --recurse-submodules --shallow-submodules https://github.com/tianocore/edk2 "$edk2"
    make -C "$edk2/BaseTools" -j"$(nproc)"
  fi
  if ! grep -q "add-auto-load-safe-path $root" ~/.gdbinit 2>/dev/null; then
    echo "add-auto-load-safe-path $root" >> ~/.gdbinit
  fi
else
  echo
  echo "report only. To install: $0 --install"
  echo "  apt: ${apt_pkgs[*]}"
  echo "  pip: ${pip_pkgs[*]}"
fi
