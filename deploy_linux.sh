#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# deploy_linux.sh - Idempotent environment preparation for HyperProbe.
#
# Detects tools and libraries that are already installed and installs only
# what is missing. Safe to re-run.
#
# Covers the standalone build, host tests, and the QEMU/OVMF labs.

set -euo pipefail

log() { printf '[deploy] %s\n' "$*"; }

need_cmd() { command -v "$1" >/dev/null 2>&1; }

pkg_installed() { dpkg -s "$1" >/dev/null 2>&1; }

install_pkg() {
    local pkg="$1"
    if pkg_installed "$pkg"; then
        log "package $pkg already installed"
        return 0
    fi
    log "installing $pkg"
    sudo apt-get install -y "$pkg"
}

log "HyperProbe environment preparation (Linux)"

if ! need_cmd apt-get; then
    log "apt-get not found; this script targets Debian/Ubuntu"
    exit 1
fi

sudo apt-get update -qq

# Build toolchain and host test libraries (Capstone, hivex, pytest).
for pkg in build-essential gcc g++ make nasm binutils python3 python3-pip python3-pytest libcapstone-dev libhivex-dev git; do
    install_pkg "$pkg"
done

# Optional Python registry hive parser used by tests/python/test_bcd_registry.py.
if ! python3 -c "import Registry" >/dev/null 2>&1; then
    log "installing python-registry via pip"
    python3 -m pip install --quiet python-registry || log "python-registry pip install skipped"
fi

# Labs: QEMU system emulation and OVMF firmware.
for pkg in qemu-system-x86 ovmf; do
    install_pkg "$pkg"
done

log "Toolchain:"
gcc --version | head -1
g++ --version | head -1
nasm --version | head -1
python3 --version

if need_cmd qemu-system-x86_64; then
    log "qemu-system-x86_64: $(qemu-system-x86_64 --version | head -1)"
else
    log "qemu-system-x86_64 still missing after install"
fi

if [[ -f /usr/share/OVMF/OVMF_CODE.fd || -f /usr/share/ovmf/OVMF_CODE.fd ]]; then
    log "OVMF firmware present"
else
    log "OVMF firmware not found; labs will report this when run"
fi

log "Environment ready."
log "  make          # build HyperProbe.efi"
log "  make test     # host unit tests"
log "  scripts/labs/fetch-debian.sh && scripts/labs/run-lab.sh debian"
exit 0
