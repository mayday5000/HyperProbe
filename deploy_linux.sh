#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Author: Damian Andres Ulanowicz
#
# deploy_linux.sh - Idempotent environment preparation for HyperProbe.
#
# Installs (if missing) the toolchain required to build the standalone
# PE32+ EFI application and the host unit tests:
#   gcc, g++, make, nasm, binutils (ld), python3, git
#
# Safe to re-run; packages already present are left untouched.
# Tested on Ubuntu 22.04 / 24.04 and Debian 12.

set -euo pipefail

log() { printf '[deploy] %s\n' "$*"; }

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        return 1
    fi
    return 0
}

install_pkg() {
    local pkg="$1"
    if dpkg -s "$pkg" >/dev/null 2>&1; then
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

for pkg in build-essential gcc g++ make nasm binutils python3 python3-pip git; do
    install_pkg "$pkg"
done

log "Toolchain versions:"
gcc --version | head -1
g++ --version | head -1
nasm --version | head -1
python3 --version

log "Environment ready. Build with: make"
log "Run host tests with: make test"
exit 0
