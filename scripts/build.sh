#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# build.sh - build HyperProbe.efi.
#
# Usage: scripts/build.sh [make|edk2] [DEBUG|RELEASE|NOOPT]
#   make  standalone gcc/g++ + nasm + GNU ld (i386pep)  -> _out/HyperProbe.efi
#   edk2  EDK2 reference build (GCC5 toolchain)          -> $WORKSPACE/Build/HyperProbePkg/<T>_GCC5/X64/HyperProbe.efi
#
# Environment:
#   EDK2       EDK2 checkout (default ../edk2)
#   WORKSPACE  EDK2 build workspace (default _edk2ws)
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

usage() { hp_usage; }

mode="${1:-make}"
target="${2:-DEBUG}"
case "$mode" in
  -h|--help) usage; exit 0 ;;
  make)
    make -C "$HP_ROOT" -j"$(nproc)" build ;;
  edk2)
    edk2="${EDK2:-$HP_ROOT/../edk2}"
    [ -f "$edk2/edksetup.sh" ] || hp_die "EDK2 not found at $edk2 (set EDK2=..., see docs/SETUP.md)"
    export WORKSPACE="${WORKSPACE:-$HP_ROOT/_edk2ws}" PACKAGES_PATH="$edk2:$HP_ROOT"
    mkdir -p "$WORKSPACE"
    cd "$edk2"
    # edksetup.sh reads unset variables; relax -u only while sourcing it.
    set +u
    # shellcheck disable=SC1091
    . ./edksetup.sh BaseTools >/dev/null
    set -u
    [ -x "$edk2/BaseTools/Source/C/bin/GenFw" ] || make -C "$edk2/BaseTools" -j"$(nproc)"
    build -p HyperProbePkg/HyperProbePkg.dsc -a X64 -t GCC5 -b "$target" -n "$(nproc)"
    ls -l "$WORKSPACE/Build/HyperProbePkg/${target}_GCC5/X64/HyperProbe.efi" ;;
  *) usage; exit 2 ;;
esac
