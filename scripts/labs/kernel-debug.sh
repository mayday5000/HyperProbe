#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# kernel-debug.sh - labs for a Windows or Linux kernel debug session.
#
# Usage:
#   scripts/labs/kernel-debug.sh windows /path/to/Windows.iso
#   scripts/labs/kernel-debug.sh linux
#
# Captures serial to _out/labs/<name>-kernel.serial.log.
# The UI then offers the NT structure window (Windows) or the Linux
# banner / task list (Linux). See F1 help.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
KIND="${1:-linux}"

case "$KIND" in
  windows)
    ISO="${2:-}"
    if [[ -z "$ISO" || ! -f "$ISO" ]]; then
      echo "usage: $0 windows /path/to/Windows.iso" >&2
      exit 1
    fi
    mkdir -p "${ROOT}/_out/labs"
    cp -f "$ISO" "${ROOT}/_out/labs/windows.iso"
    exec "${ROOT}/scripts/labs/run-lab.sh" windows-kernel "${ROOT}/_out/labs/windows.iso"
    ;;
  linux)
    if [[ ! -f "${ROOT}/_out/labs/debian-mini.iso" ]]; then
      "${ROOT}/scripts/labs/fetch-debian.sh"
    fi
    exec "${ROOT}/scripts/labs/run-lab.sh" linux-kernel
    ;;
  *)
    echo "usage: $0 windows /path/to/Windows.iso | linux" >&2
    exit 1
    ;;
esac
