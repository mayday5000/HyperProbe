#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# run-lab.sh - boot a HyperProbe lab under QEMU/OVMF with a per-run FAT ESP
# and writable OVMF_VARS copy, capturing serial + console logs.
#
# Usage:
#   scripts/labs/run-lab.sh debian
#   scripts/labs/run-lab.sh windows /path/to/Windows.iso
#   scripts/labs/run-lab.sh efi-stub
#   scripts/labs/run-lab.sh intel-smram | amd-smram
#   scripts/labs/run-lab.sh esp-binaries | nvram-keys | db-analyzer | bcd-analyzer
#   scripts/labs/run-lab.sh windows-kernel /path/to/Windows.iso | linux-kernel
#
# Captures:
#   _out/labs/<name>.serial.log
#   _out/labs/<name>.console.log
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${ROOT}/_out/labs"
mkdir -p "$OUT"

NAME="${1:-debian}"
ISO="${2:-}"

QEMU="${QEMU:-qemu-system-x86_64}"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE.fd}"
OVMF_VARS_SRC="${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS.fd}"

if ! command -v "$QEMU" >/dev/null 2>&1; then
    echo "[lab] qemu-system-x86_64 not found. Run ./deploy_linux.sh first." >&2
    exit 1
fi
if [[ ! -f "$OVMF_CODE" || ! -f "$OVMF_VARS_SRC" ]]; then
    echo "[lab] OVMF firmware not found at $OVMF_CODE / $OVMF_VARS_SRC. Run ./deploy_linux.sh first." >&2
    exit 1
fi

SERIAL="${OUT}/${NAME}.serial.log"
CONSOLE="${OUT}/${NAME}.console.log"
VARS_RUN="${OUT}/${NAME}.vars.fd"
ESP_IMG="${OUT}/${NAME}.esp.img"
cp -f "$OVMF_VARS_SRC" "$VARS_RUN"
: >"$SERIAL"
: >"$CONSOLE"

MACHINE="q35,accel=tcg"
CPU_ARGS=()
EXTRA=()
LAB_CFG="${ROOT}/config/labs/${NAME}.toml"

case "$NAME" in
    debian)
        LAB_CFG="${ROOT}/config/labs/debian-guest.toml"
        ISO="${ISO:-${ROOT}/_out/labs/debian-mini.iso}"
        EXTRA+=(-cdrom "$ISO" -boot d)
        ;;
    windows)
        if [[ -z "$ISO" || ! -f "$ISO" ]]; then
            echo "[lab] pass a Windows ISO path: scripts/labs/run-lab.sh windows /path/Win.iso" >&2
            exit 1
        fi
        EXTRA+=(-cdrom "$ISO" -boot d)
        ;;
    efi-stub)
        ;;
    esp-binaries|nvram-keys|db-analyzer|bcd-analyzer)
        MACHINE="q35,smm=on,accel=tcg"
        ;;
    intel-smram)
        MACHINE="q35,smm=on,accel=tcg"
        CPU_ARGS+=(-cpu Skylake-Client)
        ;;
    amd-smram)
        MACHINE="q35,smm=on,accel=tcg"
        CPU_ARGS+=(-cpu EPYC,+svm)
        ;;
    linux-kernel)
        ISO="${ISO:-${ROOT}/_out/labs/debian-mini.iso}"
        EXTRA+=(-cdrom "$ISO" -boot d)
        ;;
    windows-kernel)
        ISO="${ISO:-${ROOT}/_out/labs/windows.iso}"
        if [[ ! -f "$ISO" ]]; then
            echo "[lab] pass a Windows ISO path: scripts/labs/kernel-debug.sh windows /path/Win.iso" >&2
            exit 1
        fi
        EXTRA+=(-cdrom "$ISO" -boot d)
        ;;
    *)
        echo "[lab] unknown lab '$NAME'" >&2
        exit 1
        ;;
esac

# Build a per-run FAT ESP containing HyperProbe.efi and the matching lab TOML.
if [[ -f "${ROOT}/_out/HyperProbe.efi" ]]; then
    MKESP_ARGS=(-o "$ESP_IMG")
    if [[ -f "$LAB_CFG" ]]; then
        MKESP_ARGS+=(--config "$LAB_CFG")
    fi
    "${ROOT}/scripts/mkesp.sh" "${MKESP_ARGS[@]}"
    EXTRA+=(-drive "if=virtio,format=raw,file=${ESP_IMG}")
fi

echo "[lab] running $NAME (machine=$MACHINE); serial -> $SERIAL"
"$QEMU" \
    -machine "$MACHINE" \
    "${CPU_ARGS[@]}" \
    -m 512 \
    -nographic \
    -serial "file:${SERIAL}" \
    -monitor none \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
    -drive "if=pflash,format=raw,file=${VARS_RUN}" \
    "${EXTRA[@]}" \
    >"$CONSOLE" 2>&1 || true

echo "[lab] captured $(wc -l <"$SERIAL") serial lines"
echo "[lab] console log: $CONSOLE"
