#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# smram-lab.sh - Intel or AMD SMRAM / SMM / SMI lab.
#
# Usage:
#   scripts/labs/smram-lab.sh intel
#   scripts/labs/smram-lab.sh amd
#
# Captures serial to _out/labs/<vendor>-smram.serial.log.
# In the UI, M opens the SMRAM analyzer. Tab fields, edit bytes, F5 Play
# applies them and shows the effect.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VENDOR="${1:-intel}"

case "$VENDOR" in
  intel|amd)
    exec "${ROOT}/scripts/labs/run-lab.sh" "${VENDOR}-smram"
    ;;
  *)
    echo "usage: $0 intel|amd" >&2
    exit 1
    ;;
esac
