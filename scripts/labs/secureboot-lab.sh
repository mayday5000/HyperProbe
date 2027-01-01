#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# secureboot-lab.sh - labs for ESP binaries, NVRAM keys, db/dbx, and BCD.
#
# Usage:
#   scripts/labs/secureboot-lab.sh esp
#   scripts/labs/secureboot-lab.sh nvram
#   scripts/labs/secureboot-lab.sh db
#   scripts/labs/secureboot-lab.sh bcd
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WHICH="${1:-esp}"

case "$WHICH" in
  esp)   exec "${ROOT}/scripts/labs/run-lab.sh" esp-binaries ;;
  nvram) exec "${ROOT}/scripts/labs/run-lab.sh" nvram-keys ;;
  db)    exec "${ROOT}/scripts/labs/run-lab.sh" db-analyzer ;;
  bcd)   exec "${ROOT}/scripts/labs/run-lab.sh" bcd-analyzer ;;
  *)
    echo "usage: $0 esp|nvram|db|bcd" >&2
    exit 1
    ;;
esac
