#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# windows-iso.sh - lab entry for a user-supplied Windows ISO.
# HyperProbe does not redistribute Windows images.
#
# Usage: scripts/labs/windows-iso.sh /path/to/Windows.iso
set -euo pipefail
ISO="${1:-}"
if [[ -z "$ISO" || ! -f "$ISO" ]]; then
    echo "usage: $0 /path/to/Windows.iso" >&2
    echo "Windows ISOs are not bundled. Obtain one you are licensed to use," >&2
    echo "then this script boots it under QEMU and captures serial output." >&2
    exit 1
fi
exec "$(dirname "$0")/run-lab.sh" windows "$ISO"
