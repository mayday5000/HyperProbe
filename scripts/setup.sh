#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# setup.sh - report (default) or install (--install) the Linux/WSL toolchain.
#
# Usage: scripts/setup.sh [--install]
#   Thin entry point; the logic lives in setup/setup-linux.sh next to the
#   Windows counterpart setup/setup-windows.ps1. Nothing is installed without
#   --install, and large downloads (EDK2 ~1 GB) are announced first.
set -euo pipefail
exec "$(cd "$(dirname "$0")/.." && pwd)/setup/setup-linux.sh" "$@"
