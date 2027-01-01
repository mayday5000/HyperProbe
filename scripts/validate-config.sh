#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# validate-config.sh - validate hyperprobe.toml with the same grammar the firmware uses.
#
# Usage: scripts/validate-config.sh [FILE]   (default config/hyperprobe.toml)
# Checks sections, [target.*] kinds/paths, [ui], [break] rule syntax, [platform] flags.
# Exit status 0 = valid (warnings allowed), 1 = errors.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

case "${1:-}" in -h|--help) hp_usage; exit 0 ;; esac
cfg="$(realpath "${1:-$HP_ROOT/config/hyperprobe.toml}")"
hp_py config "$cfg"
