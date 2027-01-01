#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# fetch-example-os.sh - download example guest OS images from official sites, verified.
#
# Usage: scripts/fetch-example-os.sh [--dest DIR] [--dry-run] list | NAME...
#   list        show the catalog (and the images that must be fetched manually)
#   NAME...     e.g. alpine-virt debian-netinst-amd64 rocky-10-minimal
#   --dest DIR  destination (default _run/images)
#   --dry-run   only resolve the URL and the official checksum
# Every image is verified against the vendor's checksum source (SHA256SUMS, CHECKSUM, .sha256,
# release metadata; Tiny Core publishes MD5 only); a mismatch deletes the file and fails.
# Never downloaded automatically: Windows 11, PetaLinux BSPs/installers (AMD account), Torizon
# (Toradex Easy Installer), Yocto/Buildroot (build locally) - `list` prints their official pages.
# Boot one through HyperProbe: scripts/run-qemu.sh --guest _run/images/<file> (docs: README
# "Example guest OS images"). Logic: tools/hyperprobe_tools/fetchos.py.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

dest="$HP_RUN/images" args=()
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) hp_usage; exit 0 ;;
    --dest) dest="$2"; shift ;;
    --dry-run) args+=(--dry-run) ;;
    -*) hp_die "unknown option '$1' (see --help)" ;;
    *) args+=("$1") ;;
  esac
  shift
done
[ ${#args[@]} -gt 0 ] || { hp_usage; exit 2; }
mkdir -p "$dest"
hp_py fetch-os --dest "$(realpath -m "$dest")" "${args[@]}"
