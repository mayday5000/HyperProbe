#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# fetch-debian.sh - download a small official Debian netboot image for labs.
# Idempotent: skips the download when the file is already present.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEST="${ROOT}/_out/labs"
mkdir -p "$DEST"

URL="${DEBIAN_URL:-https://deb.debian.org/debian/dists/bookworm/main/installer-amd64/current/images/netboot/mini.iso}"
OUT="${DEST}/debian-mini.iso"

if [[ -f "$OUT" ]]; then
    echo "[lab] debian image already present: $OUT"
    exit 0
fi

echo "[lab] downloading Debian mini.iso"
curl -fL --retry 3 -o "$OUT.partial" "$URL"
mv "$OUT.partial" "$OUT"
echo "[lab] saved $OUT"
