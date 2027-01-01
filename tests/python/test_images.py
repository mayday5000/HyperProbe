# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""Round-trip tests for the pure-Python FAT writer/reader (tools/hyperprobe_tools/fatimg.py)."""

from hyperprobe_tools import fatimg


def test_fat_roundtrip_long_names(tmp_path):
    tree = fatimg.FatTree()
    tree.add("/EFI/HyperProbe/HyperProbe.efi", b"MZ" + b"\0" * 1000)
    tree.add("/EFI/HyperProbe/hyperprobe.toml", b"[boot]\ntimeout = 5\n")
    tree.add("/images/a-very-long-file-name.iso", b"x" * 70000)
    img = tmp_path / "esp.img"
    fatimg.write_fat_image(str(img), tree, 64 << 20, label="HYPERPROBE")
    with open(img, "rb") as f:
        r = fatimg.FatReader(f)
        assert r.read("/EFI/HyperProbe/hyperprobe.toml") == b"[boot]\ntimeout = 5\n"
        assert len(r.read("/images/a-very-long-file-name.iso")) == 70000
        assert r.read("/EFI/HyperProbe/HyperProbe.efi")[:2] == b"MZ"
