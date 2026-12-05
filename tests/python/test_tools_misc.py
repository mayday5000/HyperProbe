# SPDX-License-Identifier: MIT
# Author: Damian Andres Ulanowicz
"""Tests for small host-tool helpers: checksum parsing, doc anchors, QEMU command line, PetaLinux config."""

import os
import sys

import pytest

from hyperprobe_tools import config, fetchos, qemu

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "tools"))
import check_links  # noqa: E402

H = "a" * 64


def test_parse_sums_gnu_and_bsd():
    gnu = "%s  ubuntu-24.04.3-live-server-amd64.iso\n%s *other.iso\n" % (H, "b" * 64)
    assert fetchos.parse_sums(gnu, r"live-server-amd64\.iso$") == ("ubuntu-24.04.3-live-server-amd64.iso", H)
    bsd = "# comment\nSHA256 (Rocky-10.3-x86_64-minimal.iso) = %s\n" % H.upper()
    assert fetchos.parse_sums(bsd, r"minimal\.iso$") == ("Rocky-10.3-x86_64-minimal.iso", H)
    with pytest.raises(ValueError):
        fetchos.parse_sums(gnu, r"nothing")


def test_manual_entries_are_never_downloaded(tmp_path):
    assert "petalinux" in fetchos.MANUAL
    with pytest.raises(SystemExit):
        fetchos.fetch("petalinux", str(tmp_path), dry_run=True)


@pytest.mark.parametrize(
    "heading,slug",
    [
        ("Example guest OS images", "example-guest-os-images"),
        ("PetaLinux → EDF (verified from AMD pages, 2026-12-05)", "petalinux--edf-verified-from-amd-pages-2026-12-05"),
        ("`kind` and <!-- project-name -->HyperProbe<!-- /project-name -->", "kind-and-hyperprobe"),
    ],
)
def test_github_slug(heading, slug):
    assert check_links.github_slug(heading) == slug


def test_prepare_ram_file_resizes(tmp_path):
    f = tmp_path / "ram"
    f.write_bytes(b"\0" * 4096)
    qemu._prepare_ram_file({"smm_ram_file": str(f), "memory": "16"})
    assert f.stat().st_size == 16 << 20


def test_smm_uses_secboot_firmware_and_secure_flash(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(qemu.ovmfvars, "find_ovmf", lambda kind: seen.append(kind) or str(tmp_path / kind))
    vars_ = tmp_path / "vars.fd"
    vars_.write_bytes(b"\0" * 16)
    cmd = qemu.build_cmd(
        {
            "qemu": "/usr/bin/qemu-system-x86_64",
            "qemu_version": (10, 0),
            "accel": "tcg",
            "smm": True,
            "ovmf_vars": str(vars_),
            "esp": str(tmp_path / "esp.img"),
        }
    )
    joined = " ".join(cmd)
    assert "smm=on" in joined
    assert "driver=cfi.pflash01,property=secure,value=on" in joined
    assert seen and seen[0] == "code-secboot"


def test_petalinux_targets():
    ok = config.loads(
        '[target.q]\nkind = "petalinux"\nproject = "/p"\n[target.b]\nkind = "petalinux"\n'
        'mode = "board"\nimages = "/p/images/linux"\nuart = "/dev/ttyUSB1"\n'
    )
    errors, _ = config.validate(ok)
    assert errors == []
    ts = config.targets(ok)
    assert ts["q"]["transport"] == "gdb" and ts["q"]["arch"] == "aarch64" and not ts["q"]["native"]
    assert ts["b"]["transport"] == "uart+jtag"
    bad = config.loads('[target.x]\nkind = "petalinux"\nmode = "board"\nboot = "grub"\n')
    errors, _ = config.validate(bad)
    assert any("project= or images=" in e for e in errors)
    assert any("boot must be" in e for e in errors)
    assert any("needs uart=" in e for e in errors)
