# SPDX-License-Identifier: GPL-3.0-only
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


def test_qemu_bios_resolution_from_config_and_esp(tmp_path):
    from hyperprobe_tools import fatimg, gpt

    # 1. Host path via [boot].bios_image overrides default OVMF
    host_bios = tmp_path / "custom_host_bios.fd"
    host_bios.write_bytes(b"BIOSHOST" * 16)
    host_vars = tmp_path / "custom_vars.fd"
    host_vars.write_bytes(b"VARSDATA" * 16)
    cfg1 = tmp_path / "c1.toml"
    cfg1.write_text(
        "[boot]\nbios_image = '%s'\n[host]\novmf_vars = '%s'\n" % (host_bios.as_posix(), host_vars.as_posix()),
        encoding="utf-8",
    )
    cmd1 = qemu.build_cmd(
        {
            "qemu": "/usr/bin/qemu-system-x86_64",
            "qemu_version": (10, 0),
            "accel": "tcg",
            "config": str(cfg1),
            "workdir": str(tmp_path / "run1"),
        }
    )
    joined1 = " ".join(cmd1)
    assert str(host_bios) in joined1
    assert "OVMF_VARS.cfg.fd" in joined1

    # 2. Firmware-saved UEFI path ('fs0:\EFI\OVMF\ui_bios.fd') is auto-extracted from ESP FAT image
    esp_img = tmp_path / "esp.img"
    tree = fatimg.FatTree()
    bios_payload = b"UEFI_BIOS_BLOB" * 64
    tree.add("/EFI/OVMF/ui_bios.fd", bios_payload)
    tree.add(
        "/EFI/HyperProbe/hyperprobe.toml",
        b"[boot]\nbios_image = 'fs0:\\EFI\\OVMF\\ui_bios.fd'\n",
    )
    gpt.write_esp_disk(str(esp_img), tree, 64 << 20, label="HYPERPROBE")

    wd2 = tmp_path / "run2"
    cmd2 = qemu.build_cmd(
        {
            "qemu": "/usr/bin/qemu-system-x86_64",
            "qemu_version": (10, 0),
            "accel": "tcg",
            "esp": str(esp_img),
            "ovmf_vars": str(host_vars),
            "workdir": str(wd2),
        }
    )
    extracted = wd2 / "bios_override.fd"
    assert extracted.exists()
    assert extracted.read_bytes() == bios_payload
    assert str(extracted) in " ".join(cmd2)

    # 3. Explicit CLI --bios / --ovmf-code wins over [boot].bios_image
    cli_bios = tmp_path / "cli_override.fd"
    cli_bios.write_bytes(b"CLIBIOS" * 8)
    cmd3 = qemu.build_cmd(
        {
            "qemu": "/usr/bin/qemu-system-x86_64",
            "qemu_version": (10, 0),
            "accel": "tcg",
            "config": str(cfg1),
            "ovmf_code": str(cli_bios),
            "ovmf_vars": str(host_vars),
            "workdir": str(tmp_path / "run3"),
        }
    )
    assert str(cli_bios) in " ".join(cmd3)
    assert str(host_bios) not in " ".join(cmd3)


def test_fat_boot_sector_oem_id_is_hypprobe(tmp_path):
    from hyperprobe_tools import fatimg

    img = tmp_path / "fat.img"
    t = fatimg.FatTree()
    t.add("/README.TXT", b"hello")
    fatimg.write_fat_image(str(img), t, 16 << 20, label="HYPERPROBE")
    raw = img.read_bytes()
    assert raw[3:11] == b"HYPPROBE"
