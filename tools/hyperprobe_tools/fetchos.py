# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""Download example guest OS images from their official sites and verify them.

Every image is checked against the vendor's own checksum source (SHA256SUMS, CHECKSUM,
``.sha256`` files, release metadata). Nothing is installed or executed. Images that need an
account or a vendor installer (Windows 11, PetaLinux BSPs, Torizon / Toradex Easy Installer)
are listed with their official page and are never downloaded automatically.

Used by ``scripts/fetch-example-os.sh`` and ``python -m hyperprobe_tools fetch-os``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.request
from typing import Callable, Dict, List, Optional, Tuple

from .util import die, log

UA = {"User-Agent": "hyperprobe-fetch-os/0.1 (+https://github.com/mayday5000/HyperProbe)"}

#: (url, checksum hex, algorithm) resolved for one image
Resolved = Tuple[str, str, str]


def http_get(url: str, timeout: int = 60) -> bytes:
    """GET a small document (checksum list, metadata) and return its body."""
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https vendor URLs
        return r.read()


def http_text(url: str) -> str:
    """GET a document as text."""
    return http_get(url).decode("utf-8", "replace")


def parse_sums(text: str, pattern: str) -> Tuple[str, str]:
    """Find ``pattern`` (regex on the file name) in a checksum list.

    Accepts GNU coreutils format (``<hash>  <file>`` / ``<hash> *<file>``) and BSD format
    (``SHA256 (<file>) = <hash>``).

    @return (file name, hex digest); raises ValueError if nothing matches.
    """
    rx = re.compile(pattern)
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"^(?:SHA256|MD5)\s*\((.+)\)\s*=\s*([0-9a-fA-F]+)$", line) or None
        if m:
            name, digest = m.group(1), m.group(2)
        else:
            m = re.match(r"^([0-9a-fA-F]{32,128})\s+\*?(\S+)$", line)
            if not m:
                continue
            digest, name = m.group(1), m.group(2)
        name = name.lstrip("./")
        if rx.search(name):
            return name, digest.lower()
    raise ValueError("no entry matching %r" % pattern)


def _sums(base: str, sums_file: str, pattern: str, algo: str = "sha256") -> Callable[[], Resolved]:
    def resolve() -> Resolved:
        name, digest = parse_sums(http_text(base + sums_file), pattern)
        return base + name, digest, algo

    return resolve


def _alpine_virt() -> Resolved:
    base = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/"
    text = http_text(base + "latest-releases.yaml")
    blocks = text.split("\n-")
    for b in blocks:
        if re.search(r"flavor:\s*alpine-virt\b", b):
            f = re.search(r"\bfile:\s*(\S+)", b).group(1)
            h = re.search(r"\bsha256:\s*([0-9a-f]{64})", b).group(1)
            return base + f, h, "sha256"
    raise ValueError("alpine-virt not in latest-releases.yaml")


def _tinycore() -> Resolved:
    mirror = "https://distro.ibiblio.org/tinycorelinux/"  # official Tiny Core mirror
    # The mirror root is the project web site, so probe release directories newest first.
    for major in range(30, 13, -1):
        base = "%s%d.x/x86_64/release/" % (mirror, major)
        try:
            names = re.findall(r'href="(CorePure64-[\d.]+\.iso)"', http_text(base))
        except OSError:
            continue
        if names:
            break
    else:
        raise ValueError("no CorePure64 release found on %s" % mirror)
    name = max(names, key=lambda n: tuple(int(x) for x in re.findall(r"\d+", n)))
    _, digest = parse_sums(http_text(base + name + ".md5.txt"), re.escape(name))
    return base + name, digest, "md5"  # Tiny Core only publishes MD5


def _uefi_shell() -> Resolved:
    api = "https://api.github.com/repos/pbatard/UEFI-Shell/releases/latest"
    req = urllib.request.Request(api, headers=dict(UA, Accept="application/vnd.github+json"))
    if os.environ.get("GITHUB_TOKEN"):  # optional: avoids the anonymous API rate limit
        req.add_header("Authorization", "Bearer " + os.environ["GITHUB_TOKEN"])
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310
        rel = json.loads(r.read())
    for a in rel.get("assets", []):
        if re.match(r"UEFI-Shell-[\d.]+-\w+-RELEASE\.iso$", a["name"]):
            digest = (a.get("digest") or "").split(":", 1)
            if len(digest) != 2 or digest[0] != "sha256":
                raise ValueError("GitHub did not publish a sha256 digest for %s" % a["name"])
            return a["browser_download_url"], digest[1], "sha256"
    raise ValueError("no RELEASE iso in the latest UEFI-Shell release")


def _fedora(variant: str, kind: str) -> Callable[[], Resolved]:
    def resolve() -> Resolved:
        rels = json.loads(http_get("https://fedoraproject.org/releases.json"))
        cands = [
            r
            for r in rels
            if r.get("arch") == "x86_64"
            and r.get("variant") == variant
            and r.get("link", "").endswith(".iso")
            and kind in r["link"]
            and r.get("version", "").isdigit()
        ]
        if not cands:
            raise ValueError("no Fedora %s %s image in releases.json" % (variant, kind))
        r = max(cands, key=lambda x: int(x["version"]))
        return r["link"], r["sha256"].lower(), "sha256"

    return resolve


def _opensuse_tw() -> Resolved:
    url = "https://download.opensuse.org/tumbleweed/iso/openSUSE-Tumbleweed-NET-x86_64-Current.iso"
    digest = http_text(url + ".sha256").split()[0].lower()
    return url, digest, "sha256"


def _raspios_lite_arm64() -> Resolved:
    req = urllib.request.Request(
        "https://downloads.raspberrypi.com/raspios_lite_arm64_latest", headers=UA, method="HEAD"
    )
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310
        url = r.geturl()
    digest = http_text(url + ".sha256").split()[0].lower()
    return url, digest, "sha256"


def _openwrt_armsr() -> Resolved:
    root = "https://downloads.openwrt.org/releases/"
    vers = [v for v in re.findall(r'href="(\d+\.\d+\.\d+)/"', http_text(root))]
    ver = max(vers, key=lambda v: tuple(int(x) for x in v.split(".")))
    base = "%s%s/targets/armsr/armv8/" % (root, ver)
    name, digest = parse_sums(http_text(base + "sha256sums"), r"generic-ext4-combined-efi\.img\.gz$")
    return base + name, digest, "sha256"


DEB = "https://cdimage.debian.org/debian-cd/current/%s/iso-cd/"
ROCKY = "https://download.rockylinux.org/pub/rocky/10/isos/x86_64/"

#: name -> (description, resolver)
CATALOG: Dict[str, Tuple[str, Callable[[], Resolved]]] = {
    "alpine-virt": ("Alpine Linux virt x86_64 (small, UEFI)", _alpine_virt),
    "tinycore-pure64": ("Tiny Core CorePure64 x86_64 (MD5 only upstream)", _tinycore),
    "uefi-shell": ("pbatard UEFI-Shell ISO (x64/aa64/riscv64 shells)", _uefi_shell),
    "ubuntu-24.04-server": (
        "Ubuntu 24.04 LTS live server amd64",
        _sums("https://releases.ubuntu.com/24.04/", "SHA256SUMS", r"live-server-amd64\.iso$"),
    ),
    "ubuntu-24.04-desktop": (
        "Ubuntu 24.04 LTS desktop amd64",
        _sums("https://releases.ubuntu.com/24.04/", "SHA256SUMS", r"desktop-amd64\.iso$"),
    ),
    "debian-netinst-amd64": ("Debian stable netinst amd64", _sums(DEB % "amd64", "SHA256SUMS", r"amd64-netinst\.iso$")),
    "debian-netinst-arm64": (
        "Debian stable netinst arm64 (companion QEMU)",
        _sums(DEB % "arm64", "SHA256SUMS", r"arm64-netinst\.iso$"),
    ),
    "debian-netinst-riscv64": (
        "Debian stable netinst riscv64 (companion QEMU)",
        _sums(DEB % "riscv64", "SHA256SUMS", r"riscv64-netinst\.iso$"),
    ),
    "fedora-server": ("Fedora Server netinst x86_64 (latest stable)", _fedora("Server", "netinst")),
    "fedora-workstation": ("Fedora Workstation Live x86_64 (latest stable)", _fedora("Workstation", "Live")),
    "arch": (
        "Arch Linux x86_64 (monthly ISO)",
        _sums("https://geo.mirror.pkgbuild.com/iso/latest/", "sha256sums.txt", r"^archlinux-x86_64\.iso$"),
    ),
    "opensuse-tumbleweed": ("openSUSE Tumbleweed NET x86_64", _opensuse_tw),
    "rocky-10-minimal": ("Rocky Linux 10 minimal x86_64", _sums(ROCKY, "CHECKSUM", r"-x86_64-minimal\.iso$")),
    "rocky-10-boot": ("Rocky Linux 10 boot x86_64", _sums(ROCKY, "CHECKSUM", r"-x86_64-boot\.iso$")),
    "raspios-lite-arm64": ("Raspberry Pi OS Lite arm64 (real board / companion QEMU)", _raspios_lite_arm64),
    "openwrt-armsr-armv8": ("OpenWrt armsr/armv8 EFI image (companion QEMU virt)", _openwrt_armsr),
}

#: images that need an account, a vendor installer or a local build - never downloaded
MANUAL: Dict[str, str] = {
    "windows11": "https://www.microsoft.com/software-download/windows11 (Microsoft download form)",
    "petalinux": (
        "https://www.xilinx.com/support/download/index.html/content/xilinx/en/downloadNav/embedded-design-tools.html"
        " (AMD account; pass the BSP/installer path yourself)"
    ),
    "torizon": (
        "https://developer.toradex.com/software/toradex-embedded-software/"
        "toradex-download-links-torizon-linux-bsp-wince-and-partner-demo-images/ (Toradex Easy Installer per SoM)"
    ),
    "yocto-poky": "https://docs.yoctoproject.org/ (build MACHINE=qemux86-64 / qemuarm64 / qemuriscv64 locally)",
    "buildroot": "https://buildroot.org/download.html (build qemu_x86_64_defconfig / qemu_aarch64_virt_defconfig)",
}


def digest_file(path: str, algo: str) -> str:
    """Hash a file in 1 MiB chunks."""
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(name: str, dest: str, dry_run: bool = False) -> Optional[str]:
    """Resolve, download (resumably skipped if already verified) and verify one catalog image.

    @param name    catalog key (see CATALOG)
    @param dest    destination directory
    @param dry_run only resolve and print the URL and checksum
    @return path of the verified image (None for dry runs); dies on checksum mismatch
    """
    if name in MANUAL:
        die("%s is not downloaded automatically: %s" % (name, MANUAL[name]))
    if name not in CATALOG:
        die("unknown image %r (see: fetch-os list)" % name)
    url, want, algo = CATALOG[name][1]()
    log("%s: %s (%s %s)" % (name, url, algo, want))
    if dry_run:
        return None
    os.makedirs(dest, exist_ok=True)
    path = os.path.join(dest, url.rsplit("/", 1)[1])
    if os.path.exists(path) and digest_file(path, algo) == want:
        log("%s: already present and verified: %s" % (name, path))
        return path
    tmp = path + ".part"
    req = urllib.request.Request(url, headers=UA)
    h = hashlib.new(algo)
    with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as out:  # noqa: S310
        for chunk in iter(lambda: r.read(1 << 20), b""):
            h.update(chunk)
            out.write(chunk)
    if h.hexdigest() != want:
        os.remove(tmp)
        die("%s: %s mismatch (got %s, want %s) - file removed" % (name, algo, h.hexdigest(), want))
    os.replace(tmp, path)
    log("%s: verified %s -> %s" % (name, algo, path))
    return path


def listing() -> List[str]:
    """Human-readable catalog lines."""
    out = ["%-24s %s" % (k, v[0]) for k, v in CATALOG.items()]
    out += ["%-24s manual: %s" % (k, v) for k, v in MANUAL.items()]
    return out
