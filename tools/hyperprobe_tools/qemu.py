# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""QEMU launcher for HyperProbe (x86_64 with OVMF; aarch64/riscv64 companions).

Defaults chosen for hypervisor development:
  * AMD path: KVM + `-cpu host` with kvm_amd nested=1, or TCG `-cpu EPYC,+svm`
    (TCG emulates SVM incl. NPT, slowly - fine on Windows/WSL1 without KVM).
  * Intel path: needs KVM nested (kvm_intel nested=1) or VMware `vhv.enable`;
    QEMU TCG does NOT emulate VMX.
  * gdbstub (-s, optionally -S) debugs HyperProbe itself; QMP + HMP for
    scripted NMI break-in (`nmi`), snapshots, `info registers`.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from typing import Dict, List, Optional

from . import config, fatimg, gpt, ovmfvars
from .util import die, first_existing, is_wsl, log, which

WIN_QEMU = [r"C:\Program Files\qemu", "/mnt/c/Program Files/qemu"]


def find_qemu(arch: str = "x86_64") -> Optional[str]:
    exe = "qemu-system-%s" % arch
    p = which(exe, exe + ".exe")
    if p:
        return p
    return first_existing([os.path.join(d, exe + ".exe") for d in WIN_QEMU])


def _hostpath(qemu: str, p: str) -> str:
    """Translate paths when a Windows qemu.exe is driven from WSL."""
    if is_wsl() and qemu.lower().endswith(".exe"):
        try:
            return subprocess.check_output(["wslpath", "-w", os.path.abspath(p)], text=True).strip()
        except Exception:
            return p
    return p


def have_kvm() -> bool:
    return os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)


def kvm_nested_state() -> Dict[str, str]:
    out = {}
    for mod in ("kvm_amd", "kvm_intel"):
        p = "/sys/module/%s/parameters/nested" % mod
        if os.path.exists(p):
            with open(p) as f:
                out[mod] = f.read().strip()
    return out


def qemu_version(qemu: str):
    try:
        out = subprocess.check_output([qemu, "--version"], text=True, stderr=subprocess.STDOUT)
        import re

        m = re.search(r"version (\d+)\.(\d+)", out)
        return (int(m.group(1)), int(m.group(2))) if m else (0, 0)
    except Exception:
        return (0, 0)


def _srv(ver) -> str:
    # QEMU >= 6.0 wants server=on,wait=off; older builds (e.g. 3.1/4.x for Windows) need server,nowait
    return "server=on,wait=off" if ver >= (6, 0) else "server,nowait"


def _read_fat_image_file(img_path: str, inner_path: str) -> bytes:
    """Read a file from a GPT+ESP or raw FAT disk image."""
    with open(img_path, "rb") as f:
        esp = gpt.find_esp(f)
        off = esp[0] if esp else 0
        reader = fatimg.FatReader(f, off)
        return reader.read(inner_path)


def _load_cfg_for_qemu(opts: Dict) -> tuple:
    """Load hyperprobe.toml from --config or from EFI/HyperProbe/hyperprobe.toml inside --esp."""
    cfg_path = opts.get("config")
    if cfg_path and os.path.exists(cfg_path):
        return config.load(cfg_path), os.path.dirname(os.path.abspath(cfg_path))
    esp = opts.get("esp")
    if esp and os.path.exists(esp):
        for candidate in ("/EFI/HyperProbe/hyperprobe.toml", "/hyperprobe.toml"):
            try:
                raw = _read_fat_image_file(esp, candidate)
                return config.loads(raw.decode("utf-8-sig")), os.path.dirname(os.path.abspath(esp))
            except Exception:
                continue
    return {}, None


def resolve_bios_from_config(opts: Dict) -> Dict:
    """Resolve BIOS firmware paths ([boot].bios_image / [host].ovmf_code / [host].ovmf_vars).

    Precedence:
      1. Explicit CLI --bios / --ovmf-code / --ovmf-vars in opts.
      2. [boot].bios_image (host path, or 'fsN:\\path' extracted from --esp / --disk).
      3. [host].ovmf_code / [host].ovmf_vars when present on the host.
      4. Auto-discovered system OVMF in build_cmd().
    """
    out = dict(opts)
    cfg, cfg_dir = _load_cfg_for_qemu(out)
    if not cfg:
        return out

    boot = cfg.get("boot") or {}
    host = cfg.get("host") or {}
    workdir = out.get("workdir") or "."
    secboot = bool(out.get("secure_boot"))
    smm = secboot or bool(out.get("smm"))

    if not out.get("ovmf_code"):
        bios_spec = (boot.get("bios_image") or boot.get("bios") or "").strip()
        if bios_spec:
            m = re.match(r"^(?:fs(\d+):)?\\(.+)$", bios_spec, re.I)
            if m:
                vol_idx = int(m.group(1)) if m.group(1) is not None else 0
                rel_path = "/" + m.group(2).replace("\\", "/")
                images: List[Optional[str]] = [out.get("esp")] + list(out.get("disks") or [])
                img_path = images[vol_idx] if vol_idx < len(images) else None
                if not img_path or not os.path.exists(img_path):
                    die("[boot].bios_image=%r refers to fs%d:, but no matching --esp/--disk image was given" % (bios_spec, vol_idx))
                try:
                    blob = _read_fat_image_file(img_path, rel_path)
                except Exception as exc:
                    die("[boot].bios_image=%r could not be read from %s: %s" % (bios_spec, img_path, exc))
                os.makedirs(workdir, exist_ok=True)
                extracted = os.path.join(workdir, "bios_override.fd")
                with open(extracted, "wb") as f:
                    f.write(blob)
                log("extracted [boot].bios_image %s -> %s (%d bytes)" % (bios_spec, extracted, len(blob)))
                out["ovmf_code"] = extracted
            else:
                cand = os.path.expanduser(bios_spec)
                if not os.path.isabs(cand) and cfg_dir and not os.path.exists(cand):
                    alt = os.path.join(cfg_dir, cand)
                    if os.path.exists(alt):
                        cand = alt
                if not os.path.exists(cand):
                    die("[boot].bios_image not found on host: %s" % bios_spec)
                log("using [boot].bios_image: %s" % cand)
                out["ovmf_code"] = cand
        else:
            host_code = (host.get("ovmf_code") or "").strip()
            if host_code:
                cand = os.path.expanduser(host_code)
                if os.path.exists(cand):
                    is_secboot_fw = "secboot" in os.path.basename(cand).lower()
                    if smm or not is_secboot_fw:
                        log("using [host].ovmf_code: %s" % cand)
                        out["ovmf_code"] = cand
                    else:
                        log("skipping [host].ovmf_code (%s): requires SMM/secboot variant" % cand)

    if not out.get("ovmf_vars"):
        host_vars = (host.get("ovmf_vars") or "").strip()
        if host_vars:
            cand = os.path.expanduser(host_vars)
            if os.path.exists(cand):
                os.makedirs(workdir, exist_ok=True)
                run_vars = os.path.join(workdir, "OVMF_VARS.cfg.fd")
                if not os.path.exists(run_vars):
                    shutil.copyfile(cand, run_vars)
                log("using [host].ovmf_vars template: %s -> %s" % (cand, run_vars))
                out["ovmf_vars"] = run_vars

    return out


def build_cmd(opts: Dict) -> List[str]:
    opts = resolve_bios_from_config(opts)
    arch = opts.get("arch", "x86_64")
    qemu = opts.get("qemu") or find_qemu(arch)
    if not qemu:
        die("qemu-system-%s not found (Linux: apt install qemu-system-x86; Windows: https://qemu.weilnetz.de/)" % arch)

    def hp(p: str) -> str:
        return _hostpath(qemu, p)

    ver = opts.get("qemu_version") or qemu_version(qemu)
    srv = _srv(ver)
    accel = opts.get("accel", "auto")
    if accel == "auto":
        accel = "kvm" if have_kvm() else "tcg"
    vendor = opts.get("cpu_vendor", "amd")
    cpu = opts.get("cpu")
    if not cpu:
        if accel == "kvm":
            cpu = "host"
        elif vendor == "amd":
            cpu = "EPYC,+svm"
        else:
            log("warning: TCG cannot emulate VMX; use KVM nested or VMware for the VT-x backend")
            cpu = "Skylake-Client,+vmx"
    secboot = bool(opts.get("secure_boot"))
    smm = secboot or bool(opts.get("smm"))
    ramfile = opts.get("smm_ram_file")  # docs/SMM.md: SMRAM dump method (a)
    mem = str(opts.get("memory", "2048"))
    machine = "q35,smm=%s,accel=%s" % ("on" if smm else "off", accel)
    if ramfile:
        machine += ",memory-backend=hpram"
    cmd = [qemu, "-machine", machine, "-cpu", cpu, "-smp", str(opts.get("smp", 2)), "-m", mem]
    if ramfile:
        cmd += [
            "-object",
            "memory-backend-file,id=hpram,mem-path=%s,share=on,size=%sM" % (hp(ramfile), mem.rstrip("M")),
        ]
    # Distribution OVMF builds only enable SMM (SMM_REQUIRE) in the secboot flavour, and that
    # flavour needs the flash marked secure (SMM-only writes). Without Secure Boot keys enrolled
    # in the VARS file it boots with Secure Boot off, so the smm variant uses it too.
    if smm:
        cmd += ["-global", "driver=cfi.pflash01,property=secure,value=on"]
    code = opts.get("ovmf_code") or ovmfvars.find_ovmf("code-secboot" if smm else "code")
    if not code:
        die("OVMF firmware not found (apt install ovmf) - pass --ovmf-code")
    vars_ = opts.get("ovmf_vars")
    if not vars_:
        tmpl = ovmfvars.find_ovmf("vars-ms" if secboot else "vars")
        if not tmpl:
            die("OVMF VARS template not found - pass --ovmf-vars")
        vars_ = os.path.join(opts.get("workdir", "."), "OVMF_VARS.run.fd")
        if not os.path.exists(vars_):
            shutil.copyfile(tmpl, vars_)
    cmd += [
        "-drive",
        "if=pflash,format=raw,unit=0,readonly=on,file=" + hp(code),
        "-drive",
        "if=pflash,format=raw,unit=1,file=" + hp(vars_),
    ]
    if opts.get("esp"):
        cmd += [
            "-drive",
            "if=none,id=esp,format=raw,file=" + hp(opts["esp"]),
            "-device",
            "virtio-blk-pci,drive=esp,bootindex=1",
        ]
    if opts.get("esp_dir"):
        cmd += ["-drive", "format=raw,file=fat:rw:" + hp(opts["esp_dir"])]
    if opts.get("iso"):
        cmd += [
            "-drive",
            "if=none,id=cd0,media=cdrom,readonly=on,file=" + hp(opts["iso"]),
            "-device",
            "ide-cd,drive=cd0,bootindex=%d" % (2 if opts.get("esp") else 1),
        ]
    for i, d in enumerate(opts.get("disks") or []):
        fmt = "qcow2" if d.endswith(".qcow2") else "raw"
        cmd += [
            "-drive",
            "if=none,id=d%d,format=%s,file=%s" % (i, fmt, hp(d)),
            "-device",
            "virtio-blk-pci,drive=d%d" % i,
        ]
    # consoles
    serial = opts.get("serial", "stdio")
    if serial == "stdio":
        cmd += ["-serial", "mon:stdio"]
    else:
        cmd += ["-serial", "file:" + hp(serial)]
    if opts.get("debugcon"):
        cmd += [
            "-chardev",
            "file,id=hpdbg,path=" + hp(opts["debugcon"]),
            "-device",
            "isa-debugcon,iobase=0xe9,chardev=hpdbg",
        ]
    if opts.get("debug_exit"):
        # isa-debug-exit: a write of V to port 0xF4 terminates QEMU with exit status (V << 1) | 1.
        cmd += ["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]
    if opts.get("ovmf_log"):
        cmd += [
            "-chardev",
            "file,id=ovmflog,path=" + hp(opts["ovmf_log"]),
            "-device",
            "isa-debugcon,iobase=0x402,chardev=ovmflog",
        ]
    if opts.get("headless", serial != "stdio"):
        cmd += ["-display", "none"]
    if opts.get("qmp"):
        cmd += ["-qmp", "tcp:127.0.0.1:%d,%s" % (int(opts["qmp"]), srv)]
    if opts.get("monitor"):
        cmd += ["-monitor", "telnet:127.0.0.1:%d,%s" % (int(opts["monitor"]), srv)]
    elif serial != "stdio":
        cmd += ["-monitor", "none"]
    if opts.get("gdb"):
        cmd += ["-gdb", "tcp::%d" % int(opts.get("gdb_port", 1234))]
        if opts.get("wait_gdb"):
            cmd += ["-S"]
    if opts.get("tpm_sock"):
        cmd += [
            "-chardev",
            "socket,id=chrtpm,path=" + opts["tpm_sock"],
            "-tpmdev",
            "emulator,id=tpm0,chardev=chrtpm",
            "-device",
            "tpm-crb,tpmdev=tpm0",
        ]
    cmd += ["-net", "none", "-no-reboot"] if not opts.get("net") else ["-nic", "user,model=virtio-net-pci"]
    cmd += list(opts.get("extra") or [])
    return cmd


def start_swtpm(state_dir: str) -> Optional[subprocess.Popen]:
    sw = which("swtpm")
    if not sw:
        log("swtpm not found - no TPM (apt install swtpm swtpm-tools); Windows QEMU has no swtpm")
        return None
    os.makedirs(state_dir, exist_ok=True)
    sock = os.path.join(state_dir, "swtpm.sock")
    p = subprocess.Popen(
        [
            sw,
            "socket",
            "--tpm2",
            "--tpmstate",
            "dir=" + state_dir,
            "--ctrl",
            "type=unixio,path=" + sock,
            "--log",
            "level=1",
        ]
    )
    for _ in range(50):
        if os.path.exists(sock):
            break
        time.sleep(0.1)
    return p


def _maybe_start_tpm(opts: Dict) -> Optional[subprocess.Popen]:
    """Start swtpm when ``opts["tpm"]`` is set and point the QEMU command at its socket."""
    if not opts.get("tpm"):
        return None
    state = os.path.join(opts.get("workdir", "."), "tpm")
    tpm = start_swtpm(state)
    if tpm:
        opts["tpm_sock"] = os.path.join(state, "swtpm.sock")
    return tpm


def _prepare_ram_file(opts: Dict) -> None:
    """Resize a pre-existing shared guest-RAM file (``smm_ram_file``) to the configured memory size.

    QEMU refuses a memory-backend-file that is smaller than ``-m`` (e.g. left over from a run
    with less memory), so the file is grown/shrunk here; its contents are scratch guest RAM.
    """
    path = opts.get("smm_ram_file")
    if not path or not os.path.exists(path):
        return
    want = int(str(opts.get("memory", "2048")).rstrip("M")) << 20
    if os.path.getsize(path) != want:
        log("resizing %s to %d MiB (guest RAM backing file)" % (path, want >> 20))
        os.truncate(path, want)


def run(opts: Dict, dry_run: bool = False) -> int:
    """Run QEMU in the foreground (interactive); returns QEMU's exit status."""
    if not dry_run:
        _prepare_ram_file(opts)
    tpm = None if dry_run else _maybe_start_tpm(opts)
    cmd = build_cmd(opts)
    print(" ".join(('"%s"' % c) if " " in c else c for c in cmd))
    if dry_run:
        return 0
    try:
        return subprocess.call(cmd)
    finally:
        if tpm:
            tpm.terminate()


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def smoke(opts: Dict, marker: str = "HYPERPROBE: READY", timeout: int = 120, selftest: bool = True) -> bool:
    """Boot headless and decide pass/fail.

    With ``selftest`` (the ESP was built with ``esp --selftest``) HyperProbe runs
    HpSelfTest after READY and writes the result to isa-debug-exit (port 0xF4):
    QEMU exit status 1 = pass, 3 = fail. Without it, the run passes as soon as
    ``marker`` appears on the serial log. A timeout always fails.
    """
    wd = opts.setdefault("workdir", tempfile.mkdtemp(prefix="hp-smoke-"))
    log_path = os.path.join(wd, "serial.log")
    opts.update(serial=log_path, headless=True, debug_exit=True, debugcon=os.path.join(wd, "debugcon.log"))
    if os.path.exists(log_path):
        os.remove(log_path)
    _prepare_ram_file(opts)
    tpm = _maybe_start_tpm(opts)
    cmd = build_cmd(opts)
    log("smoke: " + " ".join(cmd))
    qemu_log = open(os.path.join(wd, "qemu.log"), "wb")  # noqa: SIM115 - closed in finally
    p = subprocess.Popen(cmd, stdout=qemu_log, stderr=subprocess.STDOUT)
    t0, ok, how = time.time(), False, "timeout"
    try:
        while time.time() - t0 < timeout:
            rc = p.poll()
            if rc is not None:
                # QEMU itself also exits with 1 on startup errors, so status 1 only
                # counts together with HyperProbe's own verdict on the serial log.
                serial = _read_bytes(log_path) if os.path.exists(log_path) else b""
                ok = rc == 1 and b"HYPERPROBE: SELFTEST PASS" in serial
                how = "isa-debug-exit status %d%s" % (
                    rc,
                    "" if serial else ", no serial output (QEMU failed to start?)",
                )
                break
            if not selftest and os.path.exists(log_path):
                with open(log_path, "rb") as f:
                    if marker.encode() in f.read():
                        ok, how = True, "serial marker"
                        break
            time.sleep(0.5)
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        qemu_log.close()
        if tpm:
            tpm.terminate()
    log("smoke %s (%s) after %.1fs (log: %s)" % ("PASSED" if ok else "FAILED", how, time.time() - t0, log_path))
    return ok


def companion_cmd(arch: str, target: Dict, gdb_port: int = 1234, qmp_port: int = 4444) -> List[str]:
    """qemu-system-aarch64/riscv64 '-M virt' companion for embedded targets."""
    qemu = find_qemu(arch)
    if not qemu:
        die("qemu-system-%s not found" % arch)
    cmd = [
        qemu,
        "-M",
        target.get("machine", "virt"),
        "-m",
        str(target.get("memory", 1024)),
        "-nographic",
        "-gdb",
        "tcp::%d" % gdb_port,
        "-S",
        "-qmp",
        "tcp:127.0.0.1:%d,%s" % (qmp_port, _srv(qemu_version(qemu))),
    ]
    if arch == "aarch64":
        cmd += ["-cpu", target.get("cpu", "cortex-a57")]
    if target.get("payload"):
        cmd += ["-bios", os.path.expanduser(target["payload"])]
    if target.get("kernel"):
        cmd += ["-kernel", os.path.expanduser(target["kernel"])]
        if target.get("initrd"):
            cmd += ["-initrd", os.path.expanduser(target["initrd"])]
        if target.get("cmdline"):
            cmd += ["-append", target["cmdline"]]
    if target.get("dtb"):
        cmd += ["-dtb", os.path.expanduser(target["dtb"])]
    if target.get("image"):
        cmd += [
            "-drive",
            "if=none,id=hd0,format=raw,file=" + os.path.expanduser(target["image"]),
            "-device",
            "virtio-blk-device,drive=hd0",
        ]
    return cmd


def qmp(port: int, command: str, args: Optional[Dict] = None) -> Dict:
    """Minimal QMP client: qmp(4444, 'human-monitor-command', {'command-line': 'nmi'})."""
    import json

    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    f = s.makefile("rw")
    json.loads(f.readline())
    f.write(json.dumps({"execute": "qmp_capabilities"}) + "\n")
    f.flush()
    f.readline()
    f.write(json.dumps({"execute": command, "arguments": args or {}}) + "\n")
    f.flush()
    while True:
        r = json.loads(f.readline())
        if "return" in r or "error" in r:
            s.close()
            return r
