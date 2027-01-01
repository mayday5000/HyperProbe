# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""Secure Boot key material: generate PK/KEK/db(/MOK) with openssl, build
EFI_SIGNATURE_LISTs (.esl) and time-based authenticated variable payloads
(.auth, EFI_VARIABLE_AUTHENTICATION_2), and sign EFI binaries with sbsign or
osslsigncode. Formats per UEFI 2.10 sections 8.2.2 and 32.4.

Keys are lab/test keys: never enroll them on a machine you care about
without keeping the vendor (Microsoft/OEM) KEK/db entries alongside.
"""

from __future__ import annotations

import datetime
import hashlib
import os
import struct
import tempfile
import uuid
from typing import Iterable, List, Optional

from .util import die, log, run, which

EFI_CERT_X509_GUID = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
EFI_CERT_SHA256_GUID = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328")
EFI_CERT_TYPE_PKCS7_GUID = uuid.UUID("4aafd29d-68df-49ee-8aa9-347d375665a7")
EFI_GLOBAL_VARIABLE = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")
EFI_IMAGE_SECURITY_DATABASE = uuid.UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f")
SHIM_LOCK_GUID = uuid.UUID("605dab50-e046-4300-abb6-3dd810dd8b23")
HYPERPROBE_OWNER = uuid.UUID("42530001-8f3e-4c55-b00f-5c09e0f7a1d2")
ATTR_NV_BS_RT_TIMEAUTH = 0x01 | 0x02 | 0x04 | 0x20

VAR_GUID = {
    "PK": EFI_GLOBAL_VARIABLE,
    "KEK": EFI_GLOBAL_VARIABLE,
    "db": EFI_IMAGE_SECURITY_DATABASE,
    "dbx": EFI_IMAGE_SECURITY_DATABASE,
}
SIGNER = {"PK": "PK", "KEK": "PK", "db": "KEK", "dbx": "KEK"}


def _openssl() -> str:
    o = which("openssl")
    if not o:
        die("openssl not found (Linux: apt install openssl; Windows: Git for Windows ships one)")
    return o


def gen_keys(
    out_dir: str, cn_prefix: str = "HyperProbe Lab", days: int = 3650, names: Iterable[str] = ("PK", "KEK", "db", "MOK")
) -> None:
    os.makedirs(out_dir, exist_ok=True)
    o = _openssl()
    for n in names:
        key, crt = os.path.join(out_dir, n + ".key"), os.path.join(out_dir, n + ".crt")
        if os.path.exists(key):
            log("%s exists, keeping" % key)
        else:
            run(
                [
                    o,
                    "req",
                    "-new",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-sha256",
                    "-days",
                    str(days),
                    "-nodes",
                    "-subj",
                    "/CN=%s %s/" % (cn_prefix, n),
                    "-keyout",
                    key,
                    "-out",
                    crt,
                ]
            )
        run([o, "x509", "-in", crt, "-outform", "DER", "-out", os.path.join(out_dir, n + ".cer")])
    with open(os.path.join(out_dir, "GUID.txt"), "w") as f:
        f.write(str(HYPERPROBE_OWNER) + "\n")


def pem_or_der_to_der(path: str) -> bytes:
    with open(path, "rb") as f:
        data = f.read()
    if b"-----BEGIN CERTIFICATE-----" in data:
        import base64

        body = data.split(b"-----BEGIN CERTIFICATE-----")[1].split(b"-----END CERTIFICATE-----")[0]
        return base64.b64decode(b"".join(body.split()))
    return data


def esl_x509(certs: List[bytes], owner: uuid.UUID = HYPERPROBE_OWNER) -> bytes:
    """One EFI_SIGNATURE_LIST per certificate (X509 lists hold one entry each)."""
    out = b""
    for der in certs:
        sig_size = 16 + len(der)
        out += struct.pack("<16sIII", EFI_CERT_X509_GUID.bytes_le, 28 + sig_size, 0, sig_size)
        out += owner.bytes_le + der
    return out


def esl_sha256(hashes: List[bytes], owner: uuid.UUID = HYPERPROBE_OWNER) -> bytes:
    if not hashes:
        return b""
    body = b"".join(owner.bytes_le + h for h in hashes)
    return struct.pack("<16sIII", EFI_CERT_SHA256_GUID.bytes_le, 28 + len(body), 0, 48) + body


def parse_esl(data: bytes):
    """Yield (type_guid, owner_guid, payload) - used by tests and `keys show`."""
    o = 0
    while o + 28 <= len(data):
        t, lsize, hsize, ssize = struct.unpack_from("<16sIII", data, o)
        p = o + 28 + hsize
        while p + ssize <= o + lsize:
            yield uuid.UUID(bytes_le=t), uuid.UUID(bytes_le=data[p : p + 16]), data[p + 16 : p + ssize]
            p += ssize
        o += lsize


def _efi_time(dt: datetime.datetime) -> bytes:
    return struct.pack("<HBBBBBBIhBB", dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, 0, 0, 0, 0, 0)


def auth2(
    var: str,
    esl: bytes,
    signer_key: str,
    signer_crt: str,
    when: Optional[datetime.datetime] = None,
    append: bool = False,
) -> bytes:
    """EFI_VARIABLE_AUTHENTICATION_2 || esl, signed with signer (PKCS#7 detached)."""
    when = when or datetime.datetime.utcnow().replace(microsecond=0)
    attrs = ATTR_NV_BS_RT_TIMEAUTH | (0x40 if append else 0)
    t = _efi_time(when)
    payload = var.encode("utf-16-le") + VAR_GUID[var].bytes_le + struct.pack("<I", attrs) + t + esl
    with tempfile.TemporaryDirectory() as td:
        pin, pout = os.path.join(td, "in.bin"), os.path.join(td, "out.p7")
        with open(pin, "wb") as f:
            f.write(payload)
        run(
            [
                _openssl(),
                "smime",
                "-sign",
                "-binary",
                "-noattr",
                "-md",
                "sha256",
                "-outform",
                "DER",
                "-in",
                pin,
                "-out",
                pout,
                "-signer",
                signer_crt,
                "-inkey",
                signer_key,
            ]
        )
        with open(pout, "rb") as f:
            p7 = f.read()
    win_cert = struct.pack("<IHH16s", 24 + len(p7), 0x0200, 0x0EF1, EFI_CERT_TYPE_PKCS7_GUID.bytes_le) + p7
    return t + win_cert + esl


def build_var_files(
    key_dir: str, extra_db: Iterable[str] = (), extra_kek: Iterable[str] = (), dbx_hashes: Iterable[str] = ()
) -> None:
    """Write PK/KEK/db/dbx .esl and .auth into key_dir (KEK/db may include vendor certs)."""

    def kd(n: str) -> str:
        return os.path.join(key_dir, n)

    lists = {
        "PK": esl_x509([pem_or_der_to_der(kd("PK.crt"))]),
        "KEK": esl_x509([pem_or_der_to_der(kd("KEK.crt"))] + [pem_or_der_to_der(p) for p in extra_kek]),
        "db": esl_x509([pem_or_der_to_der(kd("db.crt"))] + [pem_or_der_to_der(p) for p in extra_db]),
        "dbx": esl_sha256([bytes.fromhex(h) for h in dbx_hashes]),
    }
    for var, esl in lists.items():
        with open(kd(var + ".esl"), "wb") as f:
            f.write(esl)
        if var == "dbx" and not esl:
            continue
        s = SIGNER[var]
        with open(kd(var + ".auth"), "wb") as f:
            f.write(auth2(var, esl, kd(s + ".key"), kd(s + ".crt")))
    # An empty, PK-signed PK update removes PK (back to Setup Mode) - handy in labs.
    with open(kd("PK-delete.auth"), "wb") as f:
        f.write(auth2("PK", b"", kd("PK.key"), kd("PK.crt")))
    log("wrote PK/KEK/db(.esl,.auth) to %s" % key_dir)


def sign_efi(inp: str, out: str, key: str, cert: str) -> None:
    if which("sbsign"):
        run(["sbsign", "--key", key, "--cert", cert, "--output", out, inp])
    elif which("osslsigncode"):
        run(["osslsigncode", "sign", "-certs", cert, "-key", key, "-h", "sha256", "-in", inp, "-out", out])
    else:
        die("no signer: install sbsigntool (apt install sbsigntool) or osslsigncode")


def verify_efi(path: str, cert: str) -> bool:
    if which("sbverify"):
        return run(["sbverify", "--cert", cert, path], check=False).returncode == 0
    if which("osslsigncode"):
        return run(["osslsigncode", "verify", "-CAfile", cert, "-in", path], check=False).returncode == 0
    die("no verifier: install sbsigntool or osslsigncode")
    return False


def authenticode_sha256(path: str) -> str:
    """PE Authenticode digest (for db/dbx hash entries). Implements the PE/COFF
    hashing rules: skip CheckSum, the Certificate Table directory entry and the
    certificate table itself; hash sections in file order; append the rest."""
    with open(path, "rb") as f:
        pe = f.read()
    e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", pe, opt)[0]
    dd = opt + (112 if magic == 0x20B else 96)
    cksum = opt + 64
    cert_dir = dd + 8 * 4
    size_hdr = struct.unpack_from("<I", pe, opt + 60)[0]
    cert_off, cert_len = struct.unpack_from("<II", pe, cert_dir)
    h = hashlib.sha256()
    h.update(pe[:cksum])
    h.update(pe[cksum + 4 : cert_dir])
    h.update(pe[cert_dir + 8 : size_hdr])
    nsec = struct.unpack_from("<H", pe, e_lfanew + 6)[0]
    sec_tbl = opt + struct.unpack_from("<H", pe, e_lfanew + 20)[0]
    secs = []
    for i in range(nsec):
        raw_size, raw_ptr = struct.unpack_from("<II", pe, sec_tbl + i * 40 + 16)
        if raw_size:
            secs.append((raw_ptr, raw_size))
    done = size_hdr
    for ptr, sz in sorted(secs):
        h.update(pe[ptr : ptr + sz])
        done = max(done, ptr + sz)
    end = cert_off if cert_off else len(pe)
    if end > done:
        h.update(pe[done:end])
    return h.hexdigest()
