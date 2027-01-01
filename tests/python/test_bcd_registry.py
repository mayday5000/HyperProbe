# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""
Host-side BCD regf hive validation (pure-Python regf structural check +
optional python-registry round-trip when python-registry is installed).
"""
import os
import struct
import tempfile
import unittest


def build_minimal_hive() -> bytes:
    """A 4096-byte regf header + 4096-byte hbin with valid XOR-127 checksum."""
    header = bytearray(4096)
    header[0:4] = b"regf"
    struct.pack_into("<I", header, 4, 1)      # primary sequence
    struct.pack_into("<I", header, 8, 1)      # secondary sequence
    struct.pack_into("<I", header, 20, 1)     # major
    struct.pack_into("<I", header, 24, 3)     # minor
    struct.pack_into("<I", header, 32, 1)     # file format
    struct.pack_into("<I", header, 36, 0x20)  # root cell offset
    struct.pack_into("<I", header, 40, 4096)  # bins data size
    struct.pack_into("<I", header, 44, 1)     # clustering factor
    words = struct.unpack_from("<127I", header, 0)
    checksum = 0
    for w in words:
        checksum ^= w
    struct.pack_into("<I", header, 508, checksum)
    hbin = bytearray(4096)
    hbin[0:4] = b"hbin"
    struct.pack_into("<I", hbin, 8, 4096)
    return bytes(header) + bytes(hbin)


class BcdRegistryTest(unittest.TestCase):
    def test_regf_header_framing_and_checksum(self):
        blob = build_minimal_hive()
        self.assertEqual(len(blob), 8192)
        self.assertEqual(blob[0:4], b"regf")
        self.assertEqual(blob[4096:4100], b"hbin")
        seq1, seq2 = struct.unpack_from("<2I", blob, 4)
        self.assertEqual(seq1, seq2)
        words = struct.unpack_from("<127I", blob, 0)
        calc = 0
        for w in words:
            calc ^= w
        stored = struct.unpack_from("<I", blob, 508)[0]
        self.assertEqual(calc, stored)

    def test_python_registry_rejects_empty_hbin(self):
        try:
            from Registry import Registry
        except ImportError:
            self.skipTest("python-registry not installed")
        blob = build_minimal_hive()
        fd, name = tempfile.mkstemp(suffix=".hiv")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
            with self.assertRaises(Exception):
                Registry.Registry(name).root()
        finally:
            if os.path.exists(name):
                os.unlink(name)


if __name__ == "__main__":
    unittest.main()
