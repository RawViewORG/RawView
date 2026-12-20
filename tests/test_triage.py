"""Triage on built samples: the hints it should give, and no crash on broken headers.

Run: python -m unittest discover -s tests
"""

from __future__ import annotations

import os
import random
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from samples import IMAGE_BASE, build_elf64, build_pe  # noqa: E402

from rawview.triage import overview  # noqa: E402
from rawview.triage.overview import summary_text, triage_file  # noqa: E402
from rawview.triage.source import entropy, ghidra_path_to_local  # noqa: E402

CODE = bytes(range(0x40, 0x80)) * 64  # low entropy, readable


def _texts(report: dict, level: str) -> str:
    return " | ".join(h["text"] for h in report["hints"] if h["level"] == level)


class TriageTest(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.dir = Path(self._dir.name)
        self.rng = random.Random(1234)

    def tearDown(self) -> None:
        self._dir.cleanup()

    def write(self, name: str, data: bytes) -> Path:
        p = self.dir / name
        p.write_bytes(data)
        return p

    def packed_pe(self) -> bytes:
        stub = self.rng.randbytes(8192)
        return build_pe(
            [("UPX0", b"", 0x10000, "rwx"), ("UPX1", stub, 0x3000, "rwx")],
            entry_rva=0x11000 + 0x100,
            imports={"KERNEL32.DLL": ["LoadLibraryA", "GetProcAddress", "VirtualProtect"]},
            overlay=self.rng.randbytes(8192),
        )

    def test_packed_pe(self) -> None:
        r = triage_file(self.write("packed.exe", self.packed_pe()))
        self.assertTrue(r["format"].startswith("PE32 executable"), r["format"])
        high, medium = _texts(r, "high"), _texts(r, "medium")
        self.assertIn("UPX", high)
        self.assertIn("writable and executable", high)
        self.assertIn("compressed or encrypted", high)
        self.assertIn("empty on disk", medium)
        self.assertIn("looked up at run time", medium)
        self.assertIn("appended after the image", medium)
        self.assertEqual(r["pe"]["import_count"], 3)
        self.assertEqual(r["pe"]["dlls"], ["KERNEL32.DLL"])
        self.assertEqual(len(r["pe"]["imphash"]), 32)
        self.assertEqual(r["overlay"]["size"], 8192)
        self.assertEqual(r["sections"][0]["address"], f"{IMAGE_BASE + 0x1000:08x}")
        self.assertIn("SHA-256:", summary_text(r))

    def test_plain_pe_with_injection_imports(self) -> None:
        data = build_pe(
            [(".text", CODE, len(CODE), "r-x")],
            entry_rva=0x1000,
            imports={
                "KERNEL32.dll": [
                    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess",
                    "CloseHandle", "GetLastError", "ExitProcess", "Sleep", "GetTickCount",
                    "CreateFileW", "ReadFile", "WriteFile",
                ],
                "WININET.dll": ["InternetOpenA", "InternetOpenUrlA", "InternetReadFile"],
            },
        )
        r = triage_file(self.write("plain.exe", data))
        self.assertEqual(_texts(r, "high"), "")
        groups = {c["group"]: c["apis"] for c in r["pe"]["capabilities"]}
        self.assertEqual(groups["injection"], ["CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory"])
        self.assertIn("InternetOpenUrl", groups["network"])
        self.assertEqual(r["pe"]["entry_section"], ".text")

    def test_addresses_come_from_ghidra(self) -> None:
        # A rebased program: Ghidra put the image at 0x10000000, not the header's base.
        data = build_pe([(".text", CODE, len(CODE), "r-x")], entry_rva=0x1000)
        p = self.write("rebased.exe", data)

        def locate(offsets: list[int]) -> dict[int, list[str]]:
            return {o: [f"{0x10000000 + 0x1000 + (o - 0x200):08x}"] for o in offsets if o >= 0x200}

        r = triage_file(p, locate)
        self.assertEqual(r["sections"][0]["address"], "10001000")
        self.assertEqual(r["pe"]["entry_point"], "10001000")

    def test_changed_file_is_flagged(self) -> None:
        p = self.write("x.exe", build_pe([(".text", CODE, len(CODE), "r-x")], entry_rva=0x1000))
        r = triage_file(p, expected_sha256="00" * 32)
        self.assertIn("not the one Ghidra imported", r["hints"][0]["text"])

    def test_upx_elf(self) -> None:
        data = build_elf64(code=self.rng.randbytes(16384), perms="rwx", marker=b"UPX!")
        r = triage_file(self.write("packed.elf", data))
        self.assertTrue(r["format"].startswith("ELF64 executable (x86-64"), r["format"])
        high = _texts(r, "high")
        self.assertIn("UPX", high)
        self.assertIn("writable and executable", high)
        self.assertIn("No section headers", _texts(r, "medium"))
        self.assertEqual(r["sections"][0]["name"], "segment 0")

    def test_pie_elf_addresses_shift_with_ghidra(self) -> None:
        data = build_elf64(code=CODE, vaddr=0, pie=True)
        p = self.write("pie.elf", data)
        r = triage_file(p, lambda offs: {o: [f"{0x100000 + o:08x}"] for o in offs})
        self.assertEqual(r["sections"][0]["address"], "00100000")
        self.assertEqual(r["elf"]["entry_point"], "00101000")

    def test_unknown_high_entropy_blob(self) -> None:
        r = triage_file(self.write("blob.bin", self.rng.randbytes(65536)))
        self.assertEqual(r["format"], "unknown format")
        self.assertIn("encrypted or compressed", _texts(r, "medium"))

    def test_empty_file(self) -> None:
        r = triage_file(self.write("empty", b""))
        self.assertEqual(r["size"], 0)
        self.assertEqual(r["entropy"], 0.0)

    def test_broken_headers_never_raise(self) -> None:
        seeds = [self.packed_pe(), build_elf64(code=CODE, perms="rwx")]
        for i in range(300):
            data = bytearray(self.rng.choice(seeds))
            if self.rng.random() < 0.3:
                del data[self.rng.randrange(1, len(data)) :]
            for _ in range(self.rng.randrange(1, 24)):
                pos = self.rng.randrange(0, min(len(data), 0x400))
                data[pos] = self.rng.randrange(256)
            path = self.write(f"m{i}", bytes(data))
            try:
                r = overview._build(path)
            except Exception as e:  # noqa: BLE001
                self.fail(f"mutation {i} raised {type(e).__name__}: {e}")
            self.assertEqual(len(r["sha256"]), 64)
            os.unlink(path)

    def test_helpers(self) -> None:
        self.assertEqual(entropy(b"\x00" * 100), 0.0)
        self.assertAlmostEqual(entropy(bytes(range(256)) * 4), 8.0)
        self.assertEqual(ghidra_path_to_local("/C:/Users/a/x.exe"), "C:/Users/a/x.exe")
        self.assertEqual(ghidra_path_to_local("/home/a/x"), "/home/a/x")


if __name__ == "__main__":
    unittest.main()
