"""Crypto constants: tables and immediates found, lone numbers and header text not."""

from __future__ import annotations

import random
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rawview.triage.crypto import (  # noqa: E402
    aes_sbox,
    crc32_table,
    find_constants,
    md5_t,
    sha2_constants,
    summarize,
)

CUSTOM_B64 = b"ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/"


def mov_imm(values: list[int]) -> bytes:
    """x86 ``mov eax, imm32`` for each value: constants as code holds them."""
    return b"".join(b"\xb8" + struct.pack("<I", v) for v in values)


def sample() -> tuple[bytes, dict[str, int]]:
    rnd = random.Random(7)
    out = bytearray(rnd.randbytes(4096))
    at: dict[str, int] = {}

    def put(name: str, blob: bytes) -> None:
        at[name] = len(out)
        out.extend(blob)
        out.extend(rnd.randbytes(8192))

    put("aes", aes_sbox())
    put("sha256_be", struct.pack(">64I", *sha2_constants()["k256"]))
    put("crc", struct.pack("<256I", *crc32_table()))
    put("chacha", b"expand 32-byte k")
    put("md5_code", mov_imm(md5_t()[:6]))
    put("lone_k", struct.pack("<I", sha2_constants()["k256"][5]))
    put("tea", struct.pack("<I", 0x9E3779B9))
    put("pem_key", b"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAuK3l2vV9sKxQ8aR0dG5rbmJqZ2FzZGZnaGprbDtxd2VydHl1aW9w\n")
    put("pem_text", b"-----BEGIN PUBLIC KEY-----\x00expected a key\x00")
    put("b64", CUSTOM_B64 + b"\x00")
    put("bcrypt", b"RSA1\x00\x08\x00\x00\x03\x00\x00\x00")
    return bytes(out), at


class CryptoTest(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.path = Path(self._dir.name) / "c.bin"
        self.data, self.at = sample()
        self.path.write_bytes(self.data)
        self.rows = find_constants(self.path, lambda offs: {o: [f"{0x10000 + o:08x}"] for o in offs})

    def tearDown(self) -> None:
        self._dir.cleanup()

    def found(self, algorithm: str, near: str) -> list[dict]:
        return [r for r in self.rows if r["algorithm"] == algorithm and abs(r["offset"] - self.at[near]) < 64]

    def test_tables(self) -> None:
        self.assertEqual(self.found("AES", "aes")[0]["what"], "S-box")
        sha = self.found("SHA-256", "sha256_be")
        self.assertEqual([(r["what"], r["endian"]) for r in sha], [("round constants K", "big")])
        self.assertEqual(self.found("CRC-32", "crc")[0]["endian"], "little")
        self.assertEqual(self.found("ChaCha20 / Salsa20", "chacha")[0]["confidence"], "high")
        self.assertEqual(self.found("RSA", "bcrypt")[0]["what"], "BCrypt public key blob, 2048-bit")

    def test_constants_in_code_need_company(self) -> None:
        md5 = self.found("MD5", "md5_code")
        self.assertEqual(len(md5), 1)
        self.assertIn("6 of them close together", md5[0]["what"])
        self.assertEqual(self.found("SHA-256", "lone_k"), [])
        tea = self.found("TEA / XTEA", "tea")
        self.assertEqual(tea[0]["confidence"], "low")

    def test_keys_and_alphabets(self) -> None:
        self.assertEqual(self.found("RSA", "pem_key")[0]["confidence"], "high")
        text = self.found("Key", "pem_text")[0]
        self.assertEqual(text["confidence"], "low")
        self.assertIn("no key after it", text["what"])
        b64 = self.found("Base64", "b64")[0]
        self.assertEqual(b64["confidence"], "high")
        self.assertIn(CUSTOM_B64.decode(), b64["what"])

    def test_offsets_addresses_and_summary(self) -> None:
        for r in self.rows:
            self.assertEqual(r["address"], f"{0x10000 + r['offset']:08x}")
        self.assertEqual(self.data[self.found("AES", "aes")[0]["offset"]], 0x63)
        best = {s["algorithm"]: s["confidence"] for s in summarize(self.rows)}
        self.assertEqual(best["AES"], "high")
        self.assertEqual(best["TEA / XTEA"], "low")
        self.assertEqual(next(iter(best.values())), "high")

    def test_empty_and_random(self) -> None:
        empty = Path(self._dir.name) / "e.bin"
        empty.write_bytes(b"")
        self.assertEqual(find_constants(empty), [])
        noise = Path(self._dir.name) / "n.bin"
        noise.write_bytes(random.Random(1).randbytes(1 << 20))
        self.assertEqual(find_constants(noise), [])


if __name__ == "__main__":
    unittest.main()
