"""IOC extraction: real indicators found in both encodings, noise and bad checksums not."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rawview.triage.iocs import defang, extract_iocs, summarize  # noqa: E402

TOKEN = "123456789:AA" + "b" * 33
MONERO = "4" + "8" + "A" * 93

ASCII = [
    "http://evil-c2.ru/gate.php?id=1",
    "ops@evil-c2.ru",
    "45.137.21.9:443",
    "assembly version 1.0.0.0",
    "2.0.0.0",
    "kernel32.dll",
    "build.sh",
    "cdn.build.sh",
    "System.Net.Http",
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",
    "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
    "0x52908400098527886E0F7030069857D2E4169EE7",
    MONERO,
    TOKEN,
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "http://ocsp.digicert.com0",
    "router.bittorrent.com:6881router.utorrent.com:6881",
    "src\\main.rs",
    "127.0.0.1",
]
UTF16 = [
    "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\updater",
    "%APPDATA%\\svc\\svc.exe",
    "\\\\.\\pipe\\msagent_42",
    "C:\\Users\\Public\\run.bat",
    "https://paste.example.xyz/raw/abc",
]


def sample() -> bytes:
    out = bytearray(b"\x00" * 64)
    for s in ASCII:
        out += s.encode() + b"\x00\x00\x07"
    for s in UTF16:
        out += s.encode("utf-16le") + b"\x00\x00\x00\x00"
    return bytes(out)


class IocTest(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        path = Path(self._dir.name) / "s.bin"
        path.write_bytes(sample())
        self.data = sample()
        self.rows = extract_iocs(path, lambda offs: {o: [f"{0x400000 + o:08x}"] for o in offs})
        self.by = {}
        for r in self.rows:
            self.by.setdefault(r["kind"], {})[r["value"]] = r

    def tearDown(self) -> None:
        self._dir.cleanup()

    def test_network(self) -> None:
        self.assertIn("http://evil-c2.ru/gate.php?id=1", self.by["url"])
        self.assertIn("ops@evil-c2.ru", self.by["email"])
        self.assertIn("evil-c2.ru", self.by["domain"])
        self.assertIn("45.137.21.9:443", self.by["ipv4"])
        self.assertIn("cdn.build.sh", self.by["domain"])
        self.assertIn("router.utorrent.com", self.by["domain"])
        self.assertIn("https://paste.example.xyz/raw/abc", self.by["url"])
        for noise in ("kernel32.dll", "build.sh", "System.Net.Http", "main.rs", "6881router.utorrent.com"):
            self.assertNotIn(noise, self.by["domain"])
        self.assertEqual(set(self.by["ipv4"]), {"45.137.21.9:443", "127.0.0.1"})
        self.assertTrue(self.by["ipv4"]["127.0.0.1"]["common"])
        self.assertTrue(self.by["domain"]["ocsp.digicert.com"]["common"])

    def test_wallets_and_tokens(self) -> None:
        self.assertEqual(
            set(self.by["bitcoin"]),
            {"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"},
        )
        self.assertIn("0x52908400098527886E0F7030069857D2E4169EE7", self.by["ethereum"])
        self.assertIn(MONERO, self.by["monero"])
        self.assertIn(TOKEN, self.by["telegram-token"])
        self.assertIn("user-agent", self.by)

    def test_windows_artifacts_in_utf16(self) -> None:
        reg = self.by["registry"]["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\updater"]
        self.assertEqual(reg["encoding"], "utf-16le")
        self.assertIn("%APPDATA%\\svc\\svc.exe", self.by["path"])
        self.assertIn("C:\\Users\\Public\\run.bat", self.by["path"])
        self.assertIn("\\\\.\\pipe\\msagent_42", self.by["pipe"])

    def test_offsets_and_addresses(self) -> None:
        for r in self.rows:
            width = 2 if r["encoding"] == "utf-16le" else 1
            enc = "utf-16le" if width == 2 else "latin-1"
            got = self.data[r["offset"] : r["offset"] + len(r["value"]) * width].decode(enc)
            if r["kind"] != "domain":  # a URL's host row points at the URL
                self.assertEqual(got, r["value"], r)
            self.assertEqual(r["address"], f"{0x400000 + r['offset']:08x}")

    def test_defang_and_summary(self) -> None:
        self.assertEqual(defang("url", "http://evil-c2.ru/gate.php"), "hxxp://evil-c2[.]ru/gate.php")
        self.assertEqual(defang("email", "ops@evil-c2.ru"), "ops[@]evil-c2[.]ru")
        self.assertEqual(defang("ipv4", "45.137.21.9:443"), "45[.]137[.]21[.]9:443")
        counts = summarize(self.rows)
        self.assertNotIn("ocsp.digicert.com", [r["value"] for r in self.rows if not r["common"]])
        self.assertGreaterEqual(counts["url"], 2)


if __name__ == "__main__":
    unittest.main()
