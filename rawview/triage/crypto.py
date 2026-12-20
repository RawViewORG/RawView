"""Crypto constants in a sample: which algorithms it carries, and where.

A cipher or hash leaves fixed numbers behind: S-boxes and lookup tables in data, round
constants as immediates in code. Finding one says "AES is in here" and points at the table;
its xrefs lead to the routine. Tables are generated from their definitions here rather than
typed in, so a typo cannot hide a match.

Single 4-byte constants are weak evidence on their own (any number shows up somewhere in a
large binary), so those are only reported when several from the same algorithm sit close
together, the way they do in unrolled code.
"""

from __future__ import annotations

import math
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rawview.triage.source import Locate, locate_all, mapped

MAX_HITS = 400
PER_PATTERN = 50  # occurrences of one table listed; more only add noise
PER_GROUP = 20  # clusters of in-code constants listed per algorithm

_B64_STANDARD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_B64_URLSAFE = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


@dataclass(frozen=True)
class _Pattern:
    algorithm: str
    what: str
    confidence: str  # high, medium, low
    data: bytes
    endian: str = ""
    group: str = ""  # patterns in one group count together (see _GROUPS)


# ----------------------------------------------------------------------- tables


def _icbrt(n: int) -> int:
    x = 1 << ((n.bit_length() + 2) // 3)
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            break
        x = y
    while x * x * x > n:
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    return x


def _primes(n: int) -> list[int]:
    out: list[int] = []
    k = 2
    while len(out) < n:
        if all(k % p for p in out if p * p <= k):
            out.append(k)
        k += 1
    return out


def sha2_constants() -> dict[str, list[int]]:
    """SHA-256/512 round constants and initial hashes, from the roots of the first primes."""
    p64, p8 = _primes(80), _primes(8)
    return {
        "k256": [_icbrt(p << 96) & 0xFFFFFFFF for p in p64[:64]],
        "h256": [math.isqrt(p << 64) & 0xFFFFFFFF for p in p8],
        "k512": [_icbrt(p << 192) & 0xFFFFFFFFFFFFFFFF for p in p64],
        "h512": [math.isqrt(p << 128) & 0xFFFFFFFFFFFFFFFF for p in p8],
    }


def md5_t() -> list[int]:
    return [int(abs(math.sin(i + 1)) * 2**32) & 0xFFFFFFFF for i in range(64)]


def _gmul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x11B) & 0xFF if a & 0x80 else a << 1
        b >>= 1
    return r


def aes_sbox() -> bytes:
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _gmul(a, b) == 1:
                inv[a] = b
                break
    box = bytearray(256)
    for x in range(256):
        b = inv[x]
        s = b ^ ((b << 1 | b >> 7) & 0xFF) ^ ((b << 2 | b >> 6) & 0xFF) ^ ((b << 3 | b >> 5) & 0xFF) ^ ((b << 4 | b >> 4) & 0xFF) ^ 0x63
        box[x] = s
    return bytes(box)


def crc32_table() -> list[int]:
    out = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        out.append(c)
    return out


def keccak_rc() -> list[int]:
    out = []
    r = 1
    for _ in range(24):
        rc = 0
        for j in range(7):
            if r & 1:
                rc ^= 1 << ((1 << j) - 1)
            r = ((r << 1) ^ 0x71) & 0xFF if r & 0x80 else r << 1
        out.append(rc)
    return out


def _words(values: list[int], width: int, n: int) -> list[tuple[bytes, str]]:
    fmt = "I" if width == 4 else "Q"
    return [
        (struct.pack("<" + fmt * n, *values[:n]), "little"),
        (struct.pack(">" + fmt * n, *values[:n]), "big"),
    ]


def _build_patterns() -> list[_Pattern]:
    pats: list[_Pattern] = []

    def table(algorithm: str, what: str, values: list[int], width: int, n: int, conf: str = "high") -> None:
        for data, endian in _words(values, width, n):
            pats.append(_Pattern(algorithm, what, conf, data, endian))

    def near(algorithm: str, what: str, values: list[int], width: int, group: str, conf: str = "medium") -> None:
        for v in values:
            for data, endian in _words([v], width, 1):
                pats.append(_Pattern(algorithm, what, conf, data, endian, group))

    sbox = aes_sbox()
    inv = bytes(sbox.index(i) for i in range(256))
    pats.append(_Pattern("AES", "S-box", "high", sbox[:32]))
    pats.append(_Pattern("AES", "inverse S-box", "high", inv[:32]))
    te0 = [(_gmul(s, 2) << 24) | (s << 16) | (s << 8) | _gmul(s, 3) for s in sbox]
    td0 = [(_gmul(s, 14) << 24) | (_gmul(s, 9) << 16) | (_gmul(s, 13) << 8) | _gmul(s, 11) for s in inv]
    table("AES", "encryption T-table (Te0)", te0, 4, 4)
    table("AES", "decryption T-table (Td0)", td0, 4, 4)

    sha = sha2_constants()
    table("SHA-256", "round constants K", sha["k256"], 4, 4)
    table("SHA-256", "initial hash (also BLAKE2s)", sha["h256"], 4, 4)
    table("SHA-512", "round constants K", sha["k512"], 8, 3)
    table("SHA-512", "initial hash (also BLAKE2b)", sha["h512"], 8, 3)
    near("SHA-256", "round constants in code", sha["k256"][:16], 4, "sha256-k")

    t = md5_t()
    table("MD5", "sine table T", t, 4, 4)
    near("MD5", "sine constants in code", t[:16], 4, "md5-t")
    md5_init = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    table("MD5 / SHA-1", "initial state", md5_init, 4, 4)
    near("MD5 / SHA-1", "initial state in code", md5_init + [0xC3D2E1F0], 4, "md-init")
    near("SHA-1", "round constants in code", [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6], 4, "sha1-k")

    table("CRC-32", "lookup table", crc32_table(), 4, 4)

    rc = keccak_rc()
    table("SHA-3 / Keccak", "round constants", rc, 8, 4)

    for text, what in ((b"expand 32-byte k", "constant \"expand 32-byte k\""), (b"expand 16-byte k", "constant \"expand 16-byte k\"")):
        pats.append(_Pattern("ChaCha20 / Salsa20", what, "high", text))
    near(
        "ChaCha20 / Salsa20",
        "\"expand 32-byte k\" as immediates",
        list(struct.unpack("<4I", b"expand 32-byte k")),
        4,
        "chacha",
    )

    table("Blowfish", "P-array (pi digits, also used elsewhere)", [0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344], 4, 4, "medium")

    pats.append(_Pattern("DES", "S-box 1", "high", bytes([14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7])))
    pats.append(_Pattern("DES", "initial permutation", "high", bytes([58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4])))

    near("RC5 / RC6", "key schedule constants P32 and Q32", [0xB7E15163, 0x9E3779B9], 4, "rc5")
    near("TEA / XTEA", "delta 0x9E3779B9 or its negation (also common in hash functions)", [0x9E3779B9, 0x61C88647], 4, "tea", "low")
    near("FNV-1a", "32-bit offset basis and prime (often used to hash API names)", [0x811C9DC5, 0x01000193], 4, "fnv32")
    near("FNV-1a", "64-bit offset basis (often used to hash API names)", [0xCBF29CE484222325], 8, "fnv64")

    p256k1 = (1 << 256) - (1 << 32) - 977
    p256 = (1 << 256) - (1 << 224) + (1 << 192) + (1 << 96) - 1
    for prime, name in ((p256k1, "secp256k1 (Bitcoin curve)"), (p256, "NIST P-256")):
        be = prime.to_bytes(32, "big")
        pats.append(_Pattern("Elliptic curve", f"{name} field prime", "high", be, "big"))
        pats.append(_Pattern("Elliptic curve", f"{name} field prime", "high", be[::-1], "little"))

    pats.append(_Pattern("Base64", "standard alphabet", "low", _B64_STANDARD))
    pats.append(_Pattern("Base64", "URL-safe alphabet", "low", _B64_URLSAFE))

    for magic, what in (
        (b"\x06\x02\x00\x00\x00\xa4\x00\x00RSA1", "CryptoAPI public key blob"),
        (b"\x06\x02\x00\x00\x00\x24\x00\x00RSA1", "CryptoAPI public key blob (signing)"),
        (b"\x07\x02\x00\x00\x00\xa4\x00\x00RSA2", "CryptoAPI private key blob"),
        (b"RSA1\x00\x08\x00\x00", "BCrypt public key blob, 2048-bit"),
        (b"RSA1\x00\x10\x00\x00", "BCrypt public key blob, 4096-bit"),
        (b"RSA2\x00\x08\x00\x00", "BCrypt private key blob, 2048-bit"),
        (b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01", "DER key with the rsaEncryption OID"),
        (b"-----BEGIN PUBLIC KEY-----", "PEM public key"),
        (b"-----BEGIN RSA PUBLIC KEY-----", "PEM RSA public key"),
        (b"-----BEGIN RSA PRIVATE KEY-----", "PEM RSA private key"),
        (b"-----BEGIN PRIVATE KEY-----", "PEM private key"),
        (b"-----BEGIN EC PRIVATE KEY-----", "PEM EC private key"),
    ):
        pats.append(_Pattern("RSA" if b"RSA" in magic or b"\x2a\x86\x48" in magic else "Key", what, "high", magic))
    return pats


# group -> (distinct members needed, window in bytes)
_GROUPS = {
    "sha256-k": (4, 4096),
    "md5-t": (4, 4096),
    "md-init": (3, 128),
    "sha1-k": (3, 8192),
    "chacha": (3, 128),
    "rc5": (2, 256),
    "tea": (1, 0),
    "fnv32": (2, 256),
    "fnv64": (1, 0),
}
_CONFIDENCE = {"high": 0, "medium": 1, "low": 2}

_BY_DATA: dict[bytes, list[_Pattern]] = {}

# A 64-character run of distinct base64-ish characters that is not the standard alphabet:
# a shuffled alphabet, which malware uses to hide its strings and configuration.
_B64_RUN = re.compile(rb"(?<![A-Za-z0-9+/=_\-.])[A-Za-z0-9+/=_\-.]{64,65}(?![A-Za-z0-9+/=_\-.])")
_B64_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\r\n")

_cache: dict[tuple[str, int, int], list[dict[str, Any]]] = {}


def _by_data() -> dict[bytes, list[_Pattern]]:
    if not _BY_DATA:
        for p in _build_patterns():
            _BY_DATA.setdefault(p.data, []).append(p)
    return _BY_DATA


def find_constants(path: Path, locate: Locate | None = None) -> list[dict[str, Any]]:
    """Every crypto constant found in the file, in file order. Cached per file version."""
    st = path.stat()
    key = (str(path.resolve()), st.st_size, st.st_mtime_ns)
    found = _cache.get(key)
    if found is None:
        found = _scan(path)
        _cache.clear()
        _cache[key] = found
    rows = [dict(r) for r in found]
    addresses = locate_all(locate, [r["offset"] for r in rows])
    for r in rows:
        r["address"] = addresses.get(r["offset"], "")
    return rows


def _row(p: _Pattern, offset: int, *, what: str = "", confidence: str = "", count: int = 1) -> dict[str, Any]:
    return {
        "algorithm": p.algorithm,
        "what": what or p.what,
        "confidence": confidence or p.confidence,
        "offset": offset,
        "endian": p.endian,
        "count": count,
    }


def _pem_has_key(buf: Any, end: int) -> bool:
    """Whether base64 follows a PEM header (a key), not just the header text a parser holds."""
    after = bytes(buf[end : end + 70]).lstrip(b"\r\n")
    return len(after) >= 48 and all(c in _B64_CHARS for c in after[:48])


def _scan(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    grouped: dict[str, list[tuple[int, int, _Pattern]]] = {}
    with mapped(path) as data:
        # mmap.find is a fast substring search; one pass per pattern beats one regex with
        # every pattern in it by about 2.5x.
        buf: Any = data.obj if isinstance(data, memoryview) else data
        for blob, pats in _by_data().items():
            plain = [p for p in pats if not p.group]
            group = [p for p in pats if p.group]
            cap = 20000 if group else PER_PATTERN
            n = 0
            i = buf.find(blob)
            while i >= 0 and n < cap:
                for p in group:
                    grouped.setdefault(p.group, []).append((i, int.from_bytes(p.data, p.endian), p))
                for p in plain:
                    if p.what.startswith("PEM") and not _pem_has_key(buf, i + len(blob)):
                        rows.append(_row(p, i, what=p.what + " header text, no key after it", confidence="low"))
                    else:
                        rows.append(_row(p, i))
                n += 1
                i = buf.find(blob, i + 1)
        for m in _B64_RUN.finditer(data):
            alpha = m.group()
            body = alpha[:64]
            if body in (_B64_STANDARD, _B64_URLSAFE) or len(set(alpha)) != len(alpha):
                continue
            if sum(1 for c in alpha if chr(c).isalpha()) != 52 or sum(1 for c in alpha if chr(c).isdigit()) != 10:
                continue
            rows.append({
                "algorithm": "Base64",
                "what": f"custom alphabet {alpha.decode()}",
                "confidence": "high",
                "offset": m.start(),
                "endian": "",
                "count": 1,
            })
    tables = sorted((r["offset"], r["algorithm"]) for r in rows)
    for group, hits in grouped.items():
        rows.extend(_clusters(group, hits, tables))
    rows.sort(key=lambda r: (r["offset"], _CONFIDENCE[r["confidence"]]))
    return rows[:MAX_HITS]


def _clusters(
    group: str, hits: list[tuple[int, int, _Pattern]], tables: list[tuple[int, str]]
) -> list[dict[str, Any]]:
    """In-code constants of one algorithm, reported where enough of them sit close together."""
    need, window = _GROUPS[group]
    hits.sort(key=lambda h: h[0])
    if need == 1:
        p = hits[0][2]
        what = p.what + (f", in {len(hits)} places" if len(hits) > 1 else "")
        return [_row(p, hits[0][0], what=what, count=len(hits))]
    out: list[dict[str, Any]] = []
    i = 0
    while i < len(hits) and len(out) < PER_GROUP:
        start, _value, p = hits[i]
        j = i
        values = set()
        while j < len(hits) and hits[j][0] - start <= window:
            values.add(hits[j][1])
            j += 1
        if len(values) >= need and not _near_table(tables, start, p.algorithm):
            out.append(_row(p, start, what=f"{p.what}, {len(values)} of them close together"))
            i = j
        else:
            i += 1
    return out


def _near_table(tables: list[tuple[int, str]], offset: int, algorithm: str) -> bool:
    """A table of the same algorithm right there already reports it (its words match too)."""
    return any(a == algorithm and abs(o - offset) <= 4096 for o, a in tables)


def summarize(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One line per algorithm: its strongest evidence and how many hits, strongest first."""
    best: dict[str, dict[str, Any]] = {}
    for r in rows:
        b = best.setdefault(r["algorithm"], {"algorithm": r["algorithm"], "confidence": "low", "hits": 0})
        b["hits"] += 1
        if _CONFIDENCE[r["confidence"]] < _CONFIDENCE[b["confidence"]]:
            b["confidence"] = r["confidence"]
    return sorted(best.values(), key=lambda b: (_CONFIDENCE[b["confidence"]], b["algorithm"]))
