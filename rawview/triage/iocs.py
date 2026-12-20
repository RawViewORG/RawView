"""Indicators of compromise in a sample's strings: where it connects, what it touches.

Strings are taken from the file on disk, ASCII and UTF-16LE (what Windows programs use for
most text), so this works on an unanalysed program and sees the overlay too. Each kind has
a pattern strict enough to keep noise down: domains need a real top-level domain and lower
case (.NET namespaces like ``System.Net`` are not hosts), wallet addresses must pass their
checksum, and certificate and XML-schema hosts every signed file carries are marked common.
"""

from __future__ import annotations

import bisect
import hashlib
import ipaddress
import re
from pathlib import Path
from typing import Any, Iterator

from rawview.triage.source import Locate, locate_all, mapped

MAX_IOCS = 5000

_ASCII_RUN = re.compile(rb"[\x20-\x7e\t]{5,}")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e\t]\x00){5,}")

# Top-level domains seen in real infrastructure, generic and country. A candidate whose
# last label is not one of these (kernel32.dll, main.cpp, config.json) is not a host.
TLDS = frozenset("""
com net org info biz io co me ru cn de uk fr jp br in it nl pl es su ua kz by tk ml ga cf gq
top xyz online site club pw cc tv ws onion ir kr tw hk vn id th my sg au ca us mx ar cl tr gr
ro hu cz sk at ch be se no fi dk ie pt il eg za ng ke pk bd lk np la mn uz az ge am md lt lv
ee rs hr si ba mk al bg cy is lu li mt eu asia mobi name pro live link win bid loan date
download stream space website tech store app dev cloud ai gg icu cyou buzz rest fun shop vip
work world today life one ltd group click host ninja rocks lol nz ph ve pe uy py bo ec co
gov edu mil int ly to sh ac im je gs nu fm am ms vc sc mu cx tc
""".split())

# Hosts that signed files, installers and manifests carry by the thousand. They are kept,
# marked common, so a filter can hide them.
COMMON_DOMAINS = (
    "digicert.com", "verisign.com", "symantec.com", "symcb.com", "symcd.com", "thawte.com",
    "globalsign.com", "globalsign.net", "sectigo.com", "usertrust.com", "comodoca.com",
    "comodo.com", "entrust.net", "godaddy.com", "letsencrypt.org", "identrust.com",
    "microsoft.com", "windows.com", "windowsupdate.com", "msocsp.com", "w3.org",
    "xmlsoap.org", "openxmlformats.org", "purl.org", "adobe.com", "apple.com", "openssl.org",
    "gnu.org", "mozilla.org", "python.org", "oracle.com", "java.com", "sun.com", "ietf.org",
    "iana.org", "schemas.android.com", "android.com", "qt.io", "qt-project.org",
)

# Top-level domains that are also common file extensions (README.md, build.sh, main.py,
# lib.rs, test.pl, foo.cc). A bare name ending in one needs a subdomain to count as a host;
# in a URL or an email address it always counts.
AMBIGUOUS_TLDS = frozenset(
    "md sh py rs pl cc ai it in me to am im ms sc mu la ml mk ac cx tc nu gs fm je vc ly li".split()
)

_HOST = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}"
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("url", re.compile(r"\b(?:https?|ftps?|wss?)://[^\s\"'<>`{}|\\^]{3,}", re.IGNORECASE)),
    ("email", re.compile(rf"\b[a-zA-Z0-9._%+-]{{1,64}}@{_HOST}\b")),
    ("domain", re.compile(rf"(?<![\w.@\\/-]){_HOST}(?![\w-])")),
    ("ipv4", re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?::\d{1,5})?(?![\d.])")),
    ("registry", re.compile(r"(?i)\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU)\\[^\"\r\n\t]{2,}")),
    ("registry", re.compile(r"(?i)(?<![\\\w])(?:SOFTWARE\\(?:Microsoft|Wow6432Node|Classes|Policies)|SYSTEM\\CurrentControlSet)\\[^\"\r\n\t]{2,}")),
    ("pipe", re.compile(r"\\\\\.\\pipe\\[^\s\"\\]{1,}", re.IGNORECASE)),
    ("path", re.compile(r"(?i)(?<![\w\\])[a-z]:\\(?:[^\\/:*?\"<>|\r\n\t]+\\)*[^\\/:*?\"<>|\r\n\t]*")),
    ("path", re.compile(r"(?i)%(?:appdata|localappdata|temp|tmp|userprofile|programdata|windir|systemroot|programfiles|public|allusersprofile)%\\[^\"\r\n\t]{2,}")),
    ("bitcoin", re.compile(r"(?<![\w])[13][a-km-zA-HJ-NP-Z1-9]{25,34}(?![\w])")),
    ("bitcoin", re.compile(r"(?<![\w])bc1[ac-hj-np-z02-9]{11,71}(?![\w])")),
    ("ethereum", re.compile(r"(?<![\w])0x[a-fA-F0-9]{40}(?![\w])")),
    ("monero", re.compile(r"(?<![\w])4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?![\w])")),
    ("user-agent", re.compile(r"Mozilla/\d\.\d \([^)\r\n]{5,}\)[^\"\r\n\t]*")),
    ("telegram-token", re.compile(r"(?<![\w])\d{8,10}:AA[A-Za-z0-9_-]{33}(?![\w])")),
)

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

_cache: dict[tuple[str, int, int], list[dict[str, Any]]] = {}


def _base58check(s: str) -> bool:
    n = 0
    for c in s:
        i = _B58.find(c)
        if i < 0:
            return False
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    if len(raw) != 25:
        return False
    return hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:]


def _bech32(s: str) -> bool:
    hrp, _, data = s.rpartition("1")
    if hrp != "bc" or len(data) < 6:
        return False
    values = [_BECH32.find(c) for c in data]
    if min(values) < 0:
        return False
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk in (1, 0x2BC830A3)  # bech32, bech32m


def _clean_url(u: str) -> str:
    return u.rstrip(".,;:)]}'\"")


def _host_of(url: str) -> str:
    rest = url.split("://", 1)[-1]
    host = re.split(r"[/?#]", rest, maxsplit=1)[0]
    host = host.rsplit("@", 1)[-1]
    return host.split(":", 1)[0].lower()


def _trim_glued_tld(url: str) -> str:
    """``http://ocsp.digicert.com0`` -> ``http://ocsp.digicert.com``.

    Certificates store URLs as ASN.1 strings with the next tag byte right after them, and
    unterminated strings run into the next one; when the host's last label is no TLD but
    starts with one followed by a digit or capital, the URL ends there.
    """
    scheme, sep, rest = url.partition("://")
    m = re.match(r"([^/?#:@]*@)?([^/?#:]+)", rest)
    if not sep or not m:
        return url
    host = m.group(2)
    label = host.rsplit(".", 1)[-1]
    if "." not in host or label.lower() in TLDS or _is_ip(host):
        return url
    for n in range(len(label) - 1, 1, -1):
        if label[:n] in TLDS and not label[n].islower():
            end = m.start(2) + len(host) - (len(label) - n)
            return f"{scheme}{sep}{rest[:end]}"
    return url


def _is_common(host: str) -> bool:
    host = host.lower()
    return any(host == d or host.endswith("." + d) for d in COMMON_DOMAINS)


def _accept(kind: str, value: str, context: str) -> tuple[str, str, bool] | None:
    """(kind, value, common) for a real indicator; None for noise."""
    if kind == "url":
        value = _trim_glued_tld(_clean_url(value))
        host = _host_of(value)
        if not host or ("." not in host and not host.startswith("[")):
            return None
        return kind, value, _is_common(host)
    if kind == "domain" and context.endswith(":") and value[:1].isdigit():
        # Strings that are not NUL-terminated run together ("a.com:6881b.org:6881"): the
        # digits are the previous host's port.
        value = value.lstrip("0123456789")
        if not re.fullmatch(_HOST, value):
            return None
    if kind in ("domain", "email"):
        host = value.rsplit("@", 1)[-1]
        tld = host.rsplit(".", 1)[-1]
        if tld not in TLDS or host.count(".") == 0:
            return None
        if kind == "domain" and (len(host) < 4 or (tld in AMBIGUOUS_TLDS and host.count(".") < 2)):
            return None
        return kind, value, _is_common(host)
    if kind == "ipv4":
        ip_text = value.split(":", 1)[0]
        try:
            ip = ipaddress.IPv4Address(ip_text)
        except ValueError:
            return None
        octets = ip_text.split(".")
        # 1.0.0.0, 6.2.9200.0 and friends are version numbers, not hosts.
        if ":" not in value and octets[1:] == ["0", "0", "0"]:
            return None
        if "version" in context.lower() or ip.is_unspecified or ip.is_multicast:
            return None
        return kind, value, ip.is_private or ip.is_loopback or ip.is_reserved
    if kind == "bitcoin":
        ok = _bech32(value) if value.startswith("bc1") else _base58check(value)
        return (kind, value, False) if ok else None
    if kind == "monero":
        return (kind, value, False) if all(c in _B58 for c in value) else None
    if kind == "path":
        value = value.rstrip(" .")
        if len(value) <= 3:
            return None
        return kind, value, False
    return kind, value.rstrip(" ."), False


def _texts(data: bytes | memoryview) -> Iterator[tuple[str, str, list[int], list[int], int]]:
    """(encoding, joined text, segment starts in the text, file offsets, bytes per char)."""
    for encoding, rx, width in (("ascii", _ASCII_RUN, 1), ("utf-16le", _UTF16_RUN, 2)):
        parts: list[str] = []
        starts: list[int] = []
        offsets: list[int] = []
        pos = 0
        for m in rx.finditer(data):
            s = m.group().decode("latin-1" if width == 1 else "utf-16le")
            starts.append(pos)
            offsets.append(m.start())
            parts.append(s)
            pos += len(s) + 1
        if parts:
            yield encoding, "\n".join(parts), starts, offsets, width


def extract_iocs(path: Path, locate: Locate | None = None) -> list[dict[str, Any]]:
    """Every indicator in the file, deduplicated, in file order. Cached per file version."""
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


def _scan(path: Path) -> list[dict[str, Any]]:
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    with mapped(path) as data:
        for encoding, text, starts, offsets, width in _texts(data):
            for kind, rx in _PATTERNS:
                for m in rx.finditer(text):
                    seg = bisect.bisect_right(starts, m.start()) - 1
                    line_start = starts[seg]
                    context = text[max(line_start, m.start() - 24) : m.start()]
                    got = _accept(kind, m.group(), context)
                    if got is None:
                        continue
                    k, value, common = got
                    offset = offsets[seg] + (m.start() - line_start) * width
                    hit = seen.get((k, value))
                    if hit is not None:
                        hit["count"] += 1
                        continue
                    if len(seen) >= MAX_IOCS:
                        continue
                    seen[(k, value)] = {
                        "kind": k,
                        "value": value,
                        "offset": offset,
                        "count": 1,
                        "common": common,
                        "encoding": encoding,
                    }
                    if k in ("url", "email"):
                        host = _host_of(value) if k == "url" else value.rsplit("@", 1)[-1].lower()
                        # The host of a URL is worth its own row for blocklists; mark it
                        # found through the URL so it doesn't count twice in the strings.
                        if host and (("domain", host) not in seen) and not _is_ip(host):
                            if host.rsplit(".", 1)[-1] in TLDS:
                                seen[("domain", host)] = {
                                    "kind": "domain",
                                    "value": host,
                                    "offset": offset,
                                    "count": 0,
                                    "common": common,
                                    "encoding": encoding,
                                }
    rows = list(seen.values())
    # A domain that only ever appears inside a URL or address keeps count 0 until here.
    for r in rows:
        r["count"] = max(1, r["count"])
    rows.sort(key=lambda r: r["offset"])
    return rows


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def defang(kind: str, value: str) -> str:
    """The form reports and tickets use, so nobody clicks it: hxxp, [.] and [@]."""
    if kind == "url":
        scheme, sep, rest = value.partition("://")
        scheme = scheme.lower().replace("http", "hxxp").replace("ftp", "fxp")
        host, slash, tail = rest.partition("/")
        return f"{scheme}{sep}{host.replace('.', '[.]')}{slash}{tail}"
    if kind in ("domain", "ipv4"):
        return value.replace(".", "[.]")
    if kind == "email":
        user, _, host = value.rpartition("@")
        return f"{user}[@]{host.replace('.', '[.]')}"
    return value


def summarize(rows: list[dict[str, Any]], *, include_common: bool = False) -> dict[str, int]:
    """Count per kind (common ones left out unless asked)."""
    out: dict[str, int] = {}
    for r in rows:
        if r["common"] and not include_common:
            continue
        out[r["kind"]] = out.get(r["kind"], 0) + 1
    return out
