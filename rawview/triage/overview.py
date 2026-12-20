"""Static triage of a sample: hashes, layout, entropy and what the headers give away.

Everything here reads the file and nothing runs it. A crafted file can make a parser
raise; each part is guarded so a broken header costs that part, not the whole report.
"""

from __future__ import annotations

import hashlib
import struct
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rawview.triage.source import Locate, entropy, locate_all, mapped, parse_address

# A section this dense is compressed or encrypted; ordinary code sits around 6.0-6.8.
HIGH_ENTROPY = 7.2

# Section names packers and protectors leave behind. Only names that are specific to one
# tool: ".text" with high entropy is a finding, not a name match.
PACKER_SECTIONS: dict[str, str] = {
    "upx0": "UPX",
    "upx1": "UPX",
    "upx2": "UPX",
    "upx3": "UPX",
    ".upx0": "UPX",
    ".upx1": "UPX",
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".mpress1": "MPRESS",
    ".mpress2": "MPRESS",
    "pec2": "PECompact",
    "pec2to": "PECompact",
    "pec2mo": "PECompact",
    ".themida": "Themida",
    ".winlice": "WinLicense",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".vmp2": "VMProtect",
    ".enigma1": "Enigma Protector",
    ".enigma2": "Enigma Protector",
    ".nsp0": "NsPack",
    ".nsp1": "NsPack",
    ".nsp2": "NsPack",
    ".petite": "Petite",
    "mew": "MEW",
    "kkrunchy": "kkrunchy",
    ".rlpack": "RLPack",
    ".yp": "Y0da Protector",
    ".y0da": "Y0da Protector",
}

# Imports that say what a program can do. (group, level, what it means, names). Names
# match with or without their A/W suffix. A group is reported when at least `min_hits`
# of its names are imported, so one common API on its own says nothing.
IMPORT_GROUPS: tuple[tuple[str, str, str, int, frozenset[str]], ...] = (
    (
        "injection",
        "medium",
        "writes into or runs code in other processes",
        2,
        frozenset({
            "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
            "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread",
            "SetThreadContext", "NtSetContextThread", "NtUnmapViewOfSection",
            "ZwUnmapViewOfSection", "NtMapViewOfSection", "NtWriteVirtualMemory",
        }),
    ),
    (
        "driver",
        "medium",
        "loads kernel drivers",
        1,
        frozenset({"NtLoadDriver", "ZwLoadDriver"}),
    ),
    (
        "anti-debugging",
        "info",
        "checks for a debugger",
        2,
        frozenset({
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
            "OutputDebugString", "NtSetInformationThread", "ZwSetInformationThread",
        }),
    ),
    (
        "keyboard",
        "info",
        "hooks or polls the keyboard",
        1,
        frozenset({"SetWindowsHookEx", "GetAsyncKeyState"}),
    ),
    (
        "clipboard",
        "info",
        "reads or replaces the clipboard",
        1,
        frozenset({"GetClipboardData", "SetClipboardData"}),
    ),
    (
        "network",
        "info",
        "talks to the network",
        1,
        frozenset({
            "URLDownloadToFile", "InternetOpen", "InternetOpenUrl", "InternetConnect",
            "InternetReadFile", "HttpSendRequest", "HttpOpenRequest", "WinHttpOpen",
            "WinHttpConnect", "WinHttpSendRequest", "WSAStartup", "socket", "connect",
            "getaddrinfo", "gethostbyname", "DnsQuery_A", "DnsQuery_W",
        }),
    ),
    (
        "crypto",
        "info",
        "uses Windows cryptography",
        1,
        frozenset({
            "CryptEncrypt", "CryptDecrypt", "CryptAcquireContext", "CryptGenKey",
            "CryptImportKey", "CryptDeriveKey", "BCryptEncrypt", "BCryptDecrypt",
            "BCryptOpenAlgorithmProvider", "BCryptGenerateSymmetricKey",
        }),
    ),
    (
        "services",
        "info",
        "creates or changes Windows services",
        1,
        frozenset({"CreateService", "ChangeServiceConfig", "ChangeServiceConfig2"}),
    ),
    (
        "privileges",
        "info",
        "adjusts or borrows access tokens",
        1,
        frozenset({
            "AdjustTokenPrivileges", "ImpersonateLoggedOnUser", "DuplicateTokenEx",
            "CreateProcessWithToken", "SetThreadToken",
        }),
    ),
    (
        "execution",
        "info",
        "starts other programs",
        1,
        frozenset({"ShellExecute", "ShellExecuteEx", "WinExec"}),
    ),
)

# Imports that find other APIs at run time.
RUNTIME_RESOLVE = frozenset({
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress",
    "LdrLoadDll", "LdrGetProcedureAddress",
})

_ELF_MACHINES = {
    2: "SPARC", 3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 22: "S390", 40: "ARM",
    43: "SPARC V9", 62: "x86-64", 183: "AArch64", 243: "RISC-V", 258: "LoongArch",
}
_ELF_TYPES = {1: "relocatable", 2: "executable", 3: "shared object / PIE", 4: "core dump"}

_cache: dict[tuple[str, int, int], dict[str, Any]] = {}


def _hint(hints: list[dict[str, str]], level: str, text: str) -> None:
    hints.append({"level": level, "text": text})


def _size(n: int) -> str:
    for unit in ("bytes", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:,} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024  # type: ignore[assignment]
    return f"{n}"


def _perms(r: bool, w: bool, x: bool) -> str:
    return ("r" if r else "-") + ("w" if w else "-") + ("x" if x else "-")


def _names(names: list[str], noun: str) -> str:
    """``Section 'a'`` or ``Sections 'a', 'b' and 'c'``."""
    quoted = [repr(n) for n in names]
    if len(quoted) == 1:
        return f"{noun} {quoted[0]}"
    return f"{noun}s {', '.join(quoted[:-1])} and {quoted[-1]}"


_LEVEL_ORDER = {"high": 0, "medium": 1, "info": 2}


def _import_base(name: str) -> str:
    return name[:-1] if name and name[-1] in "AW" else name


def _hashes(data: bytes | memoryview) -> dict[str, str]:
    out = {}
    for algo in ("md5", "sha1", "sha256"):
        h = hashlib.new(algo)
        for start in range(0, len(data), 8 << 20):
            h.update(data[start : start + (8 << 20)])
        out[algo] = h.hexdigest()
    return out


def triage_file(path: Path, locate: Locate | None = None, *, expected_sha256: str = "") -> dict[str, Any]:
    """The full triage report for ``path``. Cached per file version (path, size, mtime).

    ``locate`` maps file offsets to program addresses (see ``source.Locate``); without it
    addresses come from the headers alone. ``expected_sha256`` is what Ghidra recorded at
    import, to catch a file that changed on disk since.
    """
    st = path.stat()
    key = (str(path.resolve()), st.st_size, st.st_mtime_ns)
    cached = _cache.get(key)
    if cached is None:
        cached = _build(path)
        _cache.clear()  # one sample at a time is the common case; keep memory flat
        _cache[key] = cached
    report = dict(cached)
    report["hints"] = list(cached["hints"])
    _add_addresses(report, locate)
    if expected_sha256 and expected_sha256.lower() != report["sha256"]:
        report["hints"].insert(0, {
            "level": "high",
            "text": "The file on disk is not the one Ghidra imported (SHA-256 differs). "
            "This report describes the file on disk.",
        })
    return report


def _build(path: Path) -> dict[str, Any]:
    started = time.monotonic()
    with mapped(path) as data:
        report: dict[str, Any] = {
            "path": str(path),
            "name": path.name,
            "size": len(data),
            **_hashes(data),
            "entropy": round(entropy(data), 3),
            "format": "unknown format",
            "sections": [],
            "overlay": None,
            "hints": [],
        }
        head = bytes(data[:64])
        try:
            if head[:2] == b"MZ":
                _pe(path, data, report)
            elif head[:4] == b"\x7fELF":
                _elf(data, report)
            elif head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe"):
                report["format"] = "Mach-O 32-bit"
            elif head[:4] in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
                report["format"] = "Mach-O 64-bit"
            elif head[:4] == b"\xca\xfe\xba\xbe" and struct.unpack(">I", head[4:8])[0] < 64:
                report["format"] = "Mach-O universal"
        except Exception as e:  # noqa: BLE001 - hostile headers: report what we have
            _hint(report["hints"], "medium", f"The headers could not be read in full ({e}).")
        if report["format"] == "unknown format" and report["entropy"] >= HIGH_ENTROPY:
            _hint(
                report["hints"],
                "medium",
                f"No known header and entropy {report['entropy']:.2f}: encrypted or compressed "
                "data (a payload or a dump), not code you can read as is.",
            )
    report["hints"].sort(key=lambda h: _LEVEL_ORDER.get(h["level"], 3))
    report["seconds"] = round(time.monotonic() - started, 2)
    return report


# ------------------------------------------------------------------------------- PE


def _pe(path: Path, data: bytes | memoryview, report: dict[str, Any]) -> None:
    try:
        import pefile
    except ImportError:
        # A source checkout run with a Python that lacks the new dependency.
        report["format"] = "PE (headers not read)"
        _hint(report["hints"], "medium", "The pefile package is missing, so the PE headers were not read. Install it with: pip install pefile")
        return
    pe = pefile.PE(name=str(path), fast_load=True)
    try:
        _pe_report(pe, data, report)
    finally:
        pe.close()


def _pe_report(pe: Any, data: bytes | memoryview, report: dict[str, Any]) -> None:
    import pefile

    hints = report["hints"]
    oh = pe.OPTIONAL_HEADER
    fh = pe.FILE_HEADER
    pe64 = oh.Magic == 0x20B
    machine = pefile.MACHINE_TYPE.get(fh.Machine, f"0x{fh.Machine:04x}")
    machine = str(machine).replace("IMAGE_FILE_MACHINE_", "")
    subsystem = str(pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, oh.Subsystem)).replace("IMAGE_SUBSYSTEM_", "")
    dirs = oh.DATA_DIRECTORY
    dotnet = len(dirs) > 14 and dirs[14].VirtualAddress != 0
    kind = "DLL" if pe.is_dll() else ("driver" if subsystem == "NATIVE" else "executable")
    report["format"] = f"PE32{'+' if pe64 else ''} {kind} ({machine}, {subsystem}){' .NET' if dotnet else ''}"
    image_base = int(oh.ImageBase)
    ep_rva = int(oh.AddressOfEntryPoint)
    stamp = int(fh.TimeDateStamp)
    pe_info: dict[str, Any] = {
        "machine": machine,
        "subsystem": subsystem,
        "dll": pe.is_dll(),
        "dotnet": dotnet,
        "image_base": f"0x{image_base:x}",
        "entry_point": f"0x{image_base + ep_rva:x}" if ep_rva else "",
        "timestamp": stamp,
        "build_time": datetime.fromtimestamp(stamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        if stamp
        else "",
        "imphash": "",
        "rich_header_hash": "",
        "dll_count": 0,
        "import_count": 0,
        "dlls": [],
        "capabilities": [],
        "tls_callbacks": 0,
        "signed": False,
    }
    report["pe"] = pe_info
    try:
        pe_info["rich_header_hash"] = pe.get_rich_header_hash() or ""
    except Exception:  # noqa: BLE001
        pass

    # Sections.
    names: list[str] = []
    ep_section = None
    packers: dict[str, list[str]] = {}
    wx: list[str] = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1")
        names.append(name)
        ch = int(s.Characteristics)
        r, w, x = bool(ch & 0x40000000), bool(ch & 0x80000000), bool(ch & 0x20000000)
        raw_off = int(s.PointerToRawData)
        raw_size = min(int(s.SizeOfRawData), max(0, len(data) - raw_off))
        ent = entropy(data[raw_off : raw_off + raw_size]) if raw_size > 0 else 0.0
        va = int(s.VirtualAddress)
        vsize = int(s.Misc_VirtualSize)
        row = {
            "name": name,
            "header_address": image_base + va,
            "address": "",
            "virtual_size": vsize,
            "raw_offset": raw_off if raw_size else None,
            "raw_size": raw_size,
            "entropy": round(ent, 3),
            "perms": _perms(r, w, x),
        }
        report["sections"].append(row)
        if va <= ep_rva < va + max(vsize, raw_size):
            ep_section = row
        packer = PACKER_SECTIONS.get(name.lower())
        if packer:
            packers.setdefault(packer, []).append(name)
        if any(not (32 <= ord(c) < 127) for c in name):
            _hint(hints, "medium", f"Section name {name!r} has unprintable bytes: hand-made or mangled headers.")
        if x and raw_size >= 1024 and ent >= HIGH_ENTROPY:
            _hint(hints, "high", f"Executable section {name!r} has entropy {ent:.2f}: its code is compressed or encrypted and unpacked at run time.")
        elif not x and raw_size >= 4096 and ent >= HIGH_ENTROPY:
            if name.lower() == ".rsrc":
                _hint(hints, "info", f"Resources have entropy {ent:.2f}: compressed images, or an embedded payload.")
            else:
                _hint(hints, "medium", f"Section {name!r} has entropy {ent:.2f}: compressed or encrypted data, often an embedded payload.")
        if w and x:
            wx.append(name)
        if x and raw_size == 0 and vsize > 0:
            _hint(hints, "medium", f"Section {name!r} is empty on disk but {_size(vsize)} in memory and executable: something fills it in at run time.")
    report["pe"]["section_names"] = names
    for packer, secs in packers.items():
        extra = " `upx -d` restores the original when the header is intact." if packer == "UPX" else ""
        hints.insert(0, {
            "level": "high",
            "text": f"{_names(secs, 'Section')} {'is' if len(secs) == 1 else 'are'} {packer}'s: "
            f"the code at the entry point is its unpacker, not the program.{extra}",
        })
    if wx:
        _hint(hints, "high", f"{_names(wx, 'Section')} {'is' if len(wx) == 1 else 'are'} writable and executable: code that unpacks or rewrites itself.")

    if ep_rva:
        if ep_section is None:
            _hint(hints, "high", "The entry point is outside every section.")
        else:
            report["pe"]["entry_section"] = ep_section["name"]
            sections = report["sections"]
            if len(sections) > 1 and ep_section is sections[-1]:
                _hint(hints, "medium", f"The entry point is in the last section ({ep_section['name']!r}), where packers put their stub.")
            elif ep_section["perms"][2] != "x":
                _hint(hints, "medium", f"The entry point is in {ep_section['name']!r}, which is not marked executable.")

    # Imports, TLS.
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
        ])
    except Exception as e:  # noqa: BLE001
        _hint(hints, "medium", f"The import table could not be read ({e}).")
    entries = getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []
    imported: set[str] = set()
    dlls: list[str] = []
    count = 0
    for entry in entries:
        dll = (entry.dll or b"").decode("latin-1")
        dlls.append(dll)
        for imp in entry.imports or []:
            count += 1
            if imp.name:
                imported.add(imp.name.decode("latin-1"))
    pe_info["dll_count"] = len(dlls)
    pe_info["import_count"] = count
    pe_info["dlls"] = dlls[:64]
    if entries:
        try:
            pe_info["imphash"] = pe.get_imphash() or ""
        except Exception:  # noqa: BLE001
            pass
    if not dotnet:
        resolvers = sorted(n for n in imported if n in RUNTIME_RESOLVE)
        if count == 0 and kind != "driver":
            _hint(hints, "high", "No imports at all: it finds every API at run time (packed, or shellcode-like).")
        elif count < 10 and resolvers:
            _hint(hints, "medium", f"Only {count} imports, among them {', '.join(resolvers)}: the rest are looked up at run time.")
    bases = {_import_base(n) for n in imported} | imported
    for group, level, meaning, min_hits, apis in IMPORT_GROUPS:
        hits = sorted(a for a in apis if a in bases)
        if len(hits) >= min_hits:
            pe_info["capabilities"].append({"group": group, "level": level, "meaning": meaning, "apis": hits})

    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls is not None:
        cb = int(getattr(tls.struct, "AddressOfCallBacks", 0) or 0)
        n = 0
        if cb > image_base:
            rva = cb - image_base
            read = pe.get_qword_at_rva if pe64 else pe.get_dword_at_rva
            step = 8 if pe64 else 4
            while n < 64:
                v = read(rva + n * step)
                if not v:
                    break
                n += 1
        pe_info["tls_callbacks"] = n
        if n:
            _hint(
                hints,
                "info",
                f"{n} TLS callback{'s' if n != 1 else ''} run{'s' if n == 1 else ''} before the entry point. "
                "Compilers use them for thread-local cleanup; malware uses them to unpack or "
                "check for a debugger before main.",
            )

    if dotnet:
        _hint(hints, "info", ".NET assembly: Ghidra shows the native loader stub only. Open it in a .NET decompiler (ILSpy, dnSpy) for the code.")

    # Overlay and signature. The security directory's address is a file offset.
    sec_off, sec_size = (int(dirs[4].VirtualAddress), int(dirs[4].Size)) if len(dirs) > 4 else (0, 0)
    pe_info["signed"] = bool(sec_off and sec_size)
    try:
        overlay = pe.get_overlay_data_start_offset()
    except Exception:  # noqa: BLE001
        overlay = None
    if overlay is not None and overlay < len(data):
        size = len(data) - overlay
        ent = entropy(data[overlay:])
        report["overlay"] = {"offset": overlay, "size": size, "entropy": round(ent, 3)}
        signature_only = pe_info["signed"] and sec_off <= overlay and sec_off + sec_size >= len(data)
        if signature_only:
            _hint(hints, "info", f"The {_size(size)} after the image is an Authenticode signature (RawView does not check it).")
        elif ent >= 7.0 and size >= 4096:
            _hint(hints, "medium", f"{_size(size)} appended after the image (entropy {ent:.2f}): an installer archive, a dropped payload, or encrypted configuration.")
        else:
            _hint(hints, "info", f"{_size(size)} appended after the image (entropy {ent:.2f}).")
    elif pe_info["signed"]:
        _hint(hints, "info", "Authenticode signature present (RawView does not check it).")

    if stamp:
        when = datetime.fromtimestamp(stamp, tz=timezone.utc)
        now = datetime.now(tz=timezone.utc)
        if (when - now).days > 1:
            _hint(hints, "medium", f"Build time {when:%Y-%m-%d} is in the future: forged, or a reproducible-build hash.")
        elif when.year < 2000:
            _hint(hints, "info", f"Build time {when:%Y-%m-%d} is implausible: forged, Delphi's fixed 1992 stamp, or a reproducible-build hash.")
    else:
        _hint(hints, "info", "Build time is zeroed.")


# ------------------------------------------------------------------------------ ELF


def _elf(data: bytes | memoryview, report: dict[str, Any]) -> None:
    hints = report["hints"]
    head = bytes(data[:64])
    cls, enc = head[4], head[5]
    if cls not in (1, 2) or enc not in (1, 2):
        report["format"] = "ELF (bad header)"
        _hint(hints, "medium", "The ELF identification bytes are invalid.")
        return
    is64 = cls == 2
    e = "<" if enc == 1 else ">"
    if is64:
        (e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags, _ehsize,
         e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = struct.unpack(e + "HHIQQQIHHHHHH", head[16:64])
    else:
        (e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags, _ehsize,
         e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = struct.unpack(e + "HHIIIIIHHHHHH", head[16:52])
    machine = _ELF_MACHINES.get(e_machine, f"machine {e_machine}")
    report["format"] = f"ELF{64 if is64 else 32} {_ELF_TYPES.get(e_type, f'type {e_type}')} ({machine}, {'little' if enc == 1 else 'big'}-endian)"
    size = len(data)
    info: dict[str, Any] = {"machine": machine, "type": _ELF_TYPES.get(e_type, str(e_type)), "entry_point": f"0x{e_entry:x}"}
    report["elf"] = info

    segments = []
    if 0 < e_phoff < size and e_phentsize >= (56 if is64 else 32):
        for i in range(min(e_phnum, 512)):
            off = e_phoff + i * e_phentsize
            if off + e_phentsize > size:
                break
            raw = bytes(data[off : off + e_phentsize])
            if is64:
                p_type, p_flags, p_offset, p_vaddr, _pa, p_filesz, p_memsz, _al = struct.unpack(e + "IIQQQQQQ", raw[:56])
            else:
                p_type, p_offset, p_vaddr, _pa, p_filesz, p_memsz, p_flags, _al = struct.unpack(e + "IIIIIIII", raw[:32])
            segments.append((p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz))
    loads = [s for s in segments if s[0] == 1]
    info["interpreter"] = ""
    for p_type, _f, p_offset, _v, p_filesz, _m in segments:
        if p_type == 3 and p_offset + p_filesz <= size:
            info["interpreter"] = bytes(data[p_offset : p_offset + min(p_filesz, 256)]).rstrip(b"\x00").decode("latin-1")
    dynamic = any(s[0] == 2 for s in segments)

    sections = []
    names_seen: set[str] = set()
    if e_shnum and 0 < e_shoff < size and e_shentsize >= (64 if is64 else 40):
        headers = []
        for i in range(min(e_shnum, 4096)):
            off = e_shoff + i * e_shentsize
            if off + e_shentsize > size:
                break
            raw = bytes(data[off : off + e_shentsize])
            if is64:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack(e + "IIQQQQ", raw[:40])
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack(e + "IIIIII", raw[:24])
            headers.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size))
        strtab = b""
        if 0 <= e_shstrndx < len(headers):
            _n, _t, _f, _a, so, ss = headers[e_shstrndx]
            if so + ss <= size:
                strtab = bytes(data[so : so + min(ss, 1 << 20)])
        for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size in headers:
            if sh_type == 0:
                continue
            end = strtab.find(b"\x00", sh_name) if sh_name < len(strtab) else -1
            name = strtab[sh_name:end].decode("latin-1") if end >= 0 else ""
            names_seen.add(name)
            if not sh_flags & 2:  # not loaded
                continue
            nobits = sh_type == 8
            raw_size = 0 if nobits else min(sh_size, max(0, size - sh_offset))
            ent = entropy(data[sh_offset : sh_offset + raw_size]) if raw_size else 0.0
            sections.append({
                "name": name,
                "header_address": sh_addr,
                "address": "",
                "virtual_size": sh_size,
                "raw_offset": sh_offset if raw_size else None,
                "raw_size": raw_size,
                "entropy": round(ent, 3),
                "perms": _perms(True, bool(sh_flags & 1), bool(sh_flags & 4)),
            })
    if not sections:
        for i, (_t, p_flags, p_offset, p_vaddr, p_filesz, p_memsz) in enumerate(loads):
            raw_size = min(p_filesz, max(0, size - p_offset))
            ent = entropy(data[p_offset : p_offset + raw_size]) if raw_size else 0.0
            sections.append({
                "name": f"segment {i}",
                "header_address": p_vaddr,
                "address": "",
                "virtual_size": p_memsz,
                "raw_offset": p_offset if raw_size else None,
                "raw_size": raw_size,
                "entropy": round(ent, 3),
                "perms": _perms(bool(p_flags & 4), bool(p_flags & 2), bool(p_flags & 1)),
            })
    report["sections"] = sections

    if b"UPX!" in bytes(data[: min(size, 4096)]) or (size > 4096 and b"UPX!" in bytes(data[-4096:])):
        _hint(hints, "high", "UPX marker found: this ELF is packed with UPX. `upx -d` restores the original when the header is intact.")
    if not e_shnum:
        _hint(hints, "medium", "No section headers: removed by a packer or a stripping tool. Ghidra works from the program headers.")
    for i, (_t, p_flags, p_offset, p_vaddr, p_filesz, _m) in enumerate(loads):
        if p_flags & 2 and p_flags & 1:
            _hint(hints, "high", f"Load segment {i} at 0x{p_vaddr:x} is writable and executable: code that unpacks or rewrites itself.")
        raw_size = min(p_filesz, max(0, size - p_offset))
        if p_flags & 1 and raw_size >= 1024:
            ent = entropy(data[p_offset : p_offset + raw_size])
            if ent >= HIGH_ENTROPY:
                _hint(hints, "high", f"Executable segment {i} has entropy {ent:.2f}: its code is compressed or encrypted.")
    if e_entry and loads and not any(
        s[1] & 1 and s[3] <= e_entry < s[3] + s[5] for s in loads
    ):
        _hint(hints, "high", "The entry point is not inside an executable load segment.")
    if e_type == 2 and not dynamic and not info["interpreter"]:
        _hint(hints, "info", "Statically linked: library code is inside, so expect many unnamed functions.")
    if names_seen and ".symtab" not in names_seen:
        _hint(hints, "info", "Stripped: no symbol table, function names are gone.")


# ------------------------------------------------------------------------ addresses


def _add_addresses(report: dict[str, Any], locate: Locate | None) -> None:
    """Program addresses for sections and the entry point, from Ghidra when it can say."""
    sections = [dict(s) for s in report["sections"]]
    report["sections"] = sections
    found = locate_all(locate, [s["raw_offset"] for s in sections if s.get("raw_offset") is not None])
    # Header address -> program address shift, from any section Ghidra placed (a PIE ELF
    # is loaded at a base of Ghidra's choosing; a PE keeps its image base).
    delta = None
    for s in sections:
        addr = found.get(s["raw_offset"]) if s.get("raw_offset") is not None else None
        if addr:
            s["address"] = addr
            n = parse_address(addr)
            if delta is None and n is not None:
                delta = n - int(s["header_address"])
    width = 8  # Ghidra's own style: at least 8 digits, more when the address needs them
    for s in sections:
        if not s["address"]:
            s["address"] = f"{int(s['header_address']) + (delta or 0):0{width}x}"
    for key in ("pe", "elf"):
        part = report.get(key)
        if part and part.get("entry_point"):
            part = dict(part)
            ep = int(part["entry_point"], 16) + (delta or 0)
            part["entry_point"] = f"{ep:0{width}x}"
            report[key] = part


def summary_text(report: dict[str, Any]) -> str:
    """Plain text for the clipboard or a report: the facts, then the hints."""
    lines = [
        f"File:     {report.get('name', '')}",
        f"Format:   {report.get('format', '')}",
        f"Size:     {report.get('size', 0):,} bytes",
        f"MD5:      {report.get('md5', '')}",
        f"SHA-1:    {report.get('sha1', '')}",
        f"SHA-256:  {report.get('sha256', '')}",
        f"Entropy:  {report.get('entropy', 0):.3f}",
    ]
    pe = report.get("pe") or {}
    if pe.get("imphash"):
        lines.append(f"Imphash:  {pe['imphash']}")
    if pe.get("rich_header_hash"):
        lines.append(f"Rich:     {pe['rich_header_hash']}")
    if pe.get("build_time"):
        lines.append(f"Built:    {pe['build_time']}")
    for part in (pe, report.get("elf") or {}):
        if part.get("entry_point"):
            lines.append(f"Entry:    {part['entry_point']}")
    if report.get("sections"):
        lines.append("")
        lines.append("Sections:")
        for s in report["sections"]:
            lines.append(
                f"  {s['name'][:16]:<16} {s['address']:>16}  vsize {s['virtual_size']:>10,}  "
                f"raw {s['raw_size']:>10,}  entropy {s['entropy']:.2f}  {s['perms']}"
            )
    if pe.get("capabilities"):
        lines.append("")
        lines.append("From the imports:")
        for cap in pe["capabilities"]:
            lines.append(f"  {cap['group']}: {cap['meaning']} ({', '.join(cap['apis'])})")
    if report.get("hints"):
        lines.append("")
        for h in report["hints"]:
            lines.append(f"[{h['level']}] {h['text']}")
    return "\n".join(lines)
