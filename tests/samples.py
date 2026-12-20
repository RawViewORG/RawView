"""Tiny PE and ELF files built in code, for tests that must not ship real samples."""

from __future__ import annotations

import struct

IMAGE_BASE = 0x400000
_SCN_R, _SCN_W, _SCN_X = 0x40000000, 0x80000000, 0x20000000


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def import_section(rva: int, imports: dict[str, list[str]]) -> tuple[bytes, int, int]:
    """An .idata body at ``rva``: (bytes, import directory rva, size)."""
    dlls = list(imports)
    desc_size = 20 * (len(dlls) + 1)
    body = bytearray(desc_size)
    descs = []
    for dll in dlls:
        names_rva = []
        for fn in imports[dll]:
            names_rva.append(rva + len(body))
            body += struct.pack("<H", 0) + fn.encode() + b"\x00"
            if len(body) % 2:
                body += b"\x00"
        dll_rva = rva + len(body)
        body += dll.encode() + b"\x00"
        while len(body) % 4:
            body += b"\x00"
        ilt_rva = rva + len(body)
        for n in names_rva:
            body += struct.pack("<I", n)
        body += b"\x00" * 4
        iat_rva = rva + len(body)
        for n in names_rva:
            body += struct.pack("<I", n)
        body += b"\x00" * 4
        descs.append((ilt_rva, dll_rva, iat_rva))
    for i, (ilt, name, iat) in enumerate(descs):
        body[i * 20 : i * 20 + 20] = struct.pack("<IIIII", ilt, 0, 0, name, iat)
    return bytes(body), rva, desc_size


def build_pe(
    sections: list[tuple[str, bytes, int, str]],
    *,
    entry_rva: int,
    imports: dict[str, list[str]] | None = None,
    overlay: bytes = b"",
    timestamp: int = 1_700_000_000,
) -> bytes:
    """A PE32 GUI executable. ``sections``: (name, raw bytes, virtual size, "rwx" perms).

    With ``imports``, an ``.idata`` section holding them is appended after the given ones.
    """
    sections = list(sections)
    import_dir = (0, 0)
    rva = 0x1000
    layout = []
    for name, raw, vsize, perms in sections:
        layout.append((name, raw, max(vsize, len(raw)), perms, rva))
        rva += _align(max(vsize, len(raw), 1), 0x1000)
    if imports:
        body, dir_rva, dir_size = import_section(rva, imports)
        layout.append((".idata", body, len(body), "rw-", rva))
        import_dir = (dir_rva, dir_size)
        rva += _align(len(body), 0x1000)
    size_of_image = rva
    headers = bytearray(0x200)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x40)
    headers[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", headers, 0x44, 0x14C, len(layout), timestamp, 0, 0, 0xE0, 0x0102)
    dirs = [(0, 0)] * 16
    dirs[1] = import_dir
    opt = struct.pack(
        "<HBB" + "I" * 9 + "H" * 6 + "I" * 4 + "HH" + "I" * 6,
        0x10B, 14, 0, 0, 0, 0, entry_rva, 0x1000, 0, IMAGE_BASE, 0x1000, 0x200,
        6, 0, 0, 0, 6, 0, 0, size_of_image, 0x200, 0, 2, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + b"".join(struct.pack("<II", a, s) for a, s in dirs)
    headers[0x58 : 0x58 + len(opt)] = opt
    raw_ptr = 0x200
    data = bytearray()
    off = 0x58 + len(opt)
    for name, raw, vsize, perms, srva in layout:
        ch = (_SCN_R if "r" in perms else 0) | (_SCN_W if "w" in perms else 0) | (_SCN_X if "x" in perms else 0)
        raw_size = _align(len(raw), 0x200) if raw else 0
        struct.pack_into(
            "<8sIIIIIIHHI", headers, off, name.encode()[:8], vsize, srva, raw_size,
            raw_ptr if raw_size else 0, 0, 0, 0, 0, ch,
        )
        off += 40
        if raw_size:
            data += raw + b"\x00" * (raw_size - len(raw))
            raw_ptr += raw_size
    return bytes(headers) + bytes(data) + overlay


def build_elf64(
    *,
    code: bytes,
    perms: str = "r-x",
    vaddr: int = 0x400000,
    marker: bytes = b"",
    pie: bool = False,
) -> bytes:
    """An x86-64 ELF with one load segment holding ``code`` and no section headers."""
    flags = (4 if "r" in perms else 0) | (2 if "w" in perms else 0) | (1 if "x" in perms else 0)
    ehdr_size, phdr_size = 64, 56
    payload_off = 0x1000
    entry = vaddr + payload_off
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr += struct.pack(
        "<HHIQQQIHHHHHH", 3 if pie else 2, 62, 1, entry, ehdr_size, 0, 0, ehdr_size,
        phdr_size, 1, 64, 0, 0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ", 1, flags, 0, vaddr, vaddr, payload_off + len(code), payload_off + len(code), 0x1000
    )
    head = ehdr + phdr + marker
    return head + b"\x00" * (payload_off - len(head)) + code
