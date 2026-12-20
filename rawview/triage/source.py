"""The file behind the loaded program, read from disk, and file offsets mapped to addresses.

Triage looks at the file as it sits on disk (headers, overlay, raw section bytes), not at
what Ghidra made of it. Ghidra records where it imported the program from, so that is the
file read here. Offsets found in it are mapped back to program addresses through Ghidra's
own record of which file bytes it loaded where, which is right for every format and for
rebased programs, where header arithmetic is not.
"""

from __future__ import annotations

import mmap
import re
from collections import Counter
from collections.abc import Callable
from contextlib import contextmanager
from math import log2
from pathlib import Path
from typing import Any, Iterator

# Offsets -> addresses, as GhidraAPI.file_offsets_to_addresses gives them. None when no
# program is open or the bridge predates the call.
Locate = Callable[[list[int]], dict[int, list[str]]]

# Past this much data, entropy is measured on evenly spaced 1 MiB samples instead.
_ENTROPY_FULL_LIMIT = 64 << 20
_ENTROPY_SAMPLE = 1 << 20


class SourceMissing(RuntimeError):
    """The program's original file is not where Ghidra imported it from."""


def ghidra_path_to_local(path: str) -> str:
    """Ghidra writes Windows paths as ``/C:/Users/...``; turn that back into ``C:/Users/...``."""
    p = (path or "").strip()
    if re.match(r"^/[A-Za-z]:[/\\]", p):
        p = p[1:]
    return p


def program_source(api: Any) -> tuple[Path, dict[str, Any]]:
    """The on-disk file of the loaded program, and the program info it came from.

    Raises :class:`SourceMissing` when the program has no file path or the file is gone.
    """
    info = api.get_program_info()
    if not info or info.get("error"):
        raise SourceMissing("Open a binary first.")
    raw = ghidra_path_to_local(str(info.get("path") or ""))
    if not raw:
        raise SourceMissing("Ghidra did not record which file this program was imported from.")
    path = Path(raw)
    if not path.is_file():
        raise SourceMissing(f"The original file is no longer at {raw}.")
    return path, info


@contextmanager
def mapped(path: Path) -> Iterator[memoryview | bytes]:
    """The file's bytes without reading them all into memory (an empty file gives b"")."""
    with open(path, "rb") as f:
        size = f.seek(0, 2)
        if size == 0:
            yield b""
            return
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            view = memoryview(m)
            try:
                yield view
            finally:
                view.release()


def entropy(data: bytes | memoryview) -> float:
    """Shannon entropy in bits per byte (0.0 to 8.0)."""
    n = len(data)
    if n == 0:
        return 0.0
    if n > _ENTROPY_FULL_LIMIT:
        step = n // (_ENTROPY_FULL_LIMIT // _ENTROPY_SAMPLE)
        counts: Counter[int] = Counter()
        for start in range(0, n, step):
            counts.update(bytes(data[start : start + _ENTROPY_SAMPLE]))
        n = sum(counts.values())
    else:
        counts = Counter(bytes(data))
    return max(0.0, -sum(c / n * log2(c / n) for c in counts.values()))


def parse_address(text: str) -> int | None:
    """``"00401000"`` or ``"ram:00401000"`` as a number, None for anything else."""
    tail = (text or "").rsplit(":", 1)[-1].strip()
    try:
        return int(tail, 16)
    except ValueError:
        return None


def locate_all(locate: Locate | None, offsets: list[int]) -> dict[int, str]:
    """The first program address for each file offset Ghidra loaded; others are left out."""
    if locate is None or not offsets:
        return {}
    try:
        found = locate(sorted(set(offsets)))
    except Exception:  # noqa: BLE001 - an old bridge or a closed program: no addresses
        return {}
    return {off: addrs[0] for off, addrs in found.items() if addrs}
