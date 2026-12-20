"""Static triage of the loaded sample, read from its file on disk.

``triage_program(api)``, ``program_iocs(api)`` and ``program_crypto(api)`` are what the
Triage tab and the agent's ``triage_file``, ``extract_iocs`` and ``find_crypto_constants``
tools call.
"""

from __future__ import annotations

from typing import Any

from rawview.triage.crypto import find_constants
from rawview.triage.iocs import defang, extract_iocs
from rawview.triage.overview import summary_text, triage_file
from rawview.triage.source import SourceMissing, program_source

__all__ = [
    "SourceMissing",
    "defang",
    "extract_iocs",
    "find_constants",
    "program_crypto",
    "program_iocs",
    "program_source",
    "summary_text",
    "triage_file",
    "triage_program",
]


def triage_program(api: Any) -> dict[str, Any]:
    """Triage report for the program open in Ghidra (raises SourceMissing without one)."""
    path, info = program_source(api)
    return triage_file(
        path,
        getattr(api, "file_offsets_to_addresses", None),
        expected_sha256=str(info.get("sha256") or ""),
    )


def program_iocs(api: Any) -> list[dict[str, Any]]:
    """Indicators in the loaded program's file, with program addresses where Ghidra has them."""
    path, _info = program_source(api)
    return extract_iocs(path, getattr(api, "file_offsets_to_addresses", None))


def program_crypto(api: Any) -> list[dict[str, Any]]:
    """Crypto constants in the loaded program's file, with program addresses."""
    path, _info = program_source(api)
    return find_constants(path, getattr(api, "file_offsets_to_addresses", None))
