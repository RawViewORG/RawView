"""Static triage of the loaded sample, read from its file on disk.

``triage_program(api)`` is what the Triage tab and the agent's ``triage_file`` tool call.
"""

from __future__ import annotations

from typing import Any

from rawview.triage.overview import summary_text, triage_file
from rawview.triage.source import SourceMissing, program_source

__all__ = ["SourceMissing", "program_source", "summary_text", "triage_file", "triage_program"]


def triage_program(api: Any) -> dict[str, Any]:
    """Triage report for the program open in Ghidra (raises SourceMissing without one)."""
    path, info = program_source(api)
    return triage_file(
        path,
        getattr(api, "file_offsets_to_addresses", None),
        expected_sha256=str(info.get("sha256") or ""),
    )
