"""RawView: Ghidra-backed reverse engineering workstation.

SPDX-License-Identifier: GPL-3.0-or-later
See LICENSE at the repository root for the full GPLv3 text.
"""

from pathlib import Path


def _detect_version() -> str:
    """
    The version from pyproject.toml, which is the only place a release sets it.

    A frozen build has no pyproject and no dist metadata, so the PyInstaller spec stamps the
    version into a VERSION file beside this package. A source checkout reads pyproject.toml
    directly: the dist metadata of an editable install is frozen at the last ``pip install -e``
    and goes stale with every release. An installed wheel falls through to its metadata.
    """
    here = Path(__file__).resolve().parent
    stamped = here / "VERSION"
    if stamped.is_file():
        text = stamped.read_text(encoding="utf-8").strip()
        if text:
            return text
    pyproject = here.parent / "pyproject.toml"
    if pyproject.is_file():
        in_project = False
        for line in pyproject.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s.startswith("["):
                in_project = s == "[project]"
            elif in_project and s.startswith("version") and "=" in s:
                return s.split("=", 1)[1].strip().strip("\"'")
    try:
        from importlib.metadata import version

        return version("rawview")
    except Exception:  # noqa: BLE001 - no metadata is a normal state for a loose checkout
        return "0+unknown"


__version__ = _detect_version()
