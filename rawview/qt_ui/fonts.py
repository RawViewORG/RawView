"""One monospace font for every code-like pane, picked from what the machine actually has.

Asking Qt for "Consolas" works on Windows only. Elsewhere fontconfig substitutes its default,
which is usually a proportional sans unless the caller also set a monospace style hint, and the
CFG painter never did, so on Linux its instruction columns did not line up.
"""

from __future__ import annotations

from PySide6.QtGui import QFont, QFontDatabase

# First installed wins. Ordered by how well each reads at 9-10 pt in a dense listing.
_PREFERRED = (
    "Cascadia Mono",
    "Consolas",
    "JetBrains Mono",
    "SF Mono",
    "Menlo",
    "DejaVu Sans Mono",
    "Ubuntu Mono",
    "Liberation Mono",
    "Noto Sans Mono",
)

_family: str | None = None


def mono_family() -> str:
    """The monospace family to use. Needs a QGuiApplication; the answer is cached."""
    global _family
    if _family is None:
        installed = set(QFontDatabase.families())
        _family = next(
            (name for name in _PREFERRED if name in installed),
            QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont).family(),
        )
    return _family


def mono_font(point_size: float = 10.0, *, bold: bool = False) -> QFont:
    f = QFont(mono_family())
    f.setPointSizeF(point_size)
    f.setStyleHint(QFont.StyleHint.Monospace)
    f.setFixedPitch(True)
    f.setBold(bold)
    return f


def mono_css() -> str:
    """A CSS font-family value for rich text (agent feed, tooltips)."""
    return f"'{mono_family()}', monospace"
