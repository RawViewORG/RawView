"""Help > About: what RawView is, exactly which build this is, and where its data lives."""

from __future__ import annotations

import platform
import sys
from pathlib import Path

from PySide6 import __version__ as pyside_version
from PySide6.QtCore import QUrl, Qt, qVersion
from PySide6.QtGui import QDesktopServices, QGuiApplication, QPixmap
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from rawview import __version__
from rawview.config import Settings, user_data_dir
from rawview.qt_ui.branding import app_icon_png_path

REPO_URL = "https://github.com/RawViewORG/RawView"


def ghidra_version(install_dir: Path | None) -> str:
    """``12.1.4`` from the install's application.properties, or "" when it cannot be read."""
    if install_dir is None:
        return ""
    props = Path(install_dir) / "Ghidra" / "application.properties"
    try:
        for line in props.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("application.version="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def build_details(settings: Settings) -> list[tuple[str, str]]:
    """The facts a bug report needs, in display order."""
    gdir = settings.ghidra_install_dir
    gver = ghidra_version(gdir)
    ghidra = "not set up" if gdir is None else (gver or "unknown version")
    return [
        ("RawView", __version__),
        ("Ghidra", ghidra),
        ("Ghidra folder", str(gdir) if gdir is not None else "-"),
        ("Python", platform.python_version()),
        ("Qt", f"{qVersion()} (PySide6 {pyside_version})"),
        ("System", f"{platform.system()} {platform.release()} {platform.machine()}"),
        ("Data folder", str(user_data_dir())),
    ]


class AboutDialog(QDialog):
    def __init__(self, parent: QWidget | None, settings: Settings, *, no_agent: bool = False) -> None:
        super().__init__(parent)
        self.setWindowTitle("About RawView")
        self.setMinimumWidth(520)
        self._details = build_details(settings)

        icon = QLabel()
        pix = QPixmap(str(app_icon_png_path()))
        if not pix.isNull():
            icon.setPixmap(
                pix.scaled(72, 72, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
            )
        icon.setAlignment(Qt.AlignmentFlag.AlignTop)

        name = QLabel(f"<span style='font-size:18pt; font-weight:600'>RawView</span>"
                      f"&nbsp;&nbsp;<span style='font-size:11pt'>{__version__}</span>")
        name.setTextFormat(Qt.TextFormat.RichText)

        blurb_text = (
            "A reverse engineering workbench on Ghidra's analysis engine. The decompiler, "
            "disassembly, hex, strings, imports, cross-references, control-flow and call graphs, "
            "patching and binary diffing share one window and one Ghidra session."
        )
        if not no_agent:
            blurb_text += (
                " An optional agent works in that same session, with Claude, a local model, "
                "or Claude Code driving it."
            )
        blurb = QLabel(blurb_text)
        blurb.setWordWrap(True)

        head_text = QVBoxLayout()
        head_text.setSpacing(6)
        head_text.addWidget(name)
        head_text.addWidget(blurb)
        head = QHBoxLayout()
        head.setSpacing(16)
        head.addWidget(icon, alignment=Qt.AlignmentFlag.AlignTop)
        head.addLayout(head_text, stretch=1)

        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(4)
        for row, (key, value) in enumerate(self._details):
            k = QLabel(key)
            k.setProperty("role", "hint")
            v = QLabel(value)
            v.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            shown = v.fontMetrics().elidedText(value, Qt.TextElideMode.ElideMiddle, 400)
            if shown != value:
                v.setText(shown)
                v.setToolTip(value)
            grid.addWidget(k, row, 0, alignment=Qt.AlignmentFlag.AlignTop)
            grid.addWidget(v, row, 1)
        grid.setColumnStretch(1, 1)

        legal = QLabel(
            "Free software under the GNU General Public License, version 3 or later. "
            "Ghidra is developed by the NSA and released under the Apache License 2.0."
        )
        legal.setWordWrap(True)
        legal.setProperty("role", "hint")

        self._copy_btn = QPushButton("Copy details")
        self._copy_btn.setToolTip("Copy the build details above, for a bug report.")
        self._copy_btn.clicked.connect(self._copy_details)
        folder_btn = QPushButton("Open data folder")
        folder_btn.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(user_data_dir())))
        )
        site_btn = QPushButton("Project page")
        site_btn.setToolTip(REPO_URL)
        site_btn.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(REPO_URL)))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        buttons.accepted.connect(self.accept)
        row = QHBoxLayout()
        row.addWidget(self._copy_btn)
        row.addWidget(folder_btn)
        row.addWidget(site_btn)
        row.addStretch(1)
        row.addWidget(buttons)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 16)
        root.setSpacing(14)
        root.addLayout(head)
        root.addLayout(grid)
        root.addWidget(legal)
        root.addLayout(row)

    def details_text(self) -> str:
        rows = [*self._details, ("Executable", sys.executable)]
        width = max(len(k) for k, _ in rows)
        return "\n".join(f"{k.ljust(width)}  {v}" for k, v in rows)

    def _copy_details(self) -> None:
        QGuiApplication.clipboard().setText(self.details_text())
        self._copy_btn.setText("Copied")
