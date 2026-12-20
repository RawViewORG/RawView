"""Triage pane: what the file on disk says about the sample before reading any code.

Hashes to look it up, the layout with per-section entropy, and hints that say whether the
code Ghidra shows is the program or a packer's stub. It runs when the tab is opened for a
program, in the background, and is cached per file.
"""

from __future__ import annotations

from html import escape
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont, QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from rawview.triage.overview import summary_text

_SECTION_COLUMNS = ("Name", "Address", "Virtual size", "Raw size", "Entropy", "Perms")

# Readable on light and dark themes alike: white text on a mid-tone badge.
_LEVEL_BADGE = {
    "high": ("#c0392b", "High"),
    "medium": ("#b9770e", "Medium"),
    "info": ("#5d6d7e", "Note"),
}


def _num_item(value: int | float, text: str) -> QTableWidgetItem:
    """A cell that sorts by number, not by its text."""
    item = QTableWidgetItem(text)
    item.setData(Qt.ItemDataRole.EditRole, value)
    item.setData(Qt.ItemDataRole.DisplayRole, text)
    item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
    return item


class TriagePanel(QWidget):
    """Facts and hints on top, the section table below; more tabs join it later."""

    navigate_requested = Signal(str)
    refresh_requested = Signal()

    def __init__(self, mono_font: QFont | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._report: dict[str, Any] | None = None
        self.stale = True

        self._status = QLabel("Open a binary, and its triage shows here.")
        self._status.setWordWrap(True)
        self._btn_copy = QPushButton("Copy report")
        self._btn_copy.setToolTip("Hashes, layout and hints as plain text, for notes or a ticket.")
        self._btn_copy.setEnabled(False)
        self._btn_copy.clicked.connect(self._copy)
        self._btn_refresh = QPushButton("Refresh")
        self._btn_refresh.setToolTip("Read the file again (after it changed on disk).")
        self._btn_refresh.clicked.connect(self.refresh_requested.emit)

        top = QHBoxLayout()
        top.addWidget(self._status, 1)
        top.addWidget(self._btn_copy)
        top.addWidget(self._btn_refresh)

        self._facts = QTextBrowser()
        self._facts.setOpenLinks(False)
        self._facts.anchorClicked.connect(lambda url: self.navigate_requested.emit(url.toString()))
        if mono_font is not None:
            self._facts.document().setDefaultFont(mono_font)

        self._sections = QTableWidget(0, len(_SECTION_COLUMNS))
        self._sections.setHorizontalHeaderLabels(list(_SECTION_COLUMNS))
        self._sections.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._sections.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._sections.verticalHeader().setVisible(False)
        self._sections.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        # File order until a header is clicked (section order says things about the packer).
        self._sections.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self._sections.setSortingEnabled(True)
        self._sections.setToolTip("Double-click a section to go to it.")
        self._sections.cellDoubleClicked.connect(self._on_section_double_click)
        if mono_font is not None:
            self._sections.setFont(mono_font)

        overview = QSplitter(Qt.Orientation.Vertical)
        overview.addWidget(self._facts)
        overview.addWidget(self._sections)
        overview.setStretchFactor(0, 3)
        overview.setStretchFactor(1, 2)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(overview, "Overview")

        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)
        root.addLayout(top)
        root.addWidget(self.tabs, 1)

    # ------------------------------------------------------------------ state

    def mark_stale(self) -> None:
        """A different program is open: the next time the tab shows, triage runs again."""
        self.stale = True

    def set_busy(self, name: str = "") -> None:
        self._status.setText(f"Reading {name}..." if name else "Reading the file...")
        self._btn_refresh.setEnabled(False)

    def load(self, payload: dict[str, Any]) -> None:
        """Show a report, or ``{"error": ...}`` when there is nothing to triage."""
        self.stale = False
        self._btn_refresh.setEnabled(True)
        if payload.get("error"):
            self._report = None
            self._btn_copy.setEnabled(False)
            self._status.setText(str(payload["error"]))
            self._facts.clear()
            self._sections.setRowCount(0)
            return
        self._report = payload
        self._btn_copy.setEnabled(True)
        counts = {lvl: sum(1 for h in payload.get("hints", []) if h["level"] == lvl) for lvl in _LEVEL_BADGE}
        verdict = (
            "Likely packed or protected." if counts["high"]
            else "Some signs worth a look." if counts["medium"]
            else "Nothing unusual in the headers."
        )
        self._status.setText(
            f"{payload.get('name', '')}: {payload.get('format', '')}. {verdict}"
        )
        self._facts.setHtml(self._facts_html(payload))
        self._fill_sections(payload.get("sections") or [])

    # --------------------------------------------------------------- rendering

    @staticmethod
    def _facts_html(r: dict[str, Any]) -> str:
        rows: list[tuple[str, str]] = [
            ("Format", escape(str(r.get("format", "")))),
            ("Size", f"{int(r.get('size', 0)):,} bytes"),
            ("MD5", escape(str(r.get("md5", "")))),
            ("SHA-1", escape(str(r.get("sha1", "")))),
            ("SHA-256", escape(str(r.get("sha256", "")))),
            ("Entropy", f"{float(r.get('entropy', 0)):.3f} bits per byte"),
        ]
        pe = r.get("pe") or {}
        elf = r.get("elf") or {}
        if pe.get("imphash"):
            rows.append(("Imphash", escape(pe["imphash"])))
        if pe.get("rich_header_hash"):
            rows.append(("Rich header", escape(pe["rich_header_hash"])))
        if pe.get("build_time"):
            rows.append(("Built", escape(pe["build_time"])))
        if pe:
            rows.append((
                "Imports",
                f"{int(pe.get('import_count', 0)):,} from {int(pe.get('dll_count', 0))} DLLs",
            ))
        if elf.get("interpreter"):
            rows.append(("Interpreter", escape(elf["interpreter"])))
        entry = pe.get("entry_point") or elf.get("entry_point")
        if entry:
            rows.append(("Entry point", f'<a href="{escape(entry)}">{escape(entry)}</a>'))
        if r.get("overlay"):
            o = r["overlay"]
            rows.append((
                "Overlay",
                f"{int(o['size']):,} bytes at file offset 0x{int(o['offset']):x}, entropy {float(o['entropy']):.2f}",
            ))
        table = "".join(
            f"<tr><td style='padding-right:14px'><b>{k}</b></td><td>{v}</td></tr>" for k, v in rows
        )
        parts = [f"<table cellspacing='2'>{table}</table>"]
        hints = r.get("hints") or []
        if hints:
            items = []
            for h in hints:
                color, label = _LEVEL_BADGE.get(h["level"], _LEVEL_BADGE["info"])
                items.append(
                    f"<tr><td valign='top' style='padding-right:8px'>"
                    f"<span style='background:{color}; color:#ffffff'>&nbsp;{label}&nbsp;</span></td>"
                    f"<td>{escape(h['text'])}</td></tr>"
                )
            parts.append(f"<p><b>Hints</b></p><table cellspacing='3'>{''.join(items)}</table>")
        caps = pe.get("capabilities") or []
        if caps:
            lines = "".join(
                f"<tr><td style='padding-right:14px'><b>{escape(c['group'])}</b></td>"
                f"<td>{escape(c['meaning'])}: {escape(', '.join(c['apis']))}</td></tr>"
                for c in caps
            )
            parts.append(f"<p><b>From the imports</b></p><table cellspacing='2'>{lines}</table>")
        return "".join(parts)

    def _fill_sections(self, sections: list[dict[str, Any]]) -> None:
        self._sections.setSortingEnabled(False)
        self._sections.setRowCount(0)
        for s in sections:
            r = self._sections.rowCount()
            self._sections.insertRow(r)
            name = QTableWidgetItem(str(s.get("name", "")))
            self._sections.setItem(r, 0, name)
            self._sections.setItem(r, 1, QTableWidgetItem(str(s.get("address", ""))))
            vs, rs = int(s.get("virtual_size", 0)), int(s.get("raw_size", 0))
            self._sections.setItem(r, 2, _num_item(vs, f"{vs:,}"))
            self._sections.setItem(r, 3, _num_item(rs, f"{rs:,}"))
            ent = float(s.get("entropy", 0.0))
            ent_item = _num_item(ent, f"{ent:.2f}" if rs else "")
            if rs and ent >= 7.2:
                ent_item.setToolTip("Compressed or encrypted.")
                f = ent_item.font()
                f.setBold(True)
                ent_item.setFont(f)
            self._sections.setItem(r, 4, ent_item)
            perms = QTableWidgetItem(str(s.get("perms", "")))
            if s.get("perms", "")[1:3] == "wx":
                perms.setToolTip("Writable and executable.")
                f = perms.font()
                f.setBold(True)
                perms.setFont(f)
            self._sections.setItem(r, 5, perms)
        self._sections.setSortingEnabled(True)
        self._sections.resizeColumnsToContents()

    # ----------------------------------------------------------------- actions

    def _on_section_double_click(self, row: int, _column: int) -> None:
        item = self._sections.item(row, 1)
        if item and item.text():
            self.navigate_requested.emit(item.text())

    def _copy(self) -> None:
        if self._report:
            QGuiApplication.clipboard().setText(summary_text(self._report))
            self._status.setText("Copied the report to the clipboard.")
