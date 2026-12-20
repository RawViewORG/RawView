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
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from rawview.triage.iocs import defang
from rawview.triage.overview import summary_text

_SECTION_COLUMNS = ("Name", "Address", "Virtual size", "Raw size", "Entropy", "Perms")
_IOC_COLUMNS = ("Kind", "Value", "Count", "Address", "File offset")
_CRYPTO_COLUMNS = ("Algorithm", "What", "Confidence", "Byte order", "Address", "File offset")
_CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}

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
        self.tabs.addTab(self._build_iocs(mono_font), "IOCs")
        self.tabs.addTab(self._build_crypto(mono_font), "Crypto")

        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)
        root.addLayout(top)
        root.addWidget(self.tabs, 1)

    def _build_iocs(self, mono_font: QFont | None) -> QWidget:
        self._ioc_rows: list[dict[str, Any]] = []
        self._ioc_kind = QComboBox()
        self._ioc_kind.currentIndexChanged.connect(self._fill_iocs)
        self._ioc_hide_common = QCheckBox("Hide common")
        self._ioc_hide_common.setChecked(True)
        self._ioc_hide_common.setToolTip(
            "Hosts every signed file or manifest carries (certificate authorities, XML "
            "schemas) and private or loopback IP addresses."
        )
        self._ioc_hide_common.toggled.connect(self._fill_iocs)
        self._ioc_filter = QLineEdit()
        self._ioc_filter.setPlaceholderText("Filter")
        self._ioc_filter.setClearButtonEnabled(True)
        self._ioc_filter.textChanged.connect(self._fill_iocs)
        self._btn_ioc_defanged = QPushButton("Copy defanged")
        self._btn_ioc_defanged.setToolTip("The listed values as hxxp://host[.]tld, one per line, safe to paste in a report.")
        self._btn_ioc_defanged.clicked.connect(lambda: self._copy_iocs(defanged=True))
        self._btn_ioc_copy = QPushButton("Copy")
        self._btn_ioc_copy.setToolTip("The listed values as they are, one per line.")
        self._btn_ioc_copy.clicked.connect(lambda: self._copy_iocs(defanged=False))
        self._ioc_status = QLabel("")
        self._ioc_status.setWordWrap(True)

        self._iocs = QTableWidget(0, len(_IOC_COLUMNS))
        self._iocs.setHorizontalHeaderLabels(list(_IOC_COLUMNS))
        self._iocs.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._iocs.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._iocs.verticalHeader().setVisible(False)
        self._iocs.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._iocs.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self._iocs.setSortingEnabled(True)
        self._iocs.setToolTip("Double-click to go to where it is stored; xrefs from there lead to the code using it.")
        self._iocs.cellDoubleClicked.connect(self._on_ioc_double_click)
        if mono_font is not None:
            self._iocs.setFont(mono_font)

        row = QHBoxLayout()
        row.addWidget(self._ioc_kind)
        row.addWidget(self._ioc_hide_common)
        row.addWidget(self._ioc_filter, 1)
        row.addWidget(self._btn_ioc_defanged)
        row.addWidget(self._btn_ioc_copy)
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.addLayout(row)
        lay.addWidget(self._ioc_status)
        lay.addWidget(self._iocs, 1)
        self.load_iocs({"rows": []})
        return page

    def _build_crypto(self, mono_font: QFont | None) -> QWidget:
        self._crypto_rows: list[dict[str, Any]] = []
        self._crypto_summary = QLabel("")
        self._crypto_summary.setWordWrap(True)
        self._crypto_summary.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._crypto_hide_low = QCheckBox("Hide low confidence")
        self._crypto_hide_low.setChecked(True)
        self._crypto_hide_low.setToolTip(
            "Low: the standard Base64 alphabet, the golden-ratio number TEA shares with many "
            "hash functions, and PEM header text with no key after it."
        )
        self._crypto_hide_low.toggled.connect(self._fill_crypto)
        self._btn_crypto_copy = QPushButton("Copy")
        self._btn_crypto_copy.setToolTip("The listed rows as text.")
        self._btn_crypto_copy.clicked.connect(self._copy_crypto)

        self._crypto = QTableWidget(0, len(_CRYPTO_COLUMNS))
        self._crypto.setHorizontalHeaderLabels(list(_CRYPTO_COLUMNS))
        self._crypto.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._crypto.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._crypto.verticalHeader().setVisible(False)
        self._crypto.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._crypto.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self._crypto.setSortingEnabled(True)
        self._crypto.setToolTip("Double-click to go to the table or constant; its xrefs lead to the routine.")
        self._crypto.cellDoubleClicked.connect(self._on_crypto_double_click)
        if mono_font is not None:
            self._crypto.setFont(mono_font)

        row = QHBoxLayout()
        row.addWidget(self._crypto_summary, 1)
        row.addWidget(self._crypto_hide_low)
        row.addWidget(self._btn_crypto_copy)
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.addLayout(row)
        lay.addWidget(self._crypto, 1)
        self.load_crypto({"rows": []})
        return page

    # ------------------------------------------------------------------ state

    def mark_stale(self) -> None:
        """A different program is open: the next time the tab shows, triage runs again."""
        self.stale = True

    def set_busy(self, name: str = "") -> None:
        self._status.setText(f"Reading {name}..." if name else "Reading the file...")
        self._btn_refresh.setEnabled(False)
        self._ioc_status.setText("Reading the strings...")
        self._crypto_summary.setText("Looking for crypto constants...")

    def load_crypto(self, payload: dict[str, Any]) -> None:
        """Crypto constants for the current program, or ``{"error": ...}``."""
        if payload.get("error"):
            self._crypto_rows = []
            self._crypto.setRowCount(0)
            self._crypto_summary.setText(str(payload["error"]))
            self._btn_crypto_copy.setEnabled(False)
            return
        self._crypto_rows = list(payload.get("rows") or [])
        self._fill_crypto()

    def _visible_crypto(self) -> list[dict[str, Any]]:
        hide = self._crypto_hide_low.isChecked()
        return [r for r in self._crypto_rows if not (hide and r["confidence"] == "low")]

    def _fill_crypto(self, *_args: Any) -> None:
        from rawview.triage.crypto import summarize

        rows = self._visible_crypto()
        self._crypto.setSortingEnabled(False)
        self._crypto.setRowCount(0)
        for r in rows:
            i = self._crypto.rowCount()
            self._crypto.insertRow(i)
            self._crypto.setItem(i, 0, QTableWidgetItem(r["algorithm"]))
            what = QTableWidgetItem(r["what"])
            what.setToolTip(r["what"])
            self._crypto.setItem(i, 1, what)
            self._crypto.setItem(i, 2, _num_item(_CONFIDENCE_ORDER[r["confidence"]], r["confidence"]))
            self._crypto.setItem(i, 3, QTableWidgetItem(r["endian"]))
            self._crypto.setItem(i, 4, QTableWidgetItem(r.get("address", "")))
            self._crypto.setItem(i, 5, _num_item(int(r["offset"]), f"0x{int(r['offset']):x}"))
        self._crypto.setSortingEnabled(True)
        self._crypto.resizeColumnToContents(0)
        found = [s for s in summarize(rows)]
        if found:
            self._crypto_summary.setText("Found: " + ", ".join(
                f"{s['algorithm']} ({s['confidence']})" for s in found
            ))
        elif self._crypto_rows:
            self._crypto_summary.setText("Only low-confidence hits; untick the box to see them.")
        else:
            self._crypto_summary.setText("No crypto constants found." if self._report else "")
        self._btn_crypto_copy.setEnabled(bool(rows))

    def _on_crypto_double_click(self, row: int, _column: int) -> None:
        item = self._crypto.item(row, 4)
        if item and item.text():
            self.navigate_requested.emit(item.text())

    def _copy_crypto(self) -> None:
        lines = [
            f"{r['algorithm']}\t{r['what']}\t{r['confidence']}\t{r.get('address') or hex(r['offset'])}"
            for r in self._visible_crypto()
        ]
        QGuiApplication.clipboard().setText("\n".join(lines))
        self._crypto_summary.setText(f"Copied {len(lines):,} row{'s' if len(lines) != 1 else ''}.")

    def load_iocs(self, payload: dict[str, Any]) -> None:
        """Indicators for the current program, or ``{"error": ...}``."""
        if payload.get("error"):
            self._ioc_rows = []
            self._iocs.setRowCount(0)
            self._ioc_status.setText(str(payload["error"]))
            return
        self._ioc_rows = list(payload.get("rows") or [])
        current = self._ioc_kind.currentData()
        counts: dict[str, int] = {}
        for r in self._ioc_rows:
            counts[r["kind"]] = counts.get(r["kind"], 0) + 1
        self._ioc_kind.blockSignals(True)
        self._ioc_kind.clear()
        self._ioc_kind.addItem("All kinds", "")
        for kind in sorted(counts):
            self._ioc_kind.addItem(f"{kind} ({counts[kind]})", kind)
        i = self._ioc_kind.findData(current) if current else 0
        self._ioc_kind.setCurrentIndex(max(0, i))
        self._ioc_kind.blockSignals(False)
        self._fill_iocs()

    def _visible_iocs(self) -> list[dict[str, Any]]:
        kind = self._ioc_kind.currentData() or ""
        hide = self._ioc_hide_common.isChecked()
        needle = self._ioc_filter.text().strip().lower()
        return [
            r for r in self._ioc_rows
            if (not kind or r["kind"] == kind)
            and not (hide and r["common"])
            and (not needle or needle in r["value"].lower())
        ]

    def _fill_iocs(self, *_args: Any) -> None:
        rows = self._visible_iocs()
        self._iocs.setSortingEnabled(False)
        self._iocs.setRowCount(0)
        for r in rows[:5000]:
            i = self._iocs.rowCount()
            self._iocs.insertRow(i)
            kind = QTableWidgetItem(r["kind"])
            kind.setData(Qt.ItemDataRole.UserRole, r)
            self._iocs.setItem(i, 0, kind)
            value = QTableWidgetItem(r["value"])
            value.setToolTip(f"{r['encoding']}; defanged: {defang(r['kind'], r['value'])}")
            self._iocs.setItem(i, 1, value)
            self._iocs.setItem(i, 2, _num_item(int(r["count"]), str(r["count"])))
            self._iocs.setItem(i, 3, QTableWidgetItem(r.get("address", "")))
            self._iocs.setItem(i, 4, _num_item(int(r["offset"]), f"0x{int(r['offset']):x}"))
        self._iocs.setSortingEnabled(True)
        self._iocs.resizeColumnToContents(0)
        hidden = sum(1 for r in self._ioc_rows if r["common"]) if self._ioc_hide_common.isChecked() else 0
        total = len(self._ioc_rows)
        if not total:
            self._ioc_status.setText("No indicators in the strings." if self._report else "")
        else:
            text = f"{len(rows):,} shown of {total:,}"
            if hidden:
                text += f"; {hidden:,} common hidden"
            self._ioc_status.setText(text + ".")
        has = bool(rows)
        self._btn_ioc_defanged.setEnabled(has)
        self._btn_ioc_copy.setEnabled(has)

    def _on_ioc_double_click(self, row: int, _column: int) -> None:
        item = self._iocs.item(row, 3)
        if item and item.text():
            self.navigate_requested.emit(item.text())

    def _copy_iocs(self, *, defanged: bool) -> None:
        rows = self._visible_iocs()
        text = "\n".join(defang(r["kind"], r["value"]) if defanged else r["value"] for r in rows)
        QGuiApplication.clipboard().setText(text)
        self._ioc_status.setText(f"Copied {len(rows):,} value{'s' if len(rows) != 1 else ''}.")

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
