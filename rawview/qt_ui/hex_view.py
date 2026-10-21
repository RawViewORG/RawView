"""Hex memory view: paging, size/columns, syntax highlight, copy helpers."""

from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtGui import QColor, QFont, QSyntaxHighlighter, QTextCharFormat
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from rawview.qt_ui.controller import RawViewQtController
from rawview.qt_ui.themes import pseudocode_palette


class _HexHighlighter(QSyntaxHighlighter):
    """Highlight tab-separated dump rows; lines starting with # are metadata."""

    def __init__(self, doc, palette: dict[str, str]) -> None:
        super().__init__(doc)
        self._rebuild_formats(palette)

    def _rebuild_formats(self, palette: dict[str, str]) -> None:
        def c(key: str, fallback: str) -> QColor:
            return QColor(palette.get(key, fallback))

        self._meta = QTextCharFormat()
        self._meta.setForeground(c("comment", "#565f89"))
        self._addr = QTextCharFormat()
        self._addr.setForeground(c("keyword", "#7aa2f7"))
        self._hex = QTextCharFormat()
        self._hex.setForeground(c("number", "#bb9af7"))
        self._ascii = QTextCharFormat()
        self._ascii.setForeground(c("string", "#9ece6a"))

    def set_palette(self, palette: dict[str, str]) -> None:
        self._rebuild_formats(palette)
        self.rehighlight()

    def highlightBlock(self, text: str) -> None:
        if text.startswith("#"):
            self.setFormat(0, len(text), self._meta)
            return
        if "\t" not in text:
            return
        parts = text.split("\t", 2)
        if len(parts) < 3:
            return
        addr, hx, asc = parts[0], parts[1], parts[2]
        i = 0
        self.setFormat(i, len(addr), self._addr)
        i += len(addr) + 1
        self.setFormat(i, len(hx), self._hex)
        i += len(hx) + 1
        self.setFormat(i, len(asc), self._ascii)


class HexViewPanel(QWidget):
    """
    Toolbar + read-only hex dump.

    With "Follow listing" on, the pane tracks the address the rest of the window is on. With it
    off, the pane browses on its own: Go and paging move only the hex view. Every dump is tagged
    with the address it was read at, and the pane shows only the one it last asked for, so a
    navigation elsewhere no longer overwrites what an unfollowed pane is showing.
    """

    def __init__(self, controller: RawViewQtController, mono_font: QFont, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._ctrl = controller
        self._highlighter: _HexHighlighter | None = None
        self._requested = ""
        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(220)
        self._debounce.timeout.connect(self._apply_options_and_refresh)

        row = QHBoxLayout()
        row.setSpacing(6)
        self._addr = QLineEdit()
        self._addr.setPlaceholderText("Address")
        self._addr.setClearButtonEnabled(True)
        self._addr.returnPressed.connect(self._go_address)
        row.addWidget(self._addr, stretch=2)

        self._btn_go = QPushButton("Go")
        self._btn_go.setAutoDefault(False)
        self._btn_go.setToolTip("Show the bytes at this address.")
        self._btn_go.clicked.connect(self._go_address)
        row.addWidget(self._btn_go)

        self._btn_prev = QPushButton("◀")
        self._btn_prev.setAutoDefault(False)
        self._btn_prev.setToolTip("Previous page")
        self._btn_prev.clicked.connect(lambda: self._page(-1))
        row.addWidget(self._btn_prev)

        self._btn_next = QPushButton("▶")
        self._btn_next.setAutoDefault(False)
        self._btn_next.setToolTip("Next page")
        self._btn_next.clicked.connect(lambda: self._page(1))
        row.addWidget(self._btn_next)

        self._btn_refresh = QPushButton("Refresh")
        self._btn_refresh.setAutoDefault(False)
        self._btn_refresh.clicked.connect(self.refresh_if_visible)
        row.addWidget(self._btn_refresh)

        self._size = QComboBox()
        for v in (256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
            self._size.addItem(f"{v:,} bytes" if v < 1024 else f"{v // 1024} KB", v)
        self._size.setCurrentIndex(4)  # 4096
        self._size.setToolTip("Page size")
        self._size.currentIndexChanged.connect(lambda _i: self._debounce.start())
        row.addWidget(self._size)

        self._cols = QComboBox()
        for v in (8, 16, 32, 64):
            self._cols.addItem(f"{v} per row", v)
        self._cols.setCurrentIndex(1)  # 16
        self._cols.currentIndexChanged.connect(lambda _i: self._debounce.start())
        row.addWidget(self._cols)

        self._follow = QCheckBox("Follow listing")
        self._follow.setChecked(True)
        self._follow.setToolTip(
            "On: the hex view moves with the rest of the window. "
            "Off: it stays where you put it, and Go and paging move only this view."
        )
        self._follow.toggled.connect(self._on_follow_toggled)
        row.addWidget(self._follow)

        self._btn_copy = QPushButton("Copy")
        self._btn_copy.setAutoDefault(False)
        self._btn_copy.setToolTip("Copy the selection, or the whole page if nothing is selected.")
        self._btn_copy.clicked.connect(self._copy_selection_or_all)
        row.addWidget(self._btn_copy)

        self._btn_copy_hex = QPushButton("Copy bytes")
        self._btn_copy_hex.setAutoDefault(False)
        self._btn_copy_hex.setToolTip("Copy just the hex bytes, without addresses or text, as \"4D 5A 90 00\".")
        self._btn_copy_hex.clicked.connect(self._copy_hex_only)
        row.addWidget(self._btn_copy_hex)

        self._btn_patch = QPushButton("Patch...")
        self._btn_patch.setAutoDefault(False)
        self._btn_patch.setToolTip("Write bytes, or assemble an instruction, at the row the cursor is on.")
        self._btn_patch.clicked.connect(self._open_patch)
        row.addWidget(self._btn_patch)

        self._edit = QPlainTextEdit()
        self._edit.setReadOnly(True)
        self._edit.setFont(mono_font)
        self._edit.setPlaceholderText("Open a binary to see its bytes.")
        self._edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._edit.setCursorWidth(2)

        vl = QVBoxLayout(self)
        vl.setContentsMargins(0, 0, 0, 0)
        vl.addLayout(row)
        vl.addWidget(self._edit, stretch=1)

        self.apply_theme(controller.settings.rawview_theme)
        self._ctrl.hex_dump_ready.connect(self._on_dump)
        self._ctrl.current_address_changed.connect(self._on_listing_address)
        self._ctrl.patch_applied.connect(lambda r: self.refresh_if_visible() if r.get("ok") else None)
        self._ctrl.set_hex_view_options(self._size_bytes(), self._cols_value())

    def address_at_cursor(self) -> str:
        """Address of the dump row the cursor sits on, falling back to the toolbar address."""
        cursor = self._edit.textCursor()
        line = cursor.block().text()
        if line and not line.startswith("#") and "\t" in line:
            head = line.split("\t", 1)[0].strip()
            if head:
                return head
        return self._addr.text().strip() or self._ctrl.current_address

    def set_text_font(self, font: QFont) -> None:
        self._edit.setFont(font)

    def _open_patch(self) -> None:
        from rawview.qt_ui.patch_dialog import open_patch_dialog

        open_patch_dialog(self, self._ctrl, self.address_at_cursor(), self._edit.font())

    def _on_follow_toggled(self, on: bool) -> None:
        if on and self._ctrl.current_address:
            self._addr.setText(self._ctrl.current_address)
            self._request(self._ctrl.current_address)

    def apply_theme(self, theme_id: str) -> None:
        pal = pseudocode_palette(theme_id)
        if self._highlighter is None:
            self._highlighter = _HexHighlighter(self._edit.document(), pal)
        else:
            self._highlighter.set_palette(pal)

    def _request(self, address: str) -> None:
        a = address.strip()
        if not a:
            return
        self._requested = a
        self._ctrl.set_hex_view_options(self._size_bytes(), self._cols_value())
        self._ctrl.fetch_hex_dump(a)

    def _on_dump(self, address: str, text: str) -> None:
        # Dumps for other addresses are someone else's (a refresh after a patch while this pane
        # browses elsewhere, or a request this pane has since moved on from).
        if address != self._requested:
            return
        bar = self._edit.verticalScrollBar()
        keep = bar.value() if self._edit.toPlainText() and text.startswith("# base") else 0
        self._edit.setPlainText(text)
        bar.setValue(min(keep, bar.maximum()))

    def _on_listing_address(self, addr: str) -> None:
        a = addr.strip()
        if not a or not self._follow.isChecked():
            return
        self._addr.setText(a)
        if self.isVisible():
            self._request(a)

    def _size_bytes(self) -> int:
        v = self._size.currentData()
        return int(v) if v is not None else 4096

    def _cols_value(self) -> int:
        v = self._cols.currentData()
        return int(v) if v is not None else 16

    def set_options_from_hints(self, size: int, cols: int) -> None:
        """Align Size/Cols combos with a restored RE session, then refresh."""
        for i in range(self._size.count()):
            if int(self._size.itemData(i)) == size:
                self._size.setCurrentIndex(i)
                break
        for i in range(self._cols.count()):
            if int(self._cols.itemData(i)) == cols:
                self._cols.setCurrentIndex(i)
                break
        self._debounce.start()

    def _apply_options_and_refresh(self) -> None:
        self.refresh_if_visible()

    def _go_address(self) -> None:
        a = self._addr.text().strip()
        if not a:
            return
        if self._follow.isChecked():
            self._ctrl.navigate_to_address(a)
        else:
            self._request(a)

    def _page(self, direction: int) -> None:
        base = self._addr.text().strip() or self._ctrl.current_address
        if not base:
            return
        naddr = self._ctrl.advance_program_address(base, direction * self._size_bytes()).strip()
        if not naddr:
            return
        self._addr.setText(naddr)
        if self._follow.isChecked():
            self._ctrl.navigate_to_address(naddr)
        else:
            self._request(naddr)

    def _copy_selection_or_all(self) -> None:
        c = self._edit.textCursor()
        if c.hasSelection():
            self._edit.copy()
        else:
            QApplication.clipboard().setText(self._edit.toPlainText())

    def _copy_hex_only(self) -> None:
        text = self._edit.textCursor().selectedText() if self._edit.textCursor().hasSelection() else self._edit.toPlainText()
        if not text:
            return
        # Join hex pairs from tab rows (skip # lines)
        pairs: list[str] = []
        for line in text.replace("\u2029", "\n").split("\n"):
            ls = line.strip()
            if not ls or ls.startswith("#"):
                continue
            if "\t" not in line:
                continue
            parts = line.split("\t", 2)
            if len(parts) < 2:
                continue
            hx = parts[1].replace("  ", " ").strip()
            for tok in hx.split():
                t = tok.strip().upper()
                if len(t) == 2 and all(c in "0123456789ABCDEF" for c in t):
                    pairs.append(t)
        QApplication.clipboard().setText(" ".join(pairs))

    def refresh_if_visible(self) -> None:
        """Re-read the page this pane is on (called when the Hex tab becomes active)."""
        target = self._addr.text().strip() if not self._follow.isChecked() else ""
        target = target or self._ctrl.current_address or self._addr.text().strip()
        if target:
            if self._follow.isChecked():
                self._addr.setText(target)
            self._request(target)
