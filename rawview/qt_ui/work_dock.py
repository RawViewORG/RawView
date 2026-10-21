"""Work dock: Markdown notes, manual save, debounced disk save, and crash-recovery autosave."""

from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QKeySequence, QShortcut, QTextCursor
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTextBrowser,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from rawview.config import user_data_dir


def work_notes_dir() -> Path:
    d = user_data_dir() / "work"
    d.mkdir(parents=True, exist_ok=True)
    return d


def work_recovery_dir() -> Path:
    """Separate from `work/`: crash-recovery snapshots (session.json + optional copies)."""
    d = user_data_dir() / "work_recovery"
    d.mkdir(parents=True, exist_ok=True)
    return d


def recovery_session_path() -> Path:
    return work_recovery_dir() / "session.json"


def _slug_filename(title: str) -> str:
    s = re.sub(r"[^\w\-]+", "-", title.strip().lower(), flags=re.UNICODE).strip("-")
    return s[:48] or "note"


def _atomic_write_json(path: Path, payload: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def _read_note(path: Path) -> str:
    """A note's text. Notes are UTF-8, but one saved by another editor must not stop the dock loading."""
    return path.read_text(encoding="utf-8", errors="replace")


def _note_title(path: Path, text: str) -> str:
    """The first Markdown heading, which is what the note is called; the file stem otherwise."""
    for line in text.splitlines()[:40]:
        s = line.strip()
        if s.startswith("#"):
            title = s.lstrip("#").strip()
            if title:
                return title if len(title) <= 28 else title[:27] + "..."
    return path.stem


def _read_session_file() -> dict[str, object] | None:
    p = recovery_session_path()
    if not p.is_file():
        return None
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


class _WorkEditor(QWidget):
    saved = Signal()
    title_changed = Signal(str)

    def __init__(self, path: Path, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._path = path
        self._edit = QPlainTextEdit()
        self._edit.setPlaceholderText("Markdown. The first heading names the tab.")
        if path.is_file():
            self._edit.setPlainText(_read_note(path))
        self._title = _note_title(path, self._edit.toPlainText())
        self._dirty = False
        self._edit.textChanged.connect(self._mark_dirty)
        self._edit.textChanged.connect(self._schedule_preview_update)

        self._preview = QTextBrowser()
        self._preview.setOpenExternalLinks(True)
        self._preview.setMinimumHeight(80)

        self._split = QSplitter(Qt.Orientation.Vertical)
        self._split.addWidget(self._edit)
        self._split.addWidget(self._preview)
        self._split.setStretchFactor(0, 3)
        self._split.setStretchFactor(1, 2)

        self._view_mode = QComboBox()
        self._view_mode.addItem("Edit and preview", "split")
        self._view_mode.addItem("Edit", "edit")
        self._view_mode.addItem("Preview", "preview")
        self._view_mode.setCurrentIndex(0)
        self._view_mode.currentIndexChanged.connect(self._apply_view_mode)

        self._preview_timer = QTimer(self)
        self._preview_timer.setSingleShot(True)
        self._preview_timer.setInterval(280)
        self._preview_timer.timeout.connect(self._update_preview)

        bar = QHBoxLayout()
        bar.setSpacing(2)
        for label, tip, keys, fn in (
            ("B", "Bold", "Ctrl+B", self._wrap_bold),
            ("I", "Italic", "Ctrl+I", self._wrap_italic),
            ("</>", "Inline code", "Ctrl+E", self._wrap_code),
            ("H1", "Heading", "", lambda: self._heading("# ")),
            ("H2", "Subheading", "", lambda: self._heading("## ")),
            ("•", "Bullet list", "", self._bullet),
            ("1.", "Numbered list", "", self._numbered),
            ("Link", "Link", "Ctrl+K", self._link),
        ):
            b = QToolButton()
            b.setText(label)
            b.setToolTip(f"{tip} ({keys})" if keys else tip)
            b.setAutoRaise(True)
            b.clicked.connect(fn)
            bar.addWidget(b)
            if keys:
                sc = QShortcut(QKeySequence(keys), self._edit)
                sc.setContext(Qt.ShortcutContext.WidgetShortcut)
                sc.activated.connect(fn)
        bold = bar.itemAt(0).widget().font()
        bold.setBold(True)
        bar.itemAt(0).widget().setFont(bold)
        italic = bar.itemAt(1).widget().font()
        italic.setItalic(True)
        bar.itemAt(1).widget().setFont(italic)
        bar.addStretch(1)
        bar.addWidget(self._view_mode)

        vl = QVBoxLayout(self)
        vl.setContentsMargins(0, 0, 0, 0)
        vl.addLayout(bar)
        vl.addWidget(self._split, stretch=1)

        self._save_timer = QTimer(self)
        self._save_timer.setSingleShot(True)
        self._save_timer.setInterval(650)
        self._save_timer.timeout.connect(self._save_if_dirty)

        self._update_preview()

    def _schedule_preview_update(self) -> None:
        self._preview_timer.start()

    def _update_preview(self) -> None:
        md = self._edit.toPlainText()
        if self._preview.isVisible() or not self._preview.toPlainText():
            self._preview.setMarkdown(md)
        title = _note_title(self._path, md)
        if title != self._title:
            self._title = title
            self.title_changed.emit(title)

    def title(self) -> str:
        return self._title

    def _apply_view_mode(self) -> None:
        mode = self._view_mode.currentData()
        if mode == "edit":
            self._edit.show()
            self._preview.hide()
        elif mode == "preview":
            self._edit.hide()
            self._preview.show()
            self._update_preview()
        else:
            self._edit.show()
            self._preview.show()
            self._update_preview()

    def refresh_preview(self) -> None:
        self._update_preview()

    def path(self) -> Path:
        return self._path

    def set_path(self, path: Path) -> None:
        self._path = path

    def plain_text(self) -> str:
        return self._edit.toPlainText()

    def set_plain_text(self, text: str) -> None:
        self._edit.blockSignals(True)
        self._edit.setPlainText(text)
        self._edit.blockSignals(False)
        self._mark_dirty()

    def scroll_value(self) -> int:
        return int(self._edit.verticalScrollBar().value())

    def set_scroll_value(self, v: int) -> None:
        self._edit.verticalScrollBar().setValue(v)

    def cursor_position(self) -> int:
        return int(self._edit.textCursor().position())

    def set_cursor_position(self, pos: int) -> None:
        c = self._edit.textCursor()
        c.setPosition(max(0, pos))
        self._edit.setTextCursor(c)

    def _mark_dirty(self) -> None:
        self._dirty = True
        self._save_timer.start()

    def _mark_clean(self) -> None:
        self._dirty = False

    def _save_if_dirty(self) -> None:
        if self._dirty:
            self.save_now()

    def save_now(self) -> None:
        self._save_timer.stop()
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._path.write_text(self._edit.toPlainText(), encoding="utf-8")
        except OSError:
            return  # stays dirty; the recovery snapshot still holds the text
        self._mark_clean()
        self.saved.emit()

    def is_dirty(self) -> bool:
        return self._dirty

    def reload_from_disk(self) -> None:
        if self._path.is_file():
            self._edit.blockSignals(True)
            self._edit.setPlainText(_read_note(self._path))
            self._edit.blockSignals(False)
        self._mark_clean()
        self._update_preview()

    def append_markdown(self, text: str) -> None:
        self._edit.moveCursor(QTextCursor.MoveOperation.End)
        if not self._edit.toPlainText().endswith("\n") and self._edit.toPlainText():
            self._edit.insertPlainText("\n")
        self._edit.insertPlainText(text.rstrip() + "\n")
        self._mark_dirty()

    def _cursor(self) -> QTextCursor:
        return self._edit.textCursor()

    def _wrap_bold(self) -> None:
        self._wrap_selection("**", "**")

    def _wrap_italic(self) -> None:
        self._wrap_selection("*", "*")

    def _wrap_code(self) -> None:
        self._wrap_selection("`", "`")

    def _wrap_selection(self, left: str, right: str) -> None:
        c = self._cursor()
        if c.hasSelection():
            t = c.selectedText().replace("\u2029", "\n")
            c.insertText(f"{left}{t}{right}")
        else:
            c.insertText(f"{left}text{right}")
        self._edit.setTextCursor(c)

    def _heading(self, prefix: str) -> None:
        c = self._cursor()
        c.movePosition(QTextCursor.MoveOperation.StartOfLine)
        c.insertText(prefix)

    def _bullet(self) -> None:
        c = self._cursor()
        c.movePosition(QTextCursor.MoveOperation.StartOfLine)
        c.insertText("- ")

    def _numbered(self) -> None:
        c = self._cursor()
        c.movePosition(QTextCursor.MoveOperation.StartOfLine)
        c.insertText("1. ")

    def _link(self) -> None:
        c = self._cursor()
        if c.hasSelection():
            t = c.selectedText().replace("\u2029", "\n")
            c.insertText(f"[{t}](url)")
        else:
            c.insertText("[label](url)")


class WorkDockPanel(QWidget):
    """
    Tabbed Markdown notes in the user data ``work/`` folder.

    Each tab saves to its own .md file shortly after typing stops. Separately, a recovery snapshot
    of every open tab is written every few seconds; after a crash it can bring back text that had
    not reached its file yet. The same snapshot, written on a clean exit, records which tabs were
    open, so a tab closed by the user stays closed next time (its file is kept on disk).
    """

    RECOVERY_VERSION = 1
    AUTOSAVE_INTERVAL_MS = 2500

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._shutting_down = False
        self._tabs = QTabWidget()
        self._tabs.setTabsClosable(True)
        self._tabs.setMovable(True)
        self._tabs.setDocumentMode(True)
        self._tabs.tabCloseRequested.connect(self._close_tab)
        self._tabs.currentChanged.connect(self._on_tab_changed)
        tb = self._tabs.tabBar()
        tb.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        tb.customContextMenuRequested.connect(self._tab_bar_context_menu)

        self._btn_new = QPushButton("New note")
        self._btn_new.setAutoDefault(False)
        self._btn_new.clicked.connect(self._new_tab)
        self._btn_open = QPushButton("Open...")
        self._btn_open.setToolTip("Open a note from the work folder that is not in a tab.")
        self._btn_open.setAutoDefault(False)
        self._btn_open.clicked.connect(self._show_open_menu)
        self._btn_delete = QPushButton("Delete...")
        self._btn_delete.setToolTip("Delete this note's file. Closing the tab instead keeps the file.")
        self._btn_delete.setAutoDefault(False)
        self._btn_delete.clicked.connect(self._delete_current_tab)
        self._btn_open_folder = QPushButton("Folder")
        self._btn_open_folder.setToolTip(f"Open the work folder ({work_notes_dir()}) in your file manager.")
        self._btn_open_folder.setAutoDefault(False)
        self._btn_open_folder.clicked.connect(self._open_work_folder)
        self._saved = QLabel("")
        self._saved.setProperty("role", "hint")
        self._saved.setToolTip("Notes save automatically a moment after you stop typing.")
        self._saved_timer = QTimer(self)  # owned by the panel, so it cannot fire after it is gone
        self._saved_timer.setSingleShot(True)
        self._saved_timer.setInterval(2500)
        self._saved_timer.timeout.connect(self._saved.clear)

        top = QHBoxLayout()
        top.addWidget(self._btn_new)
        top.addWidget(self._btn_open)
        top.addWidget(self._btn_delete)
        top.addWidget(self._btn_open_folder)
        top.addStretch(1)
        top.addWidget(self._saved)

        vl = QVBoxLayout(self)
        vl.setContentsMargins(4, 4, 4, 4)
        vl.addLayout(top)
        vl.addWidget(self._tabs, stretch=1)

        save_all = QShortcut(QKeySequence.StandardKey.Save, self)
        save_all.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        save_all.activated.connect(self._explicit_save_all)

        self._recovery_timer = QTimer(self)
        self._recovery_timer.setInterval(self.AUTOSAVE_INTERVAL_MS)
        self._recovery_timer.timeout.connect(lambda: self._write_recovery_snapshot(clean_shutdown=False))
        self._recovery_timer.start()

        # Defer until embedded in the main window so recovery dialogs have the correct parent and
        # `_load_existing_or_default` runs when `window()` is the real QMainWindow (otherwise note tabs may not open).
        QTimer.singleShot(0, self._try_restore_or_default)

    def _on_tab_changed(self, _index: int) -> None:
        if not self._shutting_down:
            self._write_recovery_snapshot(clean_shutdown=False)

    def _try_restore_or_default(self) -> None:
        data = _read_session_file()
        if data and data.get("clean_shutdown"):
            # A clean exit: the files are up to date, and the snapshot says which tabs were open.
            self._open_tabs_from_snapshot(data)
            return
        if data:
            notes = data.get("notes")
            if isinstance(notes, list) and notes and self._snapshot_differs_from_disk(notes):
                box = QMessageBox(self.window() or self)
                box.setWindowTitle("Restore notes?")
                box.setIcon(QMessageBox.Icon.Question)
                box.setText("RawView did not shut down cleanly, and some note edits had not been saved.")
                box.setInformativeText("Restore the notes as they were a few seconds before it closed?")
                restore = box.addButton("Restore", QMessageBox.ButtonRole.AcceptRole)
                box.addButton("Keep saved versions", QMessageBox.ButtonRole.RejectRole)
                box.setDefaultButton(restore)
                box.exec()
                if box.clickedButton() is restore:
                    self._restore_from_session(data)
                    return
            self._open_tabs_from_snapshot(data)
            return
        self._load_existing_or_default()

    @staticmethod
    def _snapshot_differs_from_disk(notes: list[object]) -> bool:
        """Only ask about recovery when it would actually bring back something."""
        wd = work_notes_dir()
        for entry in notes:
            if not isinstance(entry, dict):
                continue
            path = wd / Path(str(entry.get("path", ""))).name
            try:
                on_disk = _read_note(path) if path.is_file() else None
            except OSError:
                on_disk = None
            if on_disk != str(entry.get("text", "")):
                return True
        return False

    def _open_tabs_from_snapshot(self, data: dict[str, object]) -> None:
        wd = work_notes_dir()
        notes = data.get("notes")
        opened = 0
        if isinstance(notes, list):
            for entry in notes:
                if not isinstance(entry, dict):
                    continue
                path = wd / Path(str(entry.get("path", ""))).name
                if path.suffix == ".md" and path.is_file():
                    ed = self._add_tab_for_path(path, set_current=False)
                    ed.set_cursor_position(int(entry.get("cursor", 0) or 0))
                    ed.set_scroll_value(int(entry.get("scroll", 0) or 0))
                    opened += 1
        if not opened:
            self._load_existing_or_default()
            return
        cur = int(data.get("current_tab", 0) or 0)
        self._tabs.setCurrentIndex(max(0, min(cur, self._tabs.count() - 1)))

    def _restore_from_session(self, data: dict[str, object]) -> None:
        self._remove_all_tabs()
        wd = work_notes_dir()
        notes = data.get("notes")
        if not isinstance(notes, list):
            self._new_tab()
            return
        for entry in notes:
            if not isinstance(entry, dict):
                continue
            rel = str(entry.get("path", "")).strip().replace("\\", "/")
            text = str(entry.get("text", ""))
            scroll = int(entry.get("scroll", 0) or 0)
            cursor = int(entry.get("cursor", 0) or 0)
            name = Path(rel).name.strip() if rel else ""
            if not name.endswith(".md"):
                name = f"note-{uuid.uuid4().hex[:8]}.md"
            path = wd / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            ed = self._add_tab_for_path(path, set_current=False)
            ed.set_scroll_value(scroll)
            ed.set_cursor_position(cursor)
            ed.save_now()
        cur = int(data.get("current_tab", 0) or 0)
        if self._tabs.count() > 0:
            self._tabs.setCurrentIndex(min(cur, self._tabs.count() - 1))
        if self._tabs.count() == 0:
            self._new_tab()

    def _remove_all_tabs(self) -> None:
        while self._tabs.count():
            w = self._tabs.widget(0)
            self._tabs.removeTab(0)
            if w is not None:
                w.deleteLater()

    def _serialize_notes(self) -> list[dict[str, object]]:
        wd = work_notes_dir()
        out: list[dict[str, object]] = []
        for i in range(self._tabs.count()):
            w = self._tabs.widget(i)
            if not isinstance(w, _WorkEditor):
                continue
            try:
                rel = w.path().resolve().relative_to(wd.resolve())
            except ValueError:
                rel = Path(w.path().name)
            out.append(
                {
                    "path": rel.as_posix(),
                    "text": w.plain_text(),
                    "scroll": w.scroll_value(),
                    "cursor": w.cursor_position(),
                }
            )
        return out

    def _write_recovery_snapshot(self, *, clean_shutdown: bool) -> None:
        payload: dict[str, object] = {
            "version": self.RECOVERY_VERSION,
            "saved_at": time.time(),
            "clean_shutdown": clean_shutdown,
            "current_tab": self._tabs.currentIndex(),
            "notes": self._serialize_notes(),
        }
        try:
            _atomic_write_json(recovery_session_path(), payload)
        except OSError:
            pass

    def mark_clean_shutdown(self) -> None:
        """Flush canonical .md files then write a clean recovery marker (normal exit)."""
        # Stopped first: the window closes well before the process ends (the Ghidra shutdown
        # alone takes seconds), and a snapshot taken in between overwrote the clean marker, so
        # the next start mistook a normal exit for a crash.
        self._recovery_timer.stop()
        self._shutting_down = True
        self.save_all()
        self._write_recovery_snapshot(clean_shutdown=True)

    def _explicit_save_all(self) -> None:
        self.save_all()
        self._write_recovery_snapshot(clean_shutdown=False)

    def _on_editor_saved(self) -> None:
        self._saved.setText("Saved")
        self._saved_timer.start()

    def _show_open_menu(self) -> None:
        """List the notes in the work folder that have no tab, newest first."""
        open_paths = {
            w.path().resolve() for i in range(self._tabs.count()) if isinstance(w := self._tabs.widget(i), _WorkEditor)
        }
        files = sorted(
            (p for p in work_notes_dir().glob("*.md") if p.resolve() not in open_paths),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        menu = QMenu(self)
        if not files:
            act = menu.addAction("Every note is already open")
            act.setEnabled(False)
        for path in files[:40]:
            try:
                title = _note_title(path, _read_note(path))
            except OSError:
                continue
            act = menu.addAction(title if title == path.stem else f"{title}   ({path.name})")
            act.triggered.connect(lambda _c=False, p=path: self._add_tab_for_path(p, set_current=True))
        menu.exec(self._btn_open.mapToGlobal(self._btn_open.rect().bottomLeft()))

    def _open_work_folder(self) -> None:
        wd = work_notes_dir()
        ok = QDesktopServices.openUrl(QUrl.fromLocalFile(str(wd.resolve())))
        if not ok:
            QMessageBox.information(
                self.window() or self,
                "Work folder",
                f"Could not open the folder automatically. Path:\n\n{wd.resolve()}",
            )

    def _tab_bar_context_menu(self, pos) -> None:
        idx = self._tabs.tabBar().tabAt(pos)
        if idx < 0:
            return
        menu = QMenu(self)
        act_close = menu.addAction("Close tab (keeps the file)")
        act_del = menu.addAction("Delete note...")
        menu.addSeparator()
        act_open = menu.addAction("Open work folder")
        chosen = menu.exec(self._tabs.tabBar().mapToGlobal(pos))
        if chosen == act_open:
            self._open_work_folder()
        elif chosen == act_close:
            self._close_tab(idx)
        elif chosen == act_del:
            self._delete_tab_at_index(idx)

    def _delete_current_tab(self) -> None:
        idx = self._tabs.currentIndex()
        if idx < 0:
            return
        self._delete_tab_at_index(idx)

    def _delete_tab_at_index(self, index: int) -> None:
        w = self._tabs.widget(index)
        if not isinstance(w, _WorkEditor):
            return
        path = w.path()
        wd = work_notes_dir().resolve()
        try:
            path.resolve().relative_to(wd)
        except ValueError:
            QMessageBox.warning(
                self.window() or self,
                "Delete note",
                f"{path} is outside the work folder, so RawView will not delete it. Close the tab instead.",
            )
            return
        box = QMessageBox(self.window() or self)
        box.setWindowTitle("Delete note?")
        box.setIcon(QMessageBox.Icon.Warning)
        box.setText(f"Delete \u201c{w.title()}\u201d?")
        box.setInformativeText(f"{path.name} will be removed from the work folder. This cannot be undone.")
        delete = box.addButton("Delete", QMessageBox.ButtonRole.DestructiveRole)
        box.addButton(QMessageBox.StandardButton.Cancel)
        box.exec()
        if box.clickedButton() is not delete:
            return
        w._save_timer.stop()
        self._tabs.removeTab(index)
        w.deleteLater()
        try:
            if path.is_file():
                path.unlink()
        except OSError as e:
            QMessageBox.warning(self.window() or self, "RawView", f"Could not delete file:\n{e}")
        self._write_recovery_snapshot(clean_shutdown=False)
        if self._tabs.count() == 0:
            self._new_tab()

    def _load_existing_or_default(self) -> None:
        wd = work_notes_dir()
        paths = sorted(wd.glob("*.md"), key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)
        if paths:
            # The most recent few; the rest are one click away under Open.
            for p in paths[:6]:
                self._add_tab_for_path(p, set_current=False)
            self._tabs.setCurrentIndex(0)
        else:
            self._new_tab()

    def _add_tab_for_path(self, path: Path, *, set_current: bool = True) -> _WorkEditor:
        ed = _WorkEditor(path)
        idx = self._tabs.addTab(ed, ed.title())
        self._tabs.setTabToolTip(idx, str(path))
        ed.title_changed.connect(lambda t, e=ed: self._retitle(e, t))
        ed.saved.connect(self._on_editor_saved)
        if set_current:
            self._tabs.setCurrentIndex(idx)
        return ed

    def _retitle(self, editor: _WorkEditor, title: str) -> None:
        i = self._tabs.indexOf(editor)
        if i >= 0:
            self._tabs.setTabText(i, title)

    def _new_tab(self) -> None:
        wd = work_notes_dir()
        name = f"note-{uuid.uuid4().hex[:8]}.md"
        path = wd / name
        path.write_text(f"# Notes {datetime.now():%b %d, %H:%M}\n\n", encoding="utf-8")
        self._add_tab_for_path(path)

    def _close_tab(self, index: int) -> None:
        w = self._tabs.widget(index)
        if isinstance(w, _WorkEditor):
            w._save_if_dirty()
        self._tabs.removeTab(index)
        if w is not None:
            w.deleteLater()
        if self._tabs.count() == 0:
            self._new_tab()
        self._write_recovery_snapshot(clean_shutdown=False)

    def reload_path(self, path: Path) -> None:
        p = path.resolve()
        for i in range(self._tabs.count()):
            w = self._tabs.widget(i)
            if isinstance(w, _WorkEditor) and w.path().resolve() == p:
                w.reload_from_disk()
                return

    def ensure_tab_for_path(self, path: Path) -> None:
        p = path.resolve()
        for i in range(self._tabs.count()):
            w = self._tabs.widget(i)
            if isinstance(w, _WorkEditor) and w.path().resolve() == p:
                w.reload_from_disk()
                self._tabs.setCurrentIndex(i)
                return
        self._add_tab_for_path(path, set_current=True)

    def append_to_tab(self, tab_title: str, markdown: str) -> Path | None:
        title_key = _slug_filename(tab_title) if tab_title.strip() else ""
        for i in range(self._tabs.count()):
            w = self._tabs.widget(i)
            if isinstance(w, _WorkEditor):
                if title_key and _slug_filename(w.path().stem) == title_key:
                    w.append_markdown(markdown)
                    w.save_now()
                    return w.path()
        w = self._tabs.currentWidget()
        if isinstance(w, _WorkEditor):
            w.append_markdown(markdown)
            w.save_now()
            return w.path()
        return None

    def save_all(self) -> None:
        # Only edited notes are written: rewriting an untouched one would re-encode a file another
        # editor saved in a legacy encoding, replacing every byte it could not decode.
        for i in range(self._tabs.count()):
            w = self._tabs.widget(i)
            if isinstance(w, _WorkEditor):
                w._save_if_dirty()
