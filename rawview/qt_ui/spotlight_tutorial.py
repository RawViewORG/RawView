"""Interactive spotlight tutorial: dims the window and highlights UI regions step by step."""

from __future__ import annotations

from collections.abc import Callable
from typing import Optional

from PySide6.QtCore import QPoint, QRect, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from rawview.qt_ui.themes import ui_colors


def _safe_widget_rect(main: QWidget, widget: QWidget | None) -> QRect:
    """Rectangle in main-window coordinates; falls back if the widget is hidden, tiny, or off-screen."""
    fallback = QRect(main.width() // 4, main.height() // 4, main.width() // 2, main.height() // 3)
    if widget is None or not widget.isVisible():
        return fallback
    sz = widget.size()
    if sz.width() < 8 or sz.height() < 8:
        return fallback
    top_left = widget.mapTo(main, QPoint(0, 0))
    r = QRect(top_left, sz)
    main_r = main.rect()
    if not main_r.intersects(r):
        return fallback
    clipped = r.intersected(main_r)
    if clipped.width() < 8 or clipped.height() < 8:
        return fallback
    return clipped


Step = tuple[str, str, Callable[[], QRect], Optional[Callable[[], None]]]


def build_re_tutorial_steps(main: QWidget, *, no_agent: bool = False) -> list[Step]:
    """Title, HTML body, hole rect in main-window coordinates, optional pre-step hook."""

    def central() -> QRect:
        return _safe_widget_rect(main, main.centralWidget())

    def dock(name: str) -> Callable[[], QRect]:
        return lambda: _safe_widget_rect(main, getattr(main, name, None))

    def raise_dock(name: str) -> Callable[[], None]:
        def run() -> None:
            d = getattr(main, name, None)
            if d is not None:
                d.show()
                d.raise_()

        return run

    def show_decompiler_tab() -> None:
        tabs = getattr(main, "_tabs", None)
        dec = getattr(main, "_decompiler", None)
        if tabs is not None and dec is not None:
            tabs.setCurrentWidget(dec)

    steps: list[Step] = [
        (
            "Open a binary",
            "<p><b>Browse</b> or paste a path, then <b>Open</b>. Ghidra imports it in the background.</p>"
            "<p><b>Analyze</b> then finds functions, strings and references. On a large binary that "
            "takes minutes; the status bar shows how far it is and can cancel it. To work through "
            "several files, add them to the batch queue.</p>",
            dock("_dock_file"),
            raise_dock("_dock_file"),
        ),
        (
            "Functions",
            "<p>Every function Ghidra knows about. Type to filter by name, double-click to go there, "
            "right-click to copy an address or name.</p>",
            dock("_dock_functions"),
            raise_dock("_dock_functions"),
        ),
        (
            "Code and data",
            "<p><b>Decompiler</b>, <b>Disassembly</b> and <b>Hex</b> follow the address you are on. "
            "<b>Strings</b>, <b>Imports</b>, <b>Exports</b> and <b>Symbols</b> cover the whole program; "
            "double-click any row to go there.</p>"
            "<p><b>Xrefs</b> lists what refers to the current address, and <b>CFG</b> and "
            "<b>Call graph</b> draw the current function. Ctrl+Shift+F searches all of them at once.</p>",
            central,
            show_decompiler_tab,
        ),
    ]
    if not no_agent:
        steps.append(
            (
                "Agent",
                "<p>Ask about the binary in plain language. The agent reads code, follows references, "
                "and can rename and comment as it goes, in the same Ghidra session you are looking at.</p>"
                "<p>Pick what powers it in <b>File &gt; Settings &gt; Agent</b>: Claude with an API key, "
                "a local model, or Claude Code with your own subscription.</p>",
                dock("_dock_agent"),
                raise_dock("_dock_agent"),
            )
        )
    steps += [
        (
            "Notes",
            "<p>Markdown notes, saved as you type and kept between sessions. The agent can add its "
            "findings here too.</p>",
            dock("_dock_work"),
            raise_dock("_dock_work"),
        ),
        (
            "Annotations",
            "<p>Rename the function you are in, or comment the current address.</p>"
            "<p>Alt+Left and Alt+Right step back and forward through where you have been, and Ctrl+G "
            "goes to any address. <b>Help &gt; Tour of RawView</b> shows this tour again.</p>",
            dock("_dock_tools"),
            None,
        ),
    ]
    return steps


class SpotlightTutorialOverlay(QWidget):
    """Frameless overlay on the main window with a spotlight hole and caption panel."""

    finished = Signal()

    def __init__(self, main_window: QWidget, steps: list[Step], theme_id: str = "tokyo_night") -> None:
        super().__init__(main_window)
        self._main = main_window
        self._steps = steps
        self._index = 0
        self._c = ui_colors(theme_id)
        c = self._c
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, False)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAutoFillBackground(False)
        self.setStyleSheet("background: transparent;")

        self._title = QLabel()
        self._title.setStyleSheet(f"font-size: 14pt; font-weight: bold; color: {c.text};")
        self._counter = QLabel()
        self._counter.setStyleSheet(f"color: {c.muted};")
        self._body = QLabel()
        self._body.setWordWrap(True)
        self._body.setTextFormat(Qt.TextFormat.RichText)
        self._body.setStyleSheet(f"color: {c.text}; font-size: 10.5pt;")

        self._btn_back = QPushButton("Back")
        self._btn_back.setAutoDefault(False)
        self._btn_back.clicked.connect(self._back)
        self._btn_next = QPushButton("Next")
        self._btn_next.setAutoDefault(False)
        self._btn_next.setDefault(True)
        self._btn_next.clicked.connect(self._next)
        self._btn_skip = QPushButton("Skip tour")
        self._btn_skip.setAutoDefault(False)
        self._btn_skip.clicked.connect(self._close)

        head = QHBoxLayout()
        head.addWidget(self._title, 1)
        head.addWidget(self._counter)
        row = QHBoxLayout()
        row.addWidget(self._btn_skip)
        row.addStretch(1)
        row.addWidget(self._btn_back)
        row.addWidget(self._btn_next)

        panel = QWidget(self)
        panel.setObjectName("tutorialPanel")
        panel.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        panel.setStyleSheet(
            f"#tutorialPanel {{ background: {c.panel}; border: 1px solid {c.accent}; border-radius: 10px; }}"
        )
        pl = QVBoxLayout(panel)
        pl.setContentsMargins(18, 14, 18, 14)
        pl.setSpacing(10)
        pl.addLayout(head)
        pl.addWidget(self._body)
        pl.addLayout(row)
        self._panel = panel

        self._apply_step()

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        self._layout_panel()

    def keyPressEvent(self, event) -> None:  # type: ignore[override]
        key = event.key()
        if key == Qt.Key.Key_Escape:
            self._close()
        elif key in (Qt.Key.Key_Right, Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self._next()
        elif key == Qt.Key.Key_Left:
            self._back()
        else:
            super().keyPressEvent(event)

    def _layout_panel(self) -> None:
        """Put the caption beside the highlighted area, never on top of it."""
        margin = 16
        gap = 14
        pw = min(460, self.width() - 2 * margin)
        self._panel.setFixedWidth(pw)
        ph = min(self._panel.heightForWidth(pw) if self._panel.hasHeightForWidth() else self._panel.sizeHint().height(),
                 self.height() - 2 * margin)
        ph = max(ph, self._panel.minimumSizeHint().height())
        hole = self._hole_rect().adjusted(-6, -6, 6, 6)
        area = self.rect().adjusted(margin, margin, -margin, -margin)

        def clamp_x(x: int) -> int:
            return max(area.left(), min(x, area.right() - pw))

        def clamp_y(y: int) -> int:
            return max(area.top(), min(y, area.bottom() - ph))

        candidates = [
            (hole.right() + gap, clamp_y(hole.center().y() - ph // 2)),  # right of it
            (hole.left() - gap - pw, clamp_y(hole.center().y() - ph // 2)),  # left of it
            (clamp_x(hole.center().x() - pw // 2), hole.bottom() + gap),  # below it
            (clamp_x(hole.center().x() - pw // 2), hole.top() - gap - ph),  # above it
        ]
        for x, y in candidates:
            r = QRect(x, y, pw, ph)
            if area.contains(r) and not r.intersects(hole):
                self._panel.setGeometry(r)
                return
        # The hole fills the window (the central area on a small screen): sit at the bottom.
        self._panel.setGeometry(clamp_x((self.width() - pw) // 2), area.bottom() - ph, pw, ph)

    def _hole_rect(self) -> QRect:
        if not self._steps:
            return QRect()
        _title, _body, rect_fn, _pre = self._steps[self._index]
        return rect_fn()

    def paintEvent(self, event) -> None:  # type: ignore[override]
        del event
        hole = self._hole_rect()
        pad = 6
        rf = QRectF(hole.adjusted(-pad, -pad, pad, pad))

        outer = QPainterPath()
        outer.addRect(QRectF(self.rect()))
        inner = QPainterPath()
        inner.addRoundedRect(rf, 12.0, 12.0)
        dim = outer.subtracted(inner)

        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillPath(dim, QColor(10, 12, 16, 190))

        pen = QPen(QColor(self._c.accent))
        pen.setWidth(2)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(rf, 12.0, 12.0)

    def _apply_step(self) -> None:
        if not self._steps:
            return
        title, body, _rect_fn, pre = self._steps[self._index]
        if pre is not None:
            pre()
        self._title.setText(title)
        self._counter.setText(f"{self._index + 1} of {len(self._steps)}")
        self._body.setText(body)
        self._btn_back.setVisible(self._index > 0)
        is_last = self._index >= len(self._steps) - 1
        self._btn_next.setText("Done" if is_last else "Next")
        self._btn_skip.setVisible(not is_last)
        self._layout_panel()
        self.update()
        # Tabified docks (Agent + Work): raise_() updates the active tab on the next event-loop tick.
        # Without a deferred refresh, _hole_rect() still sees the previous tab as "visible" and the
        # spotlight targets the wrong region or an empty fallback on the Work step.
        QTimer.singleShot(0, self._sync_after_show)

    def _next(self) -> None:
        if self._index >= len(self._steps) - 1:
            self._close()
            return
        self._index += 1
        self._apply_step()

    def _back(self) -> None:
        if self._index > 0:
            self._index -= 1
            self._apply_step()

    def _close(self) -> None:
        self.hide()
        self.deleteLater()
        self.finished.emit()

    def showEvent(self, event) -> None:  # type: ignore[override]
        super().showEvent(event)
        self.setGeometry(self._main.rect())
        self.raise_()
        self.setFocus()
        self._apply_step()

    def _sync_after_show(self) -> None:
        if not self.isVisible():
            return
        self.setGeometry(self._main.rect())
        self._layout_panel()
        self.update()


def attach_spotlight_tutorial(
    main_window: QWidget, *, mark_complete: bool, no_agent: bool = False
) -> SpotlightTutorialOverlay:
    """Show the RE spotlight tour. When mark_complete, first-run completion is written when the tour ends."""
    steps = build_re_tutorial_steps(main_window, no_agent=no_agent)
    ctrl = getattr(main_window, "_ctrl", None)
    theme_id = ctrl.settings.rawview_theme if ctrl is not None else "tokyo_night"
    overlay = SpotlightTutorialOverlay(main_window, steps, theme_id)
    overlay.setParent(main_window)
    overlay.setGeometry(main_window.rect())
    overlay.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

    def on_finished() -> None:
        if mark_complete:
            from rawview.qt_ui.first_run import mark_tutorial_complete

            mark_tutorial_complete()

    overlay.finished.connect(on_finished)
    overlay.show()
    return overlay
