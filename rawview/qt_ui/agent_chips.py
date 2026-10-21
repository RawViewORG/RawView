"""
Clickable pill widgets for the Agent dock: the empty-state welcome and the quick-action row.

A blank chat box tells a new user nothing about what the agent can do. These give it a starting
point - example prompts to click when the feed is empty, and a row of one-tap actions ("Explain
this", "Strings here", ...) that fill the prompt so common requests are one click, not a sentence
typed from scratch. Pills are real QPushButtons, so hover and press states follow the theme.
"""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

# (label, prompt) for the empty-state suggestions. The prompt is what gets sent.
_WELCOME_PROMPTS = (
    ("Summarize this program", "Give me a high-level summary of what this program does."),
    ("Explain the current function", "Explain what the function at the current address does."),
    ("Find suspicious strings", "List the most interesting or suspicious strings and where they are used."),
    ("Where does execution start", "Walk me through the program from its entry point."),
)

# (label, prompt) for the always-on quick-action row. Kept short so they fit.
_QUICK_ACTIONS = (
    ("Explain this", "Explain the function at the current address."),
    ("Strings here", "What strings does the current function reference?"),
    ("Rename by behavior", "Suggest and apply a better name for the current function based on what it does."),
    ("Callers", "What calls the current function, and what does it call?"),
    ("Summarize", "Give a high-level summary of this program."),
)


def _pill(text: str, tooltip: str, on_click: Callable[[], None], *, object_name: str) -> QPushButton:
    b = QPushButton(text)
    b.setObjectName(object_name)
    b.setToolTip(tooltip)
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    b.setAutoDefault(False)
    b.setFlat(True)
    # QPushButton.clicked emits a `checked` bool; swallow it so it can't override the
    # prompt captured in on_click (that bug sent False to the prompt box instead of the text).
    b.clicked.connect(lambda _checked=False: on_click())
    b.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
    return b


class AgentWelcome(QWidget):
    """Shown in place of the feed when the conversation is empty."""

    def __init__(
        self,
        run_prompt: Callable[[str], None],
        open_settings: Callable[[], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("agent_welcome")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self._run = run_prompt
        outer = QVBoxLayout(self)
        outer.setContentsMargins(20, 28, 20, 20)
        outer.setSpacing(10)
        outer.addStretch(1)

        title = QLabel("Ask about the binary you have open")
        title.setObjectName("agent_welcome_title")
        title.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        title.setWordWrap(True)
        outer.addWidget(title)

        sub = QLabel("It reads the code through the same Ghidra session you are looking at.")
        sub.setObjectName("agent_welcome_sub")
        sub.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        sub.setWordWrap(True)
        outer.addWidget(sub)

        # Shown instead of the prompts while the backend is not usable, with the reason.
        self._unavailable = QLabel("")
        self._unavailable.setObjectName("agent_welcome_unavailable")
        self._unavailable.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self._unavailable.setWordWrap(True)
        self._unavailable.setVisible(False)
        outer.addWidget(self._unavailable)
        settings_row = QHBoxLayout()
        settings_row.addStretch(1)
        self._settings_btn = QPushButton("Open Settings")
        self._settings_btn.setAutoDefault(False)
        self._settings_btn.clicked.connect(lambda _checked=False: open_settings())
        self._settings_btn.setVisible(False)
        settings_row.addWidget(self._settings_btn)
        settings_row.addStretch(1)
        outer.addLayout(settings_row)

        outer.addSpacing(6)
        self._pills: list[QPushButton] = []
        for label, prompt in _WELCOME_PROMPTS:
            row = QHBoxLayout()
            row.addStretch(1)
            btn = _pill(label, prompt, lambda p=prompt: self._run(p), object_name="agent_welcome_pill")
            self._pills.append(btn)
            row.addWidget(btn)
            row.addStretch(1)
            outer.addLayout(row)
        outer.addStretch(2)

    def set_unavailable(self, reason: str | None) -> None:
        """Show why the agent cannot run (``None`` when it can) and hide the prompts meanwhile."""
        self._unavailable.setText(reason or "")
        self._unavailable.setVisible(bool(reason))
        self._settings_btn.setVisible(bool(reason))
        for b in self._pills:
            b.setVisible(not reason)


class AgentQuickActions(QFrame):
    """A single wrapping row of one-tap starters above the input."""

    def __init__(self, fill_prompt: Callable[[str], None], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("agent_quick_actions")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        for label, prompt in _QUICK_ACTIONS:
            lay.addWidget(
                _pill(label, prompt, lambda p=prompt: fill_prompt(p), object_name="agent_quick_pill")
            )
        lay.addStretch(1)
