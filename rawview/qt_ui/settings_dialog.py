"""Edit RawView settings persisted to the user data folder (rawview.env)."""

from __future__ import annotations

import threading
from pathlib import Path

from PySide6.QtCore import QObject, QSettings, Qt, Signal
from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from rawview.agent.claude_model_limits import (
    model_accepts_sampling_params,
    model_rejects_disabled_thinking,
    model_supports_xhigh_effort,
    model_uses_adaptive_thinking,
)
from rawview.agent.providers import PRESETS, ProviderError, discover_models, preset_by_id
from rawview.config import (
    Settings,
    parse_ghidra_jvm_max_heap,
    save_user_settings_file,
    user_data_dir,
)
from rawview.ghidra_bootstrap import (
    DEFAULT_GHIDRA_ZIP_URL,
    download_and_extract_ghidra,
    ghidra_zip_url_override,
    is_valid_ghidra_root,
)
from rawview.java_bootstrap import download_temurin_jdk, java_to_download
from rawview.qt_ui.controller import RawViewQtController
from rawview.qt_ui.shortcuts import (
    AGENT_RELATED_SHORTCUT_IDS,
    SHORTCUT_DEFAULTS,
    find_conflicts,
    load_shortcut_map,
    save_shortcut_map,
)
from rawview.qt_ui.themes import (
    THEME_IDS,
    main_window_stylesheet,
    normalize_theme_id,
    theme_display_name,
)

_KNOWN_MODELS = (
    "claude-opus-5-6",
    "claude-sonnet-5-6",
    "claude-opus-5-5",
    "claude-sonnet-5-5",
    "claude-haiku-5-5",
    "claude-fable-5-2",
    "claude-fable-5-1",
    "claude-opus-5",
    "claude-opus-4-8",
    "claude-opus-4-7",
    "claude-opus-4-6",
    "claude-sonnet-5",
    "claude-sonnet-4-6",
    "claude-haiku-4-5",
    "claude-haiku-4-5-20251001",
    "claude-fable-5",
)

# For the Claude Code backend: aliases follow the newest model of that name.
_CLAUDE_CODE_MODELS = (
    "",
    "opus",
    "sonnet",
    "haiku",
    "claude-opus-5-6",
    "claude-sonnet-5-6",
    "claude-opus-5-5",
    "claude-sonnet-5-5",
    "claude-haiku-5-5",
    "claude-fable-5-2",
)

_EFFORT_LEVELS = (
    ("low", "Low (fastest)"),
    ("medium", "Medium"),
    ("high", "High"),
    ("xhigh", "Extra high"),
    ("max", "Max (slowest)"),
)


class _DownloadSignals(QObject):
    progress = Signal(int, int, str)
    finished = Signal(bool, str)


def _hint(text: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setWordWrap(True)
    lbl.setProperty("role", "hint")
    return lbl


def _section(text: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setProperty("role", "section")
    return lbl


def _form() -> QFormLayout:
    form = QFormLayout()
    form.setSpacing(10)
    form.setHorizontalSpacing(14)
    form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
    form.setLabelAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
    return form


def _page(form: QFormLayout) -> QScrollArea:
    """A form in a scroll area, so a short window never squeezes the fields."""
    inner = QWidget()
    outer = QVBoxLayout(inner)
    outer.setContentsMargins(14, 14, 14, 14)
    outer.addLayout(form)
    outer.addStretch(1)
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    scroll.setWidget(inner)
    return scroll


def _row(*widgets: QWidget, stretch_first: bool = True) -> QWidget:
    w = QWidget()
    lay = QHBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 0)
    for i, x in enumerate(widgets):
        lay.addWidget(x, 1 if (i == 0 and stretch_first) else 0)
    if not stretch_first:
        lay.addStretch(1)
    return w


class SettingsDialog(QDialog):
    def __init__(self, parent, controller: RawViewQtController) -> None:
        super().__init__(parent)
        self._ctrl = controller
        self.setWindowTitle("Settings")
        self.setMinimumSize(640, 520)
        self.resize(760, 600)
        self.setStyleSheet(main_window_stylesheet(controller.settings.rawview_theme))

        # -- General ------------------------------------------------------------------
        self._theme = QComboBox()
        for tid in THEME_IDS:
            self._theme.addItem(theme_display_name(tid), tid)
        self._auto_bridge = QCheckBox("Start Ghidra when RawView starts")
        self._auto_bridge.setToolTip(
            "Off: Ghidra starts the first time you open a binary, which then takes a few seconds longer."
        )
        general = _form()
        general.addRow("Theme", self._theme)
        general.addRow("", self._auto_bridge)

        # -- Ghidra -------------------------------------------------------------------
        self._ghidra_dir = QLineEdit()
        self._ghidra_dir.setPlaceholderText("Folder that contains Ghidra/ and support/")
        browse_g = QPushButton("Browse...")
        browse_g.clicked.connect(self._browse_ghidra)
        self._ghidra_url = QLineEdit()
        self._ghidra_url.setPlaceholderText(DEFAULT_GHIDRA_ZIP_URL)
        self._ghidra_url.setToolTip("Leave empty for the release RawView is tested with.")
        self._dl_ghidra_btn = QPushButton("Download Ghidra")
        self._dl_ghidra_btn.setToolTip("Download and unpack the official release into RawView's data folder.")
        self._dl_ghidra_btn.clicked.connect(self._download_ghidra)
        self._java = QLineEdit()
        self._java.setPlaceholderText("java")
        self._java.setToolTip(
            "The Java that runs Ghidra: 25 or newer for Ghidra 12.2, 21 or newer before it. "
            "'java' picks the first new enough one: PATH, a JDK RawView downloaded, or Ghidra's own."
        )
        self._dl_java_btn = QPushButton("Download JDK")
        self._dl_java_btn.setToolTip(
            "Download the Eclipse Temurin JDK this Ghidra needs into RawView's data folder. "
            "No admin rights needed."
        )
        self._dl_java_btn.clicked.connect(self._download_java)
        self._dl_bar = QProgressBar()
        self._dl_bar.setVisible(False)
        self._dl_status = _hint("")
        self._dl_status.setVisible(False)
        self._heap = QLineEdit()
        self._heap.setPlaceholderText("8g")
        self._heap.setToolTip("Maximum memory for Ghidra, with a unit: 8g, 12g, 4096m. Big binaries need more.")
        self._project = QLineEdit()
        browse_p = QPushButton("Browse...")
        browse_p.clicked.connect(self._browse_project)
        self._port = QSpinBox()
        self._port.setRange(1024, 65535)
        self._port.setToolTip("Local port between RawView and its Ghidra process. Change it only if it clashes.")
        self._classes = QLineEdit()
        self._classes.setPlaceholderText("Built in (leave empty)")
        browse_c = QPushButton("Browse...")
        browse_c.clicked.connect(self._browse_classes)
        self._classpath = QTextEdit()
        self._classpath.setPlaceholderText("Built in (leave empty)")
        self._classpath.setMaximumHeight(70)

        ghidra = _form()
        ghidra.addRow("Ghidra folder", _row(self._ghidra_dir, browse_g))
        ghidra.addRow("Java", _row(self._java, self._dl_java_btn))
        ghidra.addRow("Memory limit", self._heap)
        ghidra.addRow("Projects folder", _row(self._project, browse_p))
        ghidra.addRow("", _row(self._dl_ghidra_btn, stretch_first=False))
        ghidra.addRow("", self._dl_bar)
        ghidra.addRow("", self._dl_status)
        ghidra.addRow(_section("Advanced"))
        ghidra.addRow("Download from", self._ghidra_url)
        ghidra.addRow("Bridge port", self._port)
        ghidra.addRow("Bridge classes", _row(self._classes, browse_c))
        ghidra.addRow("Java classpath", self._classpath)

        # -- Agent --------------------------------------------------------------------
        self._provider = QComboBox()
        for _p in PRESETS:
            self._provider.addItem(_p.label, _p.id)
        self._provider_hint = _hint("")
        self._cc_path = QLineEdit()
        self._cc_path.setPlaceholderText("Found on PATH (leave empty)")
        self._cc_model = QComboBox()
        self._cc_model.setEditable(True)
        self._cc_model.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self._cc_model.addItems(list(_CLAUDE_CODE_MODELS))
        self._cc_model.lineEdit().setPlaceholderText("Claude Code's default (leave empty)")
        self._cc_model.setToolTip(
            "opus, sonnet and haiku follow the newest model of that name. You can type any model ID."
        )
        self._cc_effort = QComboBox()
        self._cc_effort.addItem("Claude Code's default", "")
        for val, label in _EFFORT_LEVELS:
            self._cc_effort.addItem(label, val)
        self._cc_effort.setToolTip("How hard the model works on each step. Higher is slower and uses more of your plan.")
        self._cc_status = QLabel("")
        self._cc_status.setWordWrap(True)
        self._cc_status.setTextFormat(Qt.TextFormat.RichText)
        self._api_key = QLineEdit()
        self._api_key.setEchoMode(QLineEdit.EchoMode.Password)
        self._api_key.setPlaceholderText("sk-ant-...")
        self._model = QComboBox()
        self._model.setEditable(True)
        self._model.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self._model.addItems(list(_KNOWN_MODELS))
        self._model.setToolTip("Pick one, or type any model ID.")
        self._model.currentTextChanged.connect(self._on_model_changed)
        self._llm_base_url = QLineEdit()
        self._llm_base_url.setPlaceholderText("http://localhost:11434/v1")
        self._llm_key = QLineEdit()
        self._llm_key.setEchoMode(QLineEdit.EchoMode.Password)
        self._llm_model = QComboBox()
        self._llm_model.setEditable(True)
        self._llm_model.setToolTip("Model name as the endpoint knows it. Refresh lists what it serves.")
        self._llm_refresh = QPushButton("Refresh")
        self._llm_refresh.setToolTip("Ask the endpoint which models it serves.")
        self._llm_refresh.clicked.connect(self._refresh_llm_models)
        self._llm_model_row = _row(self._llm_model, self._llm_refresh)
        self._llm_tools = QCheckBox("Model can call tools")
        self._llm_tools.setToolTip(
            "Turn off for local models whose chat template cannot emit tool calls. Without tools the "
            "agent cannot read the binary, so it can only chat."
        )
        self._llm_max_tokens = QSpinBox()
        self._llm_max_tokens.setRange(256, 200000)
        self._llm_max_tokens.setSingleStep(256)
        self._think = QCheckBox("Let the model think before answering")
        self._think_budget = QSpinBox()
        self._think_budget.setRange(1024, 100_000)
        self._think_budget.setSingleStep(1024)
        self._effort_combo = QComboBox()
        for val, label in _EFFORT_LEVELS:
            self._effort_combo.addItem(label, val)
        self._effort_combo.setToolTip("How hard the model works on each step. Higher is slower and costs more.")
        self._max_turns = QSpinBox()
        self._max_turns.setRange(1, 256)
        self._max_turns.setToolTip("Most rounds of tool calls in one answer before the agent stops and reports.")
        self._hist = QSpinBox()
        self._hist.setRange(1, 200)
        self._hist.setToolTip("Messages kept in the conversation sent to the model. Older ones are dropped.")
        self._agent_temp = QDoubleSpinBox()
        self._agent_temp.setRange(0.0, 1.0)
        self._agent_temp.setSingleStep(0.05)
        self._agent_temp.setDecimals(2)

        agent = _form()
        agent.addRow("Backend", self._provider)
        agent.addRow("", self._provider_hint)
        agent.addRow("claude command", self._cc_path)
        agent.addRow("Model", self._cc_model)
        agent.addRow("Effort", self._cc_effort)
        agent.addRow("", self._cc_status)
        agent.addRow("API key", self._api_key)
        agent.addRow("Model", self._model)
        agent.addRow("Base URL", self._llm_base_url)
        agent.addRow("API key", self._llm_key)
        agent.addRow("Model", self._llm_model_row)
        agent.addRow("Max output tokens", self._llm_max_tokens)
        agent.addRow("", self._llm_tools)
        self._behavior_head = _section("Behavior")
        agent.addRow(self._behavior_head)
        agent.addRow("", self._think)
        agent.addRow("Thinking budget", self._think_budget)
        agent.addRow("Effort", self._effort_combo)
        agent.addRow("Temperature", self._agent_temp)
        agent.addRow("Max tool rounds", self._max_turns)
        agent.addRow("History length", self._hist)
        self._agent_form = agent

        # -- Web search ---------------------------------------------------------------
        self._search_provider = QComboBox()
        for _sid, _slabel in (
            ("auto", "Automatic"),
            ("wormt", "WormT"),
            ("brave", "Brave Search API"),
            ("searxng", "SearXNG"),
            ("duckduckgo", "DuckDuckGo (no key)"),
        ):
            self._search_provider.addItem(_slabel, _sid)
        self._search_provider.setToolTip(
            "Automatic uses the first engine configured below, then DuckDuckGo, which needs no key "
            "but often rate-limits."
        )
        self._wormt_url = QLineEdit()
        self._wormt_url.setPlaceholderText("http://localhost:8080")
        self._wormt_key = QLineEdit()
        self._wormt_key.setEchoMode(QLineEdit.EchoMode.Password)
        self._wormt_key.setPlaceholderText("wormt_sk_...")
        self._wormt_key.setToolTip("Create one in WormT under Admin > API keys.")
        self._wormt_safe = QComboBox()
        for _mid, _mlabel in (
            ("mid", "Mid (adult domains only)"),
            ("all", "All (domains and keywords)"),
            ("off", "Off"),
        ):
            self._wormt_safe.addItem(_mlabel, _mid)
        self._wormt_safe.setToolTip(
            "Mid filters known adult domains without keyword matching, which can flag malware write-ups."
        )
        self._brave_key = QLineEdit()
        self._brave_key.setEchoMode(QLineEdit.EchoMode.Password)
        self._searxng_url = QLineEdit()
        self._searxng_url.setPlaceholderText("http://localhost:8888")
        self._searxng_url.setToolTip("The instance must have the JSON output format enabled.")

        search = _form()
        search.addRow(_hint("The agent's web_search tool uses this, for example to look up an API or a malware family."))
        search.addRow("Engine", self._search_provider)
        search.addRow(_section("WormT"))
        search.addRow("URL", self._wormt_url)
        search.addRow("API key", self._wormt_key)
        search.addRow("SafeWriggle", self._wormt_safe)
        search.addRow(_section("Brave"))
        search.addRow("API key", self._brave_key)
        search.addRow(_section("SearXNG"))
        search.addRow("URL", self._searxng_url)

        # -- MCP ----------------------------------------------------------------------
        self._mcp_enabled = QCheckBox("Allow MCP clients to use RawView")
        self._mcp_port = QSpinBox()
        self._mcp_port.setRange(0, 65535)
        self._mcp_port.setSpecialValueText("Any free port")
        self._mcp_hint = QLabel("")
        self._mcp_hint.setWordWrap(True)
        self._mcp_hint.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        mcp = _form()
        mcp.addRow(_hint(
            "When this is on, Claude Code, Claude Desktop and other MCP clients can use RawView's "
            "Ghidra tools on the binary open here, with their own model and subscription. RawView "
            "listens on this computer only, and a client needs the token it writes to mcp.json in "
            "the data folder."
        ))
        mcp.addRow("", self._mcp_enabled)
        mcp.addRow("Port", self._mcp_port)
        mcp.addRow("", self._mcp_hint)

        # -- Keyboard -----------------------------------------------------------------
        self._ui_state = QSettings(str(user_data_dir() / "ui_state.ini"), QSettings.Format.IniFormat)
        self._shortcut_edits: dict[str, QLineEdit] = {}

        tabs = QTabWidget()
        tabs.setDocumentMode(True)
        tabs.addTab(_page(general), "General")
        tabs.addTab(_page(ghidra), "Ghidra")
        if controller.agent_enabled:
            tabs.addTab(_page(agent), "Agent")
            tabs.addTab(_page(search), "Web search")
        tabs.addTab(_page(mcp), "MCP")
        tabs.addTab(self._build_keyboard_tab(), "Keyboard")

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(10)
        root.addWidget(tabs, stretch=1)
        root.addWidget(buttons)

        self._dl_signals = _DownloadSignals()
        self._dl_signals.progress.connect(self._on_dl_progress)
        self._dl_signals.finished.connect(self._on_dl_finished)
        self._java_dl_signals = _DownloadSignals()
        self._java_dl_signals.progress.connect(self._on_dl_progress)
        self._java_dl_signals.finished.connect(self._on_java_dl_finished)
        self._load_from_settings(controller.settings)

    def _build_keyboard_tab(self) -> QWidget:
        page = QWidget()
        vl = QVBoxLayout(page)
        vl.setContentsMargins(4, 8, 4, 4)
        overrides = load_shortcut_map(self._ui_state)
        shortcut_ids = [
            sid
            for sid in SHORTCUT_DEFAULTS
            if self._ctrl.agent_enabled or sid not in AGENT_RELATED_SHORTCUT_IDS
        ]
        table = QTableWidget(len(shortcut_ids), 2)
        table.setHorizontalHeaderLabels(["Action", "Keys"])
        table.verticalHeader().setVisible(False)
        table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for row, sid in enumerate(shortcut_ids):
            desc, default = SHORTCUT_DEFAULTS[sid]
            item = QTableWidgetItem(desc)
            item.setFlags(Qt.ItemFlag.ItemIsEnabled)
            table.setItem(row, 0, item)
            ed = QLineEdit()
            ed.setText(overrides.get(sid, default))
            ed.setPlaceholderText(default)
            table.setCellWidget(row, 1, ed)
            self._shortcut_edits[sid] = ed
        vl.addWidget(table, stretch=1)
        btn_row = QHBoxLayout()
        btn_row.addWidget(_hint("Type keys as text, like Ctrl+Shift+F. Empty means the default."), 1)
        reset = QPushButton("Reset to defaults")
        reset.clicked.connect(self._reset_shortcut_fields)
        btn_row.addWidget(reset)
        vl.addLayout(btn_row)
        return page

    def _reset_shortcut_fields(self) -> None:
        for sid, ed in self._shortcut_edits.items():
            _desc, default = SHORTCUT_DEFAULTS[sid]
            ed.setText(default)

    def _validate_and_save_shortcuts(self) -> bool:
        out: dict[str, str] = {}
        effective: dict[str, str] = {}
        for sid, ed in self._shortcut_edits.items():
            raw = ed.text().strip()
            desc, default = SHORTCUT_DEFAULTS[sid]
            if not raw or raw == default:
                effective[sid] = default
                continue
            ks = QKeySequence(raw, QKeySequence.SequenceFormat.PortableText)
            if ks.isEmpty():
                QMessageBox.warning(self, "Keyboard", f"{desc}: “{raw}” is not a key combination Qt understands.")
                return False
            out[sid] = effective[sid] = ks.toString(QKeySequence.SequenceFormat.PortableText)
        clashes = find_conflicts(effective)
        if clashes:
            seq, a, b = clashes[0]
            QMessageBox.warning(
                self,
                "Keyboard",
                f"{a} and {b} are both set to {seq}. When two actions share keys, neither one works.",
            )
            return False
        save_shortcut_map(self._ui_state, out)
        return True

    def _refresh_cc_status(self) -> None:
        """Report whether the claude CLI is found and MCP is on, so setup problems are visible."""
        from rawview.agent.claude_code import find_claude_cli
        from rawview.qt_ui.themes import ui_colors

        c = ui_colors(self._ctrl.settings.rawview_theme)
        found = find_claude_cli(self._cc_path.text())
        cli = (
            f'<span style="color:{c.ok}">Found {found}</span>'
            if found
            else f'<span style="color:{c.error}">The claude command was not found. Install Claude Code, or enter its path.</span>'
        )
        mcp = "" if self._mcp_enabled.isChecked() else (
            f'<br><span style="color:{c.warn}">MCP is off (MCP tab), so Claude Code cannot reach RawView\'s tools.</span>'
        )
        self._cc_status.setText(cli + mcp)

    def _refresh_mcp_hint(self) -> None:
        """Show the exact command to register this with Claude Code."""
        if not self._mcp_enabled.isChecked():
            self._mcp_hint.setText("")
            return
        launcher = _rawview_mcp_launcher()
        self._mcp_hint.setText(
            "To use RawView from a Claude Code terminal session, register it once:\n\n"
            f"    claude mcp add rawview -- {launcher}\n\n"
            "The tools work while this window is open. The agent dock here needs no registration."
        )

    def _load_from_settings(self, s: Settings) -> None:
        if s.ghidra_install_dir:
            self._ghidra_dir.setText(str(s.ghidra_install_dir))
        self._ghidra_url.setText(ghidra_zip_url_override(s.ghidra_bundle_url))
        self._java.setText(s.java_executable)
        self._heap.setText(s.ghidra_jvm_max_heap)
        self._port.setValue(s.py4j_port)
        self._project.setText(str(s.rawview_project_dir))
        if s.rawview_java_classes_dir:
            self._classes.setText(str(s.rawview_java_classes_dir))
        if s.rawview_java_classpath:
            self._classpath.setPlainText(s.rawview_java_classpath)
        self._api_key.setText(s.anthropic_api_key)
        _pidx = self._provider.findData(s.llm_provider or "anthropic")
        self._provider.setCurrentIndex(_pidx if _pidx >= 0 else 0)
        self._llm_base_url.setText(s.llm_base_url)
        self._llm_key.setText(s.llm_api_key)
        self._llm_model.setCurrentText(s.llm_model)
        self._llm_max_tokens.setValue(int(s.llm_max_tokens))
        self._llm_tools.setChecked(bool(s.llm_supports_tools))
        self._model.setCurrentText(s.anthropic_model)
        self._cc_path.setText(s.claude_code_path)
        self._cc_model.setCurrentText(s.claude_code_model)
        self._cc_effort.setCurrentIndex(max(0, self._cc_effort.findData(s.claude_code_effort)))
        _spidx = self._search_provider.findData(s.search_provider or "auto")
        self._search_provider.setCurrentIndex(_spidx if _spidx >= 0 else 0)
        self._wormt_url.setText(s.wormt_api_url)
        self._wormt_key.setText(s.wormt_api_key)
        _ssidx = self._wormt_safe.findData(s.wormt_safe_search or "mid")
        self._wormt_safe.setCurrentIndex(_ssidx if _ssidx >= 0 else 0)
        self._brave_key.setText(s.brave_search_api_key)
        self._searxng_url.setText(s.searxng_url)
        self._mcp_enabled.setChecked(bool(s.rawview_mcp_enabled))
        self._mcp_port.setValue(int(s.rawview_mcp_port))
        self._max_turns.setValue(s.agent_max_turns)
        self._hist.setValue(s.agent_history_messages)
        self._agent_temp.setValue(float(s.agent_temperature))
        self._think.setChecked(s.agent_extended_thinking)
        self._think_budget.setValue(s.agent_thinking_budget_tokens)
        effort_idx = self._effort_combo.findData(s.agent_effort)
        if effort_idx >= 0:
            self._effort_combo.setCurrentIndex(effort_idx)
        self._auto_bridge.setChecked(s.rawview_auto_start_bridge)
        idx = self._theme.findData(normalize_theme_id(s.rawview_theme))
        if idx >= 0:
            self._theme.setCurrentIndex(idx)

        # Connected after loading so filling the fields does not fire them half-populated.
        self._provider.currentIndexChanged.connect(self._on_provider_changed)
        self._cc_path.textChanged.connect(lambda _t: self._refresh_cc_status())
        self._mcp_enabled.toggled.connect(lambda _c: (self._refresh_mcp_hint(), self._refresh_cc_status()))
        self._mcp_enabled.toggled.connect(self._mcp_port.setEnabled)
        self._mcp_port.setEnabled(self._mcp_enabled.isChecked())
        self._on_provider_changed()
        self._refresh_mcp_hint()

    def _set_rows(self, visible: bool, *fields: QWidget) -> None:
        """Show or hide whole form rows, label included."""
        for w in fields:
            self._agent_form.setRowVisible(w, visible)

    def _on_provider_changed(self, *_: object) -> None:
        """Show only the fields the selected backend actually uses."""
        preset = preset_by_id(str(self._provider.currentData() or "anthropic"))
        is_cc = preset.kind == "claude_code"
        is_anthropic = preset.kind == "anthropic"
        is_openai = not is_anthropic and not is_cc
        self._set_rows(is_anthropic, self._api_key, self._model)
        self._set_rows(is_cc, self._cc_path, self._cc_model, self._cc_effort, self._cc_status)
        self._set_rows(
            is_openai, self._llm_base_url, self._llm_key, self._llm_model_row, self._llm_max_tokens, self._llm_tools
        )
        # Claude Code runs its own loop; the rest applies to the backends RawView drives itself.
        self._set_rows(not is_cc, self._behavior_head, self._max_turns, self._hist)
        self._set_rows(is_anthropic, self._think, self._think_budget, self._effort_combo, self._agent_temp)
        if is_cc:
            # Claude Code cannot reach RawView's tools without the MCP endpoint, so it is turned on
            # with it; unticking it later shows the warning in the status line.
            if not self._mcp_enabled.isChecked():
                self._mcp_enabled.setChecked(True)
            self._refresh_cc_status()
        if is_anthropic:
            self._on_model_changed(self._model.currentText())
        if is_openai:
            if preset.base_url and not self._llm_base_url.text().strip():
                self._llm_base_url.setText(preset.base_url)
            if preset.suggested_model and not self._llm_model.currentText().strip():
                self._llm_model.setCurrentText(preset.suggested_model)
            self._llm_key.setPlaceholderText("Required" if preset.requires_key else "Not needed for a local server")
        self._provider_hint.setText(preset.hint)
        self._agent_form.setRowVisible(self._provider_hint, bool(preset.hint))

    def _refresh_llm_models(self) -> None:
        """Populate the model list from the endpoint's own /models route."""
        preset = preset_by_id(str(self._provider.currentData() or "anthropic"))
        base_url = self._llm_base_url.text().strip() or preset.base_url
        if not base_url:
            QMessageBox.warning(self, "Models", "Enter the endpoint's base URL first.")
            return
        self._llm_refresh.setEnabled(False)
        self.setCursor(Qt.CursorShape.WaitCursor)
        try:
            models = discover_models(base_url, self._llm_key.text().strip())
        except ProviderError as e:
            QMessageBox.warning(self, "Models", str(e))
            return
        finally:
            self.unsetCursor()
            self._llm_refresh.setEnabled(True)
        if not models:
            QMessageBox.information(self, "Models", "The endpoint lists no models.")
            return
        current = self._llm_model.currentText().strip()
        self._llm_model.clear()
        self._llm_model.addItems(models)
        self._llm_model.setCurrentText(current if current in models else models[0])

    def _on_model_changed(self, model: str) -> None:
        """Grey out what the chosen Claude model does not take, and say why."""
        adaptive = model_uses_adaptive_thinking(model)
        always_thinks = model_rejects_disabled_thinking(model)
        self._think_budget.setEnabled(not adaptive)
        self._think_budget.setToolTip(
            "This model sizes its own thinking." if adaptive
            else "Most tokens the model may spend thinking per step."
        )
        self._think.setEnabled(not always_thinks)
        self._think.setToolTip(
            "This model always thinks; it cannot be turned off." if always_thinks
            else "Slower and costs more, but better on hard functions."
        )
        sampling = model_accepts_sampling_params(model)
        self._agent_temp.setEnabled(sampling)
        self._agent_temp.setToolTip(
            "Lower keeps tool arguments steadier, higher varies the prose. Used only while thinking is off."
            if sampling else "This model does not take a temperature."
        )
        xhigh = self._effort_combo.findData("xhigh")
        if xhigh >= 0:
            self._effort_combo.setItemText(
                xhigh, "Extra high" if model_supports_xhigh_effort(model) else "Extra high (sent as High on this model)"
            )

    def _browse_ghidra(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Ghidra folder", self._ghidra_dir.text().strip())
        if d:
            self._ghidra_dir.setText(d)

    def _browse_project(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Ghidra projects folder", self._project.text().strip())
        if d:
            self._project.setText(d)

    def _browse_classes(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Compiled bridge classes (the folder holding io/rawview/...)")
        if d:
            self._classes.setText(d)

    def _start_download(self, label: str) -> None:
        self._dl_ghidra_btn.setEnabled(False)
        self._dl_java_btn.setEnabled(False)
        self._dl_bar.setRange(0, 0)
        self._dl_bar.setVisible(True)
        self._dl_status.setText(label)
        self._dl_status.setVisible(True)

    def _end_download(self, message: str) -> None:
        self._dl_ghidra_btn.setEnabled(True)
        self._dl_java_btn.setEnabled(True)
        self._dl_bar.setVisible(False)
        self._dl_status.setText(message)
        self._dl_status.setVisible(bool(message))

    def _download_ghidra(self) -> None:
        url = self._ghidra_url.text().strip() or DEFAULT_GHIDRA_ZIP_URL
        self._start_download("Downloading Ghidra...")

        def work() -> None:
            try:
                root = download_and_extract_ghidra(
                    zip_url=url,
                    dest_parent=user_data_dir() / "ghidra_bundle",
                    progress=lambda a, b, c: self._dl_signals.progress.emit(a, b, c),
                )
                self._dl_signals.finished.emit(True, str(root))
            except Exception as e:  # noqa: BLE001 - reported in the dialog
                self._dl_signals.finished.emit(False, str(e))

        threading.Thread(target=work, name="rawview-ghidra-dl", daemon=True).start()

    def _download_java(self) -> None:
        version = java_to_download()
        self._start_download(f"Downloading Eclipse Temurin {version}...")

        def work() -> None:
            try:
                java_exe = download_temurin_jdk(
                    dest_parent=user_data_dir() / "temurin_bundle",
                    progress=lambda a, b, c: self._java_dl_signals.progress.emit(a, b, c),
                    feature_version=version,
                )
                self._java_dl_signals.finished.emit(True, str(java_exe))
            except Exception as e:  # noqa: BLE001 - reported in the dialog
                self._java_dl_signals.finished.emit(False, str(e))

        threading.Thread(target=work, name="rawview-java-dl", daemon=True).start()

    def _on_dl_progress(self, a: int, b: int, c: str) -> None:
        if b > 0:
            self._dl_bar.setRange(0, b)
            self._dl_bar.setValue(min(a, b))
        if c:
            self._dl_status.setText(c)

    def _on_java_dl_finished(self, ok: bool, msg: str) -> None:
        if ok:
            self._java.setText(msg)
            save_user_settings_file({"JAVA_EXECUTABLE": msg})
            self._ctrl.reload_settings()
            self._end_download(f"Java installed: {msg}")
        else:
            self._end_download("")
            QMessageBox.warning(self, "JDK download failed", msg)

    def _on_dl_finished(self, ok: bool, msg: str) -> None:
        if ok:
            self._ghidra_dir.setText(msg)
            data = {"GHIDRA_INSTALL_DIR": msg}
            if self._ghidra_url.text().strip():
                data["GHIDRA_BUNDLE_URL"] = self._ghidra_url.text().strip()
            save_user_settings_file(data)
            self._ctrl.reload_settings()
            self._end_download(f"Ghidra installed: {msg}")
        else:
            self._end_download("")
            QMessageBox.warning(self, "Ghidra download failed", msg)

    def _save(self) -> None:
        if not self._validate_and_save_shortcuts():
            return
        data: dict[str, str] = {}
        gd = self._ghidra_dir.text().strip()
        if gd:
            p = Path(gd).expanduser()
            if not is_valid_ghidra_root(p):
                QMessageBox.warning(
                    self,
                    "Ghidra folder",
                    f"{p} is not a Ghidra installation: it needs the Ghidra and support folders "
                    "that come in the release zip.",
                )
                return
            data["GHIDRA_INSTALL_DIR"] = str(p)
        else:
            data["GHIDRA_INSTALL_DIR"] = ""
        data["GHIDRA_BUNDLE_URL"] = self._ghidra_url.text().strip()
        data["JAVA_EXECUTABLE"] = self._java.text().strip() or "java"
        heap = self._heap.text().strip() or "8g"
        try:
            heap = parse_ghidra_jvm_max_heap(heap)
        except ValueError as e:
            QMessageBox.warning(self, "Memory limit", str(e))
            return
        data["GHIDRA_JVM_MAX_HEAP"] = heap
        data["PY4J_PORT"] = str(self._port.value())
        data["RAWVIEW_PROJECT_DIR"] = self._project.text().strip() or str(user_data_dir() / "ghidra_projects")
        data["RAWVIEW_JAVA_CLASSES_DIR"] = self._classes.text().strip()
        data["RAWVIEW_JAVA_CLASSPATH"] = self._classpath.toPlainText().strip()
        data["RAWVIEW_AUTO_START_BRIDGE"] = "true" if self._auto_bridge.isChecked() else "false"
        data["RAWVIEW_THEME"] = str(self._theme.currentData() or "tokyo_night")

        if self._ctrl.agent_enabled:
            data["LLM_PROVIDER"] = str(self._provider.currentData() or "anthropic")
            data["LLM_BASE_URL"] = self._llm_base_url.text().strip()
            data["LLM_API_KEY"] = self._llm_key.text().strip()
            data["LLM_MODEL"] = self._llm_model.currentText().strip()
            data["LLM_MAX_TOKENS"] = str(self._llm_max_tokens.value())
            data["LLM_SUPPORTS_TOOLS"] = "true" if self._llm_tools.isChecked() else "false"
            data["ANTHROPIC_API_KEY"] = self._api_key.text().strip()
            data["ANTHROPIC_MODEL"] = self._model.currentText().strip() or "claude-opus-5-6"
            data["CLAUDE_CODE_PATH"] = self._cc_path.text().strip()
            data["CLAUDE_CODE_MODEL"] = self._cc_model.currentText().strip()
            data["CLAUDE_CODE_EFFORT"] = str(self._cc_effort.currentData() or "")
            data["AGENT_MAX_TURNS"] = str(self._max_turns.value())
            data["AGENT_HISTORY_MESSAGES"] = str(self._hist.value())
            data["AGENT_TEMPERATURE"] = str(round(float(self._agent_temp.value()), 4))
            data["AGENT_EXTENDED_THINKING"] = "true" if self._think.isChecked() else "false"
            data["AGENT_THINKING_BUDGET_TOKENS"] = str(self._think_budget.value())
            data["AGENT_EFFORT"] = str(self._effort_combo.currentData() or "medium")
            data["RAWVIEW_SEARCH_PROVIDER"] = str(self._search_provider.currentData() or "auto")
            data["WORMT_API_URL"] = self._wormt_url.text().strip()
            data["WORMT_API_KEY"] = self._wormt_key.text().strip()
            data["WORMT_SAFE_SEARCH"] = str(self._wormt_safe.currentData() or "mid")
            data["BRAVE_SEARCH_API_KEY"] = self._brave_key.text().strip()
            data["SEARXNG_URL"] = self._searxng_url.text().strip()
        data["RAWVIEW_MCP_ENABLED"] = "true" if self._mcp_enabled.isChecked() else "false"
        data["RAWVIEW_MCP_PORT"] = str(self._mcp_port.value())
        save_user_settings_file(data)
        self._ctrl.reload_settings()
        self.accept()


def _rawview_mcp_launcher() -> str:
    """The MCP server command for this install, shell-quoted for display in the hint."""
    from rawview.mcp import rawview_mcp_command

    argv = rawview_mcp_command()
    return " ".join(a if " " not in a else f'"{a}"' for a in argv)


def open_settings_dialog(parent, controller: RawViewQtController) -> bool:
    """Show modal settings. Returns True if the user saved."""
    dlg = SettingsDialog(parent, controller)
    return dlg.exec() == QDialog.DialogCode.Accepted
