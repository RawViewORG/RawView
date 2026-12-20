"""Qt application entry with boot splash and optional Ghidra JVM prewarm."""

from __future__ import annotations

import logging
import sys
import threading

from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtWidgets import QApplication

from rawview.config import load_settings, save_user_settings_file, user_data_dir
from rawview.ghidra_bootstrap import download_and_extract_ghidra, ghidra_zip_url
from rawview.ghidra.bridge import ghidra_java_min
from rawview.java_bootstrap import download_temurin_jdk, java_to_download
from rawview.qt_ui.boot_screen import BootSplash
from rawview.qt_ui.branding import apply_window_icon_to_app
from rawview.qt_ui.main_window import MainWindow


class _BootDownloadSignals(QObject):
    progress = Signal(int, int, str)
    finished = Signal(bool, str)


def _center_on_screen(app: QApplication, widget) -> None:
    screen = app.primaryScreen()
    if screen is None:
        return
    geo = screen.availableGeometry()
    w, h = widget.width(), widget.height()
    widget.move(geo.x() + (geo.width() - w) // 2, geo.y() + (geo.height() - h) // 2)


def _install_qt_excepthook() -> None:
    """
    Keep one unhandled exception in a Qt slot from killing the whole app.

    PySide6 routes an exception raised inside a signal/slot or event handler through
    ``sys.excepthook``; with the default hook the process aborts, so a single bad callback took
    RawView's whole window down (that was the pill-click crash). This logs the traceback and lets
    the event loop keep running, so the app survives a faulty handler instead of vanishing.
    KeyboardInterrupt still exits, so Ctrl-C in a terminal works.
    """
    log = logging.getLogger("rawview")
    prev = sys.excepthook

    def hook(exc_type, exc, tb):
        if issubclass(exc_type, KeyboardInterrupt):
            prev(exc_type, exc, tb)
            return
        log.error("Unhandled exception (kept alive)", exc_info=(exc_type, exc, tb))

    sys.excepthook = hook


def run_qt_app(*, no_agent: bool = False) -> int:
    _install_qt_excepthook()
    app = QApplication(sys.argv)
    app.setApplicationName("RawView")
    app.setOrganizationName("RawView")
    apply_window_icon_to_app(app)

    settings_init = load_settings()
    splash = BootSplash(no_agent=no_agent, theme_id=settings_init.rawview_theme)
    splash.set_status("Starting Ghidra...")
    splash.show()
    _center_on_screen(app, splash)
    app.processEvents()

    win = MainWindow(no_agent=no_agent)
    win.hide()
    # Off unless the user turned it on; publishes mcp.json for `rawview-mcp` when they have.
    win.controller.start_mcp_endpoint()

    state = {"finished": False, "aborted": False, "downloading": False}
    # A cold JVM under the sandbox can take a while on a slow disk. Past this, the splash says so
    # and offers to open the window anyway; it keeps waiting, and opens the window if Ghidra
    # comes up after all. (This used to quit the whole app with an error at 25 seconds.)
    slow_timer = QTimer()
    slow_timer.setSingleShot(True)
    slow_timer.setInterval(25_000)

    def on_slow_start() -> None:
        if state["finished"] or state["aborted"] or state["downloading"] or not splash.isVisible():
            return
        splash.set_status(
            "Ghidra is taking longer than usual to start.\n"
            "RawView opens by itself when it is ready, or you can open it now."
        )
        splash.show_boot_actions(still_waiting=True)

    slow_timer.timeout.connect(on_slow_start)

    def reveal_main() -> None:
        if state["finished"]:
            return
        state["finished"] = True
        slow_timer.stop()
        splash.close()
        win.present()

        def maybe_first_run_tutorial() -> None:
            from rawview.qt_ui.first_run import is_tutorial_complete
            from rawview.qt_ui.spotlight_tutorial import attach_spotlight_tutorial

            if not is_tutorial_complete():
                o = attach_spotlight_tutorial(win, mark_complete=True, no_agent=getattr(win, "_no_agent", False))
                win._spotlight_overlay = o
                o.finished.connect(win._clear_spotlight_overlay)

        QTimer.singleShot(0, maybe_first_run_tutorial)

    def start_ghidra() -> None:
        splash.set_status("Starting Ghidra...")
        splash.set_busy(True)
        win._ctrl.prewarm_bridge_if_enabled()
        slow_timer.start()

    def on_prewarm(ok: bool, msg: str) -> None:
        if state["aborted"] or state["finished"]:
            return
        slow_timer.stop()
        if ok:
            # READY, or AUTO_START_OFF (Ghidra then starts with the first binary opened).
            reveal_main()
            return
        if msg in ("NO_GHIDRA", "BAD_GHIDRA"):
            splash.set_status(
                "RawView needs Ghidra 12.1 or newer. Download the official release, "
                "or choose an existing install in Settings."
                if msg == "NO_GHIDRA"
                else "The Ghidra folder set in Settings is not a Ghidra install. "
                "Download the official release, or choose another folder in Settings."
            )
            splash.show_boot_actions(show_ghidra_download=True)
            return
        if msg == "NO_JAVA":
            need = ghidra_java_min(load_settings().ghidra_install_dir)
            splash.set_status(
                f"This Ghidra needs Java {need} or newer, and RawView found none that new. "
                f"Download JDK installs Eclipse Temurin {java_to_download()} for RawView only, "
                "or set the path in Settings."
            )
            splash.show_boot_actions(show_java_download=True)
            return
        splash.set_status(f"Ghidra did not start:\n{msg}\n\nCheck Settings, or open RawView and fix it there.")
        splash.show_boot_actions()

    def quit_from_splash() -> None:
        """Splash exit must tear down the Ghidra bridge if prewarm already started it; otherwise the JVM
        and Py4J threads keep the process alive after QApplication.quit()."""
        if state["finished"] or state["aborted"]:
            return
        state["aborted"] = True
        slow_timer.stop()
        try:
            win._ctrl.bridge_prewarm_finished.disconnect(on_prewarm)
        except (TypeError, RuntimeError):
            pass
        try:
            win._ctrl.shutdown_bridge()
        except Exception:
            pass
        win.close()
        splash.close()
        app.quit()

    splash._btn_close.clicked.connect(quit_from_splash)
    win._ctrl.bridge_prewarm_finished.connect(on_prewarm)
    splash._btn_continue.clicked.connect(reveal_main)

    def on_open_settings_boot() -> None:
        from rawview.qt_ui.settings_dialog import open_settings_dialog

        if open_settings_dialog(splash, win._ctrl):
            win._ctrl.reload_settings()
            start_ghidra()

    splash._btn_settings.clicked.connect(on_open_settings_boot)

    def run_download(label: str, fetch, settings_key: str) -> None:
        """Download Ghidra or a JDK on a worker, save where it landed, then start Ghidra again."""
        state["downloading"] = True
        slow_timer.stop()
        splash._btn_download.setEnabled(False)
        splash._btn_download_java.setEnabled(False)
        splash.set_status(label)
        splash.set_busy(True)
        signals = _BootDownloadSignals(splash)
        signals.progress.connect(lambda a, b, c: (splash.set_progress(a, b), splash.set_status(c)))

        def finished(ok: bool, result: str) -> None:
            state["downloading"] = False
            splash._btn_download.setEnabled(True)
            splash._btn_download_java.setEnabled(True)
            if not ok:
                splash.set_status(f"Download failed: {result}")
                splash.show_boot_actions(
                    show_ghidra_download=settings_key == "GHIDRA_INSTALL_DIR",
                    show_java_download=settings_key == "JAVA_EXECUTABLE",
                )
                return
            save_user_settings_file({settings_key: result})
            win._ctrl.reload_settings()
            start_ghidra()

        signals.finished.connect(finished)

        def work() -> None:
            try:
                signals.finished.emit(True, str(fetch(lambda a, b, c: signals.progress.emit(a, b, c))))
            except Exception as e:  # noqa: BLE001 - shown on the splash
                signals.finished.emit(False, str(e))

        threading.Thread(target=work, name="rawview-boot-dl", daemon=True).start()

    def on_download_ghidra() -> None:
        url = ghidra_zip_url(load_settings().ghidra_bundle_url)
        run_download(
            "Downloading Ghidra...",
            lambda prog: download_and_extract_ghidra(
                zip_url=url, dest_parent=user_data_dir() / "ghidra_bundle", progress=prog
            ),
            "GHIDRA_INSTALL_DIR",
        )

    def on_download_java() -> None:
        run_download(
            "Downloading Java...",
            lambda prog: download_temurin_jdk(
                dest_parent=user_data_dir() / "temurin_bundle",
                progress=prog,
                feature_version=java_to_download(),
            ),
            "JAVA_EXECUTABLE",
        )

    splash._btn_download.clicked.connect(on_download_ghidra)
    splash._btn_download_java.clicked.connect(on_download_java)

    start_ghidra()
    return app.exec()
