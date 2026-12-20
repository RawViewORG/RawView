from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import site
import socket
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

import py4j

from rawview.ghidra_natives import ensure_natives

if TYPE_CHECKING:
    from py4j.java_gateway import JavaGateway

logger = logging.getLogger(__name__)


class MissingJavaError(RuntimeError):
    """No usable JVM: not on PATH, no Ghidra-bundled JDK, and user did not set a valid JAVA_EXECUTABLE."""


class JavaTooOldError(MissingJavaError):
    """Java was found, but every one is older than the Ghidra install requires."""


class GhidraBusy(RuntimeError):
    """Another call holds the Py4J mutex (an import, auto-analysis) and this caller chose not to wait."""


# Per-thread policy for invoke_java: how long to wait for the mutex (None = as long as it takes)
# and what to call this work when someone else is kept waiting. Set with java_call_policy().
_call_policy = threading.local()

# The GUI thread, once the Qt app registers it. It never waits more than a few seconds: behind an
# hour of auto-analysis the desktop marks the window "not responding" and people kill it.
_gui_thread_ident: int | None = None
_GUI_THREAD_WAIT_S = 2.5

# How the busy message names work started from a UI worker thread.
_THREAD_PHRASES = {
    "rawview-open": "opening a binary",
    "rawview-analyze": "auto-analysis",
    "rawview-diff": "a binary comparison",
    "rawview-re-autosave": "the crash-recovery autosave",
    "rawview-prewarm": "Ghidra start-up",
}


def mark_gui_thread() -> None:
    """Call once from the Qt GUI thread so invoke_java can keep it from blocking."""
    global _gui_thread_ident
    _gui_thread_ident = threading.get_ident()


@contextmanager
def java_call_policy(*, label: str, wait_s: float | None) -> Iterator[None]:
    """Within this block, invoke_java on this thread waits at most ``wait_s`` for the mutex."""
    prev = (getattr(_call_policy, "label", None), getattr(_call_policy, "wait_s", None))
    _call_policy.label, _call_policy.wait_s = label, wait_s
    try:
        yield
    finally:
        _call_policy.label, _call_policy.wait_s = prev


def java_error_message(e: BaseException) -> str:
    """One readable line for an exception that came back over Py4J.

    ``str()`` of a Py4JJavaError is "An error occurred while calling t.openFile." followed by the
    Java exception and its whole stack: kilobytes for an agent to read and nothing to act on.
    """
    kind = type(e).__name__
    if kind == "Py4JNetworkError":
        return "Lost the connection to Ghidra's JVM. It may have crashed or run out of memory."
    text = str(e)
    if kind != "Py4JJavaError":
        return text
    m = re.search(r"\n: ([\w.$]+)(?:: ([^\n]*))?", text)
    if m is None:
        return text.splitlines()[0] if text else kind
    message = (m.group(2) or "").strip()
    return message or m.group(1).rsplit(".", 1)[-1]


def _format_duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds} s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min"
    return f"{minutes // 60} h {minutes % 60} min"


def _find_py4j_jar() -> Path:
    """
    Return the py4j client JAR for the JVM classpath.

    Py4J wheels vary: some ship ``py4j*.jar`` next to ``py4j/__init__.py``; newer
    installs place it under ``<sys.prefix>/share/py4j/`` (no jar under site-packages).
    """
    seen: set[Path] = set()
    jars: list[Path] = []

    def collect(base: Path, pattern: str = "py4j*.jar") -> None:
        if not base.is_dir():
            return
        for j in sorted(base.glob(pattern)):
            r = j.resolve()
            if r not in seen:
                seen.add(r)
                jars.append(r)

    py4j_pkg = Path(py4j.__file__).resolve().parent
    collect(py4j_pkg)

    # PyInstaller onedir: JAR is bundled under _MEIPASS/share/py4j (sys.prefix may match _MEIPASS).
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        collect(Path(meipass) / "share" / "py4j")

    for root in {Path(sys.prefix), Path(getattr(sys, "base_prefix", sys.prefix))}:
        collect(root / "share" / "py4j")

    for sp in site.getsitepackages():
        sp_path = Path(sp).resolve()
        for up in (sp_path.parent.parent, sp_path.parent.parent.parent):
            collect(up / "share" / "py4j")

    user_site = getattr(site, "getusersitepackages", lambda: "")()
    if user_site:
        us = Path(user_site).resolve()
        for up in (us.parent.parent, us.parent.parent.parent):
            collect(up / "share" / "py4j")

    if not jars:
        raise FileNotFoundError(
            "Could not find py4j*.jar. Re-install py4j (`pip install -U py4j`) or set "
            "RAWVIEW_JAVA_CLASSPATH to include the py4j JAR (often under "
            f"{Path(sys.prefix) / 'share' / 'py4j'} on recent wheels)."
        )
    return sorted(jars)[-1]


def _write_java_argfile(path: Path, java_args: list[str]) -> None:
    """Write a UTF-8 JDK @argfile (Java 9+). One JVM argument per line; quote args that contain whitespace."""
    lines: list[str] = []
    for arg in java_args:
        if any(c in arg for c in (" ", "\t", "\n", "\r", '"')):
            esc = arg.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'"{esc}"')
        else:
            lines.append(arg)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _packaged_bridge_classes_dir() -> Path | None:
    """
    Compiled bridge classes live under ``rawview/java/out`` (repo, editable install, or PyInstaller onedir).

    PyInstaller sets ``__file__`` under ``sys._MEIPASS/rawview/ghidra/`` even when the ``.py`` is not on disk;
    bundling ``rawview/java/out`` as data next to that tree keeps resolution consistent.
    """
    rel = Path("io") / "rawview" / "ghidra" / "GhidraServer.class"

    def _try(rawview_root: Path) -> Path | None:
        out = rawview_root / "java" / "out"
        if (out / rel).is_file():
            return out
        return None

    rawview_pkg = Path(__file__).resolve().parent.parent
    hit = _try(rawview_pkg)
    if hit is not None:
        return hit
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        hit = _try(Path(meipass) / "rawview")
        if hit is not None:
            return hit
    return None


def _windows_java_cmdline_limit() -> int:
    # CreateProcess command line is ~32K UTF-16 units; stay well under with room for quoting.
    return 24_000


def _classpath_items(java_args: list[str]) -> list[str]:
    """Extract the classpath entries from a ``-cp`` java argument list."""
    try:
        i = java_args.index("-cp")
    except ValueError:
        return []
    cp = java_args[i + 1]
    sep = ";" if sys.platform == "win32" else ":"
    return [c for c in cp.split(sep) if c]


def _bwrap_available() -> bool:
    """Whether the bubblewrap sandbox can actually be used on this host.

    bubblewrap is Linux-only (it is built on Linux mount/user namespaces), and even on
    Linux it is a separate package that many distros do not install by default. The
    sandbox arguments build fine without it, so an unguarded attempt only fails later
    at ``Popen`` with ``FileNotFoundError: bwrap`` - i.e. the JVM never starts and the
    app looks broken. Checking here is what makes the sandbox the documented
    "on by default where available" rather than a hard requirement.
    """
    if not sys.platform.startswith("linux"):
        return False
    return shutil.which("bwrap") is not None


# Trees the sandbox replaces with an empty tmpfs. Kept here rather than inline in the bwrap
# argument list because :meth:`GhidraBridgeController.stage_path_for_jvm` has to know exactly
# which paths the JVM cannot see; two copies of this list would drift and silently start
# handing the JVM paths that are not there.
_BWRAP_TMPFS_ROOTS = ("/home", "/root", "/media", "/mnt", "/srv", "/var", "/tmp")


def _build_bwrap_mounts_and_rewrite(
    *,
    java_exe: Path,
    ghidra_install: Path,
    classes_root: Path,
    py4j_jar: Path,
    project_dir: Path,
    java_args: list[str],
) -> tuple[list[str], list[str]]:
    """
    Build bwrap arguments that sandbox the Ghidra JVM using a read-only root + overlay layout.

    Layout:
      --ro-bind / /   read-only whole root (so the JVM's arbitrary absolute toolchain paths resolve)
      --tmpfs over user/sensitive trees to strip real data:
          /home, /root, /media, /mnt, /srv, /var
      --ro-bind back the exact toolchain dirs that must exist under /home (Ghidra install,
          JDK, bridge classes, py4j jar) at their real absolute guest paths.
      --bind  <project_dir> <same>   the ONLY writable host tree (analyzed programs / RE sessions).
      --tmpfs /tmp + HOME=/tmp        sandbox-local temp space.

    The project dir keeps its real host absolute path so Ghidra-returned paths round-trip to RawView.
    Py4J is loopback-only, so the network namespace is shared (:func:`_classpath` uses loopback).
    With /home + /root stripped to tmpfs and only the toolchain re-bound, a compromise of the Ghidra
    process cannot read the user's wallets, .ssh, browsers, or other data.
    """
    jdk_root = java_exe.resolve().parent.parent

    bwrap_args = [
        "bwrap",
        "--unshare-pid",
        "--unshare-uts",
        "--unshare-ipc",
        "--unshare-user",
        "--die-with-parent",
        "--share-net",
        "--ro-bind",
        "/",
        "/",
    ]
    for hidden in _BWRAP_TMPFS_ROOTS:
        bwrap_args += ["--tmpfs", hidden]
    bwrap_args += [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--ro-bind",
        "/sys",
        "/sys",
    ]

    toolchain_roots: list[Path] = [
        ghidra_install.resolve(),
        jdk_root,
        classes_root.resolve(),
        py4j_jar.resolve().parent,
    ]
    for root in sorted(toolchain_roots, key=lambda p: -len(p.parts)):
        bwrap_args += ["--ro-bind", str(root), str(root)]
    proj = project_dir.resolve()
    bwrap_args += ["--bind", str(proj), str(proj)]
    bwrap_args += ["--setenv", "HOME", "/tmp"]
    bwrap_args += ["--chdir", str(proj)]

    # The toolchain stays at its real host paths, so java_args need no path rewriting.
    bwrap_args.append(str(java_exe.resolve()))
    return bwrap_args, java_args


def _pick_free_loopback_tcp_port(preferred: int, *, span: int = 256) -> int:
    """
    Return a port on 127.0.0.1 that is free at probe time, scanning upward from ``preferred``.

    Used so a new JVM does not collide with a lingering RawView JVM or another process
    still bound to the configured PY4J_PORT.
    """
    lo = max(1024, int(preferred))
    hi = min(65535, lo + span)
    for port in range(lo, hi):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError(
        f"No free TCP port on 127.0.0.1 in range {lo}..{hi - 1} "
        f"(change PY4J_PORT in Settings or close the process using port {preferred})."
    )


def _jvm_output_suggests_py4j_bind_failure(text: str) -> bool:
    t = text.lower()
    return (
        "address already in use" in t
        or "failed to bind" in t
        or "bindexception" in t
        or "py4jnetworkexception" in t
    )


def _prune_staged(staging: Path, *, keep_days: float = 7.0) -> None:
    """Drop staged copies nothing has touched in a week, so the project dir is not a junk drawer."""
    cutoff = time.time() - keep_days * 86400
    try:
        entries = list(staging.iterdir())
    except OSError:
        return
    for entry in entries:
        try:
            if entry.is_dir() and entry.stat().st_mtime < cutoff:
                shutil.rmtree(entry, ignore_errors=True)
        except OSError:
            continue


class BridgeState(str, Enum):
    STOPPED = "stopped"
    STARTING = "starting"
    READY = "ready"
    FAILED = "failed"


@dataclass
class GhidraBridgeController:
    """Owns the Ghidra JVM subprocess and Py4J client.

    Py4J is not thread-safe; every remote call must go through :meth:`invoke_java`
    so RPCs do not interleave from Qt/agent worker threads (which otherwise breaks
    analysis and surfaces as errors when the JVM is shut down).
    """

    ghidra_install_dir: Path
    java_executable: str
    jvm_max_heap: str
    py4j_port: int
    project_dir: Path
    java_classes_dir: Path | None
    raw_classpath: str | None
    sandbox: str = "none"
    startup_timeout_s: float = 120.0
    # Wait for in-flight RPC before tearing down Py4J (auto-analysis can run a long time).
    # Still bounded so Quit does not hang forever on a stuck JVM.
    java_shutdown_acquire_timeout_s: float = 90.0

    _state: BridgeState = field(default=BridgeState.STOPPED, init=False)
    _proc: subprocess.Popen[str] | None = field(default=None, init=False)
    _gateway: JavaGateway | None = field(default=None, init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _java_call_lock: threading.RLock = field(default_factory=threading.RLock, init=False)
    # (what it is, monotonic start) of the call holding _java_call_lock, for GhidraBusy messages.
    _holder: tuple[str, float] | None = field(default=None, init=False)
    _last_error: str | None = field(default=None, init=False)
    _active_py4j_port: int = field(default=0, init=False)
    # Signals the thread that owns the JVM process to let go; see _spawn_owned().
    _owner_release: threading.Event = field(default_factory=threading.Event, init=False)

    @property
    def state(self) -> BridgeState:
        return self._state

    @property
    def last_error(self) -> str | None:
        return self._last_error

    def start(self) -> None:
        with self._lock:
            if self._state == BridgeState.READY and self._proc and self._proc.poll() is None:
                return
        # Do not hold _lock across shutdown/spawn: the GUI thread calls stop() and must not deadlock
        # behind a worker that is still holding _lock during a long JVM boot.
        self._shutdown_unlocked()
        with self._lock:
            if self._state == BridgeState.READY and self._proc and self._proc.poll() is None:
                return
            self._state = BridgeState.STARTING
            self._last_error = None
        try:
            self._spawn_and_connect()
        except Exception as e:
            logger.exception("Ghidra bridge failed to start")
            with self._lock:
                self._last_error = str(e)
                self._state = BridgeState.FAILED
            self._shutdown_unlocked()
            raise
        with self._lock:
            self._state = BridgeState.READY

    def stop(self) -> None:
        # Never wait on Ghidra while holding _lock; Qt closeEvent runs on the GUI thread.
        self._shutdown_unlocked()
        with self._lock:
            self._state = BridgeState.STOPPED

    def _sandbox_visible_roots(self) -> list[Path]:
        """Directories the sandboxed JVM can still read after the tmpfs mounts."""
        roots: list[Path] = []
        for candidate in (
            self.ghidra_install_dir,
            Path(self.java_executable).resolve().parent.parent
            if Path(self.java_executable).is_file()
            else None,
            self.java_classes_dir or _packaged_bridge_classes_dir(),
            self.project_dir,
        ):
            if candidate is None:
                continue
            try:
                roots.append(Path(candidate).resolve())
            except OSError:
                continue
        try:
            roots.append(_find_py4j_jar().resolve().parent)
        except Exception:
            pass
        return roots

    def path_visible_to_jvm(self, path: Path) -> bool:
        """
        Whether the JVM can read ``path`` as it is.

        Without the sandbox it reads what this process can. With it, whole trees are replaced by an
        empty tmpfs, and only the toolchain and the project dir are bound back in.
        """
        if self.sandbox != "bwrap" or not _bwrap_available():
            return True
        try:
            resolved = path.resolve()
        except OSError:
            return False
        hidden = any(
            resolved == Path(root) or Path(root) in resolved.parents
            for root in _BWRAP_TMPFS_ROOTS
        )
        if not hidden:
            return True
        return any(
            resolved == root or root in resolved.parents for root in self._sandbox_visible_roots()
        )

    def jvm_output_path(self, out_path: str) -> tuple[str, Path | None]:
        """
        Where the JVM should write ``out_path``, and the staged file to move afterwards.

        The sandbox hides the user's directories on the way out as well as on the way in, and its
        ``/tmp`` is an ephemeral tmpfs, so a JVM-side write to a path the user chose reports
        success and leaves nothing behind. Writes that cannot land directly go to the project dir
        and are moved into place by this process, which is not sandboxed.

        Returns ``(path_for_the_jvm, staged_file_to_move)``; the second is None when the JVM can
        write to the destination itself.
        """
        target = Path(out_path)
        parent = target.parent if str(target.parent) else Path(".")
        if self.path_visible_to_jvm(parent):
            return out_path, None
        staging = self.project_dir.resolve() / "exports"
        staging.mkdir(parents=True, exist_ok=True)
        staged = staging / f"{target.name}.{os.getpid()}.{time.time_ns()}"
        return str(staged), staged

    def stage_path_for_jvm(self, path: str) -> str:
        """
        Return a path to ``path``'s contents that the JVM can actually open.

        The sandbox hides ``/home``, ``/tmp``, ``/media`` and friends, which is where binaries people
        analyze live, so handing the JVM the path the file picker produced makes it report "Not a
        file". Rather than binding the user's home back in, which is what the sandbox exists to
        prevent, the file is copied into the project directory: the one tree that is already mounted
        read-write, and where Ghidra is about to keep its own copy of the bytes anyway.

        Files the JVM can already see are returned untouched, so nothing is copied on Windows, on
        macOS, on a host without bubblewrap, or with the sandbox turned off.
        """
        original = Path(path)
        if not original.is_file() or self.path_visible_to_jvm(original):
            return path
        staging = self.project_dir.resolve() / "staged"
        staging.mkdir(parents=True, exist_ok=True)
        _prune_staged(staging)
        # Keep the name (Ghidra derives the program name from it) but key the directory on the
        # source path, so two samples called "sample.bin" from different folders stay apart and
        # re-opening the same file reuses its copy instead of piling up.
        digest = hashlib.sha256(str(original.resolve()).encode("utf-8")).hexdigest()[:16]
        target_dir = staging / digest
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / original.name
        if not target.is_file() or target.stat().st_mtime < original.stat().st_mtime:
            shutil.copy2(original, target)
        os.utime(target_dir, None)
        logger.info("Staged %s into the sandbox-visible project dir as %s", original, target)
        return str(target)

    def invoke_java(self, fn: Callable[[Any], Any]) -> Any:
        """
        Run ``fn(entry_point)`` with exclusive access to the Py4J gateway.

        Waits for the mutex as long as this thread's :func:`java_call_policy` allows (by default
        for as long as it takes; never more than a few seconds on the GUI thread), then raises
        :class:`GhidraBusy` naming whatever is holding it.
        """
        wait_s = getattr(_call_policy, "wait_s", None)
        if _gui_thread_ident is not None and threading.get_ident() == _gui_thread_ident:
            wait_s = _GUI_THREAD_WAIT_S if wait_s is None else min(wait_s, _GUI_THREAD_WAIT_S)
        if wait_s is None:
            self._java_call_lock.acquire()
        elif not self._java_call_lock.acquire(timeout=wait_s):
            raise GhidraBusy(self._busy_message())
        # The lock is reentrant: a nested call on the same thread keeps the outer call's label.
        outermost = self._holder is None
        if outermost:
            label = getattr(_call_policy, "label", None)
            what = (
                f"the {label} tool"
                if label
                else _THREAD_PHRASES.get(threading.current_thread().name, "another Ghidra call")
            )
            self._holder = (what, time.monotonic())
        try:
            if self._gateway is None:
                raise RuntimeError("Bridge not started")
            return fn(self._gateway.entry_point)
        finally:
            if outermost:
                self._holder = None
            self._java_call_lock.release()

    def _busy_message(self) -> str:
        holder = self._holder
        what, took = "another Ghidra call", ""
        if holder is not None:
            what, since = holder
            took = f" for {_format_duration(time.monotonic() - since)}"
        try:
            if "analysis" not in what and self.invoke_java_out_of_band(
                lambda ep: bool(ep.isAnalysisRunning())
            ):
                what += " (Ghidra auto-analysis is running)"
        except Exception:
            logger.debug("isAnalysisRunning for busy message", exc_info=True)
        return (
            f"RawView is busy: {what} has been running{took}, so this call was not run. "
            "Analyzing a large binary can take a long time; try again later. Tools that do not "
            "need Ghidra (get_current_address, notes, memory) still work."
        )

    def invoke_java_out_of_band(self, fn: Callable[[Any], Any]) -> Any:
        """
        Run ``fn(entry_point)`` *without* taking the RPC mutex.

        Only for calls that must reach the JVM while another RPC is in flight - cancelling an
        auto-analysis run that will otherwise hold the mutex for minutes - and only for JVM methods that
        are cheap, non-blocking and safe to enter concurrently (``cancelAnalysis``, ``isAnalysisRunning``:
        neither is ``synchronized`` on the Java side, and both only touch a volatile flag). Py4J opens a
        separate socket per calling thread, so this does not disturb the in-flight call. Anything that
        reads or mutates program state must go through :meth:`invoke_java` instead.
        """
        gw = self._gateway
        if gw is None:
            raise RuntimeError("Bridge not started")
        return fn(gw.entry_point)

    def _terminate_subprocess(self) -> None:
        if self._proc is None:
            return
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None

    def _shutdown_unlocked(self) -> None:
        # Prefer a short wait for in-flight Py4J (e.g. auto-analysis) so the UI thread never
        # blocks long enough for Windows to kill the process; then tear down the JVM.
        t = float(self.java_shutdown_acquire_timeout_s)
        if not self._java_call_lock.acquire(timeout=t):
            logger.warning(
                "Ghidra RPC did not finish within %ss during shutdown; terminating JVM.",
                t,
            )
            self._terminate_subprocess()
            if not self._java_call_lock.acquire(timeout=20.0):
                logger.error(
                    "Py4J mutex not released after JVM terminate; skipping gateway shutdown "
                    "(try restarting RawView if the bridge misbehaves)."
                )
                self._terminate_subprocess()
                return
        try:
            if self._gateway is not None:
                try:
                    self._gateway.shutdown()
                except Exception:
                    logger.debug("gateway.shutdown failed", exc_info=True)
                self._gateway = None
        finally:
            self._java_call_lock.release()

        self._terminate_subprocess()
        # Let the owner thread go now that nothing is left to keep alive for.
        self._owner_release.set()

    def _java_command(self, java_args: list[str]) -> tuple[list[str], Path | None]:
        """Build ``[java, …]``, using a ``@argfile`` on Windows when the command line would be too long."""
        exe = self.java_executable
        if sys.platform == "win32":
            approx = len(exe) + sum(len(a) for a in java_args) + len(java_args) + 64
            if approx > _windows_java_cmdline_limit():
                tmp = Path(os.environ.get("TEMP", os.environ.get("TMP", ".")))
                argf = tmp / f"rawview_jvm_{os.getpid()}_{time.time_ns()}.args.txt"
                _write_java_argfile(argf, java_args)
                logger.info("Using Java @argfile (command line length ~%s): %s", approx, argf)
                return [exe, f"@{argf.resolve()}"], argf
        plain = [exe] + java_args
        if self.sandbox == "bwrap" and _bwrap_available():
            try:
                classes_root = self.java_classes_dir
                if classes_root is None:
                    classes_root = _packaged_bridge_classes_dir()
                if classes_root is None:
                    raise FileNotFoundError("cannot resolve Java bridge classes dir for sandbox mount")
                bwrap_args, rewritten = _build_bwrap_mounts_and_rewrite(
                    java_exe=Path(exe),
                    ghidra_install=self.ghidra_install_dir,
                    classes_root=classes_root,
                    py4j_jar=_find_py4j_jar(),
                    project_dir=self.project_dir,
                    java_args=java_args,
                )
                cmd = bwrap_args + rewritten
                logger.info(
                    "Running Ghidra JVM inside bubblewrap sandbox (%d ro-binds, project rw): %s",
                    bwrap_args.count("--ro-bind"),
                    " ".join(cmd) [:240],
                )
                return cmd, None
            except Exception:
                logger.exception("bwrap sandbox build failed; falling back to unsandboxed JVM")
        return plain, None

    def _spawn_and_connect(self) -> None:
        """Start JVM + Py4J, retrying if the listen port is still occupied (stale process / race)."""
        # macOS Ghidra installs carry no native binaries of their own (see
        # rawview.ghidra_natives); drop ours in before the JVM looks for a decompiler.
        # Done here rather than at download time so a user-supplied install is covered too.
        ensure_natives(self.ghidra_install_dir)
        last_err: RuntimeError | None = None
        cursor = self.py4j_port
        for attempt in range(24):
            port = _pick_free_loopback_tcp_port(cursor)
            if port != cursor and attempt > 0:
                logger.info("Retrying Ghidra JVM on Py4J port %s (attempt %s).", port, attempt + 1)
            try:
                self._spawn_and_connect_on_port(port)
                self._active_py4j_port = port
                if port != self.py4j_port:
                    logger.info(
                        "Py4J listening on %s because PY4J_PORT=%s is already in use on 127.0.0.1 "
                        "(often a leftover RawView/Java process). This is OK; close the other "
                        "process or pick a free port in Settings to use your configured port.",
                        port,
                        self.py4j_port,
                    )
                return
            except RuntimeError as e:
                last_err = e
                if not _jvm_output_suggests_py4j_bind_failure(str(e)):
                    raise
                logger.warning("Py4J bind failed on port %s: %s", port, e)
                self._terminate_subprocess()
                cursor = port + 1
                time.sleep(0.2)
        raise RuntimeError(
            f"Ghidra JVM could not bind a Py4J port after several tries (last error: {last_err})"
        ) from last_err

    def _spawn_and_connect_on_port(self, py4j_listen_port: int) -> None:
        cp = self._classpath()
        ghidra = str(self.ghidra_install_dir.resolve())
        proj = str(self.project_dir.resolve())
        heap = (self.jvm_max_heap or "8g").strip()
        java_args = [
            f"-Xmx{heap}",
            # Must be set before AWT/Ghidra classes load (main() is too late for some loaders).
            "-Djava.awt.headless=true",
            "-DSystemUtilities.isHeadless=true",
            f"-Dghidra.install.dir={ghidra}",
            "-cp",
            cp,
            "io.rawview.ghidra.GhidraServer",
            ghidra,
            proj,
            str(py4j_listen_port),
        ]
        cmd, argfile_path = self._java_command(java_args)
        logger.info("Starting Ghidra JVM: %s", " ".join(cmd[:3]) + " ...")
        self._proc = self._spawn_owned(cmd)
        assert self._proc.stdout is not None
        deadline = time.monotonic() + self.startup_timeout_s
        ready = False
        captured: list[str] = []
        while time.monotonic() < deadline:
            line = self._proc.stdout.readline()
            if not line:
                if self._proc.poll() is not None:
                    break
                time.sleep(0.05)
                continue
            captured.append(line)
            logger.debug("ghidra-jvm: %s", line.rstrip())
            if "PY4J_RAWVIEW_READY" in line:
                ready = True
                break
        if not ready:
            extra = ""
            try:
                out_rest, _ = self._proc.communicate(timeout=5.0)
                if out_rest:
                    extra = out_rest
            except (subprocess.TimeoutExpired, ValueError):
                try:
                    extra = self._proc.stdout.read() or ""
                except ValueError:
                    extra = ""
            rest = ("".join(captured) + extra).strip()
            code = self._proc.poll()
            if argfile_path is not None:
                try:
                    argfile_path.unlink(missing_ok=True)
                except OSError:
                    logger.debug("Could not remove argfile", exc_info=True)
            if not rest:
                rest = (
                    "(no output captured - often means the Windows command line was too long, "
                    "JAVA_EXECUTABLE failed immediately, or the bridge classes are not on the classpath.)"
                )
            raise RuntimeError(f"Ghidra JVM did not become ready (exit={code}). Output:\n{rest[-8000:]}")
        if argfile_path is not None:
            try:
                argfile_path.unlink(missing_ok=True)
            except OSError:
                logger.debug("Could not remove argfile", exc_info=True)

        from py4j.java_gateway import GatewayParameters, JavaGateway

        self._gateway = JavaGateway(
            gateway_parameters=GatewayParameters(port=py4j_listen_port, auto_convert=True),
        )
        pong = self._gateway.entry_point.ping()
        if pong != "pong":
            raise RuntimeError(f"Unexpected ping response: {pong!r}")
        self._start_jvm_stdout_drain()

    def _spawn_owned(self, cmd: list[str]) -> subprocess.Popen[str]:
        """
        Start the JVM from a thread that stays alive as long as the JVM should.

        The sandbox passes bubblewrap ``--die-with-parent``, which is ``PR_SET_PDEATHSIG``, and
        Linux delivers that signal when the parent **thread** exits, not when the parent process
        does. RawView starts the bridge from short-lived workers - the boot prewarm, opening a
        binary, an agent tool - so spawning inline killed the JVM seconds after it booted, as soon
        as the worker returned. The owner thread parks until shutdown, and because it is a daemon
        thread it dies with the process, which is when ``--die-with-parent`` should fire.
        """
        self._owner_release.clear()
        spawned: dict[str, Any] = {}
        started = threading.Event()

        def own() -> None:
            try:
                spawned["proc"] = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                )
            except BaseException as e:  # noqa: BLE001 - reported to the caller below
                spawned["error"] = e
            finally:
                started.set()
            # Hold the thread open for the JVM's lifetime so its pdeathsig parent stays alive.
            self._owner_release.wait()

        threading.Thread(target=own, name="rawview-jvm-owner", daemon=True).start()
        started.wait()
        err = spawned.get("error")
        if err is not None:
            self._owner_release.set()
            raise err
        return spawned["proc"]

    def _start_jvm_stdout_drain(self) -> None:
        """Read the JVM's stdout forever; Ghidra logs to stdout and an unread PIPE deadlocks the process."""
        proc = self._proc
        if proc is None or proc.stdout is None:
            return

        def drain() -> None:
            try:
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    logger.debug("ghidra-jvm: %s", line.rstrip())
            except Exception:
                logger.debug("JVM stdout drain stopped", exc_info=True)

        threading.Thread(target=drain, name="rawview-jvm-stdout", daemon=True).start()

    def _classpath(self) -> str:
        if self.raw_classpath:
            return self.raw_classpath
        sep = ";" if sys.platform == "win32" else ":"
        jars: list[str] = []
        root = self.ghidra_install_dir
        for sub in ("Ghidra", "GPL", "support"):
            p = root / sub
            if p.is_dir():
                for jar in p.rglob("*.jar"):
                    jars.append(str(jar.resolve()))
        jars = sorted(set(jars))
        py4j_jar = _find_py4j_jar()
        logger.info("Using Py4J jar: %s", py4j_jar)
        parts = jars + [str(py4j_jar)]
        classes_root: Path | None = None
        if self.java_classes_dir is not None:
            classes_root = self.java_classes_dir.resolve()
        else:
            packaged = _packaged_bridge_classes_dir()
            if packaged is not None:
                classes_root = packaged
                logger.info("Using Java bridge classes from checkout: %s", classes_root)
        if classes_root is None:
            raise FileNotFoundError(
                "Java bridge is not built: RAWVIEW_JAVA_CLASSES_DIR is unset and "
                "rawview/java/out does not contain io/rawview/ghidra/GhidraServer.class. "
                "Run `python -m rawview.scripts.compile_java` with GHIDRA_INSTALL_DIR set to your Ghidra root, "
                "then restart RawView (or set RAWVIEW_JAVA_CLASSES_DIR / RAWVIEW_JAVA_CLASSPATH in Settings)."
            )
        if not classes_root.is_dir():
            raise FileNotFoundError(f"RAWVIEW_JAVA_CLASSES_DIR is not a directory: {classes_root}")
        marker = classes_root / "io" / "rawview" / "ghidra" / "GhidraServer.class"
        if not marker.is_file():
            raise FileNotFoundError(
                f"Java bridge class missing (expected {marker}). Re-run "
                "`python -m rawview.scripts.compile_java` or fix RAWVIEW_JAVA_CLASSES_DIR."
            )
        parts.insert(0, str(classes_root))
        return sep.join(parts)


def _bundled_java_from_ghidra(ghidra_install: Path) -> str | None:
    """Ghidra full builds ship a JDK under ``jdk/`` or ``jbr/`` at the install root."""
    exe = "java.exe" if sys.platform == "win32" else "java"
    root = ghidra_install.resolve()
    for sub in ("jdk", "jbr", "JDK", "JBR"):
        candidate = root / sub / "bin" / exe
        if candidate.is_file():
            return str(candidate)
    return None


# Ghidra 11 and 12.0/12.1 run on Java 21; a Ghidra that does not say otherwise gets that.
_FALLBACK_JAVA_MIN = 21

_java_versions: dict[str, int | None] = {}


def ghidra_java_min(ghidra_install_dir: Path | None) -> int:
    """The oldest Java this Ghidra runs on, from its ``Ghidra/application.properties``.

    12.2 moved to Java 25: Ghidra's classes are built for it, so an older JVM fails to load
    them. Reading Ghidra's own number keeps this right for releases after 12.2 too.
    """
    if ghidra_install_dir is None:
        return _FALLBACK_JAVA_MIN
    props = Path(ghidra_install_dir) / "Ghidra" / "application.properties"
    try:
        text = props.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return _FALLBACK_JAVA_MIN
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() == "application.java.min":
            m = re.match(r"\s*(\d+)", value)
            if m:
                return int(m.group(1))
    return _FALLBACK_JAVA_MIN


def _java_major(version: str) -> int | None:
    """``"25.0.5.1"`` -> 25, ``"1.8.0_402"`` -> 8."""
    m = re.match(r"\s*1\.(\d+)", version) or re.match(r"\s*(\d+)", version)
    return int(m.group(1)) if m else None


def java_feature_version(java_exe: str) -> int | None:
    """The major version of a ``java`` binary (8, 17, 21, 25, ...), or ``None`` if unknown.

    Reads the JDK's ``release`` file when there is one, else asks ``java -version``.
    """
    try:
        real = Path(java_exe).resolve()
    except OSError:
        real = Path(java_exe)
    key = str(real)
    if key in _java_versions:
        return _java_versions[key]
    version: int | None = None
    try:
        text = (real.parent.parent / "release").read_text(encoding="utf-8", errors="replace")
        m = re.search(r'^JAVA_VERSION="([^"]+)"', text, re.MULTILINE)
        if m:
            version = _java_major(m.group(1))
    except OSError:
        pass
    if version is None:
        try:
            r = subprocess.run(
                [key, "-version"],
                capture_output=True,
                text=True,
                timeout=20,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            m = re.search(r'version "([^"]+)"', r.stderr + r.stdout)
            if m:
                version = _java_major(m.group(1))
        except (OSError, subprocess.SubprocessError):
            pass
    _java_versions[key] = version
    return version


def _downloaded_javas() -> list[str]:
    """JDKs RawView downloaded (Settings or the boot screen), newest feature version first."""
    from rawview.config import user_data_dir

    exe = "java.exe" if sys.platform == "win32" else "java"
    found: list[tuple[int, str]] = []
    root = user_data_dir() / "temurin_bundle"
    for extract in root.glob("temurin*_extract"):
        m = re.match(r"temurin(\d+)_extract$", extract.name)
        for java in extract.glob(f"*/bin/{exe}"):
            found.append((int(m.group(1)) if m else 0, str(java)))
        # macOS archives nest the JDK under Contents/Home.
        for java in extract.glob(f"*/Contents/Home/bin/{exe}"):
            found.append((int(m.group(1)) if m else 0, str(java)))
    return [j for _, j in sorted(found, reverse=True)]


def default_java_executable(
    settings_java: str,
    *,
    ghidra_install_dir: Path | None = None,
) -> str:
    """
    Resolve the JVM used to launch ``GhidraServer``: the first that is new enough for this
    Ghidra (see :func:`ghidra_java_min`).

    Order: explicit ``JAVA_EXECUTABLE`` (if not the placeholder ``java``), ``PATH``, JDKs
    RawView downloaded, then Ghidra's bundled JDK when ``ghidra_install_dir`` is set. A
    ``java`` whose version can't be read is taken as it is. When the explicit one is too
    old (a Java 21 RawView downloaded for an earlier Ghidra, say), a newer one found
    elsewhere is used instead; when every one is too old, :class:`JavaTooOldError`.
    """
    need = ghidra_java_min(ghidra_install_dir)
    candidates: list[str] = []
    j = (settings_java or "").strip()
    if j and j.lower() != "java":
        p = Path(j)
        if not p.is_file():
            raise FileNotFoundError(
                f"JAVA_EXECUTABLE is set but is not a file: {j!r}. Fix it in Settings or clear it to auto-detect."
            )
        candidates.append(str(p.resolve()))
    which = shutil.which("java")
    if which:
        candidates.append(which)
    candidates.extend(_downloaded_javas())
    bundled = _bundled_java_from_ghidra(ghidra_install_dir) if ghidra_install_dir is not None else None
    if bundled:
        candidates.append(bundled)

    too_old: list[tuple[str, int]] = []
    for java in dict.fromkeys(candidates):
        version = java_feature_version(java)
        if version is not None and version < need:
            too_old.append((java, version))
            continue
        if too_old:
            logger.warning(
                "Java %s at %s is too old for this Ghidra (needs %s); using %s",
                too_old[0][1], too_old[0][0], need, java,
            )
        elif java == bundled:
            logger.info("Using Ghidra-bundled Java: %s", java)
        return java
    if too_old:
        found = ", ".join(f"Java {v} ({p})" for p, v in too_old)
        raise JavaTooOldError(
            f"This Ghidra needs Java {need} or newer; found only {found}. Use Download JDK in "
            "the boot screen or Settings, or set JAVA_EXECUTABLE to a newer JDK."
        )
    raise MissingJavaError(
        "No java on PATH and no bundled JDK next to Ghidra (expected jdk/bin/java under the "
        f"Ghidra install root{f' ({ghidra_install_dir})' if ghidra_install_dir is not None else ''}). "
        "Use Download JDK in the boot screen or Settings, install a JDK, add it to PATH, "
        "or set JAVA_EXECUTABLE in Settings."
    )
