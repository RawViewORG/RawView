"""
``rawview-mcp``: an MCP server that hands RawView's tools to any MCP client.

This is what lets someone use the agent without an Anthropic API key: Claude Code (or Claude
Desktop, or any other MCP client) spawns this process, and their existing subscription drives
RawView's Ghidra tools. The model comes from the client; RawView supplies the reverse
engineering.

It is a thin pipe on purpose. All it does is forward to the RawView window that is already open,
so the tools act on the program the user is looking at rather than on a second, invisible copy of
Ghidra. Start RawView and turn on "Allow MCP clients" in File -> Settings; this process finds the
port and token in ``mcp.json`` under the user data directory.

Speaks JSON-RPC 2.0 over stdin/stdout, one message per line, implemented directly rather than
through an SDK so the packaged app gains no dependency for it.

Tool calls run on their own threads. Opening and analyzing a large binary can take an hour, and
while it does the client still has to be able to ping, cancel, or ask where the user is looking;
one slow call must never hold up the rest, and nothing a call does may take this process down,
because when it exits the client loses every RawView tool until someone reconnects by hand.
"""

from __future__ import annotations

import http.client
import json
import sys
import threading
import urllib.error
import urllib.request
from typing import Any, TextIO

# Versions of the MCP spec this server knows how to talk. A client asking for one of these gets
# it back; anything else is answered with the newest, which is what the spec says to do.
_SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
_DEFAULT_PROTOCOL = _SUPPORTED_PROTOCOLS[0]
_HTTP_TIMEOUT_S = 600.0
# Importing and analyzing a large binary is a legitimate tool call that can run past an hour.
_LONG_CALL_TIMEOUT_S = 6 * 3600.0
_LONG_TOOLS = frozenset(
    {
        "open_file",
        "run_auto_analysis",
        "compare_binary",
        "analysis_batch_open_index",
        "analysis_batch_open_next",
        "batch_run_tools",
    }
)
# Calls whose work is a Ghidra auto-analysis: when the client cancels one, stop the analysis.
_ANALYSIS_TOOLS = _LONG_TOOLS - {"batch_run_tools"}
_MAX_CONCURRENT_CALLS = 8

_NOT_RUNNING = (
    "RawView is not accepting MCP connections. Start RawView, then turn on "
    "File -> Settings -> Allow MCP clients to drive RawView."
)


def _config() -> dict[str, Any]:
    from rawview.mcp.endpoint import mcp_config_path

    path = mcp_config_path()
    if not path.is_file():
        raise RuntimeError(_NOT_RUNNING)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise RuntimeError(f"Could not read {path}: {e}") from e
    if not data.get("port") or not data.get("token"):
        raise RuntimeError(_NOT_RUNNING)
    return data


def _request(
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    *,
    timeout: float = _HTTP_TIMEOUT_S,
) -> dict[str, Any]:
    """One request to the window. Every failure comes back as RuntimeError with a readable reason."""
    cfg = _config()
    url = f"http://{cfg.get('host', '127.0.0.1')}:{cfg['port']}{path}"
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=body,
        method=method,
        headers={
            "Authorization": f"Bearer {cfg['token']}",
            "Content-Type": "application/json",
        },
    )
    try:
        # Loopback, to the address this app itself wrote into mcp.json.
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")[:300]
        raise RuntimeError(f"RawView refused the request (HTTP {e.code}): {detail}") from e
    except urllib.error.URLError as e:
        # The config file outlives a crash, so "connection refused" means the window is gone.
        raise RuntimeError(f"{_NOT_RUNNING} ({e.reason})") from e
    except TimeoutError as e:
        # Raised while waiting for the response, which urllib does not wrap in URLError. The
        # window keeps going: an import or analysis finishes there whether or not we wait.
        raise RuntimeError(
            f"RawView did not answer within {int(timeout // 60)} minutes. If it is analyzing a "
            "large binary, that carries on in the window; check on it later with get_program_info."
        ) from e
    except (OSError, http.client.HTTPException, ValueError) as e:
        raise RuntimeError(
            f"Lost the connection to RawView during the call ({e}). It may have been closed or "
            "restarted."
        ) from e


def _local_tools() -> list[dict[str, Any]]:
    """The tool list as RawView itself would answer it, built without the window."""
    from rawview.agent.tools import anthropic_tool_list

    return anthropic_tool_list(lambda _address: None)


def _tools() -> list[dict[str, Any]]:
    """RawView's tool list, in MCP's shape."""
    try:
        # Short timeout: this runs on the thread that reads stdin, so it must not stall pings.
        listed = _request("GET", "/mcp/tools", timeout=15.0).get("tools") or []
    except RuntimeError:
        # RawView is not up yet. Answer with the list anyway: a client lists tools once per
        # session, and an empty answer would leave it without RawView until someone reconnects
        # by hand. Each call reports that RawView is not running until it is.
        listed = _local_tools()
    out = []
    for tool in listed:
        out.append(
            {
                "name": tool["name"],
                "description": tool.get("description", ""),
                # The agent registry calls it input_schema; MCP calls it inputSchema.
                "inputSchema": tool.get("input_schema") or {"type": "object", "properties": {}},
            }
        )
    return out


def _call(name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
    timeout = _LONG_CALL_TIMEOUT_S if name in _LONG_TOOLS else _HTTP_TIMEOUT_S
    answer = _request("POST", "/mcp/call", {"name": name, "arguments": arguments}, timeout=timeout)
    return str(answer.get("result", "")), bool(answer.get("is_error"))


def _cancel_analysis() -> None:
    try:
        _request("POST", "/mcp/cancel", {}, timeout=30.0)
    except RuntimeError:
        pass  # nothing to stop if the window is gone


def _handle(message: dict[str, Any]) -> dict[str, Any] | None:
    """Answer one JSON-RPC message, or None when it is a notification that needs no reply."""
    method = str(message.get("method", ""))
    msg_id = message.get("id")

    if msg_id is None:
        # Notifications (initialized, cancelled, ...) are acknowledged by saying nothing.
        return None

    def ok(result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def fail(code: int, text: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": text}}

    if method == "initialize":
        asked = str((message.get("params") or {}).get("protocolVersion", ""))
        version = asked if asked in _SUPPORTED_PROTOCOLS else _DEFAULT_PROTOCOL
        return ok(
            {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "rawview", "version": _version()},
                "instructions": (
                    "These tools drive a running RawView window: a Qt front end for Ghidra. They act "
                    "on the binary the user currently has open, and navigation moves their actual "
                    "view. Call get_current_address or get_current_function when the user says "
                    "'this function' or 'here'. Tools that modify the program (rename_*, set_*, "
                    "patch_bytes, assemble_instruction with apply) change the user's analysis "
                    "database, so say what you are about to change before changing it."
                ),
            }
        )

    if method == "ping":
        return ok({})

    if method == "tools/list":
        try:
            return ok({"tools": _tools()})
        except Exception as e:  # noqa: BLE001 - a broken listing must not end the session
            return fail(-32000, str(e))

    if method == "tools/call":
        params = message.get("params") or {}
        name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not name:
            return fail(-32602, "tools/call needs a name")
        if not isinstance(arguments, dict):
            return fail(-32602, "arguments must be an object")
        try:
            text, is_error = _call(name, arguments)
        except RuntimeError as e:
            # Reported as tool output, not a protocol error: the model can then tell the user to
            # start RawView instead of the client dropping the connection.
            return ok({"content": [{"type": "text", "text": str(e)}], "isError": True})
        return ok({"content": [{"type": "text", "text": text}], "isError": is_error})

    return fail(-32601, f"method not found: {method}")


def _safe_handle(message: dict[str, Any]) -> dict[str, Any] | None:
    try:
        return _handle(message)
    except Exception as e:  # noqa: BLE001 - this process must outlive any single request
        if message.get("id") is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "error": {"code": -32603, "message": f"internal error: {e}"},
        }


def _version() -> str:
    try:
        from importlib.metadata import version

        return version("rawview")
    except Exception:  # noqa: BLE001 - a missing dist is not worth failing a handshake over
        return "0"


class _Session:
    """Replies from several threads onto one stdout, and the bookkeeping cancellation needs."""

    def __init__(self, out: TextIO) -> None:
        self._out = out
        self._write_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._inflight: dict[Any, str] = {}  # request id -> tool name
        self._cancelled: set[Any] = set()
        self._slots = threading.BoundedSemaphore(_MAX_CONCURRENT_CALLS)

    def write(self, reply: Any) -> None:
        line = json.dumps(reply) + "\n"
        with self._write_lock:
            try:
                self._out.write(line)
                self._out.flush()
            except (OSError, ValueError):
                pass  # the client has gone; stdin closing ends the loop

    def start_call(self, message: dict[str, Any]) -> None:
        msg_id = message.get("id")
        name = str((message.get("params") or {}).get("name", ""))
        with self._state_lock:
            self._inflight[msg_id] = name
        threading.Thread(
            target=self._run_call, args=(message,), name=f"rawview-mcp-call-{name}", daemon=True
        ).start()

    def _run_call(self, message: dict[str, Any]) -> None:
        msg_id = message.get("id")
        with self._slots:
            reply = _safe_handle(message)
        with self._state_lock:
            self._inflight.pop(msg_id, None)
            cancelled = msg_id in self._cancelled
            self._cancelled.discard(msg_id)
        # The spec says not to answer a request the client has cancelled.
        if reply is not None and not cancelled:
            self.write(reply)

    def cancel(self, params: dict[str, Any]) -> None:
        msg_id = params.get("requestId")
        with self._state_lock:
            name = self._inflight.get(msg_id)
            if name is None:
                return
            self._cancelled.add(msg_id)
        if name in _ANALYSIS_TOOLS:
            threading.Thread(target=_cancel_analysis, name="rawview-mcp-cancel", daemon=True).start()


def main() -> int:
    """Read JSON-RPC from stdin, write answers to stdout, until stdin closes."""
    session = _Session(sys.stdout)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            session.write(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
            )
            continue
        if isinstance(message, list):
            # Batches were dropped from the spec in 2025-06-18; answer each anyway for older clients.
            replies = [r for r in (_safe_handle(m) for m in message if isinstance(m, dict)) if r]
            if replies:
                session.write(replies)
            continue
        if not isinstance(message, dict):
            continue
        method = message.get("method")
        if method == "notifications/cancelled":
            session.cancel(message.get("params") or {})
            continue
        if method == "tools/call" and message.get("id") is not None:
            session.start_call(message)
            continue
        reply = _safe_handle(message)
        if reply is not None:
            session.write(reply)
    # Calls still in flight run on daemon threads and end with the process; the window finishes
    # whatever they started on its own.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
