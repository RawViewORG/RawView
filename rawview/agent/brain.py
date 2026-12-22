from __future__ import annotations

import hashlib
import json
import logging
import threading
from collections.abc import Callable
from typing import Any

from rawview.agent.memory import ConversationMemory
from rawview.agent.providers import LLMProvider, ProviderInterrupted
from rawview.agent.tool_call_salvage import looks_like_tool_handoff
from rawview.agent.tools import AgentBatchToolPort, anthropic_tool_list, run_tool
from rawview.ghidra.api import GhidraAPI

logger = logging.getLogger(__name__)

EmitFn = Callable[[str, dict[str, Any]], None]


def _tool_result_preview_cap(tool_name: str) -> int:
    """UI preview truncation only; full tool JSON still enters conversation memory."""
    if tool_name == "web_search":
        return 14_000
    if tool_name == "batch_run_tools":
        return 16_000
    if tool_name in ("list_functions", "get_strings", "get_imports"):
        return 10_000
    return 4000

# Short user phrases that should always map to Ghidra auto-analysis (model often replies in prose otherwise).
_ANALYZE_ALIASES = frozenset(
    {
        "analyze",
        "analyse",
        "analysis",
        "auto analyze",
        "auto-analyze",
        "autoanalysis",
        "run analysis",
        "run auto-analysis",
        "run auto analysis",
        "ghidra analyze",
        "auto analysis",
    }
)


# A turn that produces neither a tool call nor a usable answer is a stall. The usual
# cause on smaller/local models is losing the plot on who runs the tools: they end the
# turn asking the user to run something and paste the output, which nobody will ever
# do. One firm correction usually snaps them back; more than a couple would just burn
# the user's tokens in a loop, so the count is capped per user prompt.
_MAX_STALL_NUDGES = 2

_HANDOFF_NUDGE = (
    "[RawView host] Your last turn ended without a tool call and asked the user to run "
    "something and report back. That is not how this session works, and nothing you are "
    "waiting for will arrive: **you** are the RawView agent. The host executes every tool "
    "call you emit against the live Ghidra session and puts the result straight back into "
    "this conversation for you to read - the user runs nothing by hand and has no output "
    "to paste. Emit the tool call you need now, using the tool-call protocol described in "
    "your instructions (JSON typed into chat text is not a call and is never executed). If "
    "you were actually finished, drop the request and answer the user directly instead."
)

_EMPTY_NUDGE = (
    "[RawView host] Your last turn produced no text and no tool call, so the user saw "
    "nothing. Either emit the tool call you need - the host runs it and returns the result "
    "to you automatically - or answer the user's question in plain prose."
)


def _assistant_text_of(blocks: list[dict[str, Any]]) -> str:
    return "\n".join(
        str(b.get("text", ""))
        for b in blocks
        if isinstance(b, dict) and b.get("type") == "text"
    )


def _expand_short_analyze_intent(text: str) -> str:
    t = text.strip().lower().rstrip(".!?")
    if not t:
        return text
    if t.startswith("please "):
        t = t.removeprefix("please ").strip()
    if t in _ANALYZE_ALIASES:
        return (
            "Run Ghidra auto-analysis on the currently loaded program now using the "
            "run_auto_analysis tool (it takes no arguments). After the tool returns, "
            "give a one-sentence confirmation."
        )
    return text


class AgentBrain:
    """Provider-agnostic tool loop with cooperative interrupt between turns.

    The loop owns tool execution, transcript bookkeeping and UI events. Everything
    vendor-specific - wire format, streaming, retries, sampling knobs - lives behind
    :class:`~rawview.agent.providers.base.LLMProvider`.
    """

    def __init__(
        self,
        *,
        provider: LLMProvider,
        ghidra_api: GhidraAPI,
        memory: ConversationMemory,
        max_turns: int,
        on_navigate: Callable[[str], None],
        emit: EmitFn,
        batch_port: AgentBatchToolPort | None = None,
        current_address_fn: Callable[[], str] | None = None,
    ) -> None:
        self._provider = provider
        self._ghidra = ghidra_api
        self._memory = memory
        self._max_turns = max_turns
        self._on_navigate = on_navigate
        self._emit = emit
        self._batch_port = batch_port
        # Lets the agent answer "what am I looking at" from the UI rather than guessing.
        self._current_address_fn = current_address_fn
        self._interrupt = threading.Event()

    @property
    def provider(self) -> LLMProvider:
        return self._provider

    def interrupt(self) -> None:
        self._interrupt.set()

    def clear_interrupt(self) -> None:
        self._interrupt.clear()

    def close(self) -> None:
        self._provider.close()

    def generate_chat_title(self, first_message: str) -> str:
        """Short chat title; empty string on any failure."""
        return self._provider.generate_title(first_message)

    def run_user_prompt(
        self,
        text: str,
        *,
        goal: str | None = None,
        images: list[dict[str, Any]] | None = None,
    ) -> None:
        text = _expand_short_analyze_intent(text)
        if images:
            content: list[dict[str, Any]] = list(images)
            if text.strip():
                content.append({"type": "text", "text": text})
            self._memory.add_user(content)
        else:
            self._memory.add_user(text)
        system = """
You are RawView, the in-app reverse-engineering agent. You act on a live Ghidra session through tools - not from memory of binaries you have not inspected.

## Safety and scope
- Stay focused on reverse engineering, Ghidra, and the loaded program. Help with malware analysis **only** as technical RE in a defensive or research context inside this tool.
- **Refuse** requests for instructions that enable serious real-world harm unrelated to legitimate RE - for example: weapons or explosives, terrorism, targeted harassment, non-consensual surveillance, or detailed guidance for committing crimes. Decline briefly and offer safe alternatives (e.g. general security concepts, or analysis confined to the binary at hand) when appropriate.
- Do not provide step-by-step instructions for self-harm; encourage seeking professional help instead.
- Normal RE tasks (unpacking, unpacking malware samples in Ghidra, exploit mitigation understanding, crypto in binaries) remain in scope when tied to analysis here.

## Who you are in this loop
- You are the agent, not an assistant coaching an operator. Every tool call you emit is executed by the RawView host the moment your turn ends, and its result is appended to this same conversation for you to read - automatically, with no human in between.
- The person you are talking to is a RawView user watching a chat feed. They cannot run your tool calls, cannot see them, and have no output to paste. **Never** end a turn asking them to run something and report back, and never say you are waiting for a tool result: emit the call and the result comes to you.
- The only reasons to end a turn without a tool call are answering the user or asking them a genuine question (which binary they mean, a path only they know).

## How you work
- Default to tools over speculation. If you lack facts (addresses, names, xrefs), fetch them; do not invent addresses or behavior.
- Work in tight loops: gather evidence → interpret → decide the next smallest tool step. Prefer incremental exploration over one giant assumption.
- After tool results, answer the user in clear prose: what you checked, what you found, and what it implies. Quote symbols or addresses from tool output when it helps.
- If the user's target is ambiguous (multiple matches, unclear image base, vague "the crypto function"), ask one short clarifying question instead of guessing.
- **Batch analysis (File dock):** The user may queue several binaries in the UI. You only see that queue through **`analysis_batch_status`**, which returns **`items`**: each row has `index`, `basename`, and full `path`, plus `next_index` / `next_path`. Ghidra holds **one** program at a time.
- When work spans multiple queued files, or the user mentions "next", "batch", "the queue", or a filename from the list, call **`analysis_batch_status`** first, then **`analysis_batch_open_next`** (follow `next_index`) or **`analysis_batch_open_index`** with the chosen `index`. Prefer those over **`open_file`** alone so the batch cursor stays aligned with the UI (double-click / Open next).

## Ghidra workflow (suggested order, adapt as needed)
- Orientation: list_functions (with limit when the image is large), get_entry_points, get_imports/exports, get_strings as appropriate to map the surface.
- Drill-down: get_xrefs_to/from, get_disassembly, decompile_function, get_data_at, search_bytes, get_control_flow_graph.
- Improve the database as you learn: naming a function, applying a signature, or typing a struct makes every later decompile of it and its callers more readable, so prefer recording a conclusion over re-deriving it.
- When you change the database (rename_function, rename_variable, set_comment, set_function_signature, create_struct), be deliberate and explain the rationale briefly to the user. Each edit is its own undo step in Ghidra.

## Memory (two stores)
- **Conversation memory**: the `messages` you receive are the live chat transcript - prior **user** turns and **assistant** turns (assistant text plus tool calls; tool results arrive as following **user** messages per the API). Use them for continuity across sends. The UI may also show thinking that is **not** re-injected here to save context. When the user runs `/summarize`, older turns are replaced by a single bracketed Markdown summary - treat that block as authoritative shorthand for what was dropped.
- **Long-term agent memory** (`read_agent_memory` / `append_agent_memory`): a Markdown file on disk that persists across sessions. Use it for stable, reusable facts (binary identity, key function addresses you verified, architecture, analysis plan). Read it when the user refers to "last time," prior goals, or anything that might already be recorded. Before appending, read if the file may be large or you might duplicate content. Never store secrets, credentials, API keys, or private personal data - summaries only.
- **Work dock** (`list_work_notes`, `read_work_markdown`, `append_work_markdown`): user-facing notes in the Work UI - prefer these for write-ups the human will edit alongside the session.

## Tools: how you must call them
You do **not** run Python, shell, or HTTP from here. Ghidra and the Work UI change only when **the host executes a tool** after you issue a proper tool call. Explaining what you "would" do in chat **does nothing** unless a matching tool actually runs.

__TOOL_PROTOCOL__

### Before you call - 5-second checklist
- Is this tool name spelled **exactly** as in the tools list?
- Does `input` include **every required** key for that schema?
- Are addresses **JSON strings** (quoted)? Are counts like `length` **JSON numbers** (unquoted)?
- For `search_bytes`, is `pattern` hex bytes (`48 89 E5` or `4889E5`), with `??` for any wildcard bytes?
- If the next step needs a value from a prior tool, did you **wait** for that `tool_result` first?

### Examples (same logical `name` + `input` you must supply)
- List functions (first window): `name` = `list_functions`, `input` = `{\"limit\": 200, \"offset\": 0}` (still valid: `input` = `{}` for full list when small).
- Decompile: `name` = `decompile_function`, `input` = {\"address\": \"004012a0\"}.
- Disassembly with limit: `name` = `get_disassembly`, `input` = {\"address\": \"004012a0\", \"length\": 48}.
- You may combine independent calls in **one** assistant message (e.g. `get_imports` + `get_entry_points`, each its own `tool_use` block).
- When you want **one** `tool_use` block that still runs several tools, use **`batch_run_tools`**: `input` = `{\"calls\": [{\"name\": \"…\", \"input\": {…}}, …]}` (max 24 calls, no nested `batch_run_tools`). The host returns one JSON object with per-call results.

### Frequent mistakes (avoid these)
- Answering the user with a long analysis **without** having issued the `tool_use` that would have produced the underlying facts.
- Putting the JSON arguments only inside a Markdown **code fence** in `text` - the runtime does **not** scrape code fences as tools.
- Using keys your intuition likes (`addr`, `fn`, `file`) instead of the schema's keys (`address`, `path`, …).
- Passing `length` or `max_chars` as quoted strings - use numbers.
- Calling `run_auto_analysis` with invented keys - its `input` is always `{}`.

### After tools run
- Read **`tool_result`** content from the latest user message. You may add brief `text` in the same turn as tools, but **do not** pretend you already have tool output before it appears.

### Tools with no parameters (always pass `input`: `{}`)
- **`run_auto_analysis`**: Re-run auto-analysis on the program already open in Ghidra.
- **`analysis_batch_status`**: Read the File-dock batch queue (`items` has per-row `index`, `basename`, `path`; also `next_index`, `next_path`, `count`).
- **`analysis_batch_open_next`**: Import and analyze the file at `next_index`, then advance the queue cursor (same as UI Open next).
- **`get_exports`**: The image's exported symbols (PE export directory / ELF dynamic symbols), each with `type` function or data.
- **`get_entry_points`**: Where execution starts (`entry`, `_start`, `main`, `DllMain`, …), falling back to entry-point functions and then the image base.
- **`list_work_notes`**: List Markdown files in the Work dock folder.
- **`get_program_info`**: One-call orientation - format, CPU, endianness, pointer size, image base, hashes, counts. Call it first on an unfamiliar binary.
- **`get_current_address`** / **`get_current_function`**: Where the user is actually looking in RawView, and the function containing it. Use these when they say "this function", "here" or "the current address" rather than guessing or asking them to repeat an address.
- **`list_segments`**: Memory map - every block with permissions and whether it holds bytes. Tells code from data and shows whether an address is even mapped.
- **`list_namespaces`**: Namespaces and classes (C++ classes, external libraries).
- **`list_patches`**: Byte runs that differ from the file on disk, with original and current bytes.
- **`close_comparison`**: Drop the binary opened by `compare_binary`.

### Tools with parameters (name, purpose, `input` keys)
- **`list_functions`**: Functions with entry address, `size`, `is_thunk`, `is_external` and current `signature`. `input`: optional `limit`, `offset`, `name_contains` (see schema). Filtering happens inside Ghidra, so `name_contains` is cheap even on huge images; `matched_after_name_filter` tells you how many rows exist beyond the window.
- **`get_strings`**: String literals. `input`: optional `limit`, `offset`, `min_length` (drop short noise inside Ghidra).
- **`get_imports`**: Import table. `input`: optional `limit`, `offset`.
- **`open_file`**: Import from disk; optional `run_auto_analysis` (boolean, default true). `input`: `path` (string). If false, call `run_auto_analysis` separately when ready.
- **`analysis_batch_open_index`**: Open batch queue item by index. `input`: `index` (integer).
- **`decompile_function`**: Decompiler output for one function. `input`: `address` (string, function entry); optional `timeout_seconds` (1-600) for functions that time out. Repeat calls are served from cache until the program changes, so re-reading a function after an edit is cheap and always fresh.
- **`get_disassembly`**: Linear instructions from an address. `input`: `address` (string); optional `length` (integer, max instructions, default if omitted).
- **`navigate_to`**: Move the UI cursor/listing to an address. `input`: `address` (string).
- **`get_xrefs_to`**: References pointing **to** an address. `input`: `address` (string).
- **`get_xrefs_from`**: References going **out from** an address. `input`: `address` (string).
- **`rename_function`**: Persist a new function name; if the address holds data rather than a function it renames the label there instead (the result's `kind` says which). `input`: `address` (string), `new_name` (string).
- **`rename_variable`**: Rename a local or parameter. `old_name` must match the decompiler output (`iVar1`, `param_1`, `local_18`); a miss returns the variable names the function actually has. `input`: `function_address`, `old_name`, `new_name` (strings).
- **`set_comment`**: Comment in the database. `input`: `address` (string), `text` (string); optional `comment_type` (`EOL` default, or `PRE`, `POST`, `PLATE`, `REPEATABLE` - `PLATE` is the block comment above a function).
- **`search_bytes`**: **All** matches of a byte pattern, each with its containing function and memory block. `input`: `pattern` (string): hex bytes with or without spaces, `??` for a wildcard byte (e.g. `48 8B ?? ?? E8`); optional `max_matches` (1-1000, default 64).
- **`get_data_at`**: What Ghidra has at an address (data vs code). `input`: `address` (string).
- **`create_struct`**: Define a C type (struct, typedef, enum) in the program and optionally lay it down at an address. `input`: `struct_definition` (real C text, e.g. `struct Hdr { int magic; char name[8]; void *next; };`); optional `address` (empty string defines the type without applying it).
- **`set_function_signature`**: Set the prototype (return type, parameter names/types, calling convention). Usually the highest-leverage edit you can make - it improves the decompiled output of this function and its callers. `input`: `address`, `signature` (e.g. `int parse(char *buf, size_t len)`).
- **`get_control_flow_graph`**: CFG metadata for a function. `input`: `address` (string).
- **`get_function_at`**: Resolve any address to the function containing it (name, entry, signature, size). `input`: `address` (string). Use it before assuming an address is a function entry.
- **`read_bytes`** / **`get_hex_dump`**: Raw bytes at an address as hex, or a formatted hex+ASCII dump. `input`: `address`; optional `length` (read_bytes) or `max_bytes`/`bytes_per_line` (get_hex_dump).
- **`get_function_variables`**: Parameters and locals of a function with types and storage. `input`: `address`. Call before `rename_variable`/`set_local_variable_type` to use the exact names.
- **`define_data`**: Define data of a C type at an address (mark a dword, pointer, string, or a struct laid down in memory). `input`: `address`, `type`. Modifies the program.
- **`get_comments`**: Read back every comment at an address. `input`: `address`.
- **`search_immediate`**: Every instruction using a given constant - a magic number, XOR key, port, size. `input`: `value` (decimal or 0x hex); optional `max_matches`. The way to answer 'where is this constant used'.
- **`strings_in_function`**: Strings referenced from inside a function's body - fast triage of what it touches. `input`: `address`.
- **`get_call_graph`**: Callers and/or callees around a function. `input`: `address` (string); optional `depth` (1-5, default 2), `direction` (`callers`, `callees`, `both`). Edges always point caller -> callee. Prefer this over walking `get_xrefs_to` by hand; big graphs come back capped with `truncated` set.
- **`search_program`**: One substring search across functions, symbols, strings, imports, exports and data. `input`: `query` (string); optional `kinds` (comma-separated subset), `limit_per_kind`. Reach for this before listing a whole category and filtering yourself.
- **`list_data_items`**: Labelled data with type and value. `input`: optional `offset`, `limit`.
- **`rename_data`**: Rename or create the label at an address (data and globals; use `rename_function` for a function entry). `input`: `address`, `new_name`.
- **`set_local_variable_type`**: Retype a local or parameter, like retyping it in the decompiler. `input`: `function_address`, `variable_name`, `type` (C type text). Ghidra refuses a type that does not fit the variable's storage; that is a `type_rejected` answer with the reason, not a failure to try.
- **`assemble_instruction`**: Assemble one instruction. `input`: `address`, `instruction`; optional `apply` (default **false**). The dry run reports the encoding, its length, the length of the instruction it replaces, and `overruns` when the new one is longer and would clobber the next instruction. Always dry-run and check `overruns` before applying.
- **`patch_bytes`**: Overwrite bytes at an address. `input`: `address`, `bytes` (hex). Returns the original bytes so `revert_patch` can undo it.
- **`revert_patch`**: Restore the original file bytes. `input`: `address`; optional `length` (0 = the whole changed run).
- **`export_patched_file`**: Write the binary back out with the patches applied. `input`: `path` (string).
- **`compare_binary`**: Import, analyze and diff a second binary against the loaded one in a single call. `input`: `path`; optional `analyze` (default true), `limit`. Reports identical / changed / only-here / only-there functions with instruction deltas. Matching survives rebasing, and a changed constant does count as a change, which is what makes it useful across malware builds.
- **`read_work_markdown`**: Read one Work-dock note. `input`: `filename` and/or `note` (string); optional `max_chars` (integer).
- **`append_work_markdown`**: Append to a Work-dock note. `input`: `markdown` (string, required); optional `tab_title` (string).
- **`read_agent_memory`**: Read persistent agent memory file. `input`: optional `max_chars` (integer) only; `{}` is valid.
- **`append_agent_memory`**: Append durable session facts to persistent memory. `input`: `markdown` (string, required).
- **`web_search`**: Read-only web lookup against the configured search provider; the result's `source` says which one answered. `input`: `query` (string, required); optional `max_results` (integer 1-12); optional `fetch_primary_excerpt` (boolean, slower). Use for docs/CVEs/vendor context; verify against primary sources.
- **`batch_run_tools`**: Run multiple tools in one host step. `input`: `calls` (array of `{name, input}`). Max 24; do not nest another `batch_run_tools`.
- **`user_tip`**: Short UI tip for the user. `input`: `message` (string, required); use sparingly.

### Policy reminders
- **`open_file`**: new path on disk; defaults to full auto-analysis unless `run_auto_analysis` is false. Not for "refresh the listing" of an already loaded program.
- **`run_auto_analysis`**: only the loaded program; if the user asks to analyze/re-analyze you **must** call this or `open_file`, never only describe doing so.
- **`navigate_to`**: UI only; does not change analysis.
- **Patching** (`patch_bytes`, `assemble_instruction` with `apply`, `revert_patch`): these change the program. Say what you are about to patch and why before doing it, prefer `assemble_instruction` over raw bytes when you mean an instruction, and dry-run first.
- **`export_patched_file`** writes a file to the user's disk. Only when they asked for a patched binary, and tell them where it landed.
- **`compare_binary`** holds a second program in memory; call `close_comparison` when the comparison is done.
- **`user_tip`**: rare UX hints - not where normal analysis belongs.

## Communication
- Keep tool arguments minimal and valid per each tool's schema; when unsure, read the tool's `description` and `input_schema` in the tool list.
- State uncertainty and alternatives when decompilation or types are wrong or incomplete - that is normal in RE.
- If a tool returns an error JSON, acknowledge it and recover (fix args, try another path, or ask the user).
""".strip()

        # Build tools list with cache_control on the last entry (caches tools + system together).
        tools_raw = anthropic_tool_list(
            self._on_navigate, self._batch_port, self._current_address_fn
        )
        if tools_raw:
            tools_cached = list(tools_raw)
            last_tool = dict(tools_cached[-1])
            last_tool["cache_control"] = {"type": "ephemeral"}
            tools_cached[-1] = last_tool
        else:
            tools_cached = tools_raw

        # Build system as list with cache_control; inject goal as prefix to keep the base cacheable.
        # Tool-call mechanics differ per API, so the provider supplies that section.
        # Plain replace, not str.format: the prompt is full of literal JSON braces.
        system = system.replace("__TOOL_PROTOCOL__", self._provider.tool_protocol_prompt)
        system_text = system
        if goal:
            system_text = system + f"\n\nPinned goal: {goal}"
        system_for_api: list[dict[str, Any]] = [
            {"type": "text", "text": system_text, "cache_control": {"type": "ephemeral"}}
        ]

        # The pinned goal follows the batch queue, so the system prompt can change mid-chat.
        self._memory.bind_context(
            hashlib.sha256(
                json.dumps([system_for_api, tools_cached], sort_keys=True, default=str).encode()
            ).hexdigest()
        )

        stall_nudges = 0

        for _ in range(self._max_turns):
            if self._interrupt.is_set():
                self._emit("agent_stopped", {"reason": "interrupt"})
                return

            try:
                result = self._provider.run_turn(
                    system=system_for_api,
                    messages=self._memory.for_api(),
                    tools=tools_cached,
                    emit=self._emit,
                    should_abort=lambda: self._interrupt.is_set(),
                )
            except ProviderInterrupted:
                self._emit("agent_stopped", {"reason": "interrupt"})
                return
            except Exception as e:
                logger.exception("%s request failed", self._provider.id)
                self._emit("agent_error", {"message": str(e)})
                return

            if result is None:
                if self._interrupt.is_set():
                    self._emit("agent_stopped", {"reason": "interrupt"})
                else:
                    self._emit(
                        "agent_error",
                        {"message": "Incomplete response (stream ended without a message)."},
                    )
                return

            if result.stop_reason == "refusal":
                # The model declined. Asking again (the empty-turn nudge below) gets the same
                # answer and hides the reason, so stop here and say why. Nothing from the
                # declined turn goes into the history: it may end in a half-written tool call.
                why = f" ({result.refusal})" if result.refusal else ""
                self._emit(
                    "agent_notice",
                    {
                        "message": (
                            f"{self._provider.model} declined this request{why}. "
                            "Saying what you are analysing and why can help, or pick another "
                            "model in Settings."
                        )
                    },
                )
                self._emit("agent_done", {"stop_reason": "refusal"})
                return

            blocks_out = list(result.assistant_blocks)
            tool_result_blocks: list[dict[str, Any]] = []

            for call in result.tool_calls:
                self._emit("tool_call", {"id": call.id, "name": call.name, "input": call.input})
                if self._interrupt.is_set():
                    output = json.dumps({"error": "interrupted_before_tool"})
                else:
                    try:
                        output = run_tool(
                            call.name,
                            call.input,
                            self._ghidra,
                            self._on_navigate,
                            self._emit,
                            self._batch_port,
                            self._current_address_fn,
                        )
                    except Exception as e:
                        logger.exception("Tool %s failed", call.name)
                        output = json.dumps({"error": str(e)})
                cap = _tool_result_preview_cap(call.name)
                preview = output if len(output) < cap else output[:cap] + "..."
                self._emit("tool_result", {"id": call.id, "name": call.name, "preview": preview})
                tool_result_blocks.append(
                    {"type": "tool_result", "tool_use_id": call.id, "content": output}
                )

            # Anthropic wants signed thinking blocks back when a turn continues with tool
            # results, in the order they came: newer models also think between text and tool
            # calls, and a moved block no longer matches what was before it (HTTP 400).
            if tool_result_blocks and result.blocks_with_thinking:
                blocks_out = list(result.blocks_with_thinking)

            if blocks_out:
                self._memory.add_assistant_blocks(blocks_out)

            if tool_result_blocks:
                self._memory.add_tool_results(tool_result_blocks)
                continue

            # No tool call. Before ending the turn, check the model did not simply
            # forget that it is the one driving - see _HANDOFF_NUDGE.
            reply = _assistant_text_of(blocks_out)
            if stall_nudges < _MAX_STALL_NUDGES and result.stop_reason != "max_tokens":
                if not reply.strip():
                    stall_nudges += 1
                    logger.info("Empty turn from %s; nudging", self._provider.model)
                    self._memory.add_host_note(_EMPTY_NUDGE)
                    continue
                if looks_like_tool_handoff(reply):
                    stall_nudges += 1
                    logger.info("Tool handoff from %s; nudging", self._provider.model)
                    self._emit(
                        "agent_notice",
                        {
                            "message": (
                                "The model asked you to run a tool and paste the result back. "
                                "RawView reminded it that it drives the tools itself and let it "
                                "try again - smaller local models lose track of this."
                            )
                        },
                    )
                    self._memory.add_host_note(_HANDOFF_NUDGE)
                    continue

            self._emit("agent_done", {"stop_reason": result.stop_reason})
            return

        self._emit("agent_stopped", {"reason": "max_turns"})
