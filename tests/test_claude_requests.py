"""What RawView sends to Claude models: parameters they accept, history they can check."""

from __future__ import annotations

import unittest
from types import SimpleNamespace as NS
from unittest import mock

from rawview.agent.brain import AgentBrain
from rawview.agent.claude_code import ClaudeCodeSession
from rawview.agent.memory import ConversationMemory
from rawview.agent.providers.anthropic_provider import AnthropicProvider

NEW = ("claude-opus-5-6", "claude-sonnet-5-6")


def _provider(model: str, **kw) -> AnthropicProvider:
    return AnthropicProvider(api_key="test", model=model, **kw)


def _params(model: str, **kw) -> dict:
    return _provider(model, **kw)._build_params(system="s", messages=[], tools=[])


def _types(message: dict) -> list[str]:
    return [b["type"] for b in message["content"]]


class Params(unittest.TestCase):
    def test_5_6_thinking_is_never_disabled(self) -> None:
        for model in NEW:
            for effort in ("low", "medium", "high", "xhigh", "max"):
                off = _params(model, extended_thinking=False, effort=effort)
                self.assertNotIn("thinking", off)
                self.assertNotIn("temperature", off)
                self.assertEqual(off["output_config"], {"effort": effort})
                self.assertEqual(off["max_tokens"], 64_000)
                on = _params(model, extended_thinking=True, effort=effort)
                self.assertEqual(on["thinking"], {"type": "adaptive", "display": "summarized"})

    def test_older_models_unchanged(self) -> None:
        self.assertEqual(_params("claude-opus-5")["thinking"], {"type": "disabled"})
        self.assertEqual(
            _params("claude-opus-4-6", extended_thinking=True)["thinking"], {"type": "adaptive"}
        )
        self.assertEqual(
            _params("claude-haiku-4-5", extended_thinking=True)["thinking"]["type"], "enabled"
        )

    def test_non_streaming_fallback_fits_the_sdk_limit(self) -> None:
        p = _provider(NEW[0])
        p._client = NS(messages=NS(create=mock.Mock(return_value="msg")))
        p._messages_turn({"max_tokens": 64_000}, lambda *a: None, lambda: False)
        self.assertEqual(p._client.messages.create.call_args.kwargs["max_tokens"], 16_000)


def _tool_turn(n: int) -> NS:
    return NS(
        stop_reason="tool_use",
        content=[
            NS(type="thinking", thinking="", signature=f"a{n}"),
            NS(type="text", text="Looking."),
            NS(type="thinking", thinking="", signature=f"b{n}"),
            NS(type="tool_use", id=f"t{n}", name="get_program_info", input={}),
        ],
    )


_DONE = NS(stop_reason="end_turn", content=[NS(type="text", text="Done.")])


class History(unittest.TestCase):
    def _run(self, memory: ConversationMemory, goal: str | None, turns: list) -> list[list[dict]]:
        """Run one prompt; return the messages of each request as they were sent."""
        provider = _provider(NEW[0])
        sent: list[list[dict]] = []
        queue = list(turns)

        def turn(params, emit, should_abort):
            sent.append([dict(m) for m in params["messages"]])
            return queue.pop(0), True

        provider._messages_turn = turn
        brain = AgentBrain(
            provider=provider, ghidra_api=None, memory=memory, max_turns=5,
            on_navigate=lambda a: None, emit=lambda k, d: None,
        )
        with mock.patch("rawview.agent.brain.run_tool", return_value="{}"):
            brain.run_user_prompt("go", goal=goal)
        return sent

    def test_block_order_is_kept(self) -> None:
        sent = self._run(ConversationMemory(strip_thinking_on_trim=True), None, [_tool_turn(1), _DONE])
        self.assertEqual(_types(sent[1][1]), ["thinking", "text", "thinking", "tool_use"])
        self.assertEqual(sent[1][1]["content"][2]["signature"], "b1")

    def test_same_context_keeps_thinking_changed_goal_drops_it(self) -> None:
        memory = ConversationMemory(strip_thinking_on_trim=True)
        self._run(memory, "index 0", [_tool_turn(1), _DONE])
        same = self._run(memory, "index 0", [_DONE])
        self.assertIn("thinking", _types(same[0][1]))
        changed = self._run(memory, "index 1", [_DONE])
        self.assertEqual(_types(changed[0][1]), ["text", "tool_use"])

    def test_reopened_chat_drops_thinking(self) -> None:
        memory = ConversationMemory(strip_thinking_on_trim=True)
        self._run(memory, None, [_tool_turn(1), _DONE])
        reopened = ConversationMemory(strip_thinking_on_trim=True)
        reopened.load_messages(memory.export_messages())
        self.assertEqual(_types(reopened.export_messages()[1]), ["text", "tool_use"])


class ClaudeCode(unittest.TestCase):
    def test_settings_change_applies_to_a_running_conversation(self) -> None:
        s = ClaudeCodeSession(claude_path="claude")
        argv = s._build_argv("hi")
        self.assertNotIn("--model", argv)
        self.assertNotIn("--effort", argv)
        seen: list = []
        s._dispatch(
            {"type": "system", "subtype": "init", "session_id": "abc", "model": "claude-opus-5-6",
             "mcp_servers": [{"name": "rawview", "status": "connected"}]},
            lambda k, d: seen.append((k, d)),
        )
        self.assertEqual(seen, [("agent_model", {"model": "claude-opus-5-6"})])
        s.configure(claude_path="/x/claude", model="claude-sonnet-5-6", effort="high")
        argv = s._build_argv("again")
        self.assertEqual(argv[0], "/x/claude")
        self.assertEqual(argv[argv.index("--model") + 1], "claude-sonnet-5-6")
        self.assertEqual(argv[argv.index("--effort") + 1], "high")
        self.assertEqual(argv[argv.index("--resume") + 1], "abc")


if __name__ == "__main__":
    unittest.main()
