"""What each AI agent action reads as its prompt, what it returns, and what guards it.

Input and output names were read from each action's own action.yml (December 2026).
Actions outside this list are matched by the generic entries at the end.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from .yamlload import text

With = dict


def _nonempty(w: With, key: str) -> bool:
    return bool(text(w.get(key)).strip())


@dataclass(frozen=True)
class AgentSpec:
    name: str
    prefixes: tuple[str, ...]
    prompt_inputs: tuple[str, ...] = ("prompt",)
    outputs: tuple[str, ...] = ("*",)  # outputs that carry model text; "*" = all
    implicit_context: bool = False  # the action itself reads the triggering issue / PR / comment
    tools: Callable[[With], bool] = lambda w: True  # can the agent run commands or call write APIs
    gate: Callable[[With], str | None] = lambda w: None  # reason if the action itself refuses outsiders
    restricted: Callable[[With], str | None] = lambda w: None  # reason if its tools are locked to an allow-list


def _claude_gate(w: With) -> str | None:
    if "*" in text(w.get("allowed_non_write_users")):
        return None
    return "claude-code-action only runs for users with write access (allowed_non_write_users is not '*')"


def _claude_restricted(w: With) -> str | None:
    args = text(w.get("claude_args")) + " " + text(w.get("allowed_tools"))
    m = re.search(r"--allowed-?[Tt]ools[= ]+(\"[^\"]*\"|'[^']*'|\S+)", args) or re.search(r"\S+", text(w.get("allowed_tools")))
    if not m:
        return None
    tools = m.group(1) if m.lastindex else m.group(0)
    if re.search(r"\bBash(?!\()|Bash\(\*\)|Bash\(:\*\)", tools):
        return None
    return "its tools are limited to an allow-list (" + tools.strip("\"'")[:90] + ")"


def _codex_restricted(w: With) -> str | None:
    if text(w.get("sandbox")) == "read-only" or text(w.get("permission-profile")) == ":read-only":
        return "it runs in Codex's read-only sandbox"
    return None


def _codex_gate(w: With) -> str | None:
    if "*" in text(w.get("allow-users")):
        return None
    return "codex-action only runs for users with write access (allow-users is not '*')"


SPECS: tuple[AgentSpec, ...] = (
    AgentSpec(
        name="GitHub AI Inference",
        prefixes=("actions/ai-inference",),
        prompt_inputs=("prompt", "system-prompt", "input"),
        outputs=("response",),
        tools=lambda w: text(w.get("enable-github-mcp")).lower() == "true" or _nonempty(w, "copilot-allow-tools"),
    ),
    AgentSpec(
        name="Gemini CLI",
        prefixes=("google-github-actions/run-gemini-cli", "google-gemini/gemini-cli-action"),
        prompt_inputs=("prompt", "settings"),
        outputs=("summary", "error"),
    ),
    AgentSpec(
        name="Claude Code Action",
        prefixes=("anthropics/claude-code-action",),
        prompt_inputs=("prompt", "claude_args", "settings", "direct_prompt", "custom_instructions"),
        outputs=("structured_output",),
        implicit_context=True,
        gate=_claude_gate,
        restricted=_claude_restricted,
    ),
    AgentSpec(
        name="Claude Code Base Action",
        prefixes=("anthropics/claude-code-base-action",),
        prompt_inputs=("prompt", "claude_args", "settings", "system_prompt", "append_system_prompt"),
        outputs=("structured_output",),
        restricted=_claude_restricted,
    ),
    AgentSpec(
        name="Claude Code Security Review",
        prefixes=("anthropics/claude-code-security-review",),
        prompt_inputs=(),
        outputs=(),
        implicit_context=True,
    ),
    AgentSpec(
        name="OpenAI Codex Action",
        prefixes=("openai/codex-action",),
        prompt_inputs=("prompt", "codex-args"),
        outputs=("final-message",),
        gate=_codex_gate,
        restricted=_codex_restricted,
    ),
    # Long tail: names only, every `with:` value that looks like a prompt is treated as one.
    AgentSpec(name="iFlow CLI", prefixes=("iflow-ai/iflow-cli-action",)),
    AgentSpec(name="OpenHands", prefixes=("all-hands-ai/openhands", "openhands/")),
    AgentSpec(name="PR-Agent", prefixes=("qodo-ai/pr-agent", "codium-ai/pr-agent"), implicit_context=True),
    AgentSpec(name="Qwen Code", prefixes=("qwenlm/qwen-code-action",)),
    AgentSpec(name="Cursor / Amp / other agent", prefixes=("sourcegraph/amp", "warpdotdev/oz-agent-action", "block/goose-action")),
)

_GENERIC_PROMPT_KEYS = ("prompt", "system-prompt", "system_prompt", "instructions", "task", "message", "query", "input")


def match(uses: str) -> AgentSpec | None:
    u = (uses or "").lower()
    for spec in SPECS:
        if any(u.startswith(p) for p in spec.prefixes):
            return spec
    return None


def prompt_keys(spec: AgentSpec, w: With) -> list[str]:
    if spec.prompt_inputs == ("prompt",) and spec.outputs == ("*",):
        return [k for k in w if k.lower() in _GENERIC_PROMPT_KEYS]
    return [k for k in spec.prompt_inputs if k in w]


# Agent command-line tools started from a `run:` step.
_CLI_NAMES = r"claude|gemini|codex|aider|goose|opencode|copilot|cursor-agent|amp|qwen|iflow|openhands|llm"
_CLI_PKGS = r"@anthropic-ai/claude-code|@google/gemini-cli|@openai/codex|@github/copilot"
CLI_RE = re.compile(
    r"(?:^|[|;&(`]|\$\(|\bthen\b|\bdo\b|\btimeout\s+\S+|\bnpx(?:\s+-\S+)*|\bbunx|\bpnpm\s+dlx|\buvx|\bsudo(?:\s+-\S+)*|\bexec)\s*"
    rf"((?:{_CLI_PKGS})(?:@\S+)?|(?:{_CLI_NAMES}))(?=\s|$)(?!\s*=)",
    re.M,
)
CLI_UNSAFE_RE = re.compile(
    r"--dangerously-skip-permissions|--yolo\b|--dangerously-bypass-approvals-and-sandbox|danger-full-access|--allow-all-tools|--approval-mode[= ]yolo"
)


_NOT_A_RUN_RE = re.compile(r"\s+(--version|-v|-V|--help|-h|update|upgrade|install|doctor|login|logout|mcp|config)\b")


def cli_in(line: str) -> str | None:
    m = CLI_RE.search(line)
    if not m or _NOT_A_RUN_RE.match(line, m.end()):
        return None  # `claude --version` and the like start no agent
    return m.group(1)
