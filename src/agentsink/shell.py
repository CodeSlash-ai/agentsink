"""Light, line-based reading of `run:` scripts: which variables carry tainted text and where it lands."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from . import specs
from .model import Taint, merge

_ASSIGN_RE = re.compile(r"^\s*(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)=(.*)$", re.S)
_VAR_RE = re.compile(r"\$(?:\{[#!]?([A-Za-z_]\w*)|([A-Za-z_]\w*))")
_OUT_RE = re.compile(r"""(?:echo|printf)\s+(?:-\w+\s+)*["']?([A-Za-z_][\w-]*)(=|<<)""")
_REDIRECT_RE = re.compile(r"(?<![0-9&>])>{1,2}\s*\"?([\w./${}-]+)\"?|\|\s*tee\s+(?:-a\s+)?\"?([\w./${}-]+)\"?")
_OUTPUT_FLAG_RE = re.compile(r"(?:--output(?:-file|-last-message)?|-o)[= ]\"?([\w./${}-]+)\"?")

_EXEC_RE = re.compile(
    r"\beval\b|\b(?:bash|sh|zsh|dash)\s+(?:-\w+\s+)*-c\b|\|\s*(?:sudo\s+)?(?:bash|sh|zsh)\b|\bsource\s|\bxargs\b"
    r"|\bpython3?\s+-c\b|\bnode\s+-e\b|\bperl\s+-e\b"
)
_COMMENT_RE = re.compile(r"\bgh\s+(?:issue|pr)\s+(?:comment|review)\b|\bgh\s+api\b[^\n]*/comments\b")
_GH_WRITE_RE = re.compile(
    r"\bgh\s+(?:issue|pr)\s+(?:edit|close|reopen|merge|create|delete|lock|transfer|ready|develop)\b"
    r"|\bgh\s+(?:release|label|secret|variable|repo|workflow|run|cache)\s+\w+"
    r"|\bgh\s+api\b"
)
_GIT_WRITE_RE = re.compile(r"\bgit\s+(?:push|commit|tag|merge|checkout\s+-b|branch|config|remote)\b")
_NET_RE = re.compile(r"\b(?:curl|wget)\b")
_HEREDOC_RE = re.compile(r"<<-?\s*['\"]?([A-Za-z_]\w*)['\"]?")
_SPECIAL_FILES = ("GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STEP_SUMMARY")


@dataclass
class Sink:
    kind: str  # shell-injection | shell-exec | env-injection | github-write | git-write | network | comment
    line: int
    detail: str
    taints: list[Taint]


@dataclass
class AgentCall:
    cli: str
    line: int
    taints: list[Taint]
    same_line: bool
    unsafe: bool
    vars: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)


@dataclass
class ScriptResult:
    sinks: list[Sink] = field(default_factory=list)
    agents: list[AgentCall] = field(default_factory=list)
    outputs: dict[str, list[Taint]] = field(default_factory=dict)
    env_writes: dict[str, list[Taint]] = field(default_factory=dict)
    files: dict[str, list[Taint]] = field(default_factory=dict)  # files left holding tainted text
    all_taints: list[Taint] = field(default_factory=list)


def _logical_lines(script: str) -> list[tuple[int, str]]:
    out, buf, start = [], "", 0
    for i, raw in enumerate(script.split("\n")):
        if not buf:
            start = i
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        out.append((start, buf + raw))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


def analyze(
    script: str,
    line_of: Callable[[int], int],
    env: dict[str, list[Taint]],
    expr_taints: Callable[[str, int], list[Taint]],
    agent_hop: Callable[[Taint, str, int], Taint],
    file: str,
    files_in: dict[str, list[Taint]] | None = None,
) -> ScriptResult:
    """Follow tainted text through one script.

    env: tainted environment variables visible to the script.
    expr_taints: taints of the `${{ }}` expressions in a piece of text.
    agent_hop: turns a taint that entered an agent CLI into the taint of that agent's output.
    """
    res = ScriptResult()
    tv: dict[str, list[Taint]] = {k: list(v) for k, v in env.items() if v}
    files: dict[str, list[Taint]] = dict(files_in or {})
    res.files = files
    lines = _logical_lines(script)
    # Everything tainted the script mentions anywhere: the fallback input of an agent whose own
    # line shows no tainted text (prompt built in a heredoc, a file, or an earlier variable).
    anywhere = merge(
        expr_taints(script, line_of(0)),
        *[env.get(m.group(1) or m.group(2), []) for m in _VAR_RE.finditer(script)],
    )

    def line_taints(text: str, ln: int) -> tuple[list[Taint], list[Taint]]:
        direct = expr_taints(text, ln)
        via_var = []
        for m in _VAR_RE.finditer(text):
            via_var += [t.then(f"read from shell variable ${m.group(1) or m.group(2)}", file, ln) for t in tv.get(m.group(1) or m.group(2), ())]
        for fname, ts in files.items():
            if fname and re.search(rf"(?<![\w./-]){re.escape(fname)}(?![\w./-])", text):
                via_var += [t.then(f"read back from file {fname}", file, ln) for t in ts]
        return direct, via_var

    for idx, (offset, text) in enumerate(lines):
        stripped = text.strip()
        if not stripped or stripped.startswith("#"):
            continue
        ln = line_of(offset)
        direct, via_var = line_taints(text, ln)
        here = merge(direct, via_var)
        res.all_taints = merge(res.all_taints, here)
        hm = _HEREDOC_RE.search(text)
        body: list[Taint] = []
        if hm:
            for _, nxt in lines[idx + 1 : idx + 200]:
                if nxt.strip() == hm.group(1):
                    break
                d2, v2 = line_taints(nxt, ln)
                body = merge(body, d2, v2)

        cli = specs.cli_in(text)
        produced: list[Taint] = []
        if cli:
            fed = list(here) or anywhere
            call = AgentCall(cli, ln, fed, bool(here), bool(specs.CLI_UNSAFE_RE.search(script)))
            res.agents.append(call)
            produced = [agent_hop(t, cli, ln) for t in fed]
            for m in list(_REDIRECT_RE.finditer(text)) + list(_OUTPUT_FLAG_RE.finditer(text)):
                target = next((g for g in m.groups() if g), "")
                if target and not any(s in target for s in _SPECIAL_FILES) and not target.startswith("/dev/"):
                    files[target] = produced
                    call.files.append(target)

        if not cli and (here or body):
            for rm in _REDIRECT_RE.finditer(text):
                target = next((g for g in rm.groups() if g), "")
                if target and not any(sp in target for sp in _SPECIAL_FILES) and not target.startswith("/dev/"):
                    files[target] = merge(files.get(target), [t.then(f"written to file {target}", file, ln) for t in merge(here, body)])

        m = _ASSIGN_RE.match(text)
        if m and not cli_is_command_only(text, m):
            var, rhs = m.group(1), m.group(2)
            if cli:
                tv[var] = produced
                call.vars.append(var)
            else:
                rd, rv = line_taints(rhs, ln)
                rhs_t = merge(rd, rv) if _passes_text(rhs) else []
                if rhs_t:
                    tv[var] = rhs_t
                else:
                    tv.pop(var, None)

        # outputs and env files
        if "GITHUB_OUTPUT" in text or "GITHUB_ENV" in text:
            target = res.outputs if "GITHUB_OUTPUT" in text else res.env_writes
            om = _OUT_RE.search(text)
            if om:
                name, form = om.group(1), om.group(2)
                ts = list(here)
                if form == "<<":
                    for _, nxt in lines[idx + 1 : idx + 12]:
                        d2, v2 = line_taints(nxt, ln)
                        ts = merge(ts, d2, v2)
                        if "GITHUB_OUTPUT" not in nxt and "GITHUB_ENV" not in nxt and "}" in nxt:
                            break
                if ts:
                    target[name] = merge(target.get(name), ts)
            elif here:
                target["*"] = merge(target.get("*"), here)
            if "GITHUB_ENV" in text and here:
                res.sinks.append(Sink("env-injection", ln, "written to $GITHUB_ENV, which sets variables for every later step", here))

        # sinks
        if direct and not cli:
            res.sinks.append(Sink("shell-injection", ln, "pasted into the script text by ${{ }} before the shell runs it", direct))
        if via_var and not cli:
            if _EXEC_RE.search(text) or _command_position(text, tv):
                res.sinks.append(Sink("shell-exec", ln, "run as a command", via_var))
            elif _COMMENT_RE.search(text):
                res.sinks.append(Sink("comment", ln, "posted as a comment", via_var))
            elif _GH_WRITE_RE.search(text):
                res.sinks.append(Sink("github-write", ln, "passed to a `gh` command that changes the repository", via_var))
            elif _GIT_WRITE_RE.search(text):
                res.sinks.append(Sink("git-write", ln, "passed to a git command that writes", via_var))
            elif _NET_RE.search(text):
                res.sinks.append(Sink("network", ln, "sent in a network request", via_var))

    return res


_SUBST_RE = re.compile(r"\$\(\s*([\w./-]+)|`\s*([\w./-]+)")
_PASSTHROUGH = {"echo", "printf", "cat", "sed", "tr", "awk", "head", "tail", "cut", "jq", "base64", "tee", "sort",
                "uniq", "paste", "fold", "fmt", "envsubst", "python", "python3", "node"}


def _passes_text(rhs: str) -> bool:
    """False when the right-hand side is the result of a command that answers with its own data
    (`$(gh pr list --head "$BRANCH")`, `$(curl ...)`, `$(wc -l ...)`), not with the text it was given."""
    cmds = [a or b for a, b in _SUBST_RE.findall(rhs)]
    return not cmds or any(c.rsplit("/", 1)[-1] in _PASSTHROUGH for c in cmds)


def cli_is_command_only(text: str, m: re.Match) -> bool:
    """`FOO=bar claude ...` is an env prefix on a command, not an assignment we track."""
    rhs = m.group(2)
    if rhs.startswith(("$(", "`", '"$(', "'")):
        return False
    return bool(re.match(r"\S+\s+\S", rhs)) and not rhs.startswith('"')


def _command_position(text: str, tv: dict) -> bool:
    m = re.match(r"^\s*\"?\$\{?([A-Za-z_]\w*)\}?\"?(?:\s|$)", text)
    return bool(m and m.group(1) in tv)
