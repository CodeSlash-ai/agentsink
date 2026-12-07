"""GitHub Actions expressions: context references, attacker-controlled sources, `if:` trust gates."""

from __future__ import annotations

import re

EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.S)
_REF_RE = re.compile(r"(?<![\w.'\"-])[A-Za-z_][\w-]*(?:\.[\w*-]+|\[\s*['\"][^'\"\]]+['\"]\s*\])+")
_BRACKET_RE = re.compile(r"\[\s*['\"]([^'\"\]]+)['\"]\s*\]")
_STRING_RE = re.compile(r"'(?:[^']|'')*'")


def expressions(text: str) -> list[tuple[int, str]]:
    """(offset, body) of every `${{ ... }}` in the text."""
    return [(m.start(), m.group(1)) for m in EXPR_RE.finditer(text or "")]


def refs(expr_body: str) -> list[str]:
    """Context references in an expression body, lower-cased, in dotted form."""
    body = _BRACKET_RE.sub(lambda m: "." + m.group(1), expr_body)
    body = _STRING_RE.sub("''", body)
    return [m.group(0).lower() for m in _REF_RE.finditer(body)]


def bare_refs(text: str) -> list[str]:
    """References in an `if:` or other field that is an expression without the braces."""
    return refs(text)


# Source pattern -> events on which an outsider controls that field.
_ISSUE = {"issues", "issue_comment"}
_PR = {"pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment"}
_COMMENT = {"issue_comment", "pull_request_review_comment", "discussion_comment", "commit_comment"}
_DISC = {"discussion", "discussion_comment"}
_PUSH = {"push"}
_WFRUN = {"workflow_run"}

SOURCES: list[tuple[re.Pattern, set[str]]] = [
    (re.compile(r"github\.event\.issue\.(title|body)$"), _ISSUE),
    (re.compile(r"github\.event\.issue$"), _ISSUE),
    (re.compile(r"github\.event\.pull_request\.(title|body)$"), _PR),
    (re.compile(r"github\.event\.pull_request\.head\.(ref|label)$"), _PR),
    (re.compile(r"github\.event\.pull_request$"), _PR),
    (re.compile(r"github\.head_ref$"), _PR),
    (re.compile(r"github\.event\.comment\.body$"), _COMMENT),
    (re.compile(r"github\.event\.comment$"), _COMMENT),
    (re.compile(r"github\.event\.review\.body$"), {"pull_request_review"}),
    (re.compile(r"github\.event\.review$"), {"pull_request_review"}),
    (re.compile(r"github\.event\.discussion\.(title|body)$"), _DISC),
    (re.compile(r"github\.event\.discussion$"), _DISC),
    (re.compile(r"github\.event\.pages\.\*\.page_name$"), {"gollum"}),
    (re.compile(r"github\.event\.head_commit\.(message|author\.(name|email))$"), _PUSH),
    (re.compile(r"github\.event\.commits\.\*\.(message|author\.(name|email))$"), _PUSH),
    (re.compile(r"github\.event\.workflow_run\.(head_branch|display_title)$"), _WFRUN),
    (re.compile(r"github\.event\.workflow_run\.head_commit\.message$"), _WFRUN),
    (re.compile(r"github\.event\.workflow_run\.pull_requests\.\*\.head\.ref$"), _WFRUN),
]

# Events an outsider can fire without write access to the repository.
EXTERNAL_EVENTS = _ISSUE | _PR | _COMMENT | _DISC | {"gollum", "fork", "watch"} | _WFRUN
# Events where a fork's run gets a read-only token and no secrets.
FORK_LIMITED = {"pull_request", "pull_request_review", "pull_request_review_comment"}
# Whole-payload references: tainted whenever any external event can start the run.
_WHOLE = {"github.event", "github"}


def source_events(ref: str) -> set[str] | None:
    """Events on which `ref` is attacker-controlled, or None when it is not a source."""
    if ref in _WHOLE:
        return set(EXTERNAL_EVENTS)
    for pat, events in SOURCES:
        if pat.match(ref):
            return events
    return None


# ---------------------------------------------------------------- trust gates

_TRUSTED_ASSOC = {"OWNER", "MEMBER", "COLLABORATOR"}


def _split_top(expr: str, op: str) -> list[str]:
    parts, depth, start, i, quote = [], 0, 0, 0, False
    while i < len(expr):
        ch = expr[i]
        if ch == "'":
            quote = not quote
        elif not quote:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif depth == 0 and expr.startswith(op, i):
                parts.append(expr[start:i])
                start = i + len(op)
                i += len(op)
                continue
        i += 1
    parts.append(expr[start:])
    return [p.strip() for p in parts]


def _strip_parens(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")"):
        depth = 0
        for i, ch in enumerate(expr):
            depth += ch == "("
            depth -= ch == ")"
            if depth == 0 and i < len(expr) - 1:
                return expr
        expr = expr[1:-1].strip()
    return expr


# Events whose text is written by someone other than the issue or pull request author.
_COMMENTER_EVENTS = {"issue_comment", "pull_request_review", "pull_request_review_comment", "discussion_comment",
                     "commit_comment"}
_SUBJECT_RE = re.compile(r"github\.event\.(issue|pull_request)\.(author_association|user\.login)|head\.repo\.")


_COMMENTER_REF_RE = re.compile(r"github\.event\.(comment|review)\.(author_association|user\.login)|github\.(triggering_)?actor|sender\.login")
_EVENT_NAME_RE = re.compile(r"github\.event_name\s*==\s*'([\w-]+)'")


def _atom_trusted(atom: str, commenters: bool = False) -> bool:
    low = atom.lower()
    if commenters and _SUBJECT_RE.search(low) and not _COMMENTER_REF_RE.search(low):
        return False  # vouches for the issue / PR author, but a commenter wrote the text
    if low.startswith("!"):
        return bool(re.fullmatch(r"!\s*github\.event\.pull_request\.head\.repo\.fork", low))
    if "author_association" in low:
        values = set(re.findall(r"['\"]([A-Z_]+)['\"]", atom))
        return bool(values) and values <= _TRUSTED_ASSOC and "!=" not in atom
    m = re.search(r"github\.(?:triggering_)?actor\s*==\s*'([^']+)'|'([^']+)'\s*==\s*github\.(?:triggering_)?actor", atom)
    if m:
        return not (m.group(1) or m.group(2)).endswith("[bot]")
    if re.search(r"github\.event\.(sender|comment\.user|issue\.user|pull_request\.user)\.login\s*==\s*'[^']+'", low):
        return "[bot]" not in low
    if re.search(r"github\.(triggering_)?actor\s*==\s*github\.repository_owner|github\.repository_owner\s*==\s*github\.(triggering_)?actor", low):
        return True
    if re.search(r"head\.repo\.full_name\s*==\s*github\.repository|github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name", low):
        return True
    if re.search(r"head\.repo\.fork\s*==\s*false", low):
        return True
    return False


def _trusted(expr: str, commenters: bool = False) -> bool:
    expr = _strip_parens(expr)
    ors = _split_top(expr, "||")
    if len(ors) > 1:
        return all(_trusted(o, commenters) for o in ors)
    ands = _split_top(expr, "&&")
    if len(ands) > 1:
        return any(_trusted(a, commenters) for a in ands)
    return _atom_trusted(expr, commenters)


def _body(cond) -> str:
    if not isinstance(cond, str):
        return ""
    body = cond.strip()
    m = EXPR_RE.fullmatch(body)
    return m.group(1).strip() if m else body


def gated_events(cond, triggers) -> set[str]:
    """Events on which this `if:` lets only trusted users through (or never runs at all).

    A branch of the form `github.event_name == 'issues' && ...` is only held against that event,
    so one condition can guard comments while leaving newly opened issues open.
    """
    body = _body(cond)
    if not body:
        return set()
    if body.lower() == "false":
        return set(triggers)
    branches = _split_top(_strip_parens(body), "||")
    gated = set()
    for event in triggers:
        relevant = []
        for b in branches:
            named = _EVENT_NAME_RE.findall(b)
            if not named or event in named:
                relevant.append(b)
        if all(_trusted(b, event in _COMMENTER_EVENTS) for b in relevant):
            gated.add(event)
    return gated


def trust_gate(cond, triggers=()) -> str | None:
    """Reason text when an `if:` only lets trusted users through on every external event, else None."""
    body = _body(cond)
    if not body:
        return None
    if body.lower() == "false":
        return "`if: false` means this never runs"
    external = set(triggers) & EXTERNAL_EVENTS
    ok = external <= gated_events(cond, external) if external else _trusted(body)
    return "`if:` only lets trusted users through (" + " ".join(body.split())[:80] + ")" if ok else None


_SOFT_RE = re.compile(
    r"(?:needs|steps)\.[\w-]+\.outputs\.[\w-]*(?:authoriz|allowed|permitted|trusted|is_maintainer|is_member|"
    r"has_permission|has_write|has_access|approved)[\w-]*", re.I)


def soft_gate(cond) -> str | None:
    """An `if:` that leans on a home-made authorisation result the scanner cannot evaluate."""
    if not isinstance(cond, str):
        return None
    m = _SOFT_RE.search(cond)
    return m.group(0) if m else None
