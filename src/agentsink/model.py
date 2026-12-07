from __future__ import annotations

from dataclasses import dataclass, field, replace

SEVERITIES = ("info", "low", "medium", "high", "critical")


def sev_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


def sev_shift(sev: str, by: int) -> str:
    return SEVERITIES[max(0, min(len(SEVERITIES) - 1, sev_rank(sev) + by))]


@dataclass(frozen=True)
class Hop:
    text: str
    file: str
    line: int


@dataclass(frozen=True)
class Taint:
    source: str  # the attacker-controlled field, e.g. github.event.issue.body
    events: frozenset[str]  # events on which it is live in this workflow
    hops: tuple[Hop, ...]
    via_agent: bool = False
    guard: str | None = None  # why an outsider cannot get this far, if they cannot

    def then(self, text: str, file: str, line: int, **changes) -> "Taint":
        return replace(self, hops=self.hops + (Hop(text, file, line),), **changes)

    @property
    def key(self) -> tuple:
        return (self.source, self.via_agent, self.guard is not None)


def merge(*groups) -> list[Taint]:
    """Union of taint lists, one per (source, via_agent, guarded), shortest path kept."""
    best: dict[tuple, Taint] = {}
    for group in groups:
        for t in group or ():
            cur = best.get(t.key)
            if cur is None or len(t.hops) < len(cur.hops):
                best[t.key] = t
    return list(best.values())


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    file: str
    line: int
    message: str
    path: tuple[Hop, ...]
    fix: str
    source: str
    notes: list[str] = field(default_factory=list)
    suppressed: str | None = None
    confidence: str = "high"

    @property
    def fingerprint(self) -> str:
        return f"{self.rule}:{self.file}:{self.line}:{self.source}"

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "confidence": self.confidence,
            "title": self.title,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "source": self.source,
            "path": [{"text": h.text, "file": h.file, "line": h.line} for h in self.path],
            "fix": self.fix,
            "notes": self.notes,
            "suppressed": self.suppressed,
        }
