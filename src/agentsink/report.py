from __future__ import annotations

import json

from . import __version__
from .model import Finding, sev_rank

RULES = {
    "AWI001": ("Untrusted text reaches an AI agent that can act",
               "Text an outsider writes (an issue, a pull request, a comment) ends up in the prompt of an AI agent "
               "that has tools in the job, so the outsider can direct what it does."),
    "AWI002": ("AI agent output is executed as code",
               "The answer of an AI agent that read attacker-controlled text is run by a shell or script."),
    "AWI003": ("AI agent output steers a privileged operation",
               "The answer of an AI agent that read attacker-controlled text is passed to a command or action that "
               "changes the repository or talks to the network."),
}
_SARIF_LEVEL = {"info": "note", "low": "note", "medium": "warning", "high": "error", "critical": "error"}
_SCORE = {"info": "1.0", "low": "3.0", "medium": "5.5", "high": "8.0", "critical": "9.5"}


def visible(findings: list[Finding], min_severity: str, show_guarded: bool) -> list[Finding]:
    return [f for f in findings if sev_rank(f.severity) >= sev_rank(min_severity) and (show_guarded or not f.suppressed)]


def as_text(findings: list[Finding], stats: dict) -> str:
    out = []
    for f in findings:
        tag = f.severity.upper() + (" (guarded)" if f.suppressed else "")
        out.append(f"{tag}  {f.rule}  {f.title}")
        out.append(f"  {f.file}:{f.line}" + ("" if f.confidence == "high" else f"  [confidence: {f.confidence}]"))
        for i, h in enumerate(f.path, 1):
            out.append(f"    {i}. {h.file}:{h.line}  {h.text}")
        for n in f.notes:
            out.append(f"  note: {n}")
        if f.suppressed:
            out.append(f"  guarded: {f.suppressed}")
        out.append(f"  fix: {f.fix}")
        out.append("")
    hidden = stats.get("guarded_hidden", 0)
    out.append(f"{len(findings)} finding(s) in {stats['files']} file(s), {stats['agent_steps']} AI agent step(s) seen"
               + (f"; {hidden} guarded path(s) hidden (--show-guarded)" if hidden else ""))
    for u in stats.get("unresolved", []):
        out.append(f"not followed (not found here, or in another repository): {u}")
    return "\n".join(out)


def as_json(findings: list[Finding], stats: dict) -> str:
    return json.dumps({"version": __version__, "stats": stats, "findings": [f.as_dict() for f in findings]}, indent=2)


def as_github(findings: list[Finding]) -> str:
    def esc(s: str) -> str:
        return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

    lines = []
    for f in findings:
        level = "error" if sev_rank(f.severity) >= sev_rank("high") else "warning" if f.severity == "medium" else "notice"
        path = " -> ".join(f"{h.file}:{h.line}" for h in f.path)
        lines.append(f"::{level} file={f.file},line={f.line},title={esc(f.rule + ' ' + f.title)}::"
                     + esc(f"{f.message} Path: {path}. Fix: {f.fix}"))
    return "\n".join(lines)


def as_sarif(findings: list[Finding]) -> str:
    def loc(file: str, line: int, msg: str | None = None) -> dict:
        d = {"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": max(1, line)}}}
        if msg:
            d["message"] = {"text": msg}
        return d

    results = []
    for f in findings:
        r = {
            "ruleId": f.rule,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.message} Fix: {f.fix}" + "".join(f" Note: {n}" for n in f.notes)},
            "locations": [loc(f.file, f.line)],
            "codeFlows": [{"threadFlows": [{"locations": [{"location": loc(h.file, h.line, h.text)} for h in f.path]}]}],
            "partialFingerprints": {"agentsink/v1": f.fingerprint},
            "properties": {"severity": f.severity, "confidence": f.confidence, "security-severity": _SCORE[f.severity]},
        }
        if f.suppressed:
            r["suppressions"] = [{"kind": "external", "justification": f.suppressed}]
        results.append(r)
    rules = [{"id": rid, "name": rid, "shortDescription": {"text": t}, "fullDescription": {"text": d},
              "help": {"text": d}, "properties": {"tags": ["security", "ai-agent", "github-actions"]}}
             for rid, (t, d) in RULES.items()]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "agentsink", "version": __version__, "rules": rules}}, "results": results}],
    }, indent=2)
