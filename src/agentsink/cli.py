from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, report
from .engine import Analyzer
from .model import SEVERITIES, sev_rank


def _root_for(path: Path) -> Path:
    for parent in [path, *path.parents]:
        if (parent / ".github").is_dir():
            return parent
    return path if path.is_dir() else path.parent


def scan(path: Path, root: Path | None = None, repos: dict[str, Path] | None = None, name: str | None = None):
    path = path.resolve()
    root = (root or _root_for(path)).resolve()
    an = Analyzer(root, repos, name)
    findings = an.run([path] if path.is_file() else None)
    return an, findings


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="agentsink", description="Trace attacker-controlled text through AI agents in GitHub Actions workflows.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a repository (or one workflow file)")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--root", help="repository root, when it cannot be found from the path")
    s.add_argument("--repo", metavar="OWNER/NAME", help="name of the scanned repository, so references to itself are followed (read from .git/config when omitted)")
    s.add_argument("--repo-map", action="append", default=[], metavar="OWNER/NAME=PATH", help="local checkout of another repository whose reusable workflows and actions should be followed; repeatable")
    s.add_argument("--format", choices=("text", "json", "sarif", "github"), default="text")
    s.add_argument("--output", help="write the report to this file instead of standard output")
    s.add_argument("--fail-on", choices=SEVERITIES + ("never",), default="high", help="exit 1 when a finding is at least this severe (default: high)")
    s.add_argument("--min-severity", choices=SEVERITIES, default="low", help="hide findings below this severity (default: low)")
    s.add_argument("--show-guarded", action="store_true", help="also show paths that a trust check already blocks")
    args = p.parse_args(argv)

    path = Path(args.path)
    if not path.exists():
        print(f"agentsink: no such path: {path}", file=sys.stderr)
        return 2
    repos = {}
    for item in args.repo_map:
        name, sep, where = item.partition("=")
        if not sep or not Path(where).is_dir():
            print(f"agentsink: --repo-map needs OWNER/NAME=PATH with an existing folder, got: {item}", file=sys.stderr)
            return 2
        repos[name] = Path(where)
    try:
        an, findings = scan(path, Path(args.root) if args.root else None, repos, args.repo)
    except Exception as e:  # a scanner crash must not look like a clean result
        print(f"agentsink: scan failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 2

    shown = report.visible(findings, args.min_severity, args.show_guarded)
    stats = {
        "files": len(an.files_scanned),
        "agent_steps": an.agent_steps,
        "guarded_hidden": 0 if args.show_guarded else sum(1 for f in findings if f.suppressed),
        "unresolved": sorted(an.unresolved),
    }
    out = {"text": lambda: report.as_text(shown, stats), "json": lambda: report.as_json(shown, stats),
           "sarif": lambda: report.as_sarif(shown), "github": lambda: report.as_github(shown)}[args.format]()
    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8")
    else:
        print(out)
    if args.fail_on == "never":
        return 0
    return 1 if any(not f.suppressed and sev_rank(f.severity) >= sev_rank(args.fail_on) for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
