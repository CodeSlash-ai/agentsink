"""Compare scanners on the labelled fixtures.

A case counts as flagged when the scanner exits 1 at its "high" threshold. agentsink is always
run; add others with --tool, where {path} is replaced by the case directory:

    python bench/run.py \\
      --tool ci-agent-audit="ci-agent-audit scan --fail-on high" \\
      --tool agentic-actions-guard="agentic-actions-guard scan {path} --fail-on high"

Each command runs with the case directory as its working directory.

The fixtures were written alongside agentsink, so this table shows what each tool covers on
these patterns. It is not an independent benchmark.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"


def run(cmd: str, case: Path) -> str:
    try:
        p = subprocess.run(shlex.split(cmd.format(path=str(case))), cwd=case, capture_output=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"error ({type(e).__name__})"
    return {0: "clean", 1: "flagged"}.get(p.returncode, f"error (exit {p.returncode})")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", action="append", default=[], metavar="NAME=COMMAND")
    args = ap.parse_args()
    tools = {"agentsink": f"{shlex.quote(sys.executable)} -m agentsink scan {{path}} --fail-on high"}
    tools.update(t.split("=", 1) for t in args.tool)
    expected = json.loads((FIX / "expected.json").read_text())

    score = {t: {"caught": 0, "missed": 0, "false_alarm": 0, "error": 0} for t in tools}
    width = max(map(len, expected)) + 2
    print("case".ljust(width) + "truth".ljust(12) + "".join(t.ljust(18) for t in tools))
    for case, want in sorted(expected.items()):
        row = case.ljust(width) + ("vulnerable" if want["vulnerable"] else "safe").ljust(12)
        for t, cmd in tools.items():
            got = run(cmd, FIX / case)
            row += got.ljust(18)
            if got.startswith("error"):
                score[t]["error"] += 1
            elif want["vulnerable"]:
                score[t]["caught" if got == "flagged" else "missed"] += 1
            elif got == "flagged":
                score[t]["false_alarm"] += 1
        print(row)
    print()
    for t, s in score.items():
        print(f"{t}: caught {s['caught']}, missed {s['missed']}, false alarms {s['false_alarm']}, errors {s['error']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
