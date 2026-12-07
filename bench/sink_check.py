"""For the fixtures where an agent's answer is executed, check whether each scanner points at the
line where that happens (within one line), not only at the prompt.

    python bench/sink_check.py --bin-dir /path/to/venv/bin    # where the other scanners live
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"
sys.path.insert(0, str(ROOT / "src"))

from agentsink.cli import scan  # noqa: E402


def lines_from(cmd: list[str], case: Path, file_key: str, line_key: str) -> set[tuple[str, int]]:
    p = subprocess.run(cmd, cwd=case, capture_output=True, text=True, timeout=120)
    try:
        doc = json.loads(p.stdout)
    except json.JSONDecodeError:
        return set()
    return {(Path(f[file_key]).name, int(f.get(line_key) or 0)) for f in doc.get("findings", [])}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin-dir", required=True)
    b = Path(ap.parse_args().bin_dir)
    expected = json.loads((FIX / "expected.json").read_text())
    cases = sorted(c for c, w in expected.items() if "AWI002" in w["rules"])
    print("case".ljust(26) + "sink".ljust(22) + "ci-agent-audit".ljust(18) + "agentic-actions-guard")
    hit = {"ci": 0, "aag": 0}
    for case in cases:
        d = FIX / case
        _, findings = scan(d)
        sink = next(f for f in findings if f.rule == "AWI002")
        want = (Path(sink.file).name, sink.line)
        ci = lines_from([str(b / "ci-agent-audit"), "scan", "--format", "json", "--fail-on", "none"], d, "file", "line")
        aag = lines_from([str(b / "agentic-actions-guard"), "scan", ".", "--format", "json"], d, "path", "line")
        near = lambda got: any(f == want[0] and abs(ln - want[1]) <= 1 for f, ln in got)  # noqa: E731
        hit["ci"] += near(ci)
        hit["aag"] += near(aag)
        print(case.ljust(26) + f"{want[0]}:{want[1]}".ljust(22) + ("yes" if near(ci) else "no").ljust(18) + ("yes" if near(aag) else "no"))
    print(f"\nsink located: agentsink {len(cases)}/{len(cases)} (by construction), ci-agent-audit {hit['ci']}/{len(cases)}, "
          f"agentic-actions-guard {hit['aag']}/{len(cases)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
