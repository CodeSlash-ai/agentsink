#!/usr/bin/env python3
"""Run a scanner on every case of the suite and print how it scored.

    python3 -I bench/suite/run.py --tool agentsink
    python3 -I bench/suite/run.py --tool NAME --cmd 'COMMAND ... {path} ...'

{path} is replaced by the absolute path of a case folder. The command is run once per case,
without a shell, in an empty working directory, with a small environment and a timeout.

By default a case counts as flagged when the command exits with anything but 0. Otherwise:

    --flag-exit N     flagged when the exit code is N (repeatable). 0 is clean, any other code
                      is an error and the case is left out of the score.
    --flag-regex RE   flagged when RE matches the command's standard output; the exit code is
                      not looked at.

Other options: --timeout SECONDS (default 120), --pass-env NAME (repeatable; hand one of your
environment variables to the command), --tool-version TEXT (kept in the result file),
--cases FILE, --out DIR, --verbose (one line per case).

The table goes to standard output and the per-case results to results/<tool>.json. Cases are
data: nothing inside a case folder is ever executed.
"""

import argparse
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

PRESETS = {
    # exit 1 is a finding at the fail level; exit 2 means the scan itself failed
    "agentsink": {"cmd": "target/release/agentsink scan {path} --fail-on high", "flag_exit": [1]},
}


def cargo_version():
    try:
        with open(os.path.join(ROOT, "Cargo.toml"), encoding="utf-8") as fh:
            m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', fh.read())
        return m.group(1) if m else None
    except OSError:
        return None


def inside(path, folder):
    path, folder = os.path.realpath(path), os.path.realpath(folder)
    return path == folder or path.startswith(folder + os.sep)


def program_of(template, base):
    """The argument list of the template, with the program as an absolute path."""
    argv = shlex.split(template)
    if not argv:
        raise ValueError("the command is empty")
    if not any("{path}" in a for a in argv):
        raise ValueError("the command has no {path} in it")
    if "{path}" in argv[0]:
        raise ValueError("the program itself cannot be {path}: cases are data, not programs")
    prog = argv[0]
    if os.sep in prog:
        prog = os.path.abspath(os.path.join(base, prog))
        if not os.path.isfile(prog):
            raise ValueError(f"{prog} does not exist")
    else:
        found = shutil.which(prog)
        if not found:
            raise ValueError(f"`{prog}` is not on PATH")
        prog = os.path.abspath(found)
    argv[0] = prog
    return argv


def run_one(argv, case_dir, env, cwd, timeout):
    """(exit code or None, standard output, error text or None)"""
    cmd = [a.replace("{path}", case_dir) for a in argv]
    try:
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError as e:
        return None, "", f"could not start: {e.strerror}"
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.communicate()
        return None, "", f"timed out after {timeout:g} s"
    if proc.returncode < 0:
        return proc.returncode, "", f"killed by signal {-proc.returncode}"
    return proc.returncode, out.decode("utf-8", "replace"), None


def outcome_of(code, out, error, flag_exit, flag_regex):
    if error:
        return "error"
    if flag_regex is not None:
        return "flagged" if flag_regex.search(out) else "clean"
    if flag_exit:
        if code in flag_exit:
            return "flagged"
        return "clean" if code == 0 else "error"
    return "clean" if code == 0 else "flagged"


def pair_kind(labels):
    """Which member of a pair is the vulnerable one, and what its partner is. Only pairs with
    exactly one vulnerable member are scored."""
    (a, la), (b, lb) = labels
    if la == "vulnerable" and lb != "vulnerable":
        return a, b, lb
    if lb == "vulnerable" and la != "vulnerable":
        return b, a, la
    return None


def score(cases, outcomes):
    by_label = {l: {"cases": 0, "flagged": 0, "clean": 0, "error": 0} for l in ("vulnerable", "safe", "reportable")}
    for c in cases:
        s = by_label.setdefault(c["label"], {"cases": 0, "flagged": 0, "clean": 0, "error": 0})
        s["cases"] += 1
        s[outcomes[c["name"]]] += 1
    label = {c["name"]: c["label"] for c in cases}
    kinds = ("tells apart", "flags both", "misses both", "backwards", "error")
    pairs = {"safe": dict.fromkeys(kinds, 0), "reportable": dict.fromkeys(kinds, 0)}
    detail, seen = [], set()
    for c in cases:
        p = c.get("pair")
        if not p or p not in label or c["name"] in seen:
            continue
        seen.update((c["name"], p))
        kind = pair_kind(((c["name"], label[c["name"]]), (p, label[p])))
        if kind is None:
            continue
        vuln, partner, partner_label = kind
        v, o = outcomes[vuln], outcomes[partner]
        if "error" in (v, o):
            result = "error"
        elif v == "flagged":
            result = "flags both" if o == "flagged" else "tells apart"
        else:
            result = "backwards" if o == "flagged" else "misses both"
        pairs[partner_label][result] += 1
        detail.append({"vulnerable": vuln, "partner": partner, "partner_label": partner_label, "result": result})
    return by_label, pairs, detail


def table(rows):
    widths = [max(len(str(r[i])) for r in rows) for i in range(len(rows[0]))]
    lines = []
    for n, r in enumerate(rows):
        lines.append("| " + " | ".join(str(c).ljust(w) for c, w in zip(r, widths)) + " |")
        if n == 0:
            lines.append("|" + "|".join("-" * (w + 2) for w in widths) + "|")
    return "\n".join(lines)


def report(tool, version, by_label, pairs):
    get = lambda l: by_label.get(l, {"cases": 0, "flagged": 0, "clean": 0, "error": 0})
    v, s, r = get("vulnerable"), get("safe"), get("reportable")
    name = f"{tool} {version}" if version else tool
    out = [f"{name}, {v['cases'] + s['cases'] + r['cases']} cases", ""]
    out.append(table([
        ("Cases", "Count", "Flagged", "Not flagged", "Errors"),
        ("vulnerable (flagged = caught)", v["cases"], v["flagged"], v["clean"], v["error"]),
        ("safe (flagged = false alarm)", s["cases"], s["flagged"], s["clean"], s["error"]),
        ("reportable (not counted either way)", r["cases"], r["flagged"], r["clean"], r["error"]),
    ]))
    ps, pr = pairs["safe"], pairs["reportable"]
    rows = [("Pairs", "vulnerable + safe", "vulnerable + reportable", "all")]
    for k in ("tells apart", "flags both", "misses both", "backwards", "error"):
        if k == "error" and not ps[k] and not pr[k]:
            continue
        rows.append((k, ps[k], pr[k], ps[k] + pr[k]))
    rows.append(("pairs", sum(ps.values()), sum(pr.values()), sum(ps.values()) + sum(pr.values())))
    out += ["", table(rows)]
    return "\n".join(out)


def dump_results(doc):
    """JSON with one line per case, so a change in one case is a one-line diff."""
    cases = doc.pop("cases")
    pairs = doc.pop("pairs_detail")
    text = json.dumps(doc, indent=2, ensure_ascii=False)[:-2]
    text += ',\n  "pairs_detail": [\n' + ",\n".join("    " + json.dumps(p, ensure_ascii=False) for p in pairs) + "\n  ]"
    text += ',\n  "cases": [\n' + ",\n".join("    " + json.dumps(c, ensure_ascii=False) for c in cases) + "\n  ]\n}\n"
    return text


def main():
    ap = argparse.ArgumentParser(usage="run.py --tool NAME [--cmd 'COMMAND ... {path} ...'] [options]",
                                 description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True)
    ap.add_argument("--cmd")
    ap.add_argument("--flag-exit", type=int, action="append")
    ap.add_argument("--flag-regex")
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--pass-env", action="append", default=[])
    ap.add_argument("--tool-version")
    ap.add_argument("--cases", default=os.path.join(HERE, "cases.json"))
    ap.add_argument("--out", default=os.path.join(HERE, "results"))
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    def stop(message):
        print(f"run.py: {message}", file=sys.stderr)
        sys.exit(2)

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", args.tool):
        stop("--tool must be a plain name (letters, digits, dot, dash, underscore)")
    if args.flag_exit and args.flag_regex:
        stop("give --flag-exit or --flag-regex, not both")
    if args.flag_exit and 0 in args.flag_exit:
        stop("--flag-exit 0 would count a clean exit as a finding")

    preset = PRESETS.get(args.tool) if not args.cmd else None
    template = args.cmd or (preset or {}).get("cmd")
    if not template:
        stop(f"--cmd is needed (presets: {', '.join(sorted(PRESETS))})")
    flag_exit = args.flag_exit or ((preset or {}).get("flag_exit") if not args.flag_regex else None)
    version = args.tool_version or (cargo_version() if preset and args.tool == "agentsink" else None)
    try:
        flag_regex = re.compile(args.flag_regex) if args.flag_regex else None
        # a preset's program is relative to the repository, a --cmd program to where you are
        argv = program_of(template, ROOT if preset else os.getcwd())
    except (ValueError, re.error) as e:
        stop(str(e))

    with open(args.cases, encoding="utf-8") as fh:
        cases = json.load(fh)["cases"]
    fixtures = os.path.join(ROOT, "tests", "fixtures")
    dirs = {}
    for c in cases:
        d = os.path.realpath(os.path.join(ROOT, c["path"]))
        if not os.path.isdir(d) or not inside(d, fixtures):
            stop(f"{c['name']}: {c['path']} is not a folder under tests/fixtures")
        dirs[c["name"]] = d
    if inside(argv[0], fixtures):
        stop("the program is inside a case folder: cases are data, not programs")

    outcomes, rows = {}, []
    with tempfile.TemporaryDirectory(prefix="suite-run-") as tmp:
        cwd, home = os.path.join(tmp, "cwd"), os.path.join(tmp, "home")
        os.mkdir(cwd)
        os.mkdir(home)
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": home, "TMPDIR": tmp,
               "LANG": "C.UTF-8", "NO_COLOR": "1"}
        for name in args.pass_env:
            if name in os.environ:
                env[name] = os.environ[name]
        for c in cases:
            code, out, error = run_one(argv, dirs[c["name"]], env, cwd, args.timeout)
            result = outcome_of(code, out, error, flag_exit, flag_regex)
            outcomes[c["name"]] = result
            row = {"name": c["name"], "label": c["label"], "outcome": result, "exit": code}
            if result == "error":
                row["error"] = error or f"exit code {code}"
            rows.append(row)
            if args.verbose:
                print(f"{c['name']:<56} {c['label']:<11} {result}" + (f" ({row['error']})" if "error" in row else ""),
                      file=sys.stderr)

    by_label, pairs, detail = score(cases, outcomes)
    errors = sum(1 for r in rows if r["outcome"] == "error")
    if errors == len(rows):
        stop(f"every case ended in an error (first: {rows[0]['error']}); nothing to score")
    print(report(args.tool, version, by_label, pairs))
    if errors:
        print(f"\n{errors} cases ended in an error and are left out of the counts above; see the result file.")

    doc = {
        "tool": args.tool,
        "version": version,
        "command": template,
        "flagged_when": (f"standard output matches {args.flag_regex}" if flag_regex is not None else
                         "exit code is " + " or ".join(map(str, flag_exit)) if flag_exit else "exit code is not 0"),
        "timeout_seconds": args.timeout,
        "by_label": by_label,
        "pairs": pairs,
        "pairs_detail": detail,
        "cases": rows,
    }
    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, args.tool + ".json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(dump_results(doc))
    shown = os.path.relpath(path)
    print(f"\nwrote {path if shown.startswith('..') else shown}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
