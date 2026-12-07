import json
from pathlib import Path

import pytest

from agentsink import expr, report, shell, specs
from agentsink.cli import main, scan
from agentsink.model import Hop, Taint
from agentsink.yamlload import load

FIX = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("cond,gated", [
    ("github.event.comment.author_association == 'OWNER'", True),
    ("${{ github.event.comment.author_association == 'MEMBER' && contains(github.event.comment.body, '/go') }}", True),
    ("contains(fromJSON('[\"OWNER\",\"MEMBER\"]'), github.event.issue.author_association)", True),
    ("github.event.comment.author_association == 'OWNER' || contains(github.event.comment.body, '/ai')", False),
    ("(github.event.comment.author_association == 'OWNER' || github.actor == 'alice') && github.event.issue.pull_request", True),
    ("github.event.comment.author_association != 'NONE'", False),
    ("contains(fromJSON('[\"OWNER\",\"CONTRIBUTOR\"]'), github.event.comment.author_association)", False),
    ("github.actor == 'dependabot[bot]'", False),
    ("github.actor == github.repository_owner", True),
    ("github.event.pull_request.head.repo.full_name == github.repository", True),
    ("contains(github.event.comment.body, '@bot')", False),
    ("", False),
])
def test_trust_gate(cond, gated):
    assert bool(expr.trust_gate(cond)) is gated


def test_refs_ignore_string_literals_and_normalise_brackets():
    assert expr.refs("contains(github.event['issue'].body, 'steps.x.outputs.y') && steps.A.outputs.B") == [
        "github.event.issue.body", "steps.a.outputs.b"]


def test_yaml_keeps_on_key_and_lines(tmp_path):
    f = tmp_path / "w.yml"
    f.write_text("on: push\njobs:\n  a:\n    steps:\n      - run: |\n          echo one\n          echo two\n")
    wf = load(f)
    assert wf["on"] == "push"
    run = wf["jobs"]["a"]["steps"][0]["run"]
    assert run.line_of(1) == 7


@pytest.mark.parametrize("line,cli", [
    ('claude -p "hi"', "claude"),
    ('RESULT=$(gemini -p "$X")', "gemini"),
    ("npx -y @openai/codex exec foo", "@openai/codex"),
    ("timeout 60 claude -p x", "claude"),
    ("npm install -g @anthropic-ai/claude-code", None),
    ("echo claude is nice", None),
    ("CLAUDE=1", None),
    ("claude --version", None),
    ('version="$(codex --version)"', None),
])
def test_cli_detection(line, cli):
    assert specs.cli_in(line) == cli


def _t(src="github.event.issue.body", via=False):
    return Taint(src, frozenset({"issues"}), (Hop("src", "w.yml", 1),), via_agent=via)


def _analyze(script, env):
    return shell.analyze(script, lambda off: off + 1, env, lambda s, ln: [],
                         lambda t, cli, ln: t.then("agent", "w.yml", ln, via_agent=True), "w.yml")


def test_shell_tracks_agent_output_through_variable_and_file():
    res = _analyze('claude -p "$BODY" > out.txt\nANSWER=$(cat out.txt)\neval "$ANSWER"\n', {"BODY": [_t()]})
    assert [a.cli for a in res.agents] == ["claude"]
    assert [(s.kind, s.line) for s in res.sinks] == [("shell-exec", 3)]
    assert all(t.via_agent for t in res.sinks[0].taints)


def test_shell_clean_reassignment_drops_taint():
    res = _analyze('X="$BODY"\nX=safe\nbash -c "$X"\n', {"BODY": [_t(via=True)]})
    assert res.sinks == []


def test_shell_classifies_write_and_comment():
    res = _analyze('gh issue edit 1 --add-label "$L"\ngh issue comment 1 --body "$L"\n', {"L": [_t(via=True)]})
    assert [s.kind for s in res.sinks] == ["github-write", "comment"]


def test_sarif_has_code_flow_and_rules(capsys):
    _, findings = scan(FIX / "p2s_cross_job")
    doc = json.loads(report.as_sarif(findings))
    result = doc["runs"][0]["results"][0]
    assert result["ruleId"] == "AWI002" and result["level"] == "error"
    assert len(result["codeFlows"][0]["threadFlows"][0]["locations"]) >= 4
    assert {r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]} == {"AWI001", "AWI002", "AWI003"}


def test_cli_formats_and_exit_codes(tmp_path, capsys):
    case = str(FIX / "write_label_env")
    assert main(["scan", case, "--fail-on", "medium"]) == 1
    assert main(["scan", case, "--fail-on", "never"]) == 0
    out = tmp_path / "r.json"
    assert main(["scan", case, "--format", "json", "--output", str(out)]) == 0
    assert json.loads(out.read_text())["findings"][0]["rule"] == "AWI003"
    assert main(["scan", str(tmp_path / "missing")]) == 2
    capsys.readouterr()
    main(["scan", str(FIX / "p2a_gemini_issue"), "--format", "github"])
    assert capsys.readouterr().out.startswith("::error file=.github/workflows/main.yml,line=13,")


def test_shell_api_lookup_result_is_not_the_attackers_text():
    res = _analyze('N=$(gh pr list --head "$BRANCH" --json number --jq ".[0].number")\necho "n=$N" >> $GITHUB_OUTPUT\n',
                   {"BRANCH": [_t()]})
    assert res.outputs == {}
    res = _analyze('T=$(echo "$BRANCH" | tr a-z A-Z)\necho "t=$T" >> $GITHUB_OUTPUT\n', {"BRANCH": [_t()]})
    assert list(res.outputs) == ["t"]


def test_disabled_job_and_custom_gate():
    assert expr.trust_gate("false")
    assert expr.soft_gate("needs.authorize.outputs.IS_AUTHORIZED == 'true'")
    assert not expr.soft_gate("needs.build.outputs.version != ''")


def test_guard_on_issue_author_does_not_vouch_for_commenters():
    cond = "github.event.issue.author_association == 'OWNER'"
    assert expr.trust_gate(cond, {"issues": {}})
    assert not expr.trust_gate(cond, {"issue_comment": {}})
    assert expr.trust_gate("github.event.comment.author_association == 'OWNER'", {"issue_comment": {}})
