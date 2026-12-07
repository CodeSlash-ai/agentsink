"""Every fixture is a small repository. expected.json says which rules must fire and whether the
scan must fail at the default threshold (high)."""

import json
from pathlib import Path

import pytest

from agentsink.cli import main, scan

FIX = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((FIX / "expected.json").read_text())
CROSS = {"p2s_cross_repo", "_shared_org_repo"}  # need --repo-map, tested separately below


def test_every_fixture_is_listed():
    assert sorted(p.name for p in FIX.iterdir() if p.is_dir() and p.name not in CROSS) == sorted(EXPECTED)


@pytest.mark.parametrize("case", sorted(EXPECTED))
def test_fixture(case, capsys):
    want = EXPECTED[case]
    _, findings = scan(FIX / case)
    live = [f for f in findings if not f.suppressed]
    assert sorted({f.rule for f in live}) == sorted(want["rules"])
    assert main(["scan", str(FIX / case)]) == (1 if want["vulnerable"] else 0)
    for f in live:
        assert f.line > 0 and f.path and f.path[0].line > 0


def test_guarded_paths_are_kept_but_suppressed():
    _, findings = scan(FIX / "safe_guarded_assoc")
    assert [f.rule for f in findings] == ["AWI002"] and findings[0].suppressed


def test_path_crosses_files_for_reusable_workflow():
    _, findings = scan(FIX / "p2s_reusable")
    files = [h.file for h in findings[0].path]
    assert files[0].endswith("main.yml") and files[-1].endswith("ai-review.yml")


def test_path_crosses_into_composite_action():
    _, findings = scan(FIX / "p2s_composite")
    assert any("actions/ask-model/action.yml" in h.file for h in findings[0].path)
    assert findings[0].file.endswith("main.yml")


def test_per_event_gate_reports_only_the_open_event():
    _, findings = scan(FIX / "p2a_per_event_gate")
    assert [f.source for f in findings if not f.suppressed] == ["github.event.issue.body"]


def test_cross_repo_reference_is_followed_with_repo_map():
    case, shared = FIX / "p2s_cross_repo", FIX / "_shared_org_repo"
    an, findings = scan(case)
    assert findings == [] and an.unresolved == {"acme/shared/.github/workflows/ai-label.yml@main"}
    an, findings = scan(case, repos={"acme/shared": shared})
    assert [f.rule for f in findings] == ["AWI002"] and not an.unresolved
    files = [h.file for h in findings[0].path]
    assert files[0] == ".github/workflows/main.yml"
    assert "acme/shared:actions/ask/action.yml" in files and findings[0].file == "acme/shared:.github/workflows/ai-label.yml"
    assert main(["scan", str(case), "--repo-map", f"acme/shared={shared}"]) == 1


def test_repo_can_follow_references_to_itself():
    an, _ = scan(FIX / "_shared_org_repo", name="acme/shared")
    assert "actions/ask/action.yml" in an.files_scanned and not an.unresolved
