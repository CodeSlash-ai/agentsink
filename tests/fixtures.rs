//! Every fixture is a small repository. expected.json says which rules must fire and whether the
//! scan must fail at the default threshold (high).

use agentsink::{report, scan, Options};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Need --repo-map or --repo, tested separately below.
const CROSS: [&str; 2] = ["p2s_cross_repo", "_shared_org_repo"];

fn fix(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(name)
}

fn expected() -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(fix("expected.json")).unwrap()).unwrap()
}

fn cli(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_agentsink")).args(args).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8_lossy(&out.stdout).to_string())
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// Like `cli`, with what went to standard error as well.
fn cli_all(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_agentsink")).args(args).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
}

/// An empty folder of this test's own under the temporary directory.
fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("agentsink-test-{}-{tag}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// Scan a fixture to a JSON report in `dir`, the way a pull request workflow scans its base branch.
fn baseline_of(tree: &Path, dir: &Path) -> PathBuf {
    let file = dir.join("base.json");
    assert_eq!(cli(&["scan", s(tree), "--format", "json", "--output", s(&file), "--fail-on", "never"]).0, 0);
    file
}

fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap()
}

#[test]
fn every_fixture_is_listed() {
    let mut dirs: Vec<String> = std::fs::read_dir(fix(""))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| !CROSS.contains(&n.as_str()))
        .collect();
    dirs.sort();
    let mut listed: Vec<String> = expected().as_object().unwrap().keys().cloned().collect();
    listed.sort();
    assert_eq!(dirs, listed);
}

#[test]
fn fixtures_match_expected() {
    for (case, want) in expected().as_object().unwrap() {
        let (_, findings) = scan(&fix(case), &Options::default());
        let live: Vec<_> = findings.iter().filter(|f| f.suppressed.is_none()).collect();
        // configuration rules (AWI1xx) are checked separately, where a fixture lists them
        let got: BTreeSet<&str> = live.iter().map(|f| f.rule).filter(|r| !r.starts_with("AWI1")).collect();
        if let Some(cfg) = want.get("config").and_then(|c| c.as_array()) {
            let got_cfg: BTreeSet<&str> = live.iter().map(|f| f.rule).filter(|r| r.starts_with("AWI1")).collect();
            let want_cfg: BTreeSet<&str> = cfg.iter().map(|r| r.as_str().unwrap()).collect();
            assert_eq!(got_cfg, want_cfg, "{case} (configuration rules)");
        }
        let rules: BTreeSet<&str> = want["rules"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).collect();
        assert_eq!(got, rules, "{case}");
        let code = i32::from(want["vulnerable"].as_bool().unwrap());
        assert_eq!(cli(&["scan", s(&fix(case))]).0, code, "{case}");
        for f in live {
            assert!(f.line > 0 && !f.path.is_empty() && f.path[0].line > 0, "{case}");
        }
    }
}

#[test]
fn guarded_paths_are_kept_but_suppressed() {
    let (_, findings) = scan(&fix("safe_guarded_assoc"), &Options::default());
    assert_eq!(findings.iter().map(|f| f.rule).filter(|r| !r.starts_with("AWI1")).collect::<Vec<_>>(), ["AWI002"]);
    assert!(findings[0].suppressed.is_some());
}

#[test]
fn path_crosses_files_for_reusable_workflow() {
    let (_, findings) = scan(&fix("p2s_reusable"), &Options::default());
    let path = &findings[0].path;
    assert!(path[0].file.ends_with("main.yml") && path.last().unwrap().file.ends_with("ai-review.yml"));
}

#[test]
fn path_crosses_into_composite_action() {
    let (_, findings) = scan(&fix("p2s_composite"), &Options::default());
    assert!(findings[0].path.iter().any(|h| h.file.contains("actions/ask-model/action.yml")));
    assert!(findings[0].file.ends_with("main.yml"));
}

#[test]
fn per_event_gate_reports_only_the_open_event() {
    let (_, findings) = scan(&fix("p2a_per_event_gate"), &Options::default());
    let open: Vec<&str> =
        findings.iter().filter(|f| f.suppressed.is_none() && !f.rule.starts_with("AWI1")).map(|f| f.source.as_str()).collect();
    assert_eq!(open, ["github.event.issue.body"]);
}

#[test]
fn cross_repo_reference_is_followed_with_repo_map() {
    let (case, shared) = (fix("p2s_cross_repo"), fix("_shared_org_repo"));
    let (an, findings) = scan(&case, &Options::default());
    // nothing can be traced into a workflow that is not there; the scan only notes that it looks like an agent
    assert_eq!(findings.iter().map(|f| f.rule).collect::<Vec<_>>(), ["AWI111"]);
    assert_eq!(
        an.unresolved.borrow().iter().cloned().collect::<Vec<_>>(),
        ["acme/shared/.github/workflows/ai-label.yml@main"]
    );
    let opts = Options { repos: vec![("acme/shared".to_string(), shared.clone())], ..Options::default() };
    let (an, findings) = scan(&case, &opts);
    assert_eq!(findings.iter().map(|f| f.rule).filter(|r| !r.starts_with("AWI1")).collect::<Vec<_>>(), ["AWI002"]);
    assert!(an.unresolved.borrow().is_empty());
    let files: Vec<&str> = findings[0].path.iter().map(|h| h.file.as_str()).collect();
    assert_eq!(files[0], ".github/workflows/main.yml");
    assert!(files.contains(&"acme/shared:actions/ask/action.yml"));
    assert_eq!(findings[0].file, "acme/shared:.github/workflows/ai-label.yml");
    let map = format!("acme/shared={}", s(&shared));
    assert_eq!(cli(&["scan", s(&case), "--repo-map", &map]).0, 1);
}

#[test]
fn repo_can_follow_references_to_itself() {
    let opts = Options { name: Some("acme/shared".to_string()), ..Options::default() };
    let (an, _) = scan(&fix("_shared_org_repo"), &opts);
    assert!(an.files_scanned.borrow().iter().any(|f| f == "actions/ask/action.yml"));
    assert!(an.unresolved.borrow().is_empty());
}

#[test]
fn sarif_has_code_flow_and_rules() {
    let (_, findings) = scan(&fix("p2s_cross_job"), &Options::default());
    let doc: serde_json::Value = serde_json::from_str(&report::as_sarif(&findings)).unwrap();
    let result = &doc["runs"][0]["results"][0];
    assert_eq!(result["ruleId"], "AWI002");
    assert_eq!(result["level"], "error");
    assert!(result["codeFlows"][0]["threadFlows"][0]["locations"].as_array().unwrap().len() >= 4);
    let rules: BTreeSet<&str> =
        doc["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(rules, ["AWI001", "AWI002", "AWI003"].into_iter().collect());
}

#[test]
fn cli_formats_and_exit_codes() {
    let case = fix("write_label_env");
    let case = s(&case);
    assert_eq!(cli(&["scan", case, "--fail-on", "medium"]).0, 1);
    assert_eq!(cli(&["scan", case, "--fail-on", "never"]).0, 0);
    let out = std::env::temp_dir().join(format!("agentsink-test-{}.json", std::process::id()));
    assert_eq!(cli(&["scan", case, "--format", "json", "--output", s(&out)]).0, 0);
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    std::fs::remove_file(&out).ok();
    assert_eq!(doc["findings"][0]["rule"], "AWI003");
    assert_eq!(cli(&["scan", s(&fix("missing"))]).0, 2);
    assert_eq!(cli(&["scan", case, "--format", "nope"]).0, 2);
    let (_, text) = cli(&["scan", s(&fix("p2a_gemini_issue")), "--format", "github"]);
    assert!(text.starts_with("::error file=.github/workflows/main.yml,line=13,"), "{text}");
    assert_eq!(cli(&["--version"]).1.trim(), agentsink::VERSION);
}

#[test]
fn baseline_of_the_same_tree_leaves_nothing() {
    let dir = temp_dir("baseline-same");
    let case = fix("p2s_cross_job");
    assert_eq!(cli(&["scan", s(&case)]).0, 1);
    let base = baseline_of(&case, &dir);
    let before = json(&std::fs::read_to_string(&base).unwrap());
    let known = before["findings"].as_array().unwrap().len();
    assert!(known > 0);
    assert!(before["findings"].as_array().unwrap().iter().all(|f| f["fingerprint"].as_str().unwrap().len() == 16));

    let (code, out) = cli(&["scan", s(&case), "--baseline", s(&base), "--format", "json"]);
    let doc = json(&out);
    assert_eq!(code, 0);
    assert!(doc["findings"].as_array().unwrap().is_empty());
    assert_eq!(doc["stats"]["baseline_known"], known);

    let (code, text) = cli(&["scan", s(&case), "--baseline", s(&base)]);
    assert_eq!(code, 0);
    assert!(text.starts_with("0 finding(s) in "), "{text}");
    assert!(text.contains(&format!("{known} finding(s) already in the baseline")), "{text}");

    // the other two formats stay parseable and say it on standard error
    let (code, out, err) = cli_all(&["scan", s(&case), "--baseline", s(&base), "--format", "github"]);
    assert_eq!((code, out.trim()), (0, ""));
    assert!(err.contains("already in the baseline"), "{err}");
    let (code, out, err) = cli_all(&["scan", s(&case), "--baseline", s(&base), "--format", "sarif"]);
    assert_eq!(code, 0);
    assert!(json(&out)["runs"][0]["results"].as_array().unwrap().is_empty());
    assert!(err.contains("already in the baseline"), "{err}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn baseline_of_a_safe_tree_leaves_new_findings() {
    let dir = temp_dir("baseline-safe");
    let base = baseline_of(&fix("safe_own_pr_workflow"), &dir);
    let (code, out) = cli(&["scan", s(&fix("p2s_cross_job")), "--baseline", s(&base), "--format", "json"]);
    let doc = json(&out);
    assert_eq!(code, 1);
    assert_eq!(doc["findings"][0]["rule"], "AWI002");
    assert_eq!(doc["stats"]["baseline_known"], 0);
    // SARIF carries the same identity as the JSON report
    let (_, sarif) = cli(&["scan", s(&fix("p2s_cross_job")), "--format", "sarif"]);
    assert_eq!(json(&sarif)["runs"][0]["results"][0]["partialFingerprints"]["agentsink/v2"], doc["findings"][0]["fingerprint"]);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn baseline_holds_when_lines_move() {
    let dir = temp_dir("baseline-lines");
    let base = baseline_of(&fix("p2s_cross_job"), &dir);
    let copy = dir.join("repo");
    copy_tree(&fix("p2s_cross_job"), &copy);
    let workflows = copy.join(".github").join("workflows");
    let mut moved = 0;
    for entry in std::fs::read_dir(&workflows).unwrap() {
        let file = entry.unwrap().path();
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, format!("\n\n\n{text}")).unwrap();
        moved += 1;
    }
    assert!(moved > 0);
    // without the baseline the copy fails, and its findings sit three lines lower
    let (code, out) = cli(&["scan", s(&copy), "--format", "json"]);
    assert_eq!(code, 1);
    let was = json(&std::fs::read_to_string(&base).unwrap());
    assert_eq!(json(&out)["findings"][0]["line"].as_u64().unwrap(), was["findings"][0]["line"].as_u64().unwrap() + 3);
    let (code, out) = cli(&["scan", s(&copy), "--baseline", s(&base), "--format", "json"]);
    assert_eq!(code, 0);
    assert!(json(&out)["findings"].as_array().unwrap().is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn baseline_that_cannot_be_used_stops_the_scan() {
    let dir = temp_dir("baseline-bad");
    let case = fix("p2s_cross_job");
    assert_eq!(cli(&["scan", s(&case), "--baseline", s(&dir.join("missing.json"))]).0, 2);
    let bad = dir.join("bad.json");
    std::fs::write(&bad, "not a report").unwrap();
    assert_eq!(cli(&["scan", s(&case), "--baseline", s(&bad)]).0, 2);
    // a report from before fingerprints were written
    std::fs::write(&bad, r#"{"findings": [{"rule": "AWI002", "severity": "critical"}]}"#).unwrap();
    assert_eq!(cli(&["scan", s(&case), "--baseline", s(&bad)]).0, 2);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn readme_shows_the_pull_request_workflow_that_is_tested() {
    let readme = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md")).unwrap();
    let workflow = std::fs::read_to_string(fix("safe_own_pr_workflow").join(".github/workflows/agentsink.yml")).unwrap();
    assert!(readme.contains(&workflow));
    assert!(!readme.contains("pull_request_target:"));
    // nothing at all, the notes included
    let (code, out) = cli(&["scan", s(&fix("safe_own_pr_workflow")), "--min-severity", "info", "--show-guarded", "--format", "json"]);
    assert_eq!(code, 0);
    assert!(json(&out)["findings"].as_array().unwrap().is_empty());
}
