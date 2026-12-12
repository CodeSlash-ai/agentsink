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
fn other_ci_systems_are_marked_and_capped() {
    for (case, tag, setting) in [
        ("gl_commit_message_model_eval", "experimental: GitLab CI support", "ci_allow_fork_pipelines_to_run_in_parent_project"),
        ("az_macro_answer_pasted", "experimental: Azure Pipelines support", "Make secrets available to builds of forks"),
    ] {
        let (_, findings) = scan(&fix(case), &Options::default());
        assert!(!findings.is_empty(), "{case}");
        for f in &findings {
            // executed model output, but nothing in the file shows a credential: medium at most
            assert_eq!((f.rule, f.severity), ("AWI002", "medium"), "{case}");
            assert!(f.notes.iter().any(|n| n == tag), "{case}");
            assert!(f.notes.iter().any(|n| n.contains(setting)), "{case}");
        }
    }
    // a credential in a job that the file itself runs for requests, with no rule in the way
    for case in ["gl_mr_description_codex_job_token", "az_pr_branch_to_claude_token"] {
        let (_, findings) = scan(&fix(case), &Options::default());
        assert_eq!((findings[0].rule, findings[0].severity), ("AWI001", "high"), "{case}");
    }
    // a rule that keeps outsiders' requests out leaves a guarded path, not nothing
    for case in ["safe_gl_mr_same_project_only", "safe_gl_mr_manual_job", "safe_az_pr_not_from_fork", "safe_az_pr_none"] {
        let (_, findings) = scan(&fix(case), &Options::default());
        assert!(!findings.is_empty() && findings.iter().all(|f| f.suppressed.is_some()), "{case}");
    }
}

#[test]
fn other_ci_paths_cross_files() {
    // a variable set in an included file, read in the job that extends it
    let (an, findings) = scan(&fix("gl_mr_branch_gemini_include"), &Options::default());
    assert_eq!(findings[0].path[0].file, "ci/ai.yml");
    assert_eq!(findings[0].file, ".gitlab-ci.yml");
    assert_eq!(an.files_scanned.borrow().len(), 2);
    // a script the job calls
    let (_, findings) = scan(&fix("gl_commit_message_aider_script"), &Options::default());
    assert_eq!((findings[0].file.as_str(), findings[0].path[0].file.as_str()), ("ci/autofix.sh", ".gitlab-ci.yml"));
    // a step template given the branch name as a parameter
    let (_, findings) = scan(&fix("az_template_branch_to_gemini"), &Options::default());
    assert!(findings.iter().all(|f| f.file == "templates/describe.yml"));
    // one pipeline file given by itself
    let file = fix("gl_mr_description_codex_job_token").join(".gitlab-ci.yml");
    assert_eq!(cli(&["scan", s(&file)]).0, 1);
    let file = fix("az_pwsh_branch_to_claude").join(".azure-pipelines").join("review.yml");
    assert_eq!(cli(&["scan", s(&file), "--fail-on", "medium"]).0, 1);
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
    assert_eq!(rules, ["AWI001", "AWI002", "AWI003", "GHA001", "GHA002", "GHA003", "GHA004"].into_iter().collect());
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
    assert_eq!(json(&sarif)["runs"][0]["results"][0]["partialFingerprints"]["agentsink/v3"], doc["findings"][0]["fingerprint"]);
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
    // a report from before fingerprints were written, and one whose fingerprints are of an older kind
    std::fs::write(&bad, r#"{"fingerprints": 3, "findings": [{"rule": "AWI002", "severity": "critical"}]}"#).unwrap();
    assert_eq!(cli(&["scan", s(&case), "--baseline", s(&bad)]).0, 2);
    std::fs::write(&bad, r#"{"findings": [{"rule": "AWI002", "severity": "critical", "fingerprint": "0123456789abcdef"}]}"#).unwrap();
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

/// A JSON report with everything in it: notes, guarded paths and, when asked, suggestions.
fn report_of(tree: &Path, suggest: bool) -> serde_json::Value {
    let mut args = vec!["scan", s(tree), "--format", "json", "--min-severity", "info", "--show-guarded"];
    if suggest {
        args.push("--suggest");
    }
    json(&cli(&args).1)
}

fn live<'a>(report: &'a serde_json::Value, rule: &str) -> Vec<&'a serde_json::Value> {
    report["findings"].as_array().unwrap().iter().filter(|f| f["rule"] == rule && f["suppressed"].is_null()).collect()
}

/// Make the edits of a suggestion in a copy of a fixture, from nothing but the JSON a user gets.
fn apply_suggestion(tree: &Path, suggestion: &serde_json::Value) {
    let file = tree.join(suggestion["file"].as_str().unwrap());
    let text = std::fs::read_to_string(&file).unwrap();
    let mut lines: Vec<String> = text.split('\n').map(|l| l.to_string()).collect();
    let mut edits: Vec<&serde_json::Value> = suggestion["edits"].as_array().unwrap().iter().collect();
    assert!(!edits.is_empty());
    edits.sort_by_key(|e| std::cmp::Reverse(e["line"].as_u64().unwrap()));
    for e in edits {
        let at = e["line"].as_u64().unwrap() as usize - 1;
        let text_of = |key: &str| e[key].as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string()).collect::<Vec<_>>();
        let (remove, insert) = (text_of("remove"), text_of("insert"));
        assert_eq!(lines[at..at + remove.len()], remove[..], "{}", file.display());
        lines.splice(at..at + remove.len(), insert);
    }
    std::fs::write(&file, lines.join("\n")).unwrap();
}

/// After the edits: is a finding of the same rule still open where this one was? The edits move
/// lines, so the place is a small range.
fn still_open(after: &serde_json::Value, finding: &serde_json::Value) -> bool {
    let line = finding["line"].as_i64().unwrap();
    let moved = |through: bool| -> i64 {
        finding["suggestion"]["edits"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["line"].as_i64().unwrap() < line || (through && e["line"].as_i64().unwrap() == line))
            .map(|e| e["insert"].as_array().unwrap().len() as i64 - e["remove"].as_array().unwrap().len() as i64)
            .sum()
    };
    let (a, b) = (line + moved(false), line + moved(true));
    live(after, finding["rule"].as_str().unwrap())
        .iter()
        .any(|g| g["file"] == finding["file"] && (a.min(b)..=a.max(b)).contains(&g["line"].as_i64().unwrap()))
}

#[test]
fn suggested_trust_check_is_one_the_scan_accepts() {
    let dir = temp_dir("suggest-gate");
    copy_tree(&fix("p2a_claude_open"), &dir);
    assert_eq!(cli(&["scan", s(&dir)]).0, 1);
    let before = report_of(&dir, true);
    let finding = live(&before, "AWI001")[0];
    assert_eq!(finding["severity"], "high");
    let suggestion = &finding["suggestion"];
    assert_eq!(suggestion["kind"], "trust-gate");
    // the workflow runs on comments and on new issues: one branch for each
    let line = suggestion["edits"][0]["insert"][0].as_str().unwrap();
    assert!(line.starts_with("    if: (github.event_name == 'issue_comment' && contains(fromJSON("), "{line}");
    // the action reads the thread itself, so on a comment the issue's author has to be trusted too
    assert_eq!(line.matches("github.event.comment.author_association").count(), 1, "{line}");
    assert_eq!(line.matches("github.event.issue.author_association").count(), 2, "{line}");
    apply_suggestion(&dir, suggestion);

    assert_eq!(cli(&["scan", s(&dir)]).0, 0);
    let after = report_of(&dir, false);
    assert_eq!(after["stats"]["agent_steps"], before["stats"]["agent_steps"]);
    assert!(live(&after, "AWI001").is_empty());
    // the path is still seen, and it is the new condition that blocks it
    let guarded: Vec<&serde_json::Value> = after["findings"].as_array().unwrap().iter().filter(|f| f["rule"] == "AWI001").collect();
    assert_eq!(guarded.len(), 1);
    assert!(guarded[0]["suppressed"].as_str().unwrap().contains("only lets trusted users through"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn suggested_env_move_ends_the_paste() {
    // into the JavaScript of actions/github-script
    let dir = temp_dir("suggest-env-js");
    copy_tree(&fix("field_http_model_answer_to_js"), &dir);
    assert_eq!(cli(&["scan", s(&dir)]).0, 1);
    let before = report_of(&dir, true);
    let finding = live(&before, "AWI002")[0];
    assert_eq!(finding["severity"], "critical");
    assert_eq!(finding["suggestion"]["kind"], "env-indirection");
    apply_suggestion(&dir, &finding["suggestion"]);
    let fixed = std::fs::read_to_string(dir.join(".github/workflows/reply.yml")).unwrap();
    assert!(fixed.contains("        env:\n          TEXT: ${{ steps.ask.outputs.text }}\n        uses: actions/github-script@v7\n"), "{fixed}");
    assert!(fixed.contains("            const body = process.env.TEXT || '';\n"), "{fixed}");
    assert_eq!(cli(&["scan", s(&dir)]).0, 0);
    let after = report_of(&dir, false);
    assert_eq!(after["stats"]["agent_steps"], before["stats"]["agent_steps"]);
    assert!(live(&after, "AWI002").is_empty());
    std::fs::remove_dir_all(&dir).ok();

    // into a `run:` script
    let dir = temp_dir("suggest-env-shell");
    copy_tree(&fix("p2s_inference_shell"), &dir);
    assert_eq!(cli(&["scan", s(&dir)]).0, 1);
    let before = report_of(&dir, true);
    let finding = live(&before, "AWI002")[0];
    assert_eq!(finding["suggestion"]["kind"], "env-indirection");
    apply_suggestion(&dir, &finding["suggestion"]);
    let fixed = std::fs::read_to_string(dir.join(".github/workflows/main.yml")).unwrap();
    assert!(fixed.contains("          gh issue comment $ISSUE_NUMBER --body \"$RESPONSE\"\n"), "{fixed}");
    assert!(fixed.contains("        env:\n          RESPONSE: ${{ steps.inference.outputs.response }}\n          GH_TOKEN: "), "{fixed}");
    assert_eq!(cli(&["scan", s(&dir)]).0, 0);
    let after = report_of(&dir, false);
    assert_eq!(after["stats"]["agent_steps"], before["stats"]["agent_steps"]);
    assert!(live(&after, "AWI002").is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

/// Every suggestion the scan makes for any fixture, applied to a copy and scanned again: the file
/// still loads, and the finding it was made for is no longer open. So the scan never suggests a
/// check it does not itself accept.
#[test]
fn every_suggestion_holds_when_applied() {
    let dir = temp_dir("suggest-all");
    let mut applied = std::collections::BTreeMap::new();
    for case in expected().as_object().unwrap().keys() {
        let before = report_of(&fix(case), true);
        for (i, finding) in before["findings"].as_array().unwrap().iter().enumerate() {
            let suggestion = &finding["suggestion"];
            if suggestion.is_null() {
                continue;
            }
            assert!(finding["suppressed"].is_null(), "{case}");
            let kind = suggestion["kind"].as_str().unwrap().to_string();
            if kind == "pin-action" {
                // nothing to apply: the commit is for the reader to look up
                assert!(suggestion["edits"].as_array().unwrap().is_empty() && suggestion["example"][0].as_str().unwrap().contains("@<full commit SHA> # "));
                *applied.entry(kind).or_insert(0) += 1;
                continue;
            }
            let copy = dir.join(format!("{case}-{i}"));
            copy_tree(&fix(case), &copy);
            apply_suggestion(&copy, suggestion);
            let after = report_of(&copy, false);
            assert_eq!(after["stats"]["agent_steps"], before["stats"]["agent_steps"], "{case} {kind}");
            assert_eq!(after["stats"]["files"], before["stats"]["files"], "{case} {kind}");
            assert!(!still_open(&after, finding), "{case} {kind}: {}", suggestion["edits"]);
            std::fs::remove_dir_all(&copy).ok();
            *applied.entry(kind).or_insert(0) += 1;
        }
    }
    std::fs::remove_dir_all(&dir).ok();
    for kind in ["trust-gate", "env-indirection", "persist-credentials", "pin-action"] {
        assert!(applied.get(kind).copied().unwrap_or(0) >= 5, "{kind}: {applied:?}");
    }
}

#[test]
fn suggestions_are_printed_only_when_asked_for() {
    let case = fix("p2a_claude_open");
    let (code, text) = cli(&["scan", s(&case), "--min-severity", "info", "--suggest"]);
    assert_eq!(code, 1);
    assert!(text.contains("\n  suggest: let only owners, members and collaborators of the repository start the job `claude`; on a comment or review"), "{text}");
    assert!(text.contains("\n    .github/workflows/main.yml:9\n      +     if: (github.event_name == "), "{text}");
    assert!(text.contains("      +       - uses: anthropics/claude-code-action@<full commit SHA> # v1\n"), "{text}");
    assert!(text.contains("      +         with:\n      +           persist-credentials: false\n"), "{text}");
    // without the option, and in the formats that have no place for it, nothing changes
    let (_, plain) = cli(&["scan", s(&case), "--min-severity", "info"]);
    assert!(!plain.contains("suggest:"));
    assert!(report_of(&case, false)["findings"].as_array().unwrap().iter().all(|f| f.get("suggestion").is_none()));
    let (code, sarif) = cli(&["scan", s(&case), "--format", "sarif", "--suggest"]);
    assert_eq!(code, 1);
    assert_eq!(sarif, cli(&["scan", s(&case), "--format", "sarif"]).1);
}

/// A repository with one workflow, from `tests/baseline_cases`.
fn one_workflow(dir: &Path, case: &str) -> PathBuf {
    let repo = dir.join(case);
    let workflows = repo.join(".github").join("workflows");
    std::fs::create_dir_all(&workflows).unwrap();
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("baseline_cases").join(format!("{case}.yml"));
    std::fs::copy(from, workflows.join("x.yml")).unwrap();
    repo
}

/// Scan `head` against the baseline of `base`; the rule and severity of what is reported as new.
fn new_against(tag: &str, base: &str, head: &str) -> Vec<(String, String)> {
    let dir = temp_dir(tag);
    let file = baseline_of(&one_workflow(&dir, base), &dir);
    let (_, out) = cli(&["scan", s(&one_workflow(&dir, head)), "--baseline", s(&file), "--format", "json", "--fail-on", "never"]);
    std::fs::remove_dir_all(&dir).ok();
    let text = |v: &serde_json::Value| v.as_str().unwrap().to_string();
    json(&out)["findings"].as_array().unwrap().iter().map(|f| (text(&f["rule"]), text(&f["severity"]))).collect()
}

#[test]
fn baseline_does_not_hide_the_same_paste_in_a_new_job() {
    // the paste in `reply` is gone and a job that can release pastes the same output
    let new = new_against("baseline-new-job", "new_job_base", "new_job_head");
    assert!(new.contains(&("AWI002".to_string(), "critical".to_string())), "{new:?}");
}

#[test]
fn baseline_does_not_hide_another_command_with_the_same_message() {
    // `gh issue edit --add-label` became `gh pr merge --admin`: the same words in the report
    let new = new_against("baseline-other-command", "other_command_base", "other_command_head");
    assert_eq!(new, [("AWI003".to_string(), "medium".to_string())]);
    // and the line itself may still move
    assert!(new_against("baseline-other-command-same", "other_command_head", "other_command_head").is_empty());
}

#[test]
fn baseline_does_not_hide_a_job_that_gained_power() {
    // same agent step, already high: now with contents and packages write and a cloud secret
    let new = new_against("baseline-more-power", "more_power_base", "more_power_head");
    assert!(new.contains(&("AWI001".to_string(), "high".to_string())), "{new:?}");
}

#[test]
fn suggested_check_on_a_comment_covers_the_thread_the_action_reads() {
    let dir = temp_dir("suggest-thread");
    let repo = one_workflow(&dir, "comment_agent_reads_thread");
    let before = report_of(&repo, true);
    let finding = live(&before, "AWI001")[0];
    assert_eq!(finding["source"], "github.event.comment.body");
    let line = finding["suggestion"]["edits"][0]["insert"][0].as_str().unwrap();
    assert!(line.starts_with("    if: (github.event.issue.pull_request || contains(github.event.comment.body, '@bot')) && (contains("), "{line}");
    assert!(line.contains("github.event.comment.author_association") && line.contains("github.event.issue.author_association"), "{line}");
    apply_suggestion(&repo, &finding["suggestion"]);
    let after = report_of(&repo, false);
    assert_eq!(after["stats"]["agent_steps"], before["stats"]["agent_steps"]);
    assert!(live(&after, "AWI001").is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn artifact_finding_points_past_a_fallback_step() {
    // the local action runs only when the download failed; the script after it is the sink
    let (_, findings) = scan(&fix("gha_artifact_fallback_step_line"), &Options::default());
    let f = findings.iter().find(|f| f.rule == "GHA003").expect("GHA003");
    assert_eq!(f.line, 21);
}

#[test]
fn gha_gates_set_the_level() {
    // each check lowers by its own amount: the level, not only the rule, is what they decide
    for (case, rule, level) in [
        ("gha_pwn_called_v7_run_head", "GHA002", "info"),
        ("gha_pwn_one_author", "GHA002", "info"),
        ("gha_pwn_author_list_output", "GHA002", "medium"),
        ("gha_paste_comment_lax_check", "GHA001", "medium"),
        ("gha_paste_comment_check_one_term", "GHA001", "medium"),
        ("gha_paste_comment_before_check", "GHA001", "high"),
        ("gha_pwn_fork_check_after", "GHA002", "high"),
        ("gha_pwn_fork_check_inverted", "GHA002", "high"),
        ("gha_pwn_fork_check_one_term", "GHA002", "high"),
        ("gha_pwn_fork_output_wrong_event", "GHA002", "medium"),
        ("gha_pwn_fork_output_mixed_events", "GHA002", "medium"),
        ("gha_pwn_fork_output_setter_skipped", "GHA002", "medium"),
        ("gha_pwn_fork_output_set_for_same_repo", "GHA002", "medium"),
        ("gha_pwn_fork_env_output_mixed_events", "GHA002", "medium"),
        ("gha_pwn_fork_output_name_only", "GHA002", "medium"),
        ("gha_paste_comment_check_on_fork_named_output", "GHA001", "medium"),
        ("gha_pwn_fork_check_on_fork_named_output", "GHA002", "medium"),
        ("gha_paste_comment_check_on_command", "GHA001", "medium"),
        ("gha_paste_comment_check_on_option", "GHA001", "medium"),
        ("gha_pwn_fork_check_docs_only", "GHA002", "medium"),
        ("gha_pwn_fork_check_internal_only", "GHA002", "medium"),
        ("gha_pwn_fork_check_input", "GHA002", "medium"),
        ("gha_pwn_fork_check_in_heredoc", "GHA002", "high"),
        ("gha_paste_comment_flag_or_word", "GHA001", "high"),
        ("gha_artifact_env_pasted_into_script", "GHA003", "high"),
        ("gha_pwn_fork_check_skipped_for_forks", "GHA002", "medium"),
        ("gha_pwn_fork_check_gate_job_may_fail", "GHA002", "high"),
        ("gha_pwn_fork_check_may_fail", "GHA002", "high"),
        ("gha_pwn_fork_check_skipped", "GHA002", "high"),
        ("gha_pwn_fork_check_commented_stop", "GHA002", "high"),
        ("gha_pwn_fork_check_job_may_fail", "GHA002", "high"),
        ("gha_paste_comment_check_may_fail", "GHA001", "high"),
        ("gha_paste_comment_check_skipped", "GHA001", "high"),
        ("gha_paste_comment_check_fixed_account", "GHA001", "high"),
        ("gha_paste_comment_flag_or_command", "GHA001", "high"),
        ("gha_pwn_writer_flag", "GHA002", "medium"),
        ("gha_paste_trusted_list_exit", "GHA001", "medium"),
        ("gha_paste_trusted_list_inverted", "GHA001", "high"),
        ("gha_pwn_bot_actor_spoofable", "GHA002", "high"),
        ("gha_pwn_bot_author_login", "GHA002", "medium"),
        ("gha_pwn_bot_actor_comment", "GHA002", "medium"),
        ("gha_pwn_self_hosted_target", "GHA002", "critical"),
        ("gha_pwn_self_hosted_sudo_script", "GHA002", "critical"),
        ("gha_pwn_hosted_read_only", "GHA002", "medium"),
        ("gha_artifact_output_pasted", "GHA003", "high"),
        ("gha_artifact_output_via_job", "GHA003", "high"),
        ("gha_paste_gh_branch_output", "GHA001", "high"),
        ("gha_paste_api_files_output", "GHA001", "high"),
        ("gha_artifact_output_check_inverted", "GHA003", "high"),
        ("gha_pwn_run_fetch_pull_ref_named_braces", "GHA002", "high"),
        ("gha_pwn_env_skipped_for_bot", "GHA002", "high"),
        ("gha_pwn_env_always", "GHA002", "medium"),
        ("gha_pwn_bot_actor_other_event", "GHA002", "medium"),
        ("gha_pwn_self_hosted_expr", "GHA002", "medium"),
        ("gha_pwn_self_hosted_expr_every_branch", "GHA002", "critical"),
        ("gha_pwn_self_hosted_checkout_v7", "GHA002", "info"),
        ("gha_pwn_env_both_named", "GHA002", "medium"),
        ("gha_artifact_output_cut_printable", "GHA003", "medium"),
        ("gha_paste_gh_branch_many_lookups", "GHA001", "high"),
    ] {
        let (_, findings) = scan(&fix(case), &Options::default());
        let f = findings.iter().find(|f| f.rule == rule && f.suppressed.is_none()).unwrap_or_else(|| panic!("{case}: no {rule}"));
        assert_eq!(f.severity, level, "{case}");
    }
}

#[test]
fn gha_artifact_env_reaches_its_paste() {
    // a file of an artifact written to $GITHUB_ENV is reported where `${{ env.NAME }}` pastes it,
    // and only for the name it writes, in its own job, until the name is written again
    for (case, file, line, reported) in [
        ("gha_artifact_env_unchecked", "comment.yml", 20, true),
        ("gha_artifact_env_second_write", "comment.yml", 21, true),
        ("gha_artifact_env_after_assignment", "comment.yml", 20, true),
        ("gha_artifact_env_pasted_into_script", "comment.yml", 25, true),
        ("gha_artifact_env_assignment_not_written", "comment.yml", 20, false),
        ("gha_artifact_env_overwritten", "comment.yml", 20, false),
        ("gha_artifact_env_other_job", "comment.yml", 24, false),
        ("gha_artifact_env_check_inverted", "comment.yml", 22, true),
        ("gha_artifact_env_check_takes_spaces", "comment.yml", 22, true),
        ("gha_artifact_env_check_alternation", "comment.yml", 22, true),
        ("gha_artifact_env_cleared_on_push_only", "comment.yml", 22, true),
        ("safe_gha_artifact_env_checked_number", "comment.yml", 22, false),
    ] {
        let (_, findings) = scan(&fix(case), &Options::default());
        let at = findings.iter().any(|f| f.rule == "GHA003" && f.file.ends_with(file) && f.line == line && f.suppressed.is_none());
        assert_eq!(at, reported, "{case}:{line}");
    }
}
