use agentsink::model::{sev_rank, SEVERITIES};
use agentsink::{report, scan, Options, VERSION};
use std::path::{Path, PathBuf};

const HELP: &str = "agentsink: trace attacker-controlled text through AI agents in GitHub Actions workflows.

usage: agentsink scan [PATH] [options]
       agentsink --version

PATH is a repository or one workflow file (default: the current folder).
A repository's .gitlab-ci.yml and azure-pipelines.yml are read too (experimental).

options:
  --root DIR                  repository root, when it cannot be found from the path
  --repo OWNER/NAME           name of the scanned repository, so references to itself are followed
                              (read from .git/config when omitted)
  --repo-map OWNER/NAME=PATH  local checkout of another repository whose reusable workflows and
                              actions should be followed; repeatable
  --format text|json|sarif|github   (default: text)
  --output FILE               write the report to this file instead of standard output
  --fail-on SEVERITY|never    exit 1 when a finding is at least this severe (default: high)
  --min-severity SEVERITY     hide findings below this severity (default: low)
  --baseline FILE             a report written earlier with --format json, for example of the
                              base branch of a pull request: findings that are in it are not
                              shown and do not count towards the exit status
  --suggest                   with the text and json formats: under a finding whose remedy can be
                              written down for certain, the lines to change (a check on who
                              started the job, a pasted ${{ }} moved to env:, persist-credentials:
                              false, the action reference to pin); other findings get none
  --show-guarded              also show paths that a trust check already blocks
  --no-follow-scripts         do not read the script files that steps call
  --threads N                 threads to use (default: one per available CPU, at most 16;
                              AGENTSINK_THREADS sets the same)
  --script-budget KB          most shell script followed per workflow file, counting a script
                              each time it is called (default: 4096; 0: no limit;
                              AGENTSINK_SCRIPT_BUDGET sets the same)

severities: info, low, medium, high, critical
exit status: 0 clean, 1 findings at or above --fail-on, 2 usage or scan error";

fn usage(msg: &str) -> i32 {
    eprintln!("agentsink: {msg}\n\n{HELP}");
    2
}

fn run(args: Vec<String>) -> i32 {
    if args.iter().any(|a| a == "--version") {
        println!("{VERSION}");
        return 0;
    }
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{HELP}");
        return if args.is_empty() { 2 } else { 0 };
    }
    if args[0] != "scan" {
        return usage(&format!("unknown command: {}", args[0]));
    }
    let (mut path, mut root, mut name, mut output): (Option<String>, Option<String>, Option<String>, Option<String>) =
        (None, None, None, None);
    let mut baseline: Option<String> = None;
    let (mut format, mut fail_on, mut min_sev) = ("text".to_string(), "high".to_string(), "low".to_string());
    let (mut show_guarded, mut follow, mut suggest) = (false, true, false);
    let mut threads: Option<usize> = None;
    let mut repo_map: Vec<String> = Vec::new();
    let mut it = args.into_iter().skip(1);
    while let Some(a) = it.next() {
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        let value = |it: &mut dyn Iterator<Item = String>| inline.clone().or_else(|| it.next());
        match flag.as_str() {
            "--show-guarded" => show_guarded = true,
            "--suggest" => suggest = true,
            "--no-follow-scripts" => follow = false,
            "--root" | "--repo" | "--repo-map" | "--format" | "--output" | "--fail-on" | "--min-severity" | "--baseline" | "--threads" | "--script-budget" => {
                let Some(v) = value(&mut it) else { return usage(&format!("{flag} needs a value")) };
                match flag.as_str() {
                    "--root" => root = Some(v),
                    "--script-budget" => match v.parse::<u64>() {
                        Ok(_) => std::env::set_var("AGENTSINK_SCRIPT_BUDGET", &v),
                        _ => return usage(&format!("--script-budget must be a number of kilobytes, got: {v}")),
                    },
                    "--threads" => match v.parse::<usize>() {
                        Ok(n) if n > 0 => threads = Some(n),
                        _ => return usage(&format!("--threads must be a number above 0, got: {v}")),
                    },
                    "--repo" => name = Some(v),
                    "--repo-map" => repo_map.push(v),
                    "--format" => format = v,
                    "--output" => output = Some(v),
                    "--fail-on" => fail_on = v,
                    "--baseline" => baseline = Some(v),
                    _ => min_sev = v,
                }
            }
            f if f.starts_with('-') && f.len() > 1 => return usage(&format!("unknown option: {f}")),
            _ if path.is_none() => path = Some(a),
            _ => return usage(&format!("unexpected argument: {a}")),
        }
    }
    if !["text", "json", "sarif", "github"].contains(&format.as_str()) {
        return usage(&format!("--format must be text, json, sarif or github, got: {format}"));
    }
    if fail_on != "never" && !SEVERITIES.contains(&fail_on.as_str()) {
        return usage(&format!("--fail-on must be a severity or never, got: {fail_on}"));
    }
    if !SEVERITIES.contains(&min_sev.as_str()) {
        return usage(&format!("--min-severity must be a severity, got: {min_sev}"));
    }
    let path = PathBuf::from(path.unwrap_or_else(|| ".".to_string()));
    if !path.exists() {
        eprintln!("agentsink: no such path: {}", path.display());
        return 2;
    }
    let mut repos: Vec<(String, PathBuf)> = Vec::new();
    for item in &repo_map {
        match item.split_once('=') {
            Some((n, w)) if Path::new(w).is_dir() => repos.push((n.to_string(), PathBuf::from(w))),
            _ => {
                eprintln!("agentsink: --repo-map needs OWNER/NAME=PATH with an existing folder, got: {item}");
                return 2;
            }
        }
    }
    // read before the scan: a baseline that cannot be used must not end in a clean result
    let known = match baseline.as_deref().map(agentsink::baseline::load) {
        Some(Ok(k)) => Some(k),
        Some(Err(e)) => {
            eprintln!("agentsink: {e}");
            return 2;
        }
        None => None,
    };
    let opts = Options { root: root.map(PathBuf::from), repos, name, follow_scripts: follow, threads };
    // a scanner crash must not look like a clean result
    let scanned = std::panic::catch_unwind(|| scan(&path, &opts));
    let Ok((an, findings)) = scanned else {
        eprintln!("agentsink: scan failed");
        return 2;
    };
    let guarded_hidden = if show_guarded { 0 } else { findings.iter().filter(|f| f.suppressed.is_some()).count() };
    // with a baseline, only what it does not hold is shown and counted
    let all_shown = report::visible(&findings, &min_sev, show_guarded).len();
    let findings = match &known {
        Some(k) => agentsink::baseline::new_findings(&findings, k),
        None => findings,
    };
    let shown = report::visible(&findings, &min_sev, show_guarded);
    let baseline_known = known.as_ref().map(|_| all_shown - shown.len());
    let stats = report::Stats {
        files: an.files_scanned.borrow().len(),
        agent_steps: an.agent_steps.get(),
        guarded_hidden,
        baseline_known,
        unresolved: an.unresolved.borrow().iter().cloned().collect(),
    };
    let suggestions: Vec<_> = if suggest && matches!(format.as_str(), "text" | "json") {
        shown.iter().map(|f| agentsink::suggest::suggest(&an.root, f)).collect()
    } else {
        Vec::new()
    };
    let report_t = agentsink::prof::phase("report");
    let out = match format.as_str() {
        "json" => report::as_json_with(&shown, &stats, &suggestions),
        "sarif" => report::as_sarif(&shown),
        "github" => report::as_github(&shown),
        _ => report::as_text_with(&shown, &stats, &suggestions),
    };
    drop(report_t);
    agentsink::prof::print();
    match output {
        Some(file) => {
            if let Err(e) = std::fs::write(&file, format!("{out}\n")) {
                eprintln!("agentsink: cannot write {file}: {e}");
                return 2;
            }
        }
        None => println!("{out}"),
    }
    // the text and JSON reports carry this line themselves; the other two formats have no place for it
    if let (Some(n), "sarif" | "github") = (baseline_known, format.as_str()) {
        eprintln!("agentsink: {}", report::baseline_line(n));
    }
    if fail_on == "never" {
        return 0;
    }
    let fails = findings.iter().any(|f| f.suppressed.is_none() && sev_rank(f.severity) >= sev_rank(&fail_on));
    i32::from(fails)
}

fn main() {
    std::process::exit(run(std::env::args().skip(1).collect()));
}
