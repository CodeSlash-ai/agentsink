//! Output formats: text, JSON, SARIF and GitHub annotations.

use crate::model::{sev_rank, Finding};
use crate::suggest::Suggestion;
use serde_json::{json, Value};

pub const RULES: [(&str, &str, &str); 3] = [
    (
        "AWI001",
        "Untrusted text reaches an AI agent that can act",
        "Text an outsider writes (an issue, a pull request, a comment) ends up in the prompt of an AI agent that has tools in the job, so the outsider can direct what it does.",
    ),
    (
        "AWI002",
        "AI agent output is executed as code",
        "The answer of an AI agent that read attacker-controlled text is run by a shell or script.",
    ),
    (
        "AWI003",
        "AI agent output steers a privileged operation",
        "The answer of an AI agent that read attacker-controlled text is passed to a command or action that changes the repository or talks to the network.",
    ),
];

/// The GHA rules: classic flaws of a workflow, with no AI agent in them.
pub const CLASSIC_RULES: [(&str, &str, &str); 4] = [
    (
        "GHA001",
        crate::classic::TITLE_PASTE,
        "Text an outsider controls (a title, a body, a branch name, a comment) is pasted by ${{ }} into a `run:` script, the JavaScript of actions/github-script or another action's script, where it is read as code.",
    ),
    (
        "GHA002",
        crate::classic::TITLE_PWN,
        "On pull_request_target, issue_comment or workflow_run, a job checks out a pull request's code and then installs, builds, tests or runs it while holding the base repository's token or secrets.",
    ),
    (
        "GHA003",
        crate::classic::TITLE_ARTIFACT,
        "A workflow_run job downloads artifacts of a run a fork's pull request can start and runs them, unpacks them over code it runs, or reads them into code or $GITHUB_ENV.",
    ),
    (
        "GHA004",
        crate::classic::TITLE_ENV,
        "Text an outsider controls that can hold a newline is written to $GITHUB_ENV, where an extra line sets a variable such as BASH_ENV or LD_PRELOAD for every later step (the runner refuses NODE_OPTIONS).",
    ),
];

pub struct Stats {
    pub files: usize,
    pub agent_steps: usize,
    pub guarded_hidden: usize,
    pub unresolved: Vec<String>,
    /// With `--baseline`: how many findings were already in the baseline and are left out.
    pub baseline_known: Option<usize>,
}

impl Stats {
    fn to_json(&self) -> Value {
        let mut v = json!({"files": self.files, "agent_steps": self.agent_steps, "guarded_hidden": self.guarded_hidden, "unresolved": self.unresolved});
        if let Some(n) = self.baseline_known {
            v["baseline_known"] = json!(n);
        }
        v
    }
}

fn sarif_level(sev: &str) -> &'static str {
    match sev {
        "medium" => "warning",
        "high" | "critical" => "error",
        _ => "note",
    }
}

fn score(sev: &str) -> &'static str {
    match sev {
        "low" => "3.0",
        "medium" => "5.5",
        "high" => "8.0",
        "critical" => "9.5",
        _ => "1.0",
    }
}

pub fn visible(findings: &[Finding], min_severity: &str, show_guarded: bool) -> Vec<Finding> {
    findings
        .iter()
        .filter(|f| sev_rank(f.severity) >= sev_rank(min_severity) && (show_guarded || f.suppressed.is_none()))
        .cloned()
        .collect()
}

pub fn as_text(findings: &[Finding], stats: &Stats) -> String {
    as_text_with(findings, stats, &[])
}

/// The lines of a suggestion under its finding: what to do, then each change as lines taken out
/// (`-`) and put in (`+`) at a place in the file.
fn suggestion_lines(s: &Suggestion, out: &mut Vec<String>) {
    out.push(format!("  suggest: {}", s.summary));
    for e in &s.edits {
        out.push(format!("    {}:{}", s.file, e.line));
        e.remove.iter().for_each(|l| out.push(format!("      - {l}")));
        e.insert.iter().for_each(|l| out.push(format!("      + {l}")));
    }
    if !s.example.is_empty() {
        out.push(format!("    {}:{}", s.file, s.line));
        s.example.iter().for_each(|l| out.push(format!("      + {l}")));
    }
}

/// The text report, with the suggestion for each finding that has one (`--suggest`), in the
/// order of the findings.
pub fn as_text_with(findings: &[Finding], stats: &Stats, suggestions: &[Option<Suggestion>]) -> String {
    let mut out: Vec<String> = Vec::new();
    for (i, f) in findings.iter().enumerate() {
        let tag = format!("{}{}", f.severity.to_uppercase(), if f.suppressed.is_some() { " (guarded)" } else { "" });
        out.push(format!("{tag}  {}  {}", f.rule, f.title));
        let conf = if f.confidence == "high" { String::new() } else { format!("  [confidence: {}]", f.confidence) };
        out.push(format!("  {}:{}{conf}", f.file, f.line));
        for (i, h) in f.path.iter().enumerate() {
            out.push(format!("    {}. {}:{}  {}", i + 1, h.file, h.line, h.text));
        }
        for n in &f.notes {
            out.push(format!("  note: {n}"));
        }
        if let Some(s) = &f.suppressed {
            out.push(format!("  guarded: {s}"));
        }
        out.push(format!("  fix: {}", f.fix));
        if let Some(Some(s)) = suggestions.get(i) {
            suggestion_lines(s, &mut out);
        }
        out.push(String::new());
    }
    let hidden = if stats.guarded_hidden > 0 {
        format!("; {} guarded path(s) hidden (--show-guarded)", stats.guarded_hidden)
    } else {
        String::new()
    };
    out.push(format!(
        "{} finding(s) in {} file(s), {} AI agent step(s) seen{hidden}",
        findings.len(),
        stats.files,
        stats.agent_steps
    ));
    if let Some(n) = stats.baseline_known {
        out.push(baseline_line(n));
    }
    for u in &stats.unresolved {
        if u.starts_with("shell scripts ") {
            out.push(format!("not followed: {u}"));
        } else {
            out.push(format!("not followed (not found here, or in another repository): {u}"));
        }
    }
    out.join("\n")
}

/// The one line that says what `--baseline` left out.
pub fn baseline_line(known: usize) -> String {
    format!("{known} finding(s) already in the baseline, not shown")
}

pub fn as_json(findings: &[Finding], stats: &Stats) -> String {
    as_json_with(findings, stats, &[])
}

/// The JSON report; a finding with a suggestion (`--suggest`) carries it as `suggestion`.
pub fn as_json_with(findings: &[Finding], stats: &Stats, suggestions: &[Option<Suggestion>]) -> String {
    let list: Vec<Value> = findings
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let mut v = f.to_json();
            if let Some(Some(s)) = suggestions.get(i) {
                v["suggestion"] = s.to_json();
            }
            v
        })
        .collect();
    let v = json!({
        "version": crate::VERSION,
        "fingerprints": crate::baseline::FINGERPRINTS,
        "stats": stats.to_json(),
        "findings": list,
    });
    serde_json::to_string_pretty(&v).unwrap()
}

pub fn as_github(findings: &[Finding]) -> String {
    let esc = |s: &str| s.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
    findings
        .iter()
        .map(|f| {
            let level = if sev_rank(f.severity) >= sev_rank("high") {
                "error"
            } else if f.severity == "medium" {
                "warning"
            } else {
                "notice"
            };
            let path = f.path.iter().map(|h| format!("{}:{}", h.file, h.line)).collect::<Vec<_>>().join(" -> ");
            format!(
                "::{level} file={},line={},title={}::{}",
                f.file,
                f.line,
                esc(&format!("{} {}", f.rule, f.title)),
                esc(&format!("{} Path: {path}. Fix: {}", f.message, f.fix))
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn as_sarif(findings: &[Finding]) -> String {
    fn loc(file: &str, line: usize, msg: Option<&str>) -> Value {
        let mut d = json!({"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": line.max(1)}}});
        if let Some(m) = msg {
            d["message"] = json!({"text": m});
        }
        d
    }
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let notes: String = f.notes.iter().map(|n| format!(" Note: {n}")).collect();
            let mut r = json!({
                "ruleId": f.rule,
                "level": sarif_level(f.severity),
                "message": {"text": format!("{} Fix: {}{notes}", f.message, f.fix)},
                "locations": [loc(&f.file, f.line, None)],
                "codeFlows": [{"threadFlows": [{"locations": f.path.iter().map(|h| json!({"location": loc(&h.file, h.line, Some(&h.text))})).collect::<Vec<_>>()}]}],
                "partialFingerprints": {"agentsink/v3": f.fingerprint()},
                "properties": {"severity": f.severity, "confidence": f.confidence, "security-severity": score(f.severity)},
            });
            if let Some(s) = &f.suppressed {
                r["suppressions"] = json!([{"kind": "external", "justification": s}]);
            }
            r
        })
        .collect();
    let rules: Vec<Value> = RULES
        .iter()
        .map(|(id, t, d)| {
            json!({"id": id, "name": id, "shortDescription": {"text": t}, "fullDescription": {"text": d},
                   "help": {"text": d}, "properties": {"tags": ["security", "ai-agent", "github-actions"]}})
        })
        .chain(CLASSIC_RULES.iter().map(|(id, t, d)| {
            json!({"id": id, "name": id, "shortDescription": {"text": t}, "fullDescription": {"text": d},
                   "help": {"text": d}, "properties": {"tags": ["security", "github-actions"]}})
        }))
        .collect();
    let v = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "agentsink", "version": crate::VERSION, "rules": rules}}, "results": results}],
    });
    serde_json::to_string_pretty(&v).unwrap()
}
