//! `--baseline FILE`: an earlier JSON report of the same repository, usually of the base branch of
//! a pull request. Findings that are in it are left out, so a scan fails only on what is new.

use crate::model::{sev_rank, Finding};
use crate::yaml;
use std::collections::HashMap;
use std::path::Path;

/// The fingerprint scheme. A baseline written under another one cannot be compared.
pub const FINGERPRINTS: u64 = 3;

/// A file of the scanned repository as the anchors need it: its lines, and where each job starts.
struct Source {
    lines: Vec<String>,
    jobs: Vec<(usize, String)>,
}

fn source(root: &Path, file: &str) -> Option<Source> {
    // `owner/name:path` is a file of another checkout
    if file.contains(':') {
        return None;
    }
    let text = String::from_utf8_lossy(&std::fs::read(root.join(file)).ok()?).to_string();
    let mut jobs: Vec<(usize, String)> = Vec::new();
    if file.ends_with(".yml") || file.ends_with(".yaml") {
        if let Some(doc) = yaml::parse(&text) {
            if let Some(map) = doc.get("jobs").as_map() {
                jobs = map.iter().filter(|(_, j)| j.line() > 0).map(|(id, j)| (j.line(), id.clone())).collect();
            }
        }
    }
    Some(Source { lines: text.lines().map(|l| l.to_string()).collect(), jobs })
}

/// The job whose lines hold `line`: the last one that starts at or above it.
fn job_at(src: &Source, line: usize) -> Option<&str> {
    src.jobs.iter().filter(|(at, _)| *at <= line).max_by_key(|(at, _)| *at).map(|(_, id)| id.as_str())
}

/// The text of a line without its indentation, with every run of digits made one `0`: a line that
/// only counts differently (an issue number, a port) is the same line.
fn line_text(line: &str) -> String {
    let mut out = String::new();
    let mut in_digits = false;
    for c in line.trim().chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                out.push('0');
            }
            in_digits = true;
        } else {
            out.push(c);
            in_digits = false;
        }
    }
    out
}

/// Give every finding its anchor: the job its sink is in and the text of the sink's line. For a
/// sink in a script file the job is the one of the last workflow line on the finding's path.
pub fn set_anchors(root: &Path, findings: &mut [Finding]) {
    let mut seen: HashMap<String, Option<Source>> = HashMap::new();
    for f in findings.iter_mut() {
        let mut files: Vec<&str> = vec![f.file.as_str()];
        files.extend(f.path.iter().map(|h| h.file.as_str()));
        for file in files {
            if !seen.contains_key(file) {
                seen.insert(file.to_string(), source(root, file));
            }
        }
        let get = |file: &str| seen.get(file).and_then(|s| s.as_ref());
        let sink = get(&f.file).and_then(|s| s.lines.get(f.line.wrapping_sub(1))).map(|l| line_text(l)).unwrap_or_default();
        let job = match get(&f.file) {
            Some(src) if !src.jobs.is_empty() => job_at(src, f.line),
            _ => f.path.iter().rev().find_map(|h| get(&h.file).filter(|s| !s.jobs.is_empty()).and_then(|s| job_at(s, h.line))),
        };
        f.anchor = format!("{}\u{0}{sink}", job.unwrap_or(""));
    }
}

/// One finding of the baseline: how severe it was and whether a trust check blocked it.
#[derive(Clone)]
struct Known {
    rank: usize,
    guarded: bool,
    used: bool,
}

/// The findings of a baseline report, by fingerprint.
pub struct Baseline(HashMap<String, Vec<Known>>);

impl Baseline {
    pub fn len(&self) -> usize {
        self.0.values().map(|v| v.len()).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Parse a JSON report. An error here must stop the scan: a baseline that cannot be read would
/// otherwise look like a clean result or like a repository full of new findings.
pub fn parse(text: &str, name: &str) -> Result<Baseline, String> {
    let doc: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("baseline {name} is not a JSON report (write it with --format json): {e}"))?;
    if doc.get("fingerprints").and_then(|v| v.as_u64()) != Some(FINGERPRINTS) {
        return Err(format!(
            "baseline {name} was written by another version of agentsink (its fingerprints do not compare): write it again with this one"
        ));
    }
    let list = doc
        .get("findings")
        .and_then(|f| f.as_array())
        .ok_or_else(|| format!("baseline {name} has no `findings` list (write it with --format json)"))?;
    let mut out: HashMap<String, Vec<Known>> = HashMap::new();
    for f in list {
        let print = f.get("fingerprint").and_then(|v| v.as_str()).filter(|v| !v.is_empty()).ok_or_else(|| {
            format!("baseline {name} has a finding without `fingerprint`: write it again with this version of agentsink")
        })?;
        let severity = f.get("severity").and_then(|v| v.as_str()).unwrap_or("");
        if !crate::model::SEVERITIES.contains(&severity) {
            return Err(format!("baseline {name} has a finding without a known `severity`"));
        }
        let guarded = f.get("suppressed").map_or(false, |v| !v.is_null());
        out.entry(print.to_string()).or_default().push(Known { rank: sev_rank(severity), guarded, used: false });
    }
    Ok(Baseline(out))
}

pub fn load(file: &str) -> Result<Baseline, String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("cannot read baseline {file}: {e}"))?;
    parse(&text, file)
}

/// The findings the baseline does not hold, in their order. A finding is in the baseline when an
/// entry there has its fingerprint, was at least as severe, and was not a guarded path where this
/// one is open. Each entry answers for one finding: a second copy of a known finding is new.
pub fn new_findings(findings: &[Finding], baseline: &Baseline) -> Vec<Finding> {
    let mut left: HashMap<String, Vec<Known>> = baseline.0.clone();
    // open findings choose before guarded ones, which any entry covers; then the most severe.
    // Each takes the mildest entry that still covers it.
    let mut order: Vec<usize> = (0..findings.len()).collect();
    order.sort_by_key(|&i| (findings[i].suppressed.is_some(), std::cmp::Reverse(sev_rank(findings[i].severity))));
    let mut is_new = vec![true; findings.len()];
    for i in order {
        let f = &findings[i];
        let Some(entries) = left.get_mut(&f.fingerprint()) else { continue };
        let fits = |e: &Known| !e.used && e.rank >= sev_rank(f.severity) && (!e.guarded || f.suppressed.is_some());
        let pick = (0..entries.len()).filter(|&j| fits(&entries[j])).min_by_key(|&j| (entries[j].rank, !entries[j].guarded));
        if let Some(j) = pick {
            entries[j].used = true;
            is_new[i] = false;
        }
    }
    findings.iter().zip(is_new).filter(|(_, n)| *n).map(|(f, _)| f.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(severity: &'static str, guarded: bool) -> Finding {
        Finding {
            rule: "AWI001",
            severity,
            title: String::new(),
            file: ".github/workflows/a.yml".to_string(),
            line: 5,
            message: "m".to_string(),
            path: Vec::new(),
            fix: String::new(),
            source: "github.event.issue.body".to_string(),
            notes: Vec::new(),
            suppressed: guarded.then(|| "checked".to_string()),
            confidence: "high",
            order: 0,
            anchor: String::new(),
        }
    }

    fn report(findings: &[Finding]) -> Baseline {
        let doc = serde_json::json!({"fingerprints": FINGERPRINTS, "findings": findings.iter().map(|f| f.to_json()).collect::<Vec<_>>()});
        parse(&doc.to_string(), "test").unwrap()
    }

    #[test]
    fn known_findings_are_left_out_by_count_severity_and_guard() {
        let base = report(&[finding("medium", false)]);
        assert_eq!(base.len(), 1);
        assert!(new_findings(&[finding("medium", false)], &base).is_empty());
        assert!(new_findings(&[finding("low", false)], &base).is_empty());
        // more severe than before
        assert_eq!(new_findings(&[finding("high", false)], &base).len(), 1);
        // a second copy: the high one is new, the medium one is the known one
        let two = new_findings(&[finding("medium", false), finding("high", false)], &base);
        assert_eq!(two.iter().map(|f| f.severity).collect::<Vec<_>>(), ["high"]);
        assert_eq!(new_findings(&[finding("medium", false), finding("medium", false)], &base).len(), 1);
        // the check that guarded it is gone
        let guarded = report(&[finding("medium", true)]);
        assert_eq!(new_findings(&[finding("medium", false)], &guarded).len(), 1);
        assert!(new_findings(&[finding("medium", true)], &guarded).is_empty());
        // a guarded copy does not take the entry an open finding needs
        let both = report(&[finding("high", true), finding("medium", false)]);
        assert!(new_findings(&[finding("high", true), finding("medium", false)], &both).is_empty());
    }

    #[test]
    fn unusable_baselines_are_errors() {
        assert!(parse("not json", "x").is_err());
        assert!(parse("{}", "x").is_err());
        assert!(parse(r#"{"fingerprints": 3, "findings": [{"rule": "AWI001", "severity": "high"}]}"#, "x").is_err());
        assert!(parse(r#"{"fingerprints": 3, "findings": [{"fingerprint": "00", "severity": "severe"}]}"#, "x").is_err());
        assert!(parse(r#"{"fingerprints": 3, "findings": []}"#, "x").unwrap().is_empty());
        // fingerprints of another scheme never match: better an error than a report full of "new"
        assert!(parse(r#"{"findings": []}"#, "x").is_err());
        assert!(parse(r#"{"fingerprints": 2, "findings": []}"#, "x").is_err());
    }

    #[test]
    fn anchors_name_the_job_and_the_line_but_not_its_number() {
        let dir = std::env::temp_dir().join(format!("agentsink-anchor-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("scripts")).unwrap();
        std::fs::write(dir.join("w.yml"), "jobs:\n  a:\n    steps:\n      - run: echo 12\n  b:\n    steps:\n      - run:   echo 7\n").unwrap();
        std::fs::write(dir.join("scripts/x.sh"), "eval \"$1\"\n").unwrap();
        let at = |file: &str, line: usize| {
            let mut f = finding("high", false);
            f.file = file.to_string();
            f.line = line;
            f.path = vec![crate::model::Hop { text: String::new(), file: "w.yml".to_string(), line: 7 }];
            f
        };
        let mut all = vec![at("w.yml", 4), at("w.yml", 7), at("scripts/x.sh", 1), at("gone.yml", 3)];
        set_anchors(&dir, &mut all);
        std::fs::remove_dir_all(&dir).ok();
        let anchors: Vec<&str> = all.iter().map(|f| f.anchor.as_str()).collect();
        assert_eq!(anchors, ["a\u{0}- run: echo 0", "b\u{0}- run:   echo 0", "b\u{0}eval \"$0\"", "b\u{0}"]);
    }
}
