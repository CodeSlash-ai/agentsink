use std::collections::BTreeSet;

pub const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

pub fn sev_rank(sev: &str) -> usize {
    SEVERITIES.iter().position(|s| *s == sev).unwrap_or(0)
}

pub fn sev_shift(sev: &str, by: i32) -> &'static str {
    let i = (sev_rank(sev) as i32 + by).clamp(0, SEVERITIES.len() as i32 - 1);
    SEVERITIES[i as usize]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hop {
    pub text: String,
    pub file: String,
    pub line: usize,
}

#[derive(Clone, Debug)]
pub struct Taint {
    /// The attacker-controlled field, e.g. github.event.issue.body
    pub source: String,
    /// Events on which it is live in this workflow
    pub events: BTreeSet<String>,
    pub hops: Vec<Hop>,
    pub via_agent: bool,
    /// Why an outsider cannot get this far, if they cannot
    pub guard: Option<String>,
}

impl Taint {
    pub fn then(&self, text: impl Into<String>, file: &str, line: usize) -> Taint {
        let mut t = self.clone();
        t.hops.push(Hop { text: text.into(), file: file.to_string(), line });
        t
    }
    pub fn then_agent(&self, text: impl Into<String>, file: &str, line: usize) -> Taint {
        let mut t = self.then(text, file, line);
        t.via_agent = true;
        t
    }
    fn key(&self) -> (&str, bool, bool) {
        (&self.source, self.via_agent, self.guard.is_some())
    }
}

/// Union of taint lists: one per (source, via_agent, guarded), shortest path kept, first-seen order.
pub fn merge<'a>(groups: impl IntoIterator<Item = &'a [Taint]>) -> Vec<Taint> {
    let mut out: Vec<Taint> = Vec::new();
    for group in groups {
        for t in group {
            match out.iter_mut().find(|o| o.key() == t.key()) {
                Some(cur) => {
                    if t.hops.len() < cur.hops.len() {
                        *cur = t.clone();
                    }
                }
                None => out.push(t.clone()),
            }
        }
    }
    out
}

pub fn merge2(a: &[Taint], b: &[Taint]) -> Vec<Taint> {
    merge([a, b])
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a, 64 bits, continued from `hash`.
fn fnv1a(mut hash: u64, bytes: &[u8]) -> u64 {
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// The text with the numbers that are line numbers taken out: `file.yml:12` and `line 12`.
fn without_line_numbers(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        let after_word = c == ' ' && (out.ends_with("line ") || out.ends_with("lines "));
        if (c == ':' || after_word) && chars.peek().map_or(false, |d| d.is_ascii_digit()) {
            while chars.peek().map_or(false, |d| d.is_ascii_digit()) {
                chars.next();
            }
            out.push('N');
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: &'static str,
    pub title: String,
    pub file: String,
    pub line: usize,
    pub message: String,
    pub path: Vec<Hop>,
    pub fix: String,
    pub source: String,
    pub notes: Vec<String>,
    pub suppressed: Option<String>,
    pub confidence: &'static str,
    /// Position of the workflow file that led here, among the files scanned: the earliest one
    /// wins when two reach the same finding, whichever thread got there first.
    pub order: usize,
    /// Where the scan first came to this finding (the workflow file's position, then how many
    /// findings that file had given before it), the same on any number of threads: it decides
    /// the order of findings that are otherwise level. Set by `Analyzer::keep`.
    pub first: (usize, usize),
    /// Where the sink is, in words that do not move with line numbers: the job it is in and the
    /// text of its line. Filled in from the files when the scan is over (`baseline::set_anchors`)
    /// and used only for the fingerprint.
    pub anchor: String,
}

impl Finding {
    /// What makes two findings of one scan the same finding: the line is part of it.
    pub fn dedup_key(&self) -> String {
        format!("{}:{}:{}:{}", self.rule, self.file, self.line, self.source)
    }
    /// Identity of a finding across two scans of a repository (`--baseline`). It leaves out line
    /// numbers, so a line added above does not make the finding a new one, and it leaves out the
    /// severity, which is compared separately. It holds what a pull request can change without
    /// changing the rule, file, source or message: the job the sink is in, the text of the sink's
    /// line, and what that job runs with. Two findings can still share it (the same line twice in
    /// one job), so a baseline is matched by count.
    pub fn fingerprint(&self) -> String {
        let power: Vec<&str> = self.notes.iter().filter(|n| n.starts_with("The job runs with:")).map(|n| n.as_str()).collect();
        let mut hash = FNV_OFFSET;
        for part in [
            self.rule,
            self.file.as_str(),
            self.source.as_str(),
            without_line_numbers(&self.message).as_str(),
            self.anchor.as_str(),
            power.join("\n").as_str(),
        ] {
            hash = fnv1a(hash, part.as_bytes());
            hash = fnv1a(hash, &[0]);
        }
        format!("{hash:016x}")
    }
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "rule": self.rule,
            "severity": self.severity,
            "confidence": self.confidence,
            "title": self.title,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "source": self.source,
            "path": self.path.iter().map(|h| serde_json::json!({"text": h.text, "file": h.file, "line": h.line})).collect::<Vec<_>>(),
            "fix": self.fix,
            "notes": self.notes,
            "suppressed": self.suppressed,
            "fingerprint": self.fingerprint(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(line: usize, message: &str) -> Finding {
        Finding {
            rule: "AWI002",
            severity: "high",
            title: String::new(),
            file: ".github/workflows/a.yml".to_string(),
            line,
            message: message.to_string(),
            path: Vec::new(),
            fix: String::new(),
            source: "github.event.issue.body".to_string(),
            notes: Vec::new(),
            suppressed: None,
            confidence: "high",
            order: 0,
            first: (0, 0),
            anchor: String::new(),
        }
    }

    #[test]
    fn fingerprint_ignores_lines_and_keeps_the_rest() {
        let a = finding(7, "run by `x` in scripts/a.sh:12, line 3");
        let b = finding(9, "run by `x` in scripts/a.sh:40, line 31");
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_eq!(a.fingerprint().len(), 16);
        assert_ne!(a.fingerprint(), finding(7, "run by `y` in scripts/a.sh:12, line 3").fingerprint());
        // a version in an action reference is not a line number
        assert_ne!(finding(1, "`a/b@v1` is pinned to a tag").fingerprint(), finding(1, "`a/b@v2` is pinned to a tag").fingerprint());
        assert_eq!(fnv1a(FNV_OFFSET, b"a"), 0xaf63_dc4c_8601_ec8c);
        // another job, another sink line, or a job with more to lose: another finding
        let mut moved = finding(7, "m");
        moved.anchor = "release\u{0}x".to_string();
        assert_ne!(moved.fingerprint(), finding(7, "m").fingerprint());
        let mut stronger = finding(7, "m");
        stronger.notes = vec!["The job runs with: token with write access to contents.".to_string()];
        assert_ne!(stronger.fingerprint(), finding(7, "m").fingerprint());
        let mut other_note = finding(7, "m");
        other_note.notes = vec!["Also reachable from: `x`".to_string()];
        assert_eq!(other_note.fingerprint(), finding(7, "m").fingerprint());
    }
}
