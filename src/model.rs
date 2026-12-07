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
}

impl Finding {
    pub fn fingerprint(&self) -> String {
        format!("{}:{}:{}:{}", self.rule, self.file, self.line, self.source)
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
        })
    }
}
