//! `--suggest`: for the remedies that can be written down mechanically, the lines to change.
//!
//! A suggestion is worked out from the finding and the workflow file as it is on disk, not from
//! the engine's state. It is only made when the result is known to be right: the trust check is
//! run through the same reading of `if:` the scan uses, and a pasted expression is only moved to
//! `env:` where the quoting around it is understood. Anything else gets no suggestion.

use crate::model::Finding;
use crate::yaml::{self, Y};
use crate::{expr, rx};
use std::collections::BTreeSet;
use std::path::Path;

/// Lines `line..line + remove.len()` (1-based) are replaced by `insert`. With nothing to remove,
/// `insert` goes in before `line`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edit {
    pub line: usize,
    pub remove: Vec<String>,
    pub insert: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Suggestion {
    /// trust-gate | env-indirection | pin-action | persist-credentials
    pub kind: &'static str,
    pub summary: String,
    pub file: String,
    pub line: usize,
    /// Changes that can be applied as they are, top to bottom.
    pub edits: Vec<Edit>,
    /// A line to adapt by hand, where the scan cannot know a value (a commit SHA).
    pub example: Vec<String>,
}

impl Suggestion {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": self.kind,
            "summary": self.summary,
            "file": self.file,
            "line": self.line,
            "edits": self.edits.iter().map(|e| serde_json::json!({"line": e.line, "remove": e.remove, "insert": e.insert})).collect::<Vec<_>>(),
            "example": self.example,
        })
    }
}

/// The text with the edits made. None when an edit does not fit the text it was made for.
pub fn apply(text: &str, edits: &[Edit]) -> Option<String> {
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let mut order: Vec<&Edit> = edits.iter().collect();
    order.sort_by_key(|e| std::cmp::Reverse(e.line));
    let mut above = usize::MAX;
    for e in order {
        let (from, to) = (e.line.checked_sub(1)?, e.line - 1 + e.remove.len());
        if to > lines.len() || to > above || lines[from..to] != e.remove[..] {
            return None;
        }
        above = from;
        lines.splice(from..to, e.insert.iter().cloned());
    }
    let mut out = lines.join(eol);
    if text.ends_with('\n') {
        out.push_str(eol);
    }
    Some(out)
}

/// The change that answers this finding, when there is one that is certain to be right.
pub fn suggest(root: &Path, f: &Finding) -> Option<Suggestion> {
    if f.suppressed.is_some() || f.line == 0 || !matches!(f.rule, "AWI001" | "AWI002" | "AWI103" | "AWI107") {
        return None;
    }
    // a file of another repository (`owner/name:path`) is not this repository's to change
    if f.file.contains(':') || !(f.file.ends_with(".yml") || f.file.ends_with(".yaml")) {
        return None;
    }
    let text = std::fs::read_to_string(root.join(&f.file)).ok()?;
    if text.contains('\t') {
        return None;
    }
    let doc = yaml::parse(&text)?;
    let lines: Vec<&str> = text.lines().collect();
    if f.line > lines.len() {
        return None;
    }
    let s = match f.rule {
        "AWI001" => trust_gate(f, &doc, &lines),
        "AWI002" => env_indirection(f, &doc, &lines),
        "AWI103" => pin_action(f, &lines),
        _ => persist_credentials(f, &doc, &lines),
    }?;
    // an edit that does not fit the file is a mistake here, not something to print
    apply(&text, &s.edits).map(|_| s)
}

// ---------------------------------------------------------------- reading the file by lines

fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

fn blank(line: &str) -> bool {
    let t = line.trim_start();
    t.is_empty() || t.starts_with('#')
}

/// Nothing after the colon but perhaps a comment: the value is a block on the lines below.
fn opens_block(rest: &str) -> bool {
    rest.is_empty() || rest.starts_with('#')
}

/// `key:` at the start of the line, perhaps as the first key of a list item. Gives the column the
/// key starts at and what follows the colon.
fn key_at<'a>(line: &'a str, key: &str) -> Option<(usize, &'a str)> {
    let mut col = indent(line);
    let mut rest = &line[col..];
    if let Some(after) = rest.strip_prefix('-') {
        let gap = indent(after);
        if gap == 0 {
            return None;
        }
        col += 1 + gap;
        rest = &after[gap..];
    }
    let after = rest.strip_prefix(key)?.strip_prefix(':')?;
    if !(after.is_empty() || after.starts_with(' ')) {
        return None;
    }
    Some((col, after.trim()))
}

/// First and one-past-last line (0-based) of the mapping that has a key at column `col` on line `at`.
fn mapping_extent(lines: &[&str], at: usize, col: usize) -> (usize, usize) {
    let item_start = |l: &str| l[indent(l)..].starts_with('-') && key_col(l) == Some(col);
    let mut start = at;
    while !item_start(lines[start]) && start > 0 {
        let above = lines[start - 1];
        if !blank(above) && indent(above) < col && !item_start(above) {
            break;
        }
        start -= 1;
    }
    let mut end = at + 1;
    while end < lines.len() && (blank(lines[end]) || indent(lines[end]) >= col) {
        end += 1;
    }
    (start, end)
}

/// Column of the first key on a line, counting a leading `- `.
fn key_col(line: &str) -> Option<usize> {
    let lead = indent(line);
    match line[lead..].strip_prefix('-') {
        Some(after) if indent(after) > 0 => Some(lead + 1 + indent(after)),
        Some(_) => None,
        None => Some(lead),
    }
}

/// Line of `key` among the keys of the mapping at column `col`, and what follows its colon.
fn find_key<'a>(lines: &[&'a str], extent: (usize, usize), col: usize, key: &str) -> Option<(usize, &'a str)> {
    (extent.0..extent.1).find_map(|i| match key_at(lines[i], key) {
        Some((c, rest)) if c == col => Some((i, rest)),
        _ => None,
    })
}

/// Where the first entry of the block under line `at` is, and how far it is indented.
fn first_child(lines: &[&str], at: usize, col: usize) -> Option<(usize, usize)> {
    let i = (at + 1..lines.len()).find(|&i| !blank(lines[i]))?;
    let lead = indent(lines[i]);
    (lead > col && !lines[i][lead..].starts_with('-')).then_some((i, lead))
}

/// Is the value that starts on line `at` over by the next line?
fn one_line(lines: &[&str], at: usize, col: usize) -> bool {
    match (at + 1..lines.len()).find(|&i| !blank(lines[i])) {
        Some(i) => indent(lines[i]) <= col,
        None => true,
    }
}

/// A value that YAML reads back unchanged when written after `key: ` without quotes.
fn plain_safe(value: &str) -> bool {
    !value.contains(": ") && !value.contains(" #") && !value.contains('\n') && !value.ends_with(':') && value == value.trim()
}

// ---------------------------------------------------------------- (1) a trust check on the job

/// Where each event says how the person who wrote the text stands to the repository.
fn association(event: &str) -> Option<&'static str> {
    Some(match event {
        "issue_comment" | "pull_request_review_comment" => "github.event.comment.author_association",
        "issues" => "github.event.issue.author_association",
        "pull_request_target" | "pull_request" => "github.event.pull_request.author_association",
        "pull_request_review" => "github.event.review.author_association",
        _ => return None,
    })
}

fn triggers(doc: &Y) -> BTreeSet<String> {
    match doc.get("on") {
        Y::Str(s) => [s.s.clone()].into_iter().collect(),
        Y::Seq(items, _) => items.iter().map(|e| e.text().to_string()).collect(),
        Y::Map(m) => m.iter().map(|(k, _)| k.clone()).collect(),
        _ => BTreeSet::new(),
    }
}

/// On a comment or review, where the author of the issue or pull request under it is found.
fn item_author(event: &str) -> Option<&'static str> {
    Some(match event {
        "issue_comment" => "github.event.issue.author_association",
        "pull_request_review" | "pull_request_review_comment" => "github.event.pull_request.author_association",
        _ => return None,
    })
}

/// Did whoever commented write all the text this finding is about? A source such as the issue's
/// body, or text fetched while the job runs, was written by the author of the issue instead, and
/// an agent action that reads the thread itself reads that author's text too.
fn commenter_wrote(f: &Finding) -> bool {
    sources(f).iter().all(|s| {
        s.starts_with("github.event.comment") || s.starts_with("github.event.review")
    })
}

/// The condition that lets only owners, members and collaborators through on these triggers, and
/// leaves the triggers an outsider cannot fire as they were. With `author_too`, a comment or
/// review also needs the issue or pull request under it to be one of theirs.
fn gate_for(triggers: &BTreeSet<String>, author_too: bool) -> Option<String> {
    let trusted = |who: &str| format!("contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), {who})");
    let check = |event: &str| {
        let who = trusted(association(event)?);
        match item_author(event) {
            Some(author) if author_too => Some(format!("{who} && {}", trusted(author))),
            _ => Some(who),
        }
    };
    if triggers.iter().any(|t| t == "workflow_call" || t.is_empty()) || !triggers.iter().any(|t| expr::is_external(t)) {
        return None;
    }
    if triggers.len() == 1 {
        return check(triggers.iter().next()?);
    }
    let mut branches = Vec::new();
    for t in triggers {
        if expr::is_external(t) {
            branches.push(format!("(github.event_name == '{t}' && {})", check(t)?));
        } else {
            branches.push(format!("github.event_name == '{t}'"));
        }
    }
    Some(branches.join(" || "))
}

/// An `if:` value without the `${{ }}` around it. None when it is not one whole expression.
fn condition(value: &str) -> Option<String> {
    let v = value.trim();
    let inner = match v.strip_prefix("${{").and_then(|r| r.strip_suffix("}}")) {
        Some(i) => i.trim(),
        None => v,
    };
    (!inner.is_empty() && !inner.contains("${{") && !inner.contains("}}") && !inner.contains('\n')).then(|| inner.to_string())
}

/// Every source of this finding, the ones it lists as "also reachable from" included.
fn sources(f: &Finding) -> Vec<String> {
    let mut all = vec![f.source.clone()];
    for n in f.notes.iter().filter(|n| n.starts_with("Also reachable from:")) {
        all.extend(n.split('`').skip(1).step_by(2).map(|s| s.to_string()));
    }
    all
}

/// Is all the text of this finding written by the people the triggering event names (whoever
/// opened the issue or pull request, or commented)? Text a job collects on a timer, the logs of
/// other runs, artifacts and upstream release notes are not: a check on the event's author says
/// nothing about them.
fn written_by_the_event(f: &Finding, timer_or_manual: bool) -> bool {
    let fetched = [
        "issue, pull request or comment text read by",
        "issue or pull request text fetched with",
        "issue or pull request the agent is pointed at",
        "issue or pull request text the agent fetches itself",
        "files of the pull request's branch",
    ];
    let logs = f.path.iter().any(|h| h.text.contains("--log") || h.text.contains("logs of"));
    !logs
        && sources(f).iter().all(|s| {
            s.starts_with("github.event.") || s == "github.head_ref" || (!timer_or_manual && fetched.iter().any(|p| s.starts_with(p)))
        })
}

fn trust_gate(f: &Finding, doc: &Y, lines: &[&str]) -> Option<Suggestion> {
    let jobs = doc.get("jobs").as_map()?;
    let (id, job) = jobs.iter().filter(|(_, j)| j.as_map().is_some() && j.line() > 0 && j.line() <= f.line).max_by_key(|(_, j)| j.line())?;
    // the job's first key, and the job's own name on the line above it
    let first = job.line() - 1;
    let col = indent(lines[first]);
    let name_line = (0..first).rev().find(|&i| !blank(lines[i]))?;
    match key_at(lines[name_line], id) {
        Some((c, rest)) if c < col && opens_block(rest) => {}
        _ => return None,
    }
    if key_col(lines[first]) != Some(col) {
        return None;
    }
    let extent = (first, mapping_extent(lines, first, col).1);
    if f.line > extent.1 {
        return None;
    }
    let triggers = triggers(doc);
    if !written_by_the_event(f, triggers.iter().any(|t| !expr::is_external(t))) {
        return None;
    }
    let commented: BTreeSet<String> = triggers.iter().filter(|t| item_author(t).is_some()).cloned().collect();
    let author_too = !commented.is_empty() && !commenter_wrote(f);
    let gate = gate_for(&triggers, author_too)?;
    let (merged, edit) = match find_key(lines, extent, col, "if") {
        Some((at, rest)) => {
            let value = job.get("if").as_ystr().filter(|v| !v.block && v.line == at + 1)?;
            if rest.starts_with('|') || rest.starts_with('>') || !one_line(lines, at, col) {
                return None;
            }
            let old = condition(&value.s)?;
            let gate = if gate.contains(" || ") || gate.contains(" && ") { format!("({gate})") } else { gate };
            let merged = format!("({old}) && {gate}");
            let line = format!("{}if: {merged}", " ".repeat(col));
            (merged, Edit { line: at + 1, remove: vec![lines[at].to_string()], insert: vec![line] })
        }
        None => {
            if !matches!(job.get("if"), Y::Null) {
                return None;
            }
            let line = format!("{}if: {gate}", " ".repeat(col));
            (gate, Edit { line: first + 1, remove: Vec::new(), insert: vec![line] })
        }
    };
    // only a condition the scan itself reads as a trust check
    if !plain_safe(&merged) || expr::trust_gate(&merged, &triggers).is_none() {
        return None;
    }
    if author_too && !commented.is_subset(&expr::author_gated_events(&merged, &triggers)) {
        return None;
    }
    let who = if author_too {
        "; on a comment or review that means both its writer and the author of the issue or pull request under it, whose text the agent reads too"
    } else {
        ""
    };
    Some(Suggestion {
        kind: "trust-gate",
        summary: format!("let only owners, members and collaborators of the repository start the job `{id}`{who}"),
        file: f.file.clone(),
        line: edit.line,
        edits: vec![edit],
        example: Vec::new(),
    })
}

// ---------------------------------------------------------------- (2) through env, not pasted

/// A `run:` or github-script `script:` value in the file.
struct Script<'a> {
    step: &'a Y,
    line: usize,
    js: bool,
    posix: bool,
}

fn posix_shell(shell: &str) -> bool {
    let first = shell.split_whitespace().next().unwrap_or("");
    matches!(first, "bash" | "sh")
}

fn scripts<'a>(y: &'a Y, posix: bool, out: &mut Vec<Script<'a>>) {
    match y {
        Y::Map(m) => {
            let mut posix = posix;
            let mut runner = Vec::new();
            y.get("runs-on").strings(&mut runner);
            if runner.iter().any(|r| r.to_lowercase().contains("windows") || r.contains("${{")) {
                posix = false;
            }
            let default = y.get("defaults").get("run").get("shell").text();
            if !default.is_empty() {
                posix = posix_shell(default);
            }
            if let Some(run) = y.get("run").as_ystr() {
                let shell = y.get("shell").text();
                out.push(Script { step: y, line: run.line, js: false, posix: if shell.is_empty() { posix } else { posix_shell(shell) } });
            }
            if y.get("uses").text().to_lowercase().starts_with("actions/github-script@") {
                if let Some(script) = y.get("with").get("script").as_ystr() {
                    out.push(Script { step: y, line: script.line, js: true, posix: false });
                }
            }
            m.iter().for_each(|(_, v)| scripts(v, posix, out));
        }
        Y::Seq(items, _) => items.iter().for_each(|v| scripts(v, posix, out)),
        _ => {}
    }
}

/// What surrounds a pasted expression, as far as it decides how a variable is written there.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Around {
    /// Shell: a word of its own. JavaScript: code, where the pasted text was the program.
    Bare,
    /// Inside a double-quoted shell string.
    Double,
    /// The expression is all there is between two quotes (JavaScript, or single quotes in shell).
    WholeString,
    /// Part of a string in these quotes (JavaScript, or single quotes in shell).
    InString(char),
    /// Part of a JavaScript template.
    InTemplate,
    Comment,
    /// Not something to rewrite by rule.
    Unclear,
}

/// One `${{ }}` in the script: where it is, what it says, and how to write a variable in its place.
struct Paste {
    start: usize,
    end: usize,
    body: String,
    around: Around,
}

fn expression_end(text: &[char], at: usize) -> Option<usize> {
    (at + 3..text.len().saturating_sub(1)).find(|&i| text[i] == '}' && text[i + 1] == '}').map(|i| i + 2)
}

fn starts(text: &[char], at: usize, what: &str) -> bool {
    what.chars().enumerate().all(|(i, c)| text.get(at + i) == Some(&c))
}

/// Commands that read their arguments as a program or as arithmetic: a variable there is still code.
fn runs_its_arguments(line: &str) -> bool {
    rx!(r"\beval\b|\bsource\b|\bxargs\b|\bexec\b|\bssh\b|\bsudo\b|\btrap\b|\s-[a-zA-Z]*[ce]\b|\s-(?:eq|ne|lt|le|gt|ge)\s|\(\(|\$\[|\blet\b|\bdeclare\b|\bawk\b|\bsed\b|\bjq\b|\bperl\b|\s--?(?:q|template|filter|query|expr|expression|command|exec)\b|\|\s*(?:(?:ba|z|da|k)?sh|python\d?|node|ruby)\b").is_match(line)
}

/// Is the word that starts at `word` the command of its command line, not an argument? Text
/// there is run whether it is pasted or comes from a variable.
fn command_position(text: &[char], word: usize) -> bool {
    let line_start = (0..word).rev().find(|&j| text[j] == '\n').map_or(0, |j| j + 1);
    let before: String = text[line_start..word].iter().collect();
    let command = before.rsplit(|c| matches!(c, ';' | '|' | '&' | '(' | '{')).next().unwrap_or("");
    command.split_whitespace().all(|w| {
        matches!(w, "if" | "then" | "else" | "elif" | "do" | "while" | "until" | "!" | "time") || rx!(r"^[A-Za-z_][A-Za-z0-9_]*=").is_match(w)
    })
}

/// Commands that start another command from their arguments, or read an argument as a program
/// in their own language.
const RUNS_ITS_ARGUMENT: [&str; 26] = [
    "watch", "env", "timeout", "nohup", "nice", "time", "exec", "command", "xargs", "sudo", "setsid", "flock", "stdbuf", "chroot", "ssh",
    "su", "psql", "mysql", "sqlite3", "jq", "sed", "awk", "perl", "ruby", "php", "find",
];

/// Is the command that the text before a paste belongs to one that runs its arguments?
fn wraps_a_command(before: &str) -> bool {
    let command = before.rsplit(|c| matches!(c, ';' | '|' | '&' | '(' | '{')).next().unwrap_or("");
    let word = command.split_whitespace().find(|w| {
        !matches!(*w, "if" | "then" | "else" | "elif" | "do" | "while" | "until" | "!") && !rx!(r"^[A-Za-z_][A-Za-z0-9_]*=").is_match(w)
    });
    let name = word.unwrap_or("").trim_matches(|c| c == '"' || c == '\'' || c == '\\');
    RUNS_ITS_ARGUMENT.contains(&name.rsplit('/').next().unwrap_or(""))
}

/// Second look at what the first pass took for a plain argument: the rest of its line may hand
/// it to a shell, and the word it is in may be the command itself.
fn recheck_shell(text: &[char], pastes: &mut [Paste]) {
    for p in pastes.iter_mut().filter(|p| !matches!(p.around, Around::Unclear | Around::Comment)) {
        let line_start = (0..p.start).rev().find(|&j| text[j] == '\n').map_or(0, |j| j + 1);
        let line_end = (p.end..text.len()).find(|&j| text[j] == '\n').unwrap_or(text.len());
        let line: String = text[line_start..line_end].iter().collect();
        let word = (line_start..p.start).rev().find(|&j| text[j].is_whitespace() || matches!(text[j], ';' | '|' | '&' | '(' | '{')).map_or(line_start, |j| j + 1);
        let assigned = rx!(r"^[A-Za-z_][A-Za-z0-9_]*=").is_match(&text[word..p.start].iter().collect::<String>());
        let before: String = text[line_start..p.start].iter().collect();
        if runs_its_arguments(&line) || wraps_a_command(&before) || (!assigned && command_position(text, word)) {
            p.around = Around::Unclear;
        }
    }
}

fn shell_pastes(text: &[char]) -> Vec<Paste> {
    let mut out = Vec::new();
    // what the position is nested in: true = a double-quoted string, false = `$( ... )` or `( ... )`
    let mut stack: Vec<bool> = Vec::new();
    // from a here-document or a backquote on, words are not what they look like line by line
    let mut unclear = false;
    let (mut i, mut command_start) = (0usize, 0usize);
    let body = |a: usize, b: usize| text[a + 3..b - 2].iter().collect::<String>().trim().to_string();
    while i < text.len() {
        let c = text[i];
        let quoted = stack.last() == Some(&true);
        if c == '\n' && stack.is_empty() {
            command_start = i + 1;
        }
        if starts(text, i, "${{") {
            let Some(end) = expression_end(text, i) else { break };
            let command: String = text[command_start..i].iter().collect();
            let around = if unclear || runs_its_arguments(&command) {
                Around::Unclear
            } else if quoted {
                Around::Double
            } else {
                Around::Bare
            };
            out.push(Paste { start: i, end, body: body(i, end), around });
            i = end;
            continue;
        }
        if quoted {
            match c {
                '\\' => i += 1,
                '"' => {
                    stack.pop();
                }
                '`' => unclear = true,
                '$' if starts(text, i, "$(") => {
                    stack.push(false);
                    i += 1;
                }
                _ => {}
            }
            i += 1;
            continue;
        }
        match c {
            '\\' => i += 1,
            '\'' => {
                // nothing is special in single quotes: a variable there has to step outside them
                let open = i;
                let mut inside: Vec<(usize, usize)> = Vec::new();
                i += 1;
                while i < text.len() && text[i] != '\'' {
                    if starts(text, i, "${{") {
                        let Some(end) = expression_end(text, i) else { return out };
                        inside.push((i, end));
                        i = end;
                    } else {
                        i += 1;
                    }
                }
                let command: String = text[command_start..open].iter().collect();
                let clear = i < text.len() && !unclear && !runs_its_arguments(&command);
                for (a, b) in inside {
                    if !clear {
                        out.push(Paste { start: a, end: b, body: body(a, b), around: Around::Unclear });
                    } else if a == open + 1 && b == i {
                        out.push(Paste { start: open, end: i + 1, body: body(a, b), around: Around::WholeString });
                    } else {
                        out.push(Paste { start: a, end: b, body: body(a, b), around: Around::InString('\'') });
                    }
                }
            }
            '"' => stack.push(true),
            '(' => stack.push(false),
            ')' => {
                if stack.last() == Some(&false) {
                    stack.pop();
                }
            }
            '#' if i == 0 || text[i - 1].is_whitespace() => {
                // a comment runs to the end of the line; what is pasted there is still pasted
                while i < text.len() && text[i] != '\n' {
                    if starts(text, i, "${{") {
                        let Some(end) = expression_end(text, i) else { return out };
                        out.push(Paste { start: i, end, body: body(i, end), around: if unclear { Around::Unclear } else { Around::Comment } });
                        i = end;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            '<' if starts(text, i, "<<<") => i += 2,
            '<' if starts(text, i, "<<") => unclear = true,
            '`' => unclear = true,
            _ => {}
        }
        i += 1;
    }
    recheck_shell(text, &mut out);
    out
}

fn js_pastes(text: &[char]) -> Vec<Paste> {
    let mut out = Vec::new();
    // template nesting: true = inside a template's text, false = inside code (`${ ... }` or the top)
    let mut stack: Vec<(bool, usize)> = vec![(false, 0)];
    let mut i = 0;
    let body = |a: usize, b: usize| text[a + 3..b - 2].iter().collect::<String>().trim().to_string();
    while i < text.len() {
        let c = text[i];
        let in_template = stack.last().map_or(false, |f| f.0);
        if starts(text, i, "${{") {
            let Some(end) = expression_end(text, i) else { break };
            let around = if !in_template {
                Around::Bare
            } else if stack.len() == 2 && stack[1].1 == i && text.get(end) == Some(&'`') {
                Around::WholeString
            } else {
                Around::InTemplate
            };
            if around == Around::WholeString {
                // the quotes go too, and the template is over
                out.push(Paste { start: i - 1, end: end + 1, body: body(i, end), around });
                stack.pop();
                i = end + 1;
            } else {
                out.push(Paste { start: i, end, body: body(i, end), around });
                i = end;
            }
            continue;
        }
        if in_template {
            match c {
                '\\' => i += 1,
                '`' => {
                    stack.pop();
                }
                '$' if starts(text, i, "${") => {
                    stack.push((false, 0));
                    i += 1;
                }
                _ => {}
            }
            i += 1;
            continue;
        }
        match c {
            '`' => stack.push((true, i + 1)),
            '{' => {
                if let Some(top) = stack.last_mut() {
                    top.1 += 1;
                }
            }
            '}' => {
                let depth = stack.last().map_or(0, |f| f.1);
                if depth == 0 && stack.len() > 1 {
                    stack.pop();
                } else if let Some(top) = stack.last_mut() {
                    top.1 = depth.saturating_sub(1);
                }
            }
            '\'' | '"' => {
                // a string in quotes ends on its line
                let open = i;
                let mut j = i + 1;
                let mut inside: Vec<(usize, usize)> = Vec::new();
                while j < text.len() && text[j] != c && text[j] != '\n' {
                    if starts(text, j, "${{") {
                        let Some(end) = expression_end(text, j) else { return out };
                        inside.push((j, end));
                        j = end;
                    } else if text[j] == '\\' {
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                let closed = text.get(j) == Some(&c);
                for (a, b) in inside {
                    if !closed {
                        out.push(Paste { start: a, end: b, body: body(a, b), around: Around::Unclear });
                    } else if a == open + 1 && b == j {
                        out.push(Paste { start: open, end: j + 1, body: body(a, b), around: Around::WholeString });
                    } else {
                        out.push(Paste { start: a, end: b, body: body(a, b), around: Around::InString(c) });
                    }
                }
                i = j;
            }
            '/' if starts(text, i, "//") => {
                while i < text.len() && text[i] != '\n' {
                    if starts(text, i, "${{") {
                        let Some(end) = expression_end(text, i) else { return out };
                        out.push(Paste { start: i, end, body: body(i, end), around: Around::Comment });
                        i = end;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            '/' if starts(text, i, "/*") => {
                while i < text.len() && !starts(text, i, "*/") {
                    if starts(text, i, "${{") {
                        let Some(end) = expression_end(text, i) else { return out };
                        out.push(Paste { start: i, end, body: body(i, end), around: Around::Comment });
                        i = end;
                    } else {
                        i += 1;
                    }
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// Expressions that are fixed for the run, or are secrets: nobody outside chooses their text.
fn fixed_value(body: &str) -> bool {
    rx!(r"^(?:secrets\.[\w-]+|github\.(?:token|repository|repository_owner|sha|run_id|run_number|run_attempt|workspace|server_url|api_url|event_name|job|workflow)|runner\.[\w-]+|github\.event\.(?:issue|pull_request|discussion)\.number|github\.event\.number)$").is_match(body)
}

/// A name for the variable that carries `body`: the last word of the expression, in capitals.
fn variable_name(body: &str, taken: &dyn Fn(&str) -> bool) -> String {
    let word = rx!(r"[A-Za-z_][A-Za-z0-9_-]*").find_all(body).last().map(|m| m.as_str().to_string()).unwrap_or_default();
    let mut name: String = word.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    let reserved = ["PATH", "HOME", "CI", "USER", "SHELL", "PWD", "LANG", "TERM", "TMPDIR", "IFS", "HOSTNAME", "NODE_OPTIONS", ""];
    if reserved.contains(&name.as_str()) || ["GITHUB_", "RUNNER_", "ACTIONS_", "INPUT_"].iter().any(|p| name.starts_with(p)) {
        name = format!("STEP_{name}").trim_end_matches('_').to_string();
    }
    let base = name.clone();
    let mut n = 1;
    while taken(&name) {
        n += 1;
        name = format!("{base}_{n}");
    }
    name
}

fn has_word(text: &str, word: &str) -> bool {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(word).any(|(i, _)| {
        !text[..i].chars().next_back().map_or(false, is_word) && !text[i + word.len()..].chars().next().map_or(false, is_word)
    })
}

fn env_indirection(f: &Finding, doc: &Y, lines: &[&str]) -> Option<Suggestion> {
    let mut all = Vec::new();
    scripts(doc, true, &mut all);
    let site = all.iter().filter(|s| s.line > 0 && s.line <= f.line).max_by_key(|s| s.line)?;
    let key = if site.js { "script" } else { "run" };
    let at = site.line - 1;
    let (col, rest) = key_at(lines[at], key)?;
    if !site.js && !site.posix {
        return None;
    }
    // the script: a block below the key, or the rest of the key's own line
    // a folded block (`>`) joins its lines, so its commands are not the lines of the file
    if rest.starts_with('>') {
        return None;
    }
    let block = rest.starts_with('|');
    let (first, last) = if block {
        let end = (at + 1..lines.len()).find(|&i| !lines[i].trim().is_empty() && indent(lines[i]) <= col).unwrap_or(lines.len());
        (at + 1, end)
    } else {
        if rest.starts_with('\'') || rest.starts_with('"') || rest.is_empty() || !one_line(lines, at, col) {
            return None;
        }
        (at, at + 1)
    };
    if f.line - 1 < first || f.line - 1 >= last {
        return None;
    }
    // offsets below are in characters of the script text, which starts where the block does
    let skip = if block { 0 } else { lines[at][..rest.as_ptr() as usize - lines[at].as_ptr() as usize].chars().count() };
    let mut text: Vec<char> = Vec::new();
    let mut line_starts = Vec::new();
    for (n, l) in lines[first..last].iter().enumerate() {
        line_starts.push(text.len());
        text.extend(l.chars().skip(if n == 0 { skip } else { 0 }));
        text.push('\n');
    }
    let line_of = |offset: usize| line_starts.iter().rposition(|s| *s <= offset).unwrap_or(0);
    let script_text: String = text.iter().collect();
    // a script that starts programs or evaluates text may do so with the variable as well, and a
    // step that writes the environment file hands the text on: moving the paste would not end it
    let hands_on = if site.js {
        rx!(r"\bexec|\bspawn|\beval\s*\(|\bFunction\s*\(|child_process|\$\x60|\bvm\.").is_match(&script_text)
    } else {
        rx!(r"GITHUB_ENV|GITHUB_PATH|BASH_ENV").is_match(&script_text)
    };
    if hands_on {
        return None;
    }
    let pastes = if site.js { js_pastes(&text) } else { shell_pastes(&text) };
    let wanted: BTreeSet<&str> =
        pastes.iter().filter(|p| first + line_of(p.start) == f.line - 1 && !fixed_value(&p.body)).map(|p| p.body.as_str()).collect();
    if wanted.is_empty() {
        return None;
    }
    // the step's own keys, and the variables it already sets
    let anchor_key = if site.js { "uses" } else { "run" };
    let step_col = if site.js { key_col(lines[site.step.get("uses").line().checked_sub(1)?])? } else { col };
    let anchor = if site.js { site.step.get("uses").line() - 1 } else { at };
    key_at(lines[anchor], anchor_key).filter(|(c, _)| *c == step_col)?;
    let extent = mapping_extent(lines, anchor, step_col);
    let env = site.step.get("env");
    let mut names: Vec<(String, String, bool)> = Vec::new(); // expression, variable, already set
    for body in &wanted {
        if body.contains('\n') || !plain_safe(&format!("${{{{ {body} }}}}")) {
            return None;
        }
        let already = env.as_map().and_then(|m| {
            m.iter().find(|(_, v)| condition(v.text()).as_deref() == Some(*body) && v.text().trim().starts_with("${{")).map(|(k, _)| k.clone())
        });
        let name = match already {
            Some(n) => (n, true),
            None => {
                let taken = |n: &str| env.as_map().map_or(false, |m| m.has(n)) || names.iter().any(|x| x.1 == n) || has_word(&script_text, n);
                (variable_name(body, &taken), false)
            }
        };
        names.push((body.to_string(), name.0, name.1));
    }
    // every place the script pastes one of those expressions
    let mut changed: Vec<Vec<char>> = lines[first..last].iter().map(|l| l.chars().collect()).collect();
    let mut touched: BTreeSet<usize> = BTreeSet::new();
    for p in pastes.iter().rev() {
        let Some((_, name, _)) = names.iter().find(|n| n.0 == p.body) else { continue };
        let with = match (site.js, p.around) {
            (false, Around::Bare) => format!("\"${name}\""),
            (false, Around::Double) => format!("${{{name}}}"),
            (false, Around::Comment) => format!("${name}"),
            (false, Around::WholeString) => format!("\"${name}\""),
            (false, Around::InString(_)) => format!("'\"${name}\"'"),
            (true, Around::WholeString) | (true, Around::Comment) => format!("process.env.{name}"),
            (true, Around::InString(q)) => format!("{q} + process.env.{name} + {q}"),
            (true, Around::InTemplate) => format!("${{process.env.{name}}}"),
            _ => return None,
        };
        let n = line_of(p.start);
        if line_of(p.end - 1) != n {
            return None;
        }
        let shift = if n == 0 { skip } else { 0 };
        let (a, b) = (p.start - line_starts[n] + shift, p.end - line_starts[n] + shift);
        changed[n].splice(a..b, with.chars());
        touched.insert(n);
    }
    let mut edits: Vec<Edit> = Vec::new();
    let new_line = |n: usize| changed[n].iter().collect::<String>();
    // the variables: under the step's `env:`, or in a new one above the key the script hangs from
    let fresh: Vec<String> = names.iter().filter(|n| !n.2).map(|(body, name, _)| format!("{name}: ${{{{ {body} }}}}")).collect();
    let mut anchor_done = false;
    if !fresh.is_empty() {
        match find_key(lines, extent, step_col, "env") {
            Some((env_at, env_rest)) => {
                if !opens_block(env_rest) || env.as_map().is_none() {
                    return None;
                }
                let (child, lead) = first_child(lines, env_at, step_col)?;
                edits.push(Edit { line: child + 1, remove: Vec::new(), insert: fresh.iter().map(|l| format!("{}{l}", " ".repeat(lead))).collect() });
            }
            None => {
                if !matches!(env, Y::Null) {
                    return None;
                }
                // `env:` takes the place of the anchor key, which moves down a line with its value
                let lead = &lines[anchor][..step_col];
                let mut insert = vec![format!("{lead}env:")];
                insert.extend(fresh.iter().map(|l| format!("{}{l}", " ".repeat(step_col + 2))));
                let own = if !block && !site.js { new_line(0) } else { lines[anchor].to_string() };
                if lead.trim().is_empty() && (block || site.js) {
                    edits.push(Edit { line: anchor + 1, remove: Vec::new(), insert });
                } else {
                    let value = own.chars().skip(step_col).collect::<String>();
                    if !block && !site.js {
                        let written = value.strip_prefix("run:").map(|v| v.trim().to_string()).unwrap_or_default();
                        if written.starts_with('"') || written.starts_with('\'') || !plain_safe(&written) {
                            return None;
                        }
                    }
                    insert.push(format!("{}{value}", " ".repeat(step_col)));
                    edits.push(Edit { line: anchor + 1, remove: vec![lines[anchor].to_string()], insert });
                    anchor_done = !block && !site.js;
                }
            }
        }
    }
    for n in touched {
        if anchor_done && first + n == anchor {
            continue;
        }
        let line = new_line(n);
        if !block {
            let written = line.chars().skip(col + key.len() + 1).collect::<String>();
            let written = written.trim();
            if written.is_empty() || written.starts_with('"') || written.starts_with('\'') || !plain_safe(written) {
                return None;
            }
        }
        edits.push(Edit { line: first + n + 1, remove: vec![lines[first + n].to_string()], insert: vec![line] });
    }
    edits.sort_by_key(|e| e.line);
    let how = if site.js { "`process.env`" } else { "a quoted variable" };
    Some(Suggestion {
        kind: "env-indirection",
        summary: format!("pass the text through `env:` and read it as {how}, so it is never part of the script; it is still text an outsider shaped, so check it before acting on it"),
        file: f.file.clone(),
        line: f.line,
        edits,
        example: Vec::new(),
    })
}

// ---------------------------------------------------------------- (3) pin the action

fn pin_action(f: &Finding, lines: &[&str]) -> Option<Suggestion> {
    let line = lines[f.line - 1];
    let (col, rest) = key_at(line, "uses")?;
    let uses = rest.split(" #").next().unwrap_or("").trim().trim_matches(|c| c == '"' || c == '\'');
    let (action, reference) = uses.rsplit_once('@')?;
    if action.is_empty() || reference.is_empty() || uses.contains(' ') || uses.contains("${{") {
        return None;
    }
    Some(Suggestion {
        kind: "pin-action",
        summary: format!("pin `{action}` to the full commit SHA that `{reference}` points to; the scan does not look it up, so the line below leaves its place open"),
        file: f.file.clone(),
        line: f.line,
        edits: Vec::new(),
        example: vec![format!("{}uses: {action}@<full commit SHA> # {reference}", &line[..col])],
    })
}

// ---------------------------------------------------------------- (4) checkout keeps no token

fn steps_at<'a>(y: &'a Y, line: usize, out: &mut Vec<&'a Y>) {
    match y {
        Y::Map(m) => {
            if y.get("uses").line() == line {
                out.push(y);
            }
            m.iter().for_each(|(_, v)| steps_at(v, line, out));
        }
        Y::Seq(items, _) => items.iter().for_each(|v| steps_at(v, line, out)),
        _ => {}
    }
}

/// The steps that come after `step` in the list it is in.
fn later_steps<'a>(y: &'a Y, step: &Y) -> Option<&'a [Y]> {
    match y {
        Y::Map(m) => m.iter().find_map(|(_, v)| later_steps(v, step)),
        Y::Seq(items, _) => match items.iter().position(|i| std::ptr::eq(i, step)) {
            Some(at) => Some(&items[at + 1..]),
            None => items.iter().find_map(|v| later_steps(v, step)),
        },
        _ => None,
    }
}

/// Does this step push with the credentials the checkout left behind?
fn pushes(step: &Y) -> bool {
    let uses = step.get("uses").text().to_lowercase();
    let actions = ["stefanzweifel/git-auto-commit-action", "ad-m/github-push-action", "peter-evans/create-pull-request", "endbug/add-and-commit"];
    let mut text = Vec::new();
    step.strings(&mut text);
    actions.iter().any(|a| uses.starts_with(a)) || text.iter().any(|t| rx!(r"\bgit\b[^\n;|&]*\bpush\b").is_match(t))
}

fn persist_credentials(f: &Finding, doc: &Y, lines: &[&str]) -> Option<Suggestion> {
    let mut found = Vec::new();
    steps_at(doc, f.line, &mut found);
    let step = match found[..] {
        [one] => one,
        _ => return None,
    };
    // a later `git push` in the job works because the token is still there
    if later_steps(doc, step)?.iter().any(pushes) {
        return None;
    }
    let at = f.line - 1;
    let (col, rest) = key_at(lines[at], "uses")?;
    if !rest.to_lowercase().trim_matches(|c| c == '"' || c == '\'').starts_with("actions/checkout") {
        return None;
    }
    let extent = mapping_extent(lines, at, col);
    let edit = match find_key(lines, extent, col, "with") {
        Some((with_at, with_rest)) => {
            let with = step.get("with").as_map()?;
            if !opens_block(with_rest) {
                return None;
            }
            let (child, lead) = first_child(lines, with_at, col)?;
            let setting = format!("{}persist-credentials: false", " ".repeat(lead));
            if with.has("persist-credentials") {
                let end = (child..extent.1).find(|&i| !blank(lines[i]) && indent(lines[i]) <= col).unwrap_or(extent.1);
                let (i, _) = find_key(lines, (child, end), lead, "persist-credentials")?;
                if !one_line(lines, i, lead) {
                    return None;
                }
                Edit { line: i + 1, remove: vec![lines[i].to_string()], insert: vec![setting] }
            } else {
                Edit { line: child + 1, remove: Vec::new(), insert: vec![setting] }
            }
        }
        None => {
            if !matches!(step.get("with"), Y::Null) || !one_line(lines, at, col) {
                return None;
            }
            let insert = vec![format!("{}with:", " ".repeat(col)), format!("{}persist-credentials: false", " ".repeat(col + 2))];
            Edit { line: at + 2, remove: Vec::new(), insert }
        }
    };
    Some(Suggestion {
        kind: "persist-credentials",
        summary: "do not leave the job's token in `.git/config` after the checkout".to_string(),
        file: f.file.clone(),
        line: edit.line,
        edits: vec![edit],
        example: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(rule: &'static str, line: usize) -> Finding {
        Finding {
            rule,
            severity: "high",
            title: String::new(),
            file: "w.yml".to_string(),
            line,
            message: String::new(),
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

    /// The file after the suggestion for a finding of `rule` on `line`, or None when there is none.
    fn fixed(rule: &'static str, line: usize, text: &str) -> Option<String> {
        fixed_from(rule, line, text, "github.event.issue.body")
    }

    fn fixed_from(rule: &'static str, line: usize, text: &str, source: &str) -> Option<String> {
        let doc = yaml::parse(text).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let mut f = finding(rule, line);
        f.source = source.to_string();
        let s = match rule {
            "AWI001" => trust_gate(&f, &doc, &lines),
            "AWI002" => env_indirection(&f, &doc, &lines),
            "AWI103" => pin_action(&f, &lines),
            _ => persist_credentials(&f, &doc, &lines),
        }?;
        let out = apply(text, &s.edits).unwrap();
        assert!(yaml::parse(&out).is_some(), "{out}");
        Some(out)
    }

    #[test]
    fn gate_goes_on_the_job_and_keeps_its_condition() {
        let wf = "on:\n  issues:\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: x/agent@v1\n";
        let out = fixed("AWI001", 7, wf).unwrap();
        assert!(out.contains("  a:\n    if: contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.issue.author_association)\n    runs-on"), "{out}");

        let wf = "on: [issue_comment, workflow_dispatch]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    if: ${{ contains(github.event.comment.body, '/go') }}\n    steps:\n      - uses: x/agent@v1\n";
        let out = fixed_from("AWI001", 7, wf, "github.event.comment.body").unwrap();
        assert!(
            out.contains("    if: (contains(github.event.comment.body, '/go')) && ((github.event_name == 'issue_comment' && contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.comment.author_association)) || github.event_name == 'workflow_dispatch')\n"),
            "{out}"
        );
        // the issue's own text on a comment: the commenter did not write it
        let wf = "on:\n  issue_comment:\njobs:\n  a:\n    steps:\n      - uses: x/agent@v1\n";
        let out = fixed("AWI001", 6, wf).unwrap();
        assert!(out.contains("github.event.comment.author_association) && contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.issue.author_association)\n"), "{out}");
        let wf = "on: [issue_comment, workflow_dispatch]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    if: ${{ contains(github.event.comment.body, '/go') }}\n    steps:\n      - uses: x/agent@v1\n";
        // an agent action that reads the thread itself reads the author's text, whatever the prompt names
        let thread = "on:\n  issue_comment:\njobs:\n  a:\n    if: github.event.issue.pull_request || contains(github.event.comment.body, '@bot')\n    steps:\n      - uses: x/agent@v1\n";
        let mut f = finding("AWI001", 7);
        f.source = "github.event.comment.body".to_string();
        assert!(commenter_wrote(&f));
        f.notes = vec!["Also reachable from: `issue, pull request or comment text read by the action`".to_string()];
        assert!(!commenter_wrote(&f));
        let s = trust_gate(&f, &yaml::parse(thread).unwrap(), &thread.lines().collect::<Vec<_>>()).unwrap();
        assert!(s.edits[0].insert[0].ends_with("github.event.comment.author_association) && contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.issue.author_association))"), "{:?}", s.edits);
        // text the job collects itself, on a timer or from other runs: the event's author did not write it
        let timed = "on:\n  schedule:\n    - cron: '0 0 * * *'\n  issues:\njobs:\n  a:\n    steps:\n      - uses: x/agent@v1\n";
        assert!(fixed("AWI001", 8, timed).is_some());
        assert!(fixed_from("AWI001", 8, timed, "issues and pull requests anyone can open, read later by this job").is_none());
        assert!(fixed_from("AWI001", 8, timed, "issue or pull request text fetched with `gh`").is_none());
        assert!(fixed_from("AWI001", 7, "on:\n  issues:\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: x/agent@v1\n", "logs of earlier workflow runs").is_none());
        // a condition over several lines, a trigger with no author, a called workflow: nothing
        let block = "on:\n  issues:\njobs:\n  a:\n    if: |\n      github.event.issue.state == 'open'\n    steps:\n      - uses: x/agent@v1\n";
        assert!(fixed("AWI001", 8, block).is_none());
        assert!(fixed("AWI001", 7, &wf.replace("issue_comment", "workflow_run")).is_none());
        assert!(fixed("AWI001", 7, &wf.replace("workflow_dispatch", "workflow_call")).is_none());
    }

    #[test]
    fn shell_paste_moves_to_env_with_the_right_quoting() {
        let wf = "jobs:\n  a:\n    steps:\n      - run: |\n          echo ${{ steps.ai.outputs.text }}\n          echo \"got ${{ steps.ai.outputs.text }}.\" # ${{ github.sha }}\n";
        let out = fixed("AWI002", 5, wf).unwrap();
        assert_eq!(out, "jobs:\n  a:\n    steps:\n      - env:\n          TEXT: ${{ steps.ai.outputs.text }}\n        run: |\n          echo \"$TEXT\"\n          echo \"got ${TEXT}.\" # ${{ github.sha }}\n");

        let wf = "jobs:\n  a:\n    steps:\n      - name: x\n        env:\n          TEXT: other\n        run: echo ${{ steps.ai.outputs.text }} > out.txt\n";
        let out = fixed("AWI002", 7, wf).unwrap();
        assert!(out.contains("        env:\n          TEXT_2: ${{ steps.ai.outputs.text }}\n          TEXT: other\n        run: echo \"$TEXT_2\" > out.txt\n"), "{out}");

        let single = "jobs:\n  a:\n    steps:\n      - run: |\n          gh issue comment 1 --body '${{ steps.ai.outputs.text }}'\n          echo 'said: ${{ steps.ai.outputs.text }}'\n";
        let out = fixed("AWI002", 5, single).unwrap();
        assert!(out.contains("          gh issue comment 1 --body \"$TEXT\"\n          echo 'said: '\"$TEXT\"''\n"), "{out}");
        for line in ["watch -n1 \"${{ steps.ai.outputs.text }}\"", "env \"${{ steps.ai.outputs.text }}\" ./run", "timeout 60 \"${{ steps.ai.outputs.text }}\"", "nohup \"${{ steps.ai.outputs.text }}\"", "A=1 /usr/bin/nice ${{ steps.ai.outputs.text }}", "find . -name \"${{ steps.ai.outputs.text }}\"", "echo \"X=${{ steps.ai.outputs.text }}\" >> \"$GITHUB_ENV\"", "echo \"${{ steps.ai.outputs.text }}\" | bash", "if ${{ steps.ai.outputs.text }}; then echo yes; fi", "\"${{ steps.ai.outputs.text }}\" --help", "A=1 ${{ steps.ai.outputs.text }}", "gh api x --jq '.[] | select(.a == \"${{ steps.ai.outputs.text }}\")'", "python3 -c 'print(${{ steps.ai.outputs.text }})'", "eval ${{ steps.ai.outputs.text }}", "bash -c \"${{ steps.ai.outputs.text }}\"", "n=$(( ${{ steps.ai.outputs.text }} + 1 ))", "[ 1 -eq ${{ steps.ai.outputs.text }} ]", "cat <<EOF\n          ${{ steps.ai.outputs.text }}\n          EOF"] {
            let wf = format!("jobs:\n  a:\n    steps:\n      - run: |\n          {line}\n");
            let at = if line.starts_with("cat") { 6 } else { 5 };
            assert!(fixed("AWI002", at, &wf).is_none(), "{line}");
        }
        // inside a command substitution the quoting starts again
        let nested = "jobs:\n  a:\n    steps:\n      - run: |\n          x=\"$(echo ${{ steps.ai.outputs.text }})\"\n";
        assert!(fixed("AWI002", 5, nested).unwrap().contains("x=\"$(echo \"$TEXT\")\"\n"));
        // an assignment and a test are not commands that run the text
        let plain = "jobs:\n  a:\n    steps:\n      - run: |\n          LABEL=\"${{ steps.ai.outputs.text }}\"\n          if [ \"${{ steps.ai.outputs.text }}\" = bug ]; then echo yes; fi\n";
        let out = fixed("AWI002", 5, plain).unwrap();
        assert!(out.contains("          LABEL=\"${TEXT}\"\n          if [ \"${TEXT}\" = bug ]; then echo yes; fi\n"), "{out}");
        let folded = "jobs:\n  a:\n    steps:\n      - run: >\n          echo ${{ steps.ai.outputs.text }}\n";
        assert!(fixed("AWI002", 5, folded).is_none());
        let pwsh = "jobs:\n  a:\n    runs-on: windows-latest\n    steps:\n      - run: |\n          echo ${{ steps.ai.outputs.text }}\n";
        assert!(fixed("AWI002", 6, pwsh).is_none());
    }

    #[test]
    fn script_paste_moves_to_process_env() {
        let step = "jobs:\n  a:\n    steps:\n      - name: x\n        uses: actions/github-script@v7\n        with:\n          script: |\n";
        let out = fixed("AWI002", 8, &format!("{step}            const a = `${{{{ steps.ai.outputs.text }}}}` || '';\n            const b = 'said: ${{{{ steps.ai.outputs.text }}}}';\n            const c = `${{n}} ${{{{ steps.ai.outputs.text }}}}`;\n")).unwrap();
        assert!(out.contains("      - name: x\n        env:\n          TEXT: ${{ steps.ai.outputs.text }}\n        uses: actions/github-script@v7\n"), "{out}");
        assert!(out.contains("const a = process.env.TEXT || '';\n"), "{out}");
        assert!(out.contains("const b = 'said: ' + process.env.TEXT + '';\n"), "{out}");
        assert!(out.contains("const c = `${n} ${process.env.TEXT}`;\n"), "{out}");
        // a script that starts programs or evaluates text: the variable would go the same way
        for line in ["execSync(`git commit -m \"${{ steps.ai.outputs.text }}\"`);", "eval('${{ steps.ai.outputs.text }}');", "const t = '${{ steps.ai.outputs.text }}';\n            await exec.exec(t);"] {
            assert!(fixed("AWI002", 8, &format!("{step}            {line}\n")).is_none(), "{line}");
        }
        // pasted as code: what it should become is not known
        assert!(fixed("AWI002", 8, &format!("{step}            const a = ${{{{ steps.ai.outputs.json }}}};\n")).is_none());
    }

    #[test]
    fn checkout_and_pin() {
        let wf = "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/checkout@v4\n        with:\n          ref: x\n          persist-credentials: true\n";
        assert!(fixed("AWI107", 4, wf).unwrap().contains("      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n      - uses"));
        assert!(fixed("AWI107", 5, wf).unwrap().ends_with("          ref: x\n          persist-credentials: false\n"));
        // a later step pushes with the token the checkout left
        for later in ["      - run: |\n          git add -A\n          git push origin HEAD\n", "      - uses: peter-evans/create-pull-request@v6\n"] {
            let wf = format!("jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - run: make\n{later}");
            assert!(fixed("AWI107", 4, &wf).is_none(), "{later}");
        }
        // a push before the checkout, or in another job, does not use its token
        assert!(fixed("AWI107", 5, "jobs:\n  a:\n    steps:\n      - run: git push\n      - uses: actions/checkout@v4\n      - run: git status\n").is_some());
        assert!(fixed("AWI107", 4, "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n  b:\n    steps:\n      - run: git push\n").is_some());
        let s = pin_action(&finding("AWI103", 4), &wf.lines().collect::<Vec<_>>()).unwrap();
        assert!(s.edits.is_empty());
        assert_eq!(s.example, ["      - uses: actions/checkout@<full commit SHA> # v4"]);
    }

    #[test]
    fn edits_that_do_not_fit_are_refused() {
        let e = Edit { line: 2, remove: vec!["b".to_string()], insert: vec!["x".to_string(), "y".to_string()] };
        assert_eq!(apply("a\nb\nc\n", &[e.clone()]).unwrap(), "a\nx\ny\nc\n");
        assert!(apply("a\nB\nc\n", &[e]).is_none());
    }
}
