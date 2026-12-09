//! Scripts a workflow calls: finding them on disk, reading the shell ones, summarising the rest.
//!
//! Shell scripts are read line by line by `shell::analyze`, the same way as a `run:` block.
//! Python and JavaScript are not traced statement by statement; they are summarised: does the
//! file (or a local module it imports) start an AI agent or call a model, and which inputs does
//! it read.

use crate::engine::RunHost;
use crate::model::{merge, Taint};
use crate::omap::OMap;
use crate::rx;
use crate::shell::{self, AgentCall, Host, Nested, Sink, TMap};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use crate::cache::Shared;

const SHELL_EXT: [&str; 2] = ["sh", "bash"];
const CODE_EXT: [&str; 5] = ["py", "js", "mjs", "cjs", "ts"];
const MAX_BYTES: u64 = 512_000;
const MAX_FILES: usize = 50_000;
const MAX_NESTING: usize = 4;
const MAX_IMPORTS: usize = 40;
const SKIP_DIRS: [&str; 9] = [".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".tox", "vendor"];
/// Commands that run the script named after them.
const RUNNERS: [&str; 22] = [
    "bash", "sh", "zsh", "dash", "source", ".", "node", "bun", "deno", "tsx", "ts-node", "npx", "uv", "uvx", "poetry",
    "pipenv", "pdm", "hatch", "pnpm", "yarn", "xvfb-run", "bunx",
];

fn ext_of(p: &Path) -> &str {
    p.extension().and_then(|e| e.to_str()).unwrap_or("")
}

fn read(path: &Path) -> Option<String> {
    if std::fs::metadata(path).ok()?.len() > MAX_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&std::fs::read(path).ok()?).to_string())
}

/// Script files of the known repositories, for looking a script up by the tail of its path.
pub struct Index {
    pub roots: Vec<PathBuf>,
    data: RefCell<Option<Arc<IndexData>>>,
    /// Tokens looked up already, with the folders they were looked for in.
    resolved: RefCell<HashMap<(String, bool, Vec<PathBuf>, Option<PathBuf>), Option<PathBuf>>>,
}

struct IndexData {
    by_name: std::collections::HashMap<String, Vec<PathBuf>>,
}

static INDEXES: Shared<Vec<PathBuf>, Arc<IndexData>> = Shared::new();

impl Index {
    pub fn new(roots: Vec<PathBuf>) -> Index {
        Index { roots, data: RefCell::new(None), resolved: RefCell::new(HashMap::new()) }
    }

    /// The script files under the roots and the same list by file name, walked once per scan
    /// however many threads ask.
    fn data(&self) -> Arc<IndexData> {
        if let Some(d) = self.data.borrow().as_ref() {
            return d.clone();
        }
        let d = INDEXES.get_or(&self.roots, || {
            let _prof = crate::prof::phase("index_walk");
            let mut found: Vec<PathBuf> = Vec::new();
            for root in &self.roots {
                let mut stack = vec![root.clone()];
                while let Some(d) = stack.pop() {
                    if found.len() >= MAX_FILES {
                        break;
                    }
                    let Ok(entries) = std::fs::read_dir(&d) else { continue };
                    for e in entries.filter_map(|e| e.ok()) {
                        let Ok(kind) = e.file_type() else { continue };
                        let p = e.path();
                        if kind.is_symlink() {
                            continue;
                        }
                        if kind.is_dir() {
                            if !SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()) {
                                stack.push(p);
                            }
                        } else if SHELL_EXT.contains(&ext_of(&p)) || CODE_EXT.contains(&ext_of(&p)) {
                            found.push(p);
                        }
                    }
                }
            }
            found.sort();
            let mut by_name: std::collections::HashMap<String, Vec<PathBuf>> = std::collections::HashMap::new();
            for f in &found {
                if let Some(n) = f.file_name().and_then(|n| n.to_str()) {
                    by_name.entry(n.to_string()).or_default().push(f.clone());
                }
            }
            Arc::new(IndexData { by_name })
        });
        *self.data.borrow_mut() = Some(d.clone());
        d
    }

    /// Every script file with this file name.
    fn named(&self, name: &str) -> Vec<PathBuf> {
        self.data().by_name.get(name).cloned().unwrap_or_default()
    }

    pub fn inside(&self, path: &Path) -> bool {
        self.roots.iter().any(|r| path.starts_with(r))
    }

    /// The one script whose path ends with `tail`; None when there is none or more than one.
    pub fn by_tail(&self, tail: &str) -> Option<PathBuf> {
        let parts: Vec<&str> = tail.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
        if parts.is_empty() || parts.contains(&"..") {
            return None;
        }
        // only files with the right name can match
        let data = self.data();
        let mut hits = data.by_name.get(*parts.last()?)?.iter().filter(|f| {
            let comps: Vec<_> = f.components().rev().take(parts.len()).collect();
            comps.len() == parts.len() && comps.iter().rev().zip(&parts).all(|(c, p)| c.as_os_str().to_str() == Some(*p))
        });
        let first = hits.next()?.clone();
        hits.next().is_none().then_some(first)
    }

    fn existing(&self, cand: &Path) -> Option<PathBuf> {
        let c = crate::cache::canonical(cand)?;
        (c.is_file() && self.inside(&c)).then_some(c)
    }

    /// File a script token points at. A path that begins with a variable is matched by its tail.
    pub fn resolve(&self, token: &str, tail_only: bool, dirs: &[PathBuf], action_dir: Option<&Path>) -> Option<PathBuf> {
        // the same script is named on many lines, from the same folders
        let key = (token.to_string(), tail_only, dirs.to_vec(), action_dir.map(|a| a.to_path_buf()));
        if let Some(hit) = self.resolved.borrow().get(&key) {
            return hit.clone();
        }
        let found = self.resolve_uncached(token, tail_only, dirs, action_dir);
        self.resolved.borrow_mut().insert(key, found.clone());
        found
    }

    fn resolve_uncached(&self, token: &str, tail_only: bool, dirs: &[PathBuf], action_dir: Option<&Path>) -> Option<PathBuf> {
        let mut tok = token.trim_matches(|c| c == '"' || c == '\'').to_string();
        if let Some(a) = action_dir {
            tok = rx!(r"\$\{\{\s*github\.action_path\s*\}\}|\$\{?GITHUB_ACTION_PATH\}?").replace_all(&tok, |_| a.to_string_lossy().to_string());
        }
        let root = self.roots[0].to_string_lossy().to_string();
        tok = rx!(r"\$\{\{\s*github\.workspace\s*\}\}|\$\{?GITHUB_WORKSPACE\}?").replace_all(&tok, |_| root.clone());
        if tok.contains('$') || tail_only {
            let tail = rx!(r"^.*(?:\$\{\{[^}]*\}\}|\$\{?\w+\}?)/?").replace_all(&tok, |_| String::new());
            let tail = tail.trim_start_matches('/');
            if tail.is_empty() || tail.contains('$') {
                return None;
            }
            return dirs.iter().find_map(|d| self.existing(&d.join(tail))).or_else(|| self.by_tail(tail));
        }
        if tok.starts_with('/') {
            return self.existing(Path::new(&tok));
        }
        dirs.iter().find_map(|d| self.existing(&d.join(&tok)))
    }
}

// ------------------------------------------------------------ Python / JavaScript summary

/// What a Python or JavaScript program does, as far as this scanner cares.
#[derive(Default, Debug, Clone)]
pub struct Summary {
    /// What it starts: "`claude`", "an agent SDK", "a model API".
    pub agent: Option<String>,
    pub agent_file: Option<PathBuf>,
    pub line: usize,
    /// An agent that can run commands, as opposed to a plain model call.
    pub tools: bool,
    pub env_read: BTreeSet<String>,
    pub args: bool,
    pub stdin: bool,
    /// Reads the text of the triggering issue, pull request or comment from the event itself.
    pub reads_event: bool,
    pub writes_output: bool,
    pub unsafe_flags: bool,
    /// Where the model's answer is run as a command inside the program: file, line, the call.
    pub exec_sink: Option<(PathBuf, usize, String)>,
    /// Step outputs that carry the model's reply; None = cannot tell, assume all of them.
    pub output_names: Option<Vec<String>>,
    /// The agent comes from a general framework, so what it can do depends on the tools it is given.
    pub framework: bool,
    /// Code here can run commands, write files or change the repository.
    pub acts: bool,
    /// Lists discussions, issues or pull requests with their text through the GraphQL API and
    /// prints what it found: its output is what anyone wrote there.
    pub prints_stored: bool,
}

/// A deterministic count of the work reading a program and its imports for approvals, merges
/// and pushes may take: every loop in that reading charges it (roughly a unit per byte looked at).
/// Once it runs out, what is left is read the cheap way: strings and helpers are taken by their
/// words and names, as before those checks, so no input can make the reading slow.
struct Work {
    left: std::cell::Cell<usize>,
}

const WORK_BUDGET: usize = 24 * 1024 * 1024;

impl Work {
    fn new() -> Work {
        Work { left: std::cell::Cell::new(WORK_BUDGET) }
    }
    /// Charge `n` units; false once the budget is spent.
    fn spend(&self, n: usize) -> bool {
        let l = self.left.get();
        self.left.set(l.saturating_sub(n));
        l >= n
    }
}

/// Bytes of a program and its imports read for what they approve, merge or push.
const MAX_LANDING_BYTES: usize = 1024 * 1024;

static LANDS_IN: Shared<PathBuf, (BTreeSet<&'static str>, Option<(PathBuf, usize)>)> = Shared::new();

/// What a program and the local modules it imports approve, merge or push (see `landing`), and
/// where the weightiest of those is done.
fn lands_in(path: &Path, index: &Index) -> (BTreeSet<&'static str>, Option<(PathBuf, usize)>) {
    let _prof = crate::prof::phase("lands_in");
    let key = crate::cache::canonical(path).unwrap_or_else(|| path.to_path_buf());
    LANDS_IN.get_or(&key, || {
        let mut found: BTreeSet<&'static str> = BTreeSet::new();
        let mut place: Option<(PathBuf, usize, usize)> = None;
        let mut seen: Vec<PathBuf> = Vec::new();
        let mut todo = vec![key.clone()];
        let mut bytes = 0usize;
        let work = Work::new();
        while let Some(p) = todo.pop() {
            if seen.contains(&p) || seen.len() >= MAX_IMPORTS || bytes > MAX_LANDING_BYTES || !index.inside(&p) {
                continue;
            }
            seen.push(p.clone());
            let Some(text) = read(&p) else { continue };
            bytes += text.len();
            for (what, line) in landing_in(&p, &text, &work) {
                let rank = LANDS.iter().position(|w| *w == what).unwrap_or(LANDS.len());
                if place.as_ref().map(|(_, _, r)| rank < *r).unwrap_or(true) {
                    place = Some((p.clone(), line, rank));
                }
                found.insert(what);
            }
            todo.extend(local_imports(&p, &text).into_iter().filter_map(|i| crate::cache::canonical(&i)));
        }
        (found, place.map(|(p, l, _)| (p, l)))
    })
}

const LANDS: [&str; 3] = ["approves a pull request", "merges a pull request", "pushes commits"];

/// Approving or merging a pull request, or pushing commits, in program code: the line and what
/// it does, the weightiest first. Comments, and string literals that are prose rather than a
/// command or a single word (`"A maintainer will run gh pr merge"`), describe these; they are
/// blanked before matching. An approval counts only as a review's event (`event="APPROVE"`,
/// `--approve`); the merge endpoint only when it is sent with PUT or POST.
#[cfg(test)]
fn landing(path: &Path, text: &str) -> Vec<(&'static str, usize)> {
    landing_in(path, text, &Work::new())
}

fn landing_in(path: &Path, text: &str, work: &Work) -> Vec<(&'static str, usize)> {
    if !has(text, &["APPROVE", "--approve", "merge", "Merge", "push", "create_review", "createReview"]) {
        return Vec::new();
    }
    let code = code_only(text, ext_of(path), Strings::Commands, work);
    // what each name is set to (`p = repo.get_pull(n)`), read once
    let mut sets: Option<HashMap<&str, Vec<&str>>> = None;
    let breaks: Vec<usize> = code.bytes().enumerate().filter(|(_, c)| *c == b'\n').map(|(k, _)| k).collect();
    let line_of = |pos: usize| breaks.partition_point(|&k| k < pos) + 1;
    let mut out = Vec::new();
    // `create_review(event=verdict["event"])`: the agent may pick APPROVE
    let approve = rx!(concat!(
        r#"(?i:event)["']?\s*[=:]\s*["']?APPROVE\b|--event[\s=]+["']?APPROVE\b|["'](?:gh|review)["'][^\n]*["']--approve["']"#,
        r#"|\bgh\s+pr\s+review\b[^\n]*--approve|\b(?:create_review|createReview)\([^)]*\bevent["']?\s*[=:]\s*[A-Za-z_]"#
    ));
    if let Some(m) = approve.find(&code) {
        out.push((LANDS[0], line_of(m.start)));
    }
    let merge = rx!(concat!(
        r#"\bpulls\.merge\(|\b(?:pr|pull|pull_request|pullrequest)\.merge\(|\bget_pull\([^)]*\)\.merge\("#,
        r#"|["']gh["']\s*,\s*["']pr["']\s*,\s*["']merge["']|\bgh\s+pr\s+merge\b"#
    ));
    let merge_url = rx!(r#"pulls/[^\s"'()]*/merge\b"#);
    // the merge endpoint merges on PUT only, and answers GET with whether it was merged
    let sent = rx!(r#"(?i:method)\s*[=:]\s*["'](?i:put)["']|\bPUT\b|\.put\("#);
    let lines: Vec<&str> = code.split('\n').collect();
    let mut at = merge.find(&code).map(|m| line_of(m.start));
    // `gh_pr.merge()` on a pull request object: a variable set from `get_pull(`, `pulls.get(` or
    // `PullRequest(` (not `frame.merge(` of a table)
    if at.is_none() && code.contains(".merge(") {
        let sets = sets.get_or_insert_with(|| assignments(&code, work));
        for m in rx!(r"\b([A-Za-z_]\w*)\.merge\(").find_all(&code) {
            let v = m.get(1).unwrap_or("");
            if !work.spend(16) || assigned(sets, v, &["get_pull(", "pulls.get(", "PullRequest("]) {
                at = Some(line_of(m.start));
                break;
            }
        }
    }
    // GraphQL mutations are written inside query strings: those that say `mutation` are kept
    if has(text, &["mergePullRequest", "enablePullRequestAutoMerge"]) {
        let queries = code_only(text, ext_of(path), Strings::Queries, work);
        if let Some(m) = rx!(r"\b(?:mergePullRequest|enablePullRequestAutoMerge)\b").find(&queries) {
            let l = queries[..m.start].matches('\n').count() + 1;
            at = Some(at.map_or(l, |a| a.min(l)));
        }
    }
    // the endpoint takes only PUT to merge: a PUT anywhere in the file will do
    // (an HTTP client's put() near it, or any put() given the variable that holds it)
    let put_here = rx!(r#"["'\s(]PUT\b|\b(?:requests|session|httpx|axios|client|http|got)\.put\("#).is_match(&code);
    let near = |l: usize| lines[l.saturating_sub(3)..(l + 3).min(lines.len())].iter().any(|x| sent.is_match(x) && !rx!(r"\.put\(").is_match(x) || rx!(r"\b(?:requests|session|httpx|axios|client|http|got)\.put\(").is_match(x));
    // `api.put(target)`: the receiver is an HTTP client, by its name or by what it was set to; the
    // variables handed to such a put(), worked out once
    let mut put_args: Option<BTreeSet<String>> = None;
    let mut last_line = 0;
    for m in merge_url.find_all(&code) {
        let l = line_of(m.start);
        // each line once; past the budget the endpoint alone will do
        if l == last_line {
            continue;
        }
        last_line = l;
        if !work.spend(64 + lines[l.saturating_sub(3)..(l + 3).min(lines.len())].iter().map(|x| x.len()).sum::<usize>()) {
            at = Some(at.map_or(l, |a| a.min(l)));
            break;
        }
        let held_in = rx!(r"^\s*(?:(?:const|let|var)\s+)?([A-Za-z_]\w*)\s*[:=]").find(lines[l - 1]).and_then(|v| v.get(1).map(str::to_string));
        let put_on_it = held_in.map_or(false, |v| {
            put_args
                .get_or_insert_with(|| {
                    let sets = sets.get_or_insert_with(|| assignments(&code, work));
                    let mut out = BTreeSet::new();
                    for c in rx!(r"\b([A-Za-z_]\w*)\.put\(\s*([A-Za-z_]\w*)").find_all(&code) {
                        let r = c.get(1).unwrap_or("");
                        let is_client = !work.spend(16)
                            || matches!(r, "api" | "client" | "session" | "http" | "s" | "gh" | "github" | "requests" | "httpx" | "axios" | "got")
                            || assigned(sets, r, &["Session", "Client", "requests", "httpx", "axios", "Octokit", "got"]);
                        if is_client {
                            out.insert(c.get(2).unwrap_or("").to_string());
                        }
                    }
                    out
                })
                .contains(&v)
        });
        if put_here || near(l) || put_on_it || rx!(r"\.put\(").is_match(lines[l - 1]) {
            at = Some(at.map_or(l, |a| a.min(l)));
            break;
        }
    }
    if let Some(l) = at {
        out.push((LANDS[1], l));
    }
    if let Some(m) = rx!(r#"\bgit\s+push\b|["']git["'][^\n]*["']push["']|\b(?:origin|remote)\.push\("#).find(&code) {
        out.push((LANDS[2], line_of(m.start)));
    }
    out
}

/// Program text with comments blanked, and string literals blanked unless they are one word
/// (`"merge"`, a URL), hold a command where a command stands (`"git push origin"`,
/// `` `cd x && gh pr merge ${n}` ``), start with a request (`'PUT /repos/...'`) or give a review's
/// event (`'{"event": "APPROVE"}'`). A command counts only where it is run: handed to an exec-like
/// call (`subprocess.run(`, `os.system(`, `execSync(`, `bash -c`) or held in a variable named for a
/// command; `print("git push failed")` is a message. With `Strings::Queries` only strings that
/// say `mutation` are kept. Lines stay where they were.
fn code_only(text: &str, ext: &str, strings: Strings, work: &Work) -> String {
    let mut seen = Seen::default();
    let js = matches!(ext, "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx" | "go" | "java" | "kt" | "rs" | "cs" | "php");
    let shell = matches!(ext, "sh" | "bash" | "zsh" | "");
    let b = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let blank = |out: &mut Vec<u8>, part: &[u8]| out.extend(part.iter().map(|c| if *c == b'\n' { b'\n' } else { b' ' }));
    let mut i = 0;
    let mut charged = 0;
    while i < b.len() {
        // a unit a byte; once the budget is spent the rest is kept as written
        if !work.spend(i.saturating_sub(charged) + 1) {
            out.extend_from_slice(&b[i..]);
            break;
        }
        charged = i;
        let c = b[i];
        let prev = if i == 0 { b'\n' } else { b[i - 1] };
        let comment = if js {
            b[i..].starts_with(b"//") && prev != b':'
        } else {
            c == b'#' && (!shell || prev.is_ascii_whitespace() || prev == b';') && !(shell && (prev == b'$' || prev == b'{'))
        };
        if comment {
            let end = b[i..].iter().position(|x| *x == b'\n').map_or(b.len(), |e| i + e);
            blank(&mut out, &b[i..end]);
            i = end;
            continue;
        }
        if js && b[i..].starts_with(b"/*") {
            let end = text[i + 2..].find("*/").map_or(b.len(), |e| i + 2 + e + 2);
            blank(&mut out, &b[i..end]);
            i = end;
            continue;
        }
        // a JavaScript regular expression literal (`/'/g`, `` /`/g ``) is not a string
        if js && c == b'/' && !b[i..].starts_with(b"//") {
            let before = out.iter().rev().take(64).find(|x| !x.is_ascii_whitespace()).copied().unwrap_or(b'\n');
            if b"(,=:[!&|?{};+-*%<>~^\n".contains(&before) || out.ends_with(b"return") {
                let mut j = i + 1;
                let mut class = false;
                let mut end = None;
                // a regular expression literal is short: read at most REGEX_SPAN bytes for its end
                let stop = (i + REGEX_SPAN).min(b.len());
                work.spend(stop - i);
                while j < stop && b[j] != b'\n' {
                    match b[j] {
                        b'\\' => j += 1,
                        b'[' => class = true,
                        b']' => class = false,
                        b'/' if !class => {
                            end = Some(j);
                            break;
                        }
                        _ => {}
                    }
                    j += 1;
                }
                if let Some(e) = end {
                    blank(&mut out, &b[i..=e]);
                    i = e + 1;
                    continue;
                }
            }
        }
        let quote = c == b'"' || c == b'\'' || (c == b'`' && js);
        if !quote {
            out.push(c);
            i += 1;
            continue;
        }
        // a string literal: triple-quoted and template literals run across lines, others end there
        let triple = !js && !shell && b[i..].len() >= 3 && b[i + 1] == c && b[i + 2] == c;
        let open = if triple { 3 } else { 1 };
        let mut j = i + open;
        let mut end = None;
        while j < b.len() {
            if b[j] == b'\\' && !(shell && c == b'\'') {
                j += 2;
                continue;
            }
            if b[j] == b'\n' && !triple && c != b'`' {
                break;
            }
            // `${ ... }` in a template literal is code: its strings and regular expressions may
            // hold a backtick
            if c == b'`' && b[j..].starts_with(b"${") {
                j = template_expr_end(b, j + 2);
                continue;
            }
            if b[j] == c && (!triple || b[j..].starts_with(&[c, c, c])) {
                end = Some(j);
                break;
            }
            j += 1;
        }
        let close = end.map_or(j.min(b.len()), |e| e + open);
        let inner_end = end.unwrap_or(j.min(b.len()));
        let inner = &text[(i + open).min(inner_end)..inner_end];
        let t = inner.trim_start();
        let keep = match strings {
            Strings::Queries => inner.contains("mutation"),
            Strings::Commands => {
                !t.contains(char::is_whitespace)
                    || rx!(r"^(?:PUT|PATCH)\s").is_match(t)
                    || rx!(r#"(?i:event)["']?\s*[=:]\s*["']?APPROVE\b"#).is_match(t)
                    || (rx!(r"(?:^|&&|\|\||[;|(]|\bthen|\bdo)\s*(?:[A-Za-z_]\w*=\S*\s+)*(?:sudo\s+)?(?:gh|git|hub|curl)\s").is_match(t) && run_here(text, i, close, inner, &mut seen, work))
            }
        };
        if keep {
            out.extend_from_slice(&b[i..close]);
        } else {
            out.extend_from_slice(&b[i..i + open]);
            blank(&mut out, &b[i + open..inner_end]);
            out.extend_from_slice(&b[inner_end..close]);
        }
        i = close;
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Where a template literal's `${ ... }` that starts at `from` ends (just past its `}`).
fn template_expr_end(b: &[u8], from: usize) -> usize {
    let mut depth = 1;
    let mut j = from;
    let mut last = b'{';
    while j < b.len() {
        let c = b[j];
        match c {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return j + 1;
                }
            }
            b'"' | b'\'' | b'`' => {
                let mut k = j + 1;
                while k < b.len() && b[k] != c && !(c != b'`' && b[k] == b'\n') {
                    k += if b[k] == b'\\' { 2 } else { 1 };
                }
                j = k.min(b.len());
            }
            b'/' if b"(,=:[!&|?{};".contains(&last) => {
                let mut k = j + 1;
                let mut class = false;
                let stop = (j + REGEX_SPAN).min(b.len());
                while k < stop && b[k] != b'\n' && (b[k] != b'/' || class) {
                    match b[k] {
                        b'\\' => k += 1,
                        b'[' => class = true,
                        b']' => class = false,
                        _ => {}
                    }
                    k += 1;
                }
                j = k.min(b.len());
            }
            _ => {}
        }
        if !c.is_ascii_whitespace() {
            last = c;
        }
        j += 1;
    }
    b.len()
}

/// The longest JavaScript regular expression literal looked for.
const REGEX_SPAN: usize = 256;

#[derive(Clone, Copy)]
enum Strings {
    /// keep words, requests, review events and commands where they are run
    Commands,
    /// keep GraphQL mutations
    Queries,
}

/// Is a string that starts at `at` (and ends before `close`) handed to something that runs it?
/// The call it is an argument of, found back across a few lines, is named for running something
/// (`subprocess.run(`, `os.system(`, `execSync(`, a helper `run_cmd(` or `_sh(` whose own body runs
/// something); or it is split into arguments (`"gh pr merge".split()`), a zx `` $`...` ``, a shell's
/// argument (`bash -c "..."`, `$( ... )`), a command variable's value (`MERGE_CMD = "..."`) or an
/// entry of a table of commands that is later run (`ACTIONS = {"accept": "gh pr merge"}`).
fn run_here(text: &str, at: usize, close: usize, inner: &str, seen: &mut Seen, work: &Work) -> bool {
    // past a number of command strings in one file, or the work budget, a command where a command
    // stands is taken as run, as it was before these checks
    seen.asked += 1;
    if seen.asked > MAX_RUN_CHECKS || !work.spend(RUN_WINDOW + inner.len()) {
        return true;
    }
    // `at` is a quote and `close` is just past the closing quote, a newline or the end; read
    // through `get` all the same, so an unterminated string in odd bytes cannot stop the scan
    let after = text.get(close.min(text.len())..).unwrap_or("");
    let Some(head) = text.get(..at) else { return false };
    if after.starts_with(".split(") || head.ends_with('$') {
        return true;
    }
    // up to six lines back, and no more than RUN_WINDOW bytes (on a character boundary)
    let mut floor = at.saturating_sub(RUN_WINDOW);
    while !head.is_char_boundary(floor) {
        floor += 1;
    }
    let mut from = at;
    for _ in 0..6 {
        match head[floor..from].rfind('\n') {
            Some(p) => from = floor + p,
            None => {
                from = floor;
                break;
            }
        }
    }
    let before = &head[from..];
    if rx!(r"\$\(|\b(?:eval|bash|zsh|ssh|sudo|xargs|nohup)\s|\bsh\s+-c\b").is_match(&before[before.rfind('\n').map_or(0, |p| p + 1)..]) {
        return true;
    }
    // the innermost bracket still open before the string
    let b = before.as_bytes();
    let mut depth = 0i32;
    let mut open: Option<(usize, u8)> = None;
    for k in (0..b.len()).rev() {
        match b[k] {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            b'(' | b'{' => {
                open = Some((k, b[k]));
                if b[k] == b'(' {
                    break;
                }
                // a table of commands: `ACTIONS = {"accept": "gh pr merge"}`, later run by key
                // (its name and `=` stand just before the brace: 256 bytes are read for them)
                let mut lo = k.saturating_sub(256);
                while !before.is_char_boundary(lo) {
                    lo += 1;
                }
                let line = &before[before[lo..k].rfind('\n').map_or(lo, |p| lo + p + 1)..k];
                if !work.spend(line.len()) {
                    return true;
                }
                let named = line.trim_end().ends_with([':', '=']);
                if let Some(v) = named.then(|| rx!(r"([A-Za-z_]\w*)\s*[:=]\s*$").find(line)).flatten().and_then(|m| m.get(1)) {
                    if seen.indexed(text, work).contains(v) {
                        return true;
                    }
                }
                open = None;
            }
            _ => {}
        }
    }
    if let Some((k, b'(')) = open {
        // the callee's name, read from at most 256 bytes before its bracket
        let mut lo = k.saturating_sub(256);
        while !before.is_char_boundary(lo) {
            lo += 1;
        }
        let callee = rx!(r"([A-Za-z_$][\w$.]*)\s*$").find(&before[lo..k]).and_then(|m| m.get(1)).unwrap_or("");
        return named_to_run(callee) && seen.helpers(text, work).runs(callee.rsplit('.').next().unwrap_or(""));
    }
    // a command variable: `MERGE_CMD = "gh pr merge --squash"`, not `HELP_COMMAND = "git push is ..."`
    let line = &before[before.rfind('\n').map_or(0, |p| p + 1)..];
    rx!(r"\b\w*(?:CMD|COMMAND|[Cc]md|[Cc]ommand)\w*\s*[:=]\s*[\[(]?\s*$").is_match(line)
        && !rx!(r"\b(?:is|are|was|be|must|should|will|never|not|by|the|here|done|happens|when)\b").is_match(inner)
}

/// Is `var` set somewhere (`var = ...`, `const var = ...`) to a value that mentions one of `what`?
fn assigned(sets: &HashMap<&str, Vec<&str>>, var: &str, what: &[&str]) -> bool {
    sets.get(var).map_or(false, |vals| vals.iter().any(|v| what.iter().any(|w| v.contains(w))))
}

/// Every `name = value` (also `const`/`let`/`var name = value`) at the start of a line: name ->
/// the values it is set to, in one pass. Values are cut at 512 bytes.
fn assignments<'a>(code: &'a str, work: &Work) -> HashMap<&'a str, Vec<&'a str>> {
    let mut out: HashMap<&str, Vec<&str>> = HashMap::new();
    work.spend(code.len());
    for l in code.lines() {
        let t = l.trim_start();
        let t = ["const ", "let ", "var "].iter().find_map(|k| t.strip_prefix(k)).unwrap_or(t);
        let name_len = t.bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
        if name_len == 0 {
            continue;
        }
        let r = t[name_len..].trim_start();
        if r.starts_with('=') && !r.starts_with("==") {
            let mut cut = r.len().min(512);
            while !r.is_char_boundary(cut) {
                cut -= 1;
            }
            out.entry(&t[..name_len]).or_default().push(&r[..cut]);
        }
    }
    out
}

/// A line that calls something named for running a command.
fn runs(line: &str) -> bool {
    rx!(r"([A-Za-z_$][\w$.]*)\s*\(").find_all(line).iter().any(|m| m.get(1).map_or(false, named_to_run))
}

/// `subprocess.run`, `os.system`, `execSync`, `run_cmd`, `_sh`, `shell`, `runCommand`, `Popen`.
fn named_to_run(name: &str) -> bool {
    if name == "$" {
        return true;
    }
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for ch in name.chars() {
        if ch == '_' || ch == '.' || ch == '$' || (ch.is_ascii_uppercase() && prev_lower) {
            if !cur.is_empty() {
                words.push(cur.to_lowercase());
            }
            cur.clear();
        }
        if ch != '_' && ch != '.' && ch != '$' {
            cur.push(ch);
        }
        prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    if !cur.is_empty() {
        words.push(cur.to_lowercase());
    }
    // `show_command(...)`, `print_cmd(...)`, `log_command(...)` display a command
    if words.iter().any(|w| matches!(w.as_str(), "show" | "print" | "log" | "echo" | "display" | "format" | "describe" | "render" | "help" | "usage")) {
        return false;
    }
    words.iter().any(|w| {
        matches!(
            w.as_str(),
            "run" | "exec" | "execa" | "shell" | "sh" | "cmd" | "command" | "call" | "popen" | "spawn" | "subprocess" | "getoutput" | "getstatusoutput" | "zx"
        )
    }) || name == "system" || name.ends_with("os.system")
}

/// What `run_here` has worked out about one file, so each string costs little.
#[derive(Default)]
struct Seen {
    helpers: Option<Helpers>,
    /// names indexed (`ACTIONS[key]`) on a line that calls something that runs: a table of
    /// commands assigned to one of them is run
    indexed: Option<BTreeSet<String>>,
    /// command strings looked into so far
    asked: usize,
}

/// Command strings `run_here` looks into in one file, and how far back it reads for each.
const MAX_RUN_CHECKS: usize = 2000;
const RUN_WINDOW: usize = 4096;

impl Seen {
    fn helpers(&mut self, text: &str, work: &Work) -> &Helpers {
        self.helpers.get_or_insert_with(|| Helpers::of(text, work))
    }

    fn indexed(&mut self, text: &str, work: &Work) -> &BTreeSet<String> {
        self.indexed.get_or_insert_with(|| {
            work.spend(text.len());
            let mut out = BTreeSet::new();
            for l in text.lines().filter(|l| l.contains('[') && l.contains('(')) {
                if runs(l) {
                    for m in rx!(r"\b([A-Za-z_]\w*)\[").find_all(l) {
                        out.insert(m.get(1).unwrap_or("").to_string());
                    }
                }
            }
            out
        })
    }
}

/// The helpers a file defines (`def name(`, `function name(`, `const name = (...) =>`) and whether
/// each runs something: its body calls an exec-like function, or calls another helper of the
/// file that does (one level down). A helper defined elsewhere is taken by its name; so is every
/// helper in a file with more definitions or bytes than is worth reading (`over`).
struct Helpers {
    runs: HashMap<String, bool>,
    over: bool,
}

const MAX_HELPERS: usize = 400;
const MAX_HELPER_BYTES: usize = 512 * 1024;
/// Lines of one helper's body that are read, and bytes of all bodies together (nested helpers
/// are read again inside the ones around them).
const MAX_BODY_LINES: usize = 200;
const MAX_BODY_TOTAL: usize = 128 * 1024;

impl Helpers {
    /// `def run(msg): print(msg)` only prints; `def run_cmd(c): return _exec(c)` runs if `_exec` does.
    fn runs(&self, name: &str) -> bool {
        self.over || self.runs.get(name).copied().unwrap_or(true)
    }

    fn of(text: &str, work: &Work) -> Helpers {
        let mut runs = HashMap::new();
        if text.len() > MAX_HELPER_BYTES || !work.spend(text.len()) {
            return Helpers { runs, over: true };
        }
        let lines: Vec<&str> = text.lines().collect();
        let def = rx!(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(|\bfunction\s+([A-Za-z_$][\w$]*)\s*\(|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\([^)\n]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)");
        // name -> (does its body run something itself, helpers it calls)
        let mut found: Vec<(String, bool, Vec<String>)> = Vec::new();
        let mut read = 0usize;
        for (k, l) in lines.iter().enumerate() {
            if !(l.contains("def ") || l.contains("function") || l.contains("=>")) {
                continue;
            }
            let Some(m) = def.find(l) else { continue };
            if found.len() >= MAX_HELPERS {
                return Helpers { runs: HashMap::new(), over: true };
            }
            let python = m.get(2).is_some();
            let name = m.get(2).or(m.get(3)).or(m.get(4)).unwrap_or("").to_string();
            if name.is_empty() || found.iter().any(|(n, _, _)| *n == name) {
                continue;
            }
            let body = if python {
                let indent = m.get(1).map_or(0, str::len);
                let mut b = String::from(*l);
                for x in lines.iter().skip(k + 1).take(MAX_BODY_LINES) {
                    if !x.trim().is_empty() && x.len() - x.trim_start().len() <= indent || read + b.len() > MAX_BODY_TOTAL {
                        break;
                    }
                    b.push('\n');
                    b.push_str(x);
                }
                b
            } else {
                js_body(&lines[k..(k + MAX_BODY_LINES).min(lines.len())], MAX_BODY_TOTAL.saturating_sub(read) + 1)
            };
            read += body.len();
            if read > MAX_BODY_TOTAL || !work.spend(2 * body.len()) {
                return Helpers { runs: HashMap::new(), over: true };
            }
            let after = body.split_once('(').map_or(body.as_str(), |(_, r)| r);
            let direct = rx!(r"\b(?:subprocess\.\w+|os\.(?:system|popen|exec\w*|spawn\w*)|check_output|check_call|Popen|getoutput|execSync|execFileSync|execFile|exec|spawnSync|spawn|execa|child_process)\s*\(|\$`").is_match(after);
            let calls: Vec<String> = if direct {
                Vec::new()
            } else {
                rx!(r"\b([A-Za-z_$][\w$]*)\s*\(").find_all(after).iter().filter_map(|c| c.get(1)).filter(|c| *c != name && named_to_run(c)).map(str::to_string).collect()
            };
            found.push((name, direct, calls));
        }
        let direct: HashMap<&str, bool> = found.iter().map(|(n, d, _)| (n.as_str(), *d)).collect();
        for (n, d, calls) in &found {
            let via = calls.iter().any(|c| direct.get(c.as_str()).copied().unwrap_or(false));
            runs.insert(n.clone(), *d || via);
        }
        Helpers { runs, over: false }
    }
}

/// A JavaScript function's body: from its definition line to the brace that closes the first one
/// opened, or an arrow's one expression when no brace opens it.
fn js_body(lines: &[&str], most: usize) -> String {
    let first = lines.first().copied().unwrap_or("");
    let arrow_expr = first.find("=>").map_or(false, |p| !first[p + 2..].trim_start().starts_with('{'));
    if arrow_expr || !first.contains('{') {
        return first.to_string();
    }
    let mut depth = 0usize;
    let mut out = String::new();
    for l in lines {
        if out.len() > most {
            return out;
        }
        out.push_str(l);
        out.push('\n');
        for ch in l.chars() {
            match ch {
                '{' => depth += 1,
                '}' if depth > 0 => {
                    depth -= 1;
                    if depth == 0 {
                        return out;
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn local_imports(path: &Path, text: &str) -> Vec<PathBuf> {
    let _prof = crate::prof::phase("local_imports");
    let mut out = Vec::new();
    let dir = path.parent().unwrap_or(Path::new("."));
    if ext_of(path) == "py" {
        let lines = text.lines().filter(|l| {
            let t = l.trim_start();
            t.starts_with("from ") || t.starts_with("import ")
        });
        for m in lines.filter_map(|l| rx!(r"^\s*(?:from\s+(\.*[\w.]*)\s+import\s+([\w, ]+)|import\s+([\w.]+))").find(l)) {
            let mut mods: Vec<String> = Vec::new();
            if let Some(whole) = m.get(3) {
                mods.push(whole.to_string());
            } else {
                let base = m.get(1).unwrap_or("");
                mods.push(base.to_string());
                for n in m.get(2).unwrap_or("").split(',') {
                    let sep = if base.ends_with('.') || base.is_empty() { "" } else { "." };
                    mods.push(format!("{base}{sep}{}", n.trim()));
                }
            }
            for module in mods {
                let dots = module.len() - module.trim_start_matches('.').len();
                let rel = module.trim_start_matches('.').replace('.', "/");
                if rel.is_empty() {
                    continue;
                }
                let mut bases: Vec<PathBuf> = Vec::new();
                if let Some(b) = path.ancestors().nth(dots.max(1)) {
                    bases.push(b.to_path_buf());
                }
                if dots == 0 {
                    bases.extend(path.ancestors().skip(2).take(2).map(|p| p.to_path_buf()));
                }
                for b in bases {
                    for cand in [b.join(format!("{rel}.py")), b.join(&rel).join("__init__.py")] {
                        if cand.is_file() {
                            out.push(cand);
                        }
                    }
                }
            }
        }
    } else {
        for m in rx!(r#"(?:require\(|from\s+|import\s+)["'](\.{1,2}/[^"']+)["']"#).find_all(if has(text, &["require(", "from ", "import "]) { text } else { "" }) {
            let base = dir.join(m.get(1).unwrap_or(""));
            let name = base.to_string_lossy().to_string();
            let mut cands = vec![base.clone()];
            cands.extend([".js", ".mjs", ".cjs", ".ts"].iter().map(|e| PathBuf::from(format!("{name}{e}"))));
            cands.push(base.join("index.js"));
            if let Some(hit) = cands.into_iter().find(|c| c.is_file()) {
                out.push(hit);
            }
        }
    }
    out
}

/// Cheap substring checks that decide whether the slower patterns are worth running on a file.
const FRAMEWORK_WORDS: &[&str] = &[
    "agno", "phi", "crewai", "autogen", "smolagents", "pydantic_ai", "langgraph", "llama_index", "strands", "google.adk",
    "create_react_agent", "AgentExecutor", "initialize_agent", "@openai/agents", "@mastra/core",
];
const MODEL_WORDS: &[&str] = &[
    "anthropic", "openai", "genai", "generativeai", "generativelanguage", "litellm", "langchain", "mistral", "cohere", "boto3",
    "completions", "/v1/messages", "generateContent", "groq", "together", "ollama", "cerebras", "deepseek", "openrouter",
    "perplexity", "api.x.ai", "fireworks", "dashscope", "models.github", "models.inference", "\"ai\"", "'ai'", "@ai-sdk", "bedrock",
];

/// Only the lines that contain one of the words, and the line number each came from. The slow
/// patterns then run over a few lines instead of the whole file.
struct Picked {
    text: String,
    lines: Vec<usize>,
}

impl Picked {
    fn of(text: &str, words: &[&str]) -> Picked {
        Picked::from(&Code::of(text), words)
    }
    /// The code lines that contain one of the words. A word holds no line break, so the lines
    /// with a word in them are the lines that the matches of all the words together fall in.
    fn from(code: &Code, words: &[&str]) -> Picked {
        let mut p = Picked { text: String::new(), lines: Vec::new() };
        if words.is_empty() {
            return p; // no word, no line (an empty pattern would match every line)
        }
        let mut hit = vec![false; code.lines.len()];
        let mut at = 0;
        for (start, end) in words_rx(words).spans(code.text) {
            while at + 1 < code.lines.len() && code.lines[at + 1].0 <= start {
                at += 1;
            }
            match code.lines.get(at) {
                Some((from, l, _)) if *from <= start && end <= from + l.len() => hit[at] = true,
                // not inside a line as `lines()` gives it: ask that line itself
                Some((_, l, _)) => hit[at] = hit[at] || words.iter().any(|w| l.contains(w)),
                None => {}
            }
        }
        for (i, (_, l, keep)) in code.lines.iter().enumerate() {
            if *keep && hit[i] {
                p.text.push_str(l);
                p.text.push('\n');
                p.lines.push(i + 1);
            }
        }
        p
    }
    fn line(&self, pos: usize) -> usize {
        let idx = self.text[..pos].matches('\n').count();
        self.lines.get(idx).copied().unwrap_or(1)
    }
}

/// The lines of a program, each with where it starts in the text and whether it is code: comments
/// and docstrings describe commands; they do not run them. Worked out once for all the word lists.
struct Code<'a> {
    text: &'a str,
    lines: Vec<(usize, &'a str, bool)>,
}

impl<'a> Code<'a> {
    fn of(text: &'a str) -> Code<'a> {
        let base = text.as_ptr() as usize;
        let mut lines = Vec::new();
        let mut doc = false;
        for l in text.lines() {
            let t = l.trim_start();
            let fence = if t.contains("'\"\"\"'") || t.contains("\"'''\"") {
                let bare = t.replace("'\"\"\"'", "").replace("\"'''\"", "");
                bare.matches("\"\"\"").count() + bare.matches("'''").count()
            } else {
                t.matches("\"\"\"").count() + t.matches("'''").count()
            };
            let was_doc = doc;
            if fence % 2 == 1 {
                doc = !doc;
            }
            let code = !(was_doc || fence > 0 || t.starts_with('#') || t.starts_with("//") || t.starts_with('*') || t.starts_with("/*"));
            lines.push((l.as_ptr() as usize - base, l, code));
        }
        Code { text, lines }
    }
}

/// One pattern that matches any of the words, as they are written.
fn words_rx(words: &[&str]) -> Arc<crate::rx::Rx> {
    static ALL: Shared<Vec<String>, Arc<crate::rx::Rx>> = Shared::new();
    let key: Vec<String> = words.iter().map(|w| w.to_string()).collect();
    ALL.get_or(&key, || Arc::new(crate::rx::Rx::literals(words)))
}

fn has(text: &str, words: &[&str]) -> bool {
    words.iter().any(|w| text.contains(w))
}

const NAMES: &str = "claude|codex|gemini|aider|goose|opencode|copilot|cursor-agent|qwen";

/// What one file does on its own, and the local files it imports. Worked out once per file.
fn own_summary(path: &Path) -> (Summary, Vec<PathBuf>) {
    OWN.get_or(&path.to_path_buf(), || own_summary_uncached(path))
}

fn own_summary_uncached(path: &Path) -> (Summary, Vec<PathBuf>) {
    let Some(text) = read(path) else { return (Summary::default(), Vec::new()) };
    summary_of_text(path, text)
}

/// What a piece of program text does: the code of a file, or code written inline in a workflow.
fn summary_of_text(path: &Path, text: String) -> (Summary, Vec<PathBuf>) {
    let _prof = crate::prof::phase("summary_of_text");
    let mut s = Summary::default();
    let path = path.to_path_buf();
    for m in rx!(r#"os\.environ(?:\.get\(|\[)\s*["'](\w+)["']|os\.getenv\(\s*["'](\w+)["']|process\.env\.(\w+)|process\.env\[\s*["'](\w+)["']"#)
        .find_all(if has(&text, &["environ", "getenv", "process.env"]) { &text } else { "" })
    {
        if let Some(name) = m.first_group() {
            s.env_read.insert(name.to_string());
        }
    }
    s.args = has(&text, &["sys.argv", "argparse", "click.", "typer.", "process.argv", "yargs", "commander"]);
    s.stdin = has(&text, &["sys.stdin", "process.stdin", "fileinput.input"]);
    let gh_cli = text.contains("gh") && has(&text, &["view", "diff"]);
    let fetchy = gh_cli || has(&text, &["GITHUB_EVENT_PATH", "context.payload", "get_issue(", "get_pull(", "listComments", "listReview", "issues.get", "pulls.get"]);
    s.reads_event = fetchy && ((rx!(concat!(
        r"GITHUB_EVENT_PATH|context\.payload\b",
        r"|(?:issues|pulls)\.(?:get|listComments|listReviews|listReviewComments)\(|\bget_issue\(|\bget_pull\(",
        r#"|\bgh["',\s]+(?:issue|pr)["',\s]+view\b"#
    ))
    .is_match(&text)
        && rx!(r#"(?:\.|\[\s*["'])(?:body|title)\b"#).is_match(&text))
        || (gh_cli && rx!(r#"\bgh["',\s]+pr["',\s]+diff\b"#).is_match(&text)));
    s.writes_output = text.contains("GITHUB_OUTPUT") || text.contains("core.setOutput");
    s.unsafe_flags = has(&text, &["dangerously-skip-permissions", "--yolo", "danger-full-access", "bypassPermissions", "dangerously-bypass"]);

    let names: Vec<&str> = NAMES.split('|').collect();
    let code = Code::of(&text);
    let cli_lines = Picked::from(&code, &names);
    let sdk_lines = Picked::from(&code, &["claude", "agents"]);
    let fw_lines = Picked::from(&code, FRAMEWORK_WORDS);
    let model_lines = Picked::from(&code, MODEL_WORDS);
    let cli = rx!(&format!(
        concat!(
            r#"\[\s*["']({n})["']\s*(?:,\s*["'](?:-|exec\b|run\b)|\]\s*\+)"#, // ["claude", "-p", ...]
            r#"|["'`]({n})\s+(?:-|exec\s|run\s)"#,                             // "claude -p ..."
            r#"|which\(\s*["']({n})["']"#,
            r#"|(?:spawn|spawnSync|execFile|execFileSync|exec|execSync|run|Popen|check_output|call)\(\s*["'`]({n})\b"#,
            r#"|(?:get|getenv)\([^)\n]*,\s*["']({n})["']\s*\)"#
        ),
        n = NAMES
    ))
    .find(&cli_lines.text);
    // a string that merely starts like a command line ("claude -p ...") is an agent run only where
    // the line also runs or builds a command: help texts and lists of examples are full of them
    let cli = cli.filter(|m| {
        if m.get(2).is_none() {
            return true;
        }
        let at = cli_lines.text[..m.start].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let line = cli_lines.text[at..].lines().next().unwrap_or("");
        rx!(r"exec|spawn|system\(|[Pp]open|subprocess|check_output|\$`|\bsh\(|\brun\(|(?i:cmd|command|shell)|\bargs\b").is_match(line)
    });
    // an SDK counts when it is imported, not when its package name sits in some string
    let mut sdk = rx!(concat!(
        r"(?m)^\s*(?:from|import)\s+(?:claude_agent_sdk|claude_code_sdk)\b|\bagents\s+import\s+Agent",
        r#"|(?:require\(\s*|from\s+|import\s+)["'](?:@anthropic-ai/claude-agent-sdk|@anthropic-ai/claude-code|@openai/agents)["']"#
    ))
    .find(&sdk_lines.text);
    let mut sdk_from = &sdk_lines;
    // an agent framework counts as an agent that can act only when it is handed tools
    if sdk.is_none() && text.contains("tools") && rx!(r"\btools\s*=\s*\[|\btools\s*:\s*\[|\.bind_tools\(").is_match(&text) {
        sdk = rx!(concat!(
            r"(?m)^\s*(?:from|import)\s+(?:agno|phi|crewai|autogen|autogen_agentchat|smolagents|pydantic_ai|langgraph|llama_index\.core\.agent|strands|google\.adk)\b",
            r"|\bcreate_react_agent\b|\bAgentExecutor\b|\binitialize_agent\b",
            r#"|(?:require\(|from\s+)["'](?:@langchain/langgraph|@openai/agents|@mastra/core)[\w/-]*["']"#
        ))
        .find(&fw_lines.text);
        sdk_from = &fw_lines;
        s.framework = sdk.is_some();
    }
    s.acts = has(
        &text,
        &[
            "ShellTools", "PythonTools", "CodeInterpreter", "allow_code_execution", "LocalPythonExecutor", "subprocess", "os.system",
            "child_process", "execSync", "FileTools", "FileWriteTool", "write_text(", "writeFileSync", "writeFile(", ".update_file(",
            ".create_file(", ".create_pull(", "create_git_ref", "createOrUpdateFileContents", "pulls.create", ".merge(",
        ],
    ) || (text.contains("open(") && rx!(r#"open\([^)\n]*,\s*["']w"#).is_match(&text))
        || (text.contains("push") && rx!(r"git\s+push").is_match(&text));
    let mut model = rx!(concat!(
        r"(?m)^\s*(?:import|from)\s+(anthropic|openai|google\.generativeai|google\.genai|litellm|langchain\w*|mistralai|cohere|boto3)\b",
        r#"|(?:require\(|from\s+)["'](@anthropic-ai/sdk|openai|@google/generative-ai|@google/genai|ai|@ai-sdk/[\w-]+|@aws-sdk/client-bedrock-runtime)["']"#,
        r"|api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com|models\.github\.ai|models\.inference\.ai\.azure\.com|openrouter\.ai/api",
        r"|api\.groq\.com|api\.deepseek\.com|api\.mistral\.ai|api\.together\.(?:xyz|ai)|api\.perplexity\.ai|api\.x\.ai|api\.cohere\.(?:ai|com)|api\.fireworks\.ai|dashscope\.aliyuncs\.com|api\.cerebras\.ai",
        r"|/v1/chat/completions|/chat/completions\b|/v1/messages\b|:generateContent\b",
        r#"|(?m:^\s*(?:import|from)\s+(?:groq|together|ollama|cerebras)\b)|(?:require\(|from\s+)["'](?:groq-sdk|@mistralai/mistralai|together-ai|cohere-ai|ollama)["']"#
    ))
    .find(&model_lines.text);
    if model.as_ref().and_then(|m| m.get(1)) == Some("boto3") && !rx!(r"bedrock|invoke_model|converse\(").is_match(&text) {
        model = None;
    }
    if let Some(m) = cli {
        let name = m.first_group().unwrap_or("agent");
        s.agent = Some(format!("`{name}`"));
        // the Copilot CLI runs no tools unless the program passes it an allow flag
        s.tools = !(name == "copilot" && matches!(crate::specs::cli_limits(name, &text, "", false), Some((2, _))));
        s.line = cli_lines.line(m.start);
    } else if let Some(m) = sdk {
        s.agent = Some("an agent SDK".to_string());
        s.tools = true;
        s.line = sdk_from.line(m.start);
    } else if let Some(line) = unnamed_agent(&text) {
        s.agent = Some("an agent command started with its permission checks off".to_string());
        s.tools = true;
        s.line = line;
    } else if let Some(m) = model {
        s.agent = Some("a model API".to_string());
        s.line = model_lines.line(m.start);
    }
    s.prints_stored = text.contains("graphql")
        && has(&text, &["print(", "console.log", "sys.stdout", "process.stdout"])
        && rx!(r"\b(?:discussions|issues|pullRequests)\s*\(").is_match(&text)
        && rx!(r"\b(?:body|bodyText|title)\b").is_match(&text);
    if s.agent.is_some() {
        s.agent_file = Some(path.clone());
        if let Some((line, call)) = answer_executed(&text) {
            s.exec_sink = Some((path.clone(), line, call));
        }
    }
    if s.writes_output {
        s.output_names = answer_outputs(&text);
    }

    (s, local_imports(&path, &text))
}

/// A program that starts some agent the scanner has no name for: it launches a command and sets
/// that command's permission mode to one that only agent tools have (`danger-full-access`,
/// `bypassPermissions`). The line where the mode is set, or None.
fn unnamed_agent(text: &str) -> Option<usize> {
    if !has(text, &["danger-full-access", "bypassPermissions", "dangerously-skip-permissions"]) || !has(text, &["subprocess", "spawn", "exec", "Popen"]) {
        return None;
    }
    let picked = Picked::of(text, &["danger-full-access", "bypassPermissions", "dangerously-skip-permissions"]);
    let m = rx!(r#"(?i)permission[-_ ]?mode["']?\s*[:=,]\s*["'](?:danger-full-access|bypassPermissions)["']|["']--dangerously-skip-permissions["']"#).find(&picked.text)?;
    // the mode has to go to what is launched: an environment or an argument list handed to it
    if !rx!(r"\benv\s*[=:]|\bargs\s*[=:]|\bcommand\s*=|\bcmd\s*=|spawn\(|Popen\(|\.run\(").is_match(text) {
        return None;
    }
    Some(picked.line(m.start))
}

pub fn summarize(path: &Path, index: &Index, seen: &mut Vec<PathBuf>) -> Summary {
    let Some(path) = crate::cache::canonical(path) else { return Summary::default() };
    if seen.contains(&path) || seen.len() >= MAX_IMPORTS || !index.inside(&path) {
        return Summary::default();
    }
    seen.push(path.clone());
    let own = own_summary(&path);
    with_imports(own, index, seen)
}

/// A file's own summary together with what the local files it imports do.
fn with_imports((mut s, imports): (Summary, Vec<PathBuf>), index: &Index, seen: &mut Vec<PathBuf>) -> Summary {
    for imp in imports {
        let sub = summarize(&imp, index, seen);
        s.env_read.extend(sub.env_read);
        if sub.writes_output {
            s.output_names = match (s.writes_output, s.output_names.take(), sub.output_names.clone()) {
                (false, _, theirs) => theirs,
                (true, Some(mut mine), Some(theirs)) => {
                    mine.extend(theirs.into_iter().filter(|t| !mine.contains(t)).collect::<Vec<_>>());
                    Some(mine)
                }
                _ => None,
            };
        }
        s.writes_output |= sub.writes_output;
        s.unsafe_flags |= sub.unsafe_flags;
        s.reads_event |= sub.reads_event;
        s.prints_stored |= sub.prints_stored;
        s.acts |= sub.acts;
        s.framework |= sub.framework && sub.agent.is_some();
        if s.exec_sink.is_none() {
            s.exec_sink = sub.exec_sink;
        }
        if sub.agent.is_some() && (s.agent.is_none() || (sub.tools && !s.tools)) {
            s.agent = sub.agent;
            s.tools = sub.tools;
            s.line = sub.line;
            s.agent_file = sub.agent_file;
        }
    }
    s
}

static OWN: Shared<PathBuf, (Summary, Vec<PathBuf>)> = Shared::new();
/// Results of reading a shell script, by script, calling context and tainted inputs.
static SHELL_RUNS: Shared<(PathBuf, String), (shell::ScriptResult, Vec<Taint>, Run)> = Shared::new();
/// Shell scripts found to do nothing when given nothing tainted, whatever job calls them.
static QUIET: Shared<(PathBuf, String), u64> = Shared::new();
/// What working out a script's answer cost and consulted, charged again whenever the answer is reused.
#[derive(Clone, Copy)]
struct Run {
    cost: u64,
    reads: u64,
}
/// Summaries already worked out in this process: a script is often called from many steps.
static SUMMARIES: Shared<PathBuf, Summary> = Shared::new();
static FILE_WORDS: Shared<PathBuf, Arc<FileWords>> = Shared::new();
static REACH: Shared<PathBuf, Arc<Reach>> = Shared::new();

/// Words in one script file, and the file names of the scripts it names.
struct FileWords {
    words: std::collections::HashSet<String>,
    names: Vec<String>,
}

/// The runs of ASCII letters, digits and `_` in a text: its words, as the scan names variables
/// and files. A byte outside ASCII is never part of one, so the runs start and end on characters.
fn ascii_words(text: &str) -> impl Iterator<Item = &str> {
    let bytes = text.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < bytes.len() && !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        Some(&text[start..i])
    })
}

fn file_words(path: &Path) -> Arc<FileWords> {
    FILE_WORDS.get_or(&path.to_path_buf(), || file_words_uncached(path))
}

fn file_words_uncached(path: &Path) -> Arc<FileWords> {
    let _prof = crate::prof::phase("file_words");
    let text = read(path).unwrap_or_default();
    // each distinct word is copied once: most words in a script repeat many times
    // std's keyed hash: the words are anyone's text, and a fixed hash lets them pick words that
    // all collide
    let mut words: std::collections::HashSet<String> = std::collections::HashSet::new();
    for w in ascii_words(&text) {
        if !words.contains(w) {
            words.insert(w.to_string());
        }
    }
    let mut names: Vec<String> = script_tokens(&text).iter().map(|(_, _, t)| t.rsplit('/').next().unwrap_or(t).to_string()).collect();
    names.sort();
    names.dedup();
    Arc::new(FileWords { words, names })
}

/// What a script can read: the words in its own text and in the text of every script it names.
/// A variable or file it never names cannot change what reading it finds.
struct Reach {
    files: Vec<Arc<FileWords>>,
    /// Words asked about already: a script is asked about the same names on every call.
    asked: std::sync::Mutex<HashMap<String, bool>>,
}

impl Reach {
    fn has(&self, word: &str) -> bool {
        let mut asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(known) = asked.get(word) {
            return *known;
        }
        let found = self.files.iter().any(|f| f.words.contains(word));
        asked.insert(word.to_string(), found);
        found
    }

    fn names(&self, key: &str) -> bool {
        if key.starts_with('\u{0}') || key.len() <= 1 || key.chars().all(|c| c.is_ascii_digit()) {
            return true; // the checkout, and positional arguments
        }
        if key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return self.has(key);
        }
        // a file: by the first word of the last part of its path
        let base = key.rsplit('/').next().unwrap_or(key);
        match base.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).find(|w| !w.is_empty()) {
            Some(stem) => self.has(stem),
            None => true,
        }
    }
}

fn reach_of(path: &Path, index: &Index) -> Arc<Reach> {
    REACH.get_or(&path.to_path_buf(), || reach_uncached(path, index))
}

fn reach_uncached(path: &Path, index: &Index) -> Arc<Reach> {
    let _prof = crate::prof::phase("reach");
    let mut files = Vec::new();
    let mut done: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    done.insert(path.to_path_buf());
    let mut todo: Vec<PathBuf> = vec![path.to_path_buf()];
    while let Some(p) = todo.pop() {
        let fw = file_words(&p);
        for name in &fw.names {
            for hit in index.named(name) {
                if done.len() < 400 && done.insert(hit.clone()) {
                    todo.push(hit);
                }
            }
        }
        files.push(fw);
    }
    Arc::new(Reach { files, asked: std::sync::Mutex::new(HashMap::new()) })
}

fn one_signature(ts: &[Taint]) -> String {
    let mut out = String::new();
    for t in ts {
        push_signature(&mut out, t);
    }
    out
}

fn push_signature(out: &mut String, t: &Taint) {
    use std::fmt::Write;
    let _ = write!(out, "<{}|{}|{:?}|{:?}>", t.source, t.via_agent, t.guard, t.events);
}

fn signature_in(map: &TMap, reach: Option<&Reach>) -> String {
    let mut out = String::new();
    for (k, ts) in map.iter() {
        if reach.map(|r| !r.names(k)).unwrap_or(false) {
            continue;
        }
        out.push_str(k);
        for t in ts {
            push_signature(&mut out, t);
        }
        out.push(';');
    }
    out
}

fn summary_of(path: &Path, index: &Index) -> Summary {
    let key = crate::cache::canonical(path).unwrap_or_else(|| path.to_path_buf());
    SUMMARIES.get_or(&key, || graded(summarize(path, index, &mut Vec::new())))
}

static DISPATCHES: Shared<PathBuf, bool> = Shared::new();
static SUB_SUMMARIES: Shared<(PathBuf, String), Option<Summary>> = Shared::new();

/// The summary of what one subcommand of a program runs (`tool.py publish`), when the program
/// picks its work from a command word and `sub` is one of them; otherwise the whole file's.
fn summary_for(path: &Path, index: &Index, sub: Option<&str>) -> Summary {
    let Some(sub) = sub else { return summary_of(path, index) };
    let key = crate::cache::canonical(path).unwrap_or_else(|| path.to_path_buf());
    // most programs take no command word at all: asked once per file, not once per argument
    let dispatches = DISPATCHES.get_or(&key, || {
        read(&key).map(|t| t.contains("sys.argv[1]") || t.contains("add_subparsers(") || t.contains("process.argv[2]")).unwrap_or(false)
    });
    if !dispatches {
        return summary_of(path, index);
    }
    let cut = SUB_SUMMARIES.get_or(&(key.clone(), sub.to_string()), || {
        let text = read(&key)?;
        let ext = if ext_of(&key) == "py" { "py" } else { "js" };
        let pruned = crate::subcmd::only(&text, ext, sub)?;
        let mut seen = vec![key.clone()];
        Some(graded(with_imports(summary_of_text(&key, pruned), index, &mut seen)))
    });
    cut.unwrap_or_else(|| summary_of(path, index))
}

/// A framework agent whose tools only look things up is a model call, not an agent that can act.
fn graded(mut s: Summary) -> Summary {
    if s.framework && s.tools && !s.acts {
        s.tools = false;
    }
    s
}

/// Finds the model's answer being run as a command: follows the variables that hold the reply
/// through plain assignments and reports the first call that executes one of them.
/// Marks of a model's reply in code (`.choices[0].message.content`, `.content[0].text`, ...).
fn reply_marks() -> &'static crate::rx::Rx {
    rx!(concat!(
        r"\.choices\b|\bchoices\[|\.content\[0\]|message\.content|\[.message.\]\[.content.\]|\.output_text\b|\.candidates\b",
        r"|\.completion\b|response\.text\b|result\.response\b|\.generations\b|\[.content.\]\[0\]"
    ))
}

/// Variables that hold the model's reply, followed through plain assignments.
/// Is the right-hand side a call to a helper that puts its argument in a file (`writeTmp(...)`,
/// `save_to_file(...)`, `mktemp`)? Judged by the helper's name, which has to start with the verb.
fn writes_file(rhs: &str) -> bool {
    let Some(m) = rx!(r"^\s*(?:await\s+)?(?:[\w$]+\.)*([A-Za-z_]\w*)\(").find(rhs) else { return false };
    let name = m.get(1).unwrap_or("").to_lowercase();
    ["write", "save"].iter().any(|v| name.starts_with(v) && name.len() > v.len())
        || ["mktemp", "mkstemp", "mkdtemp", "tmpfile", "tempfile", "tmpname"].contains(&name.as_str())
        || name.ends_with("tofile")
        || name.ends_with("to_file")
}

fn held_vars(text: &str) -> Vec<String> {
    let reply = reply_marks();
    let assign = rx!(r"^\s*(?:(?:const|let|var)\s+)?([A-Za-z_]\w*)\s*(?::\s*[\w\[\], .|]+)?\s*=(?!=)");
    let lines: Vec<&str> = text.lines().collect();
    let mut held: Vec<String> = Vec::new();
    for _ in 0..4 {
        let before = held.len();
        for l in &lines {
            if !l.contains('=') {
                continue;
            }
            let Some(m) = assign.find(l) else { continue };
            let name = m.get(1).unwrap_or("").to_string();
            if held.contains(&name) {
                continue;
            }
            let rhs = &l[m.end..];
            // a helper that writes the reply to a file hands back the file's path, not the reply
            if writes_file(rhs) {
                continue;
            }
            if reply.is_match(rhs) || held.iter().any(|h| word_in(rhs, h)) {
                held.push(name);
            }
        }
        if held.len() == before {
            break;
        }
    }
    held
}

/// Names of the step outputs a program fills with the model's reply. None when the output names
/// cannot be read off the code (a loop over a dict, say): then every output has to be assumed.
fn answer_outputs(text: &str) -> Option<Vec<String>> {
    let writes = rx!(concat!(
        r#"(?:setOutput|set_output|set_github_output)\(\s*["']([\w-]+)["']\s*,\s*([^\n]*)"#,
        r#"|(?:["'`{\s]|\\n)([A-Za-z_][\w-]*)=\$?\{([^}\n]+)\}"#
    ));
    // a value that is evidently fixed: a literal, a choice between two literals, a count
    let fixed = rx!(concat!(
        r#"^\s*(?:["'][\w-]*["']|true|false|True|False|None|null|\d+)\s*\)?\s*;?\s*$"#,
        r#"|\?\s*["'][\w-]*["']\s*:\s*["'][\w-]*["']"#,
        r#"|["'][\w-]*["']\s+if\b.*\belse\s+["'][\w-]*["']"#,
        r"|\blen\(|\.length\b|\bcount\b|\bstr\((?:True|False)\)"
    ));
    let (mut seen, mut names) = (false, Vec::new());
    for l in text.lines() {
        // only lines that plausibly write an output: the helpers, or a name=value string near the output file
        if !(l.contains("utput") || l.contains("GITHUB_OUTPUT") || l.contains(".write(") || l.contains("appendFile") || l.contains("echo ")) {
            continue;
        }
        for m in writes.find_all(l) {
            let (name, value) = match (m.get(1), m.get(3)) {
                (Some(n), _) => (n, m.get(2).unwrap_or("")),
                (None, Some(n)) => (n, m.get(4).unwrap_or("")),
                _ => continue,
            };
            seen = true;
            if !fixed.is_match(value) && !names.iter().any(|x| x == name) {
                names.push(name.to_string());
            }
        }
    }
    seen.then_some(names)
}

fn answer_executed(text: &str) -> Option<(usize, String)> {
    let reply = reply_marks();
    let runs = rx!(concat!(
        r"\b(?:execSync|spawnSync|execFileSync)\(|(?<![.\w])exec\(|\bos\.system\(|\bos\.popen\(|(?<![.\w])eval\(|\bnew Function\(",
        r"|\bsubprocess\.(?:run|call|Popen|check_output|check_call|getoutput)\(|\bcommands\.getoutput\("
    ));
    let lines: Vec<&str> = text.lines().collect();
    let mut held: Option<Vec<String>> = None;
    for (i, l) in lines.iter().enumerate() {
        // every way of running a command the pattern knows contains one of these words
        if !["exec", "spawn", "system(", "popen(", "eval(", "Function(", "subprocess.", "getoutput("].iter().any(|w| l.contains(w)) {
            continue;
        }
        let Some(m) = runs.find(l) else { continue };
        let call = m.as_str().trim_end_matches('(').to_string();
        let args = &l[m.end..];
        // a list of arguments is not run by a shell unless shell=True is asked for
        let through_shell = !call.starts_with("subprocess")
            || !args.trim_start().starts_with('[')
            || lines[i..lines.len().min(i + 4)].iter().any(|x| x.contains("shell=True"));
        if !through_shell || ((call == "spawnSync" || call == "execFileSync") && !l.contains("shell")) {
            continue;
        }
        let code = outside_literals(args);
        let held = held.get_or_insert_with(|| held_vars(text));
        if reply.is_match(&code) || held.iter().any(|h| word_in(&code, h)) {
            return Some((i + 1, call));
        }
    }
    None
}

/// The parts of a line that are code: text inside quotes is dropped, except what a template
/// literal (`${x}`) or an f-string (`{x}`) interpolates.
fn outside_literals(line: &str) -> String {
    let mut out = String::new();
    let cs: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if c == '"' || c == '\'' || c == '`' {
            let fstr = c != '`' && i > 0 && matches!(cs[i - 1], 'f' | 'F') && (i < 2 || !(cs[i - 2].is_alphanumeric() || cs[i - 2] == '_'));
            i += 1;
            while i < cs.len() && cs[i] != c {
                if cs[i] == '\\' {
                    i += 2;
                    continue;
                }
                let opens = (c == '`' && cs[i] == '$' && cs.get(i + 1) == Some(&'{')) || (fstr && cs[i] == '{' && cs.get(i + 1) != Some(&'{'));
                if opens {
                    i += if c == '`' { 2 } else { 1 };
                    let mut depth = 1;
                    out.push(' ');
                    while i < cs.len() && depth > 0 {
                        match cs[i] {
                            '{' => depth += 1,
                            '}' => depth -= 1,
                            _ => {}
                        }
                        if depth > 0 {
                            out.push(cs[i]);
                        }
                        i += 1;
                    }
                    out.push(' ');
                    continue;
                }
                i += 1;
            }
            i += 1;
            out.push(' ');
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn word_in(text: &str, word: &str) -> bool {
    let ok = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(word).any(|(i, _)| {
        !text[..i].chars().next_back().map(ok).unwrap_or(false) && !text[i + word.len()..].chars().next().map(ok).unwrap_or(false)
    })
}

// ------------------------------------------------------------ calls on a command line

struct Invocation {
    token: String,
    /// The path came after `$(...)`, so only its tail is known.
    tail_only: bool,
    /// What follows the script on its command line.
    args: String,
    /// Something is piped or redirected into it.
    stdin: bool,
}

fn is_runner(word: &str) -> bool {
    let base = word.rsplit('/').next().unwrap_or("");
    RUNNERS.contains(&base) || rx!(r"^python[\d.]*$").is_match(base)
}

fn is_shell_script(token: &str) -> bool {
    let t = token.trim_matches(|c| c == '"' || c == '\'');
    SHELL_EXT.iter().any(|e| t.ends_with(&format!(".{e}")))
}

/// Script files that a command line runs (as opposed to mentions).
fn invocations(text: &str) -> Vec<Invocation> {
    let lead = rx!(
        r#"^(?:\w+=(?:"[^"]*"|'[^']*'|\S*)\s+|(?:then|do|else|if|while|!|time|exec|sudo|nohup|env)\s+|timeout\s+(?:-\S+\s+)*\S+\s+)"#
    );
    let mut out: Vec<Invocation> = Vec::new();
    // (start of its simple command, was followed, is a shell script)
    let mut prev: Option<(usize, bool, bool)> = None;
    let found = script_tokens(text);
    for (m_start, m_end, tok) in found {
        let m = Span { start: m_start, end: m_end };
        let seg = text[..m.start].rfind(|c| matches!(c, ';' | '|' | '&' | '(' | '`' | '\n')).map(|i| i + 1).unwrap_or(0);
        let mut prefix = text[seg..m.start].trim_start();
        while let Some(l) = lead.find(prefix) {
            prefix = &prefix[l.end..];
        }
        let first = prefix.split_whitespace().next().unwrap_or("");
        let run = match prev {
            Some((pseg, followed, shell)) if pseg == seg => followed && shell,
            _ => prefix.trim_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace()).is_empty() || is_runner(first),
        };
        prev = Some((seg, run, is_shell_script(tok)));
        if !run {
            continue;
        }
        let rest = &text[m.end..];
        let stop = rest.find(|c| matches!(c, ';' | '|' | '&' | '>' | '<' | ')' | '\n')).unwrap_or(rest.len());
        let piped = text[..seg].trim_end().ends_with('|') && !text[..seg].trim_end().ends_with("||");
        out.push(Invocation {
            token: tok.to_string(),
            tail_only: text[..m.start].trim_end_matches(|c| c == '"' || c == '\'').ends_with(')'),
            args: rest[..stop].trim_start_matches(|c| c == '"' || c == '\'').to_string(),
            stdin: piped || rest[stop..].starts_with('<'),
        });
    }
    out
}

struct Span {
    start: usize,
    end: usize,
}

const SCRIPT_EXTS: [&str; 7] = [".bash", ".mjs", ".cjs", ".sh", ".py", ".js", ".ts"];

/// Script file names on a command line, as (start, end, name): start and end take in a quote
/// around the name. A name is a run of path characters, `$VAR`, `${VAR}` and `${{ }}` that ends
/// in a script extension.
fn script_tokens(text: &str) -> Vec<(usize, usize, &str)> {
    let b = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    // the character that ends just before `at` / starts at `at`, when it is not ASCII
    let wide_before = |at: usize| at > 0 && b[at - 1] >= 0x80 && text[..at].chars().next_back().map(char::is_alphanumeric).unwrap_or(false);
    let wide_at = |at: usize| at < b.len() && b[at] >= 0x80 && text.is_char_boundary(at) && text[at..].chars().next().map(char::is_alphanumeric).unwrap_or(false);
    let quote = |c: u8| c == b'"' || c == b'\'';
    let mut out: Vec<(usize, usize, &str)> = Vec::new();
    let mut i = 0;
    while let Some(off) = text[i..].find('.') {
        let dot = i + off;
        i = dot + 1;
        let Some(ext) = SCRIPT_EXTS.iter().find(|e| text[dot..].starts_with(**e)) else { continue };
        let end = dot + ext.len();
        // after the name: an optional quote, then nothing that continues a name
        let after = if end < b.len() && quote(b[end]) { end + 1 } else { end };
        let continues = |at: usize| at < b.len() && (word(b[at]) || b[at] == b'.' || b[at] == b'-' || wide_at(at));
        let (close, ok) = if !continues(after) { (after, true) } else { (end, !continues(end)) };
        if !ok {
            continue;
        }
        // walk back over the name
        let mut s0 = dot;
        loop {
            if s0 == 0 {
                break;
            }
            let c = b[s0 - 1];
            if word(c) || matches!(c, b'.' | b'@' | b'+' | b'-' | b'/') {
                s0 -= 1;
            } else if wide_before(s0) {
                s0 -= text[..s0].chars().next_back().map(char::len_utf8).unwrap_or(1);
            } else if c == b'$' && s0 < b.len() && word(b[s0]) {
                s0 -= 1;
            } else if c == b'}' && s0 >= 2 && b[s0 - 2] == b'}' {
                match text[..s0 - 2].rfind("${{") {
                    Some(j) if !text[j + 3..s0 - 2].contains('}') => s0 = j,
                    _ => break,
                }
            } else if c == b'}' {
                let mut k = s0 - 1;
                while k > 0 && (b[k - 1].is_ascii_alphanumeric() || b[k - 1] == b'_') {
                    k -= 1;
                }
                if k >= 2 && k < s0 - 1 && &b[k - 2..k] == b"${" {
                    s0 = k - 2;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        if s0 == dot {
            continue;
        }
        let open = if s0 > 0 && quote(b[s0 - 1]) { s0 - 1 } else { s0 };
        let barred = |c: u8| word(c) || matches!(c, b'.' | b'/' | b'$' | b'}' | b'"' | b'\'' | b'-');
        if open > 0 && (barred(b[open - 1]) || wide_before(open)) {
            continue;
        }
        // a longer name that runs through an earlier match replaces it
        if let Some(last) = out.last() {
            if s0 < last.1 {
                out.pop();
            }
        }
        out.push((open, close, &text[s0..end]));
        i = close.max(dot + 1);
    }
    out
}

/// `python -m package.module` on a command line: (candidate relative paths, what follows).
fn module_runs(text: &str) -> Vec<(Vec<String>, String)> {
    if !text.contains("python") || !text.contains("-m") {
        return Vec::new();
    }
    rx!(r"\bpython[\d.]*\s+(?:-[A-Za-z]\s+)*-m\s+([A-Za-z_][\w.]*)([^;|&><)\n]*)")
        .find_all(text)
        .iter()
        .map(|m| {
            let rel = m.get(1).unwrap_or("").replace('.', "/");
            (vec![format!("{rel}.py"), format!("{rel}/__main__.py")], m.get(2).unwrap_or("").to_string())
        })
        .collect()
}

fn words(args: &str) -> Vec<String> {
    let (mut out, mut cur, mut quote, mut any) = (Vec::new(), String::new(), None::<char>, false);
    for c in args.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                any = true;
            }
            None if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            None => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Taints of each argument that follows a script on its command line.
fn arg_taints(host: &mut RunHost, args: &str, line: usize, vars: &TMap, files: &TMap, name: &str, here: &str) -> Vec<Vec<Taint>> {
    words(args)
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let direct = host.expr_taints(w, line);
            let mut groups: Vec<&[Taint]> = vec![&direct];
            for m in rx!(r"\$(?:\{[#!]?([A-Za-z_]\w*|[0-9@*])|([A-Za-z_]\w*|[0-9@*]))").find_all(w) {
                if let Some(ts) = m.first_group().and_then(|n| vars.get(n)) {
                    groups.push(ts);
                }
            }
            for (fname, ts) in files.iter() {
                if shell::mentions_file(w, fname) {
                    groups.push(ts);
                }
            }
            merge(groups).iter().map(|t| t.then(format!("passed as argument {} to {name}", i + 1), here, line)).collect()
        })
        .collect()
}

fn add(into: &mut TMap, key: &str, ts: &[Taint]) {
    let cur = into.get(key).cloned().unwrap_or_default();
    into.insert(key, merge([&cur[..], ts]));
}

/// Follow the scripts a command line runs. None when it runs none that can be read.
pub fn follow(host: &mut RunHost, text: &str, line: usize, vars: &TMap, files: &mut TMap, here: &[Taint]) -> Option<Nested> {
    if host.stack.len() >= MAX_NESTING {
        return None;
    }
    // most lines name no script at all
    if ![".sh", ".bash", ".py", ".mjs", ".cjs", ".js", ".ts", "-m"].iter().any(|w| text.contains(w)) {
        return None;
    }
    let an = host.an;
    let mut dirs: Vec<PathBuf> = Vec::new();
    dirs.extend(host.script_dir.clone());
    if !host.workdir.is_empty() && !host.workdir.contains('$') {
        dirs.push(an.root.join(&host.workdir));
    }
    dirs.push(an.root.clone());
    dirs.extend(host.cx.action_dir.clone());
    let action_dir = host.cx.action_dir.clone();

    let mut targets: Vec<(PathBuf, String, bool)> = Vec::new();
    for inv in invocations(text) {
        if let Some(p) = an.index.resolve(&inv.token, inv.tail_only, &dirs, action_dir.as_deref()) {
            targets.push((p, inv.args, inv.stdin));
        }
    }
    for (cands, args) in module_runs(text) {
        if let Some(p) = cands.iter().find_map(|c| an.index.resolve(c, false, &dirs, None)) {
            targets.push((p, args, false));
        }
    }
    let mut out = Nested::default();
    let mut found = false;
    for (path, args, stdin) in targets {
        if host.stack.contains(&path) {
            continue;
        }
        found = true;
        let rel = an.rel(&path);
        let caller = host.in_script.clone().unwrap_or_else(|| host.cx.file.clone());
        let passed = arg_taints(host, &args, line, vars, files, &rel, &caller);
        if SHELL_EXT.contains(&ext_of(&path)) {
            let first = words(&args).into_iter().next();
            shell_script(host, &path, &rel, vars, files, &passed, first.as_deref(), &mut out);
        } else {
            // the command word: the first argument that is not an option
            // only when it stands first and no second bare word follows: `tool.py --level x ask`
            // and `tool.py labels ask` are not calls of one known command
            let ws = words(&args);
            let bare = |w: &String| !w.starts_with('-') && w.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
            let second = ws.iter().enumerate().skip(1).any(|(k, w)| bare(w) && !ws[k - 1].starts_with('-'));
            let word = ws.first().filter(|w| bare(w) && !second).cloned();
            program(host, &path, &rel, line, vars, &passed, if stdin { here } else { &[] }, &caller, word.as_deref(), &mut out);
        }
    }
    found.then_some(out)
}

/// A file name that only means something inside the script that wrote it: one built from the
/// script's own arguments or from a lower-case (unexported, by convention) variable, or a stray
/// option. Another script's `$out` or `$2` is another file.
fn script_local(name: &str) -> bool {
    let n = name.trim_matches(|c| c == '"' || c == '\'');
    if n.starts_with('-') || n.starts_with('\u{0}') {
        return n.starts_with('-');
    }
    let b = n.as_bytes();
    let mut i = 0;
    while let Some(off) = n[i..].find('$') {
        let mut j = i + off + 1;
        if b.get(j) == Some(&b'{') {
            j += 1;
        }
        match b.get(j) {
            Some(c) if c.is_ascii_digit() || matches!(c, b'@' | b'*' | b'#') => return true,
            Some(c) if c.is_ascii_lowercase() => return true,
            _ => {}
        }
        i = j.min(n.len());
    }
    false
}

/// The script with only what one subcommand runs left in it. A script that picks what to do
/// from its first argument (`case "$1" in prepare) ...;; publish) ...;; esac`) is several
/// programs in one file, and a job that calls `script.sh publish` runs none of what `prepare`
/// does. The other branches, and the functions only they reach, are blanked out line for line.
/// None when the script does not branch on its first argument.
fn only_subcommand(text: &str, sub: &str) -> Option<String> {
    let lines: Vec<&str> = text.split('\n').collect();
    let start = lines.iter().position(|l| rx!(r#"^case\s+"?\$\{?1(?::-[^}"]*)?\}?"?\s+in\b"#).is_match(l))?;
    let end = (start + 1..lines.len()).find(|&i| lines[i].starts_with("esac"))?;
    // arguments moved before the branch is taken: the first word is not what `$1` holds there
    if lines[..start].iter().any(|l| rx!(r"(?:^|;)\s*shift\b|^\s*set\s+--").is_match(l)) {
        return None;
    }
    // branches: (labels, first line, last line)
    let mut branches: Vec<(Vec<String>, usize, usize)> = Vec::new();
    let mut i = start + 1;
    while i < end {
        let Some(m) = rx!(r#"^\s*\(?([\w"'*|./: -]+)\)(.*)$"#).find(lines[i]) else {
            i += 1;
            continue;
        };
        let labels = m.get(1).unwrap_or("").split('|').map(|l| l.trim().trim_matches(|c| c == '"' || c == '\'').to_string()).collect();
        let mut j = i;
        while j < end && !lines[j].contains(";;") {
            j += 1;
        }
        branches.push((labels, i, j.min(end - 1)));
        i = j + 1;
    }
    if branches.is_empty() {
        return None;
    }
    // a word that is none of the branches runs the catch-all branch, or nothing; a label with a
    // pattern in it (`run*`) may match in ways this does not work out
    let literal = branches.iter().position(|(labels, _, _)| labels.iter().any(|l| l == sub));
    if literal.is_none() && branches.iter().any(|(labels, _, _)| labels.iter().any(|l| l != "*" && l.contains(|c| matches!(c, '*' | '?' | '[')))) {
        return None;
    }
    let chosen = literal.or_else(|| branches.iter().position(|(labels, _, _)| labels.iter().any(|l| l == "*")));
    let mut keep = vec![true; lines.len()];
    for (n, (_, a, b)) in branches.iter().enumerate() {
        if Some(n) != chosen {
            keep[*a..=*b].iter_mut().for_each(|k| *k = false);
        }
    }
    // functions: name -> (first line, last line)
    let mut funcs: Vec<(String, usize, usize)> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if let Some(m) = rx!(r"^(?:function\s+)?([A-Za-z_][\w:-]*)\s*(?:\(\))?\s*\{\s*$").find(lines[i]) {
            if let Some(j) = (i + 1..lines.len()).find(|&j| lines[j].starts_with('}')) {
                funcs.push((m.get(1).unwrap_or("").to_string(), i, j));
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    let mut inside = vec![false; lines.len()];
    for (_, a, b) in &funcs {
        inside[*a..=*b].iter_mut().for_each(|x| *x = true);
    }
    let in_func = |n: usize| inside[n];
    // a branch that runs a command named by its arguments (`"cmd_$2"`, `"$@"`) can reach any function
    if let Some(c) = chosen {
        let (_, a, b) = &branches[c];
        if (*a..=*b).any(|n| rx!(r#"(?:^|\)|;|&&|\|\|)\s*"?[\w-]*\$[\w{@*]|\beval\b"#).is_match(lines[n])) {
            return Some(lines.iter().enumerate().map(|(n, l)| if keep[n] { *l } else { "" }).collect::<Vec<_>>().join("\n"));
        }
    }
    // the words of the lines outside functions, and of each function, gathered once
    let words_of = |from: usize, to: usize, outside: bool| -> std::collections::HashSet<&str> {
        let mut set = std::collections::HashSet::new();
        for n in from..=to {
            if keep[n] && (!outside || !in_func(n)) {
                set.extend(lines[n].split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | ':'))).filter(|w| !w.is_empty()));
            }
        }
        set
    };
    let top = if lines.is_empty() { Default::default() } else { words_of(0, lines.len() - 1, true) };
    let bodies: Vec<std::collections::HashSet<&str>> = funcs.iter().map(|(_, a, b)| words_of(*a + 1, *b, false)).collect();
    let mut reached: Vec<bool> = funcs.iter().map(|(name, _, _)| top.contains(name.as_str())).collect();
    loop {
        let mut grew = false;
        for f in 0..funcs.len() {
            if !reached[f] && (0..funcs.len()).any(|g| reached[g] && g != f && bodies[g].contains(funcs[f].0.as_str())) {
                reached[f] = true;
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    for (f, (_, a, b)) in funcs.iter().enumerate() {
        if !reached[f] {
            keep[*a..=*b].iter_mut().for_each(|k| *k = false);
        }
    }
    Some(lines.iter().enumerate().map(|(n, l)| if keep[n] { *l } else { "" }).collect::<Vec<_>>().join("\n"))
}

/// A script as one of its subcommands sees it, worked out once.
static PRUNED: Shared<(PathBuf, String), Option<std::sync::Arc<String>>> = Shared::new();
/// A script as one of its subcommands sees it, with what reading it needs worked out, once.
static PREPARED: Shared<(PathBuf, Option<String>), Arc<(String, shell::Prepared)>> = Shared::new();
/// Scripts that branch on their first argument, found once per file.
static BRANCHING: Shared<PathBuf, bool> = Shared::new();

#[allow(clippy::too_many_arguments)]
fn shell_script(host: &mut RunHost, path: &Path, rel: &str, vars: &TMap, files: &mut TMap, passed: &[Vec<Taint>], sub: Option<&str>, out: &mut Nested) {
    let _prof = crate::prof::phase("shell_script");
    host.an.note_script(rel);
    // which subcommand, when the script is several programs in one file
    let sub = sub.filter(|s| rx!(r"^[A-Za-z][\w-]*$").is_match(s)).filter(|_| {
        BRANCHING.get_or(&path.to_path_buf(), || read(path).map(|t| t.contains("case ") && rx!(r#"(?m)^case\s+"?\$\{?1(?::-[^}"]*)?\}?"?\s+in\b"#).is_match(&t)).unwrap_or(false))
    });
    let mut env: TMap = OMap::new();
    for (k, v) in vars.iter() {
        if !rx!(r"^[0-9@*]$").is_match(k) {
            env.insert(k.clone(), v.clone());
        }
    }
    for (i, ts) in passed.iter().enumerate().filter(|(i, ts)| *i < 9 && !ts.is_empty()) {
        env.insert((i + 1).to_string(), ts.clone());
    }
    let all = merge(passed.iter().map(|g| &g[..]));
    if !all.is_empty() {
        env.insert("@", all.clone());
        env.insert("*", all);
    }
    // The same script called again from the same job with the same tainted inputs gives the same
    // answer: build workflows call one helper dozens of times. Only the inputs it can name count.
    let reach = reach_of(path, &host.an.index);
    // Files one subcommand left for the next (`script.sh prepare`, then `script.sh run` in the
    // same job): named by the script's own variables, so they mean something only to it.
    let mine = format!("\u{1}{rel}\u{1}");
    let handed: Vec<(String, Vec<Taint>)> =
        if sub.is_some() { files.iter().filter(|(k, _)| k.starts_with(&mine)).map(|(k, v)| (k[mine.len()..].to_string(), v.clone())).collect() } else { Vec::new() };
    // A script that did nothing worth reporting when nothing it can name was tainted, and that
    // never asked what started the job, does nothing in any other job either.
    let quiet_in = handed.is_empty() && env.iter().chain(files.iter()).all(|(k, ts)| ts.is_empty() || !reach.names(k));
    // The scripts already running count, not only how many: one of them is not followed again,
    // so the same script does less when it is called from inside one of the scripts it calls.
    let quiet_key = (path.to_path_buf(), format!("{:?}|{}|{:?}|{}", host.stack, host.workdir, host.cx.action_dir, sub.unwrap_or("")));
    // What following costs is counted per workflow, the same whether the answer is worked out
    // here or remembered (a remembered answer carries its cost), so that where the budget runs
    // out does not depend on which thread got to a script first. Once it has run out, a script
    // called from another script is not followed, and a script the workflow calls directly is
    // read on its own: its lines, without the scripts it calls.
    let top = host.stack.is_empty();
    let mut alone = host.an.over_budget();
    if alone && !top {
        return;
    }
    let work_before = host.an.script_work.get();
    if !alone {
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) + 256;
        if quiet_in {
            if let Some(cost) = QUIET.get(&quiet_key).filter(|cost| host.an.fits(work_before + cost)) {
                host.an.script_work.set(work_before + cost);
                return;
            }
        }
        host.an.script_work.set(work_before + size);
        if host.an.over_budget() {
            if !top {
                return;
            }
            alone = true;
        }
    }
    let reads_before = host.an.cx_reads.get();
    // The answer holds the trace of the run that worked it out (which step, which line), so it
    // is shared only within one workflow file, where the steps run in a fixed order: the first
    // caller's trace is the one every caller of that workflow sees, whichever thread runs it.
    // The scripts already running are part of it too, as for `QUIET`: one of them is not
    // followed again, so the answer (and its cost) depends on which ones they are. So are the
    // step's `working-directory` and the action's folder: the scripts it calls are looked for there.
    let key = (
        path.to_path_buf(),
        format!(
            "{}|{}|{:?}|{}|{}|{:?}|{}|{:?}|{:?}|{:?}|{}|{}|{}",
            host.an.origin.get(),
            host.workdir,
            host.cx.action_dir,
            handed.iter().map(|(k, v)| format!("{k}={}", one_signature(v))).collect::<Vec<_>>().join(";"),
            sub.unwrap_or(""),
            host.cx.triggers.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            host.cx.unknown_caller,
            host.cx.gated,
            host.cx.guard,
            host.guard,
            format!("{:?}", host.stack),
            signature_in(&env, Some(&reach)),
            signature_in(files, Some(&reach))
        ),
    );
    let (res, produced) = loop {
        let key = if alone { (key.0.clone(), format!("{}|alone", key.1)) } else { key.clone() };
        // a remembered answer that would take the workflow past its budget is worked out again,
        // so that the budget stops it where it would have stopped had nothing been remembered
        match SHELL_RUNS.take(&key).filter(|(_, _, run)| alone || host.an.fits(work_before + run.cost)) {
        Some((res, produced, run)) => {
            // what the run that worked it out consulted counts as consulted here too
            host.an.cx_reads.set(host.an.cx_reads.get() + run.reads);
            if !alone {
                host.an.script_work.set(work_before + run.cost);
                if host.an.over_budget() {
                    if !top {
                        return;
                    }
                    alone = true;
                    continue;
                }
            }
            break (res, produced);
        }
        None => {
            let saved = (host.in_script.take(), host.script_dir.take());
            host.in_script = Some(rel.to_string());
            host.script_dir = path.parent().map(|p| p.to_path_buf());
            host.stack.push(path.to_path_buf());
            // the script as this subcommand sees it, read and split into lines once
            let prepared = PREPARED.get_or(&(path.to_path_buf(), sub.map(|s| s.to_string())), || {
                let text = read(path).unwrap_or_default();
                let text = match sub {
                    Some(sc) => PRUNED.get_or(&(path.to_path_buf(), sc.to_string()), || only_subcommand(&text, sc).map(std::sync::Arc::new)).map(|t| (*t).clone()).unwrap_or(text),
                    None => text,
                };
                let prep = shell::prepare(&text);
                Arc::new((text, prep))
            });
            let (text, prep) = &*prepared;
            // only the files the script (or what it calls) can name go in: the rest cannot matter
            // to it, and hundreds of them would each be looked for on every line
            let mut named: TMap = OMap::new();
            for (k, v) in files.iter().filter(|(k, _)| reach.names(k) && !script_local(k)) {
                named.insert(k.clone(), v.clone());
            }
            for (k, v) in &handed {
                named.insert(k.clone(), v.clone());
            }
            let before: Vec<(String, String)> = named.iter().map(|(k, v)| (k.clone(), one_signature(v))).collect();
            let mut res = shell::analyze_prepared(text, prep, &|off| off + 1, &env, host, rel, &named);
            // keep only the files this run wrote or changed: the rest belong to this caller alone
            let mut wrote: TMap = OMap::new();
            for (k, v) in res.files.iter() {
                let changed = !before.iter().any(|(bk, bs)| bk == k && *bs == one_signature(v));
                if !script_local(k) && changed {
                    wrote.insert(k.clone(), v.clone());
                } else if sub.is_some() && changed && !k.starts_with('-') && !k.starts_with('\u{0}') && !k.starts_with('\u{1}') {
                    wrote.insert(format!("{mine}{k}"), v.clone());
                }
            }
            res.files = wrote;
            let mut produced: Vec<Taint> = Vec::new();
            for a in &res.agents {
                if a.file.is_none() {
                    let made: Vec<Taint> = a.taints.iter().map(|t| host.agent_hop(t, &a.cli, a.line)).collect();
                    produced = merge([&produced[..], &made[..]]);
                }
            }
            host.stack.pop();
            (host.in_script, host.script_dir) = saved;
            let nothing = res.agents.is_empty()
                && res.sinks.is_empty()
                && res.outputs.is_empty()
                && res.env_writes.is_empty()
                && res.files.is_empty()
                && res.all_taints.is_empty()
                && produced.is_empty();
            if !alone && host.an.over_budget() {
                // cut short part-way: not an answer to remember
                SHELL_RUNS.release(&key);
                if !top {
                    return;
                }
                alone = true;
                continue;
            }
            let cost = host.an.script_work.get() - work_before;
            let reads = host.an.cx_reads.get() - reads_before;
            if !alone && quiet_in && nothing && reads == 0 {
                QUIET.note(quiet_key.clone(), cost);
            }
            SHELL_RUNS.put(key, (res.clone(), produced.clone(), Run { cost, reads }));
            break (res, produced);
        }
        }
    };

    files.extend_from(&res.files);
    for mut a in res.agents {
        if a.file.is_none() {
            a.file = Some(rel.to_string());
        }
        out.agents.push(a);
    }
    for mut s in res.sinks {
        if s.file.is_none() {
            s.file = Some(rel.to_string());
        }
        out.sinks.push(s);
    }
    for (k, v) in res.outputs.iter() {
        add(&mut out.outputs, k, v);
    }
    for (k, v) in res.env_writes.iter() {
        add(&mut out.env_writes, k, v);
    }
    out.produced = merge([&out.produced[..], &produced[..]]);
}

/// Code written inline in the workflow (`python3 - <<EOF`, `node -e`, an actions/github-script
/// `script:`), read the way a called program is. `name` says where it is for the report.
pub fn inline(host: &mut RunHost, code: &str, ext: &str, name: &str, line: usize, vars: &TMap, here: &[Taint]) -> Option<Nested> {
    if !has(code, MODEL_WORDS) && !has(code, FRAMEWORK_WORDS) && !NAMES.split('|').any(|n| code.contains(n)) {
        return None;
    }
    let pseudo = host.an.root.join(format!("\u{0}inline.{ext}"));
    let (mut s, _) = summary_of_text(&pseudo, code.to_string());
    s.agent_file = None;
    let s = graded(s);
    s.agent.as_ref()?;
    let mut out = Nested::default();
    let caller = host.cx.file.clone();
    program_from(host, &s, name, line, vars, &[], here, &caller, &mut out, line);
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn program(
    host: &mut RunHost,
    path: &Path,
    rel: &str,
    line: usize,
    vars: &TMap,
    passed: &[Vec<Taint>],
    stdin: &[Taint],
    caller: &str,
    sub: Option<&str>,
    out: &mut Nested,
) {
    let s = summary_for(path, &host.an.index, sub);
    if s.agent.is_none() {
        acted_on(host, path, &s, rel, line, vars, passed, stdin, caller, out);
    }
    if s.agent.is_none() {
        if s.prints_stored {
            let an = host.an;
            let mut ts = an.fetched_taints("gh api graphql -f query='discussions { title body }'", line, host.cx, host.lv, host.guard, caller);
            for t in ts.iter_mut() {
                if let Some(h) = t.hops.first_mut() {
                    h.text = format!("{rel} lists discussions, issues or pull requests through the API and prints their text, which anyone may have written");
                }
            }
            out.printed = merge([&out.printed[..], &ts[..]]);
        }
        return;
    }
    host.an.note_script(rel);
    program_from(host, &s, rel, line, vars, passed, stdin, caller, out, 0);
}

/// A program that starts no agent but is handed an agent's answer and approves, merges or pushes:
/// the answer decides what it does. With a credential of the step's own (a personal or app
/// token, not the job's GITHUB_TOKEN) that the program reads, it acts as a maintainer.
#[allow(clippy::too_many_arguments)]
fn acted_on(host: &mut RunHost, path: &Path, s: &Summary, rel: &str, line: usize, vars: &TMap, passed: &[Vec<Taint>], stdin: &[Taint], caller: &str, out: &mut Nested) {
    let mut fed: Vec<Vec<Taint>> = Vec::new();
    for name in &s.env_read {
        if let Some(ts) = vars.get(name) {
            fed.push(ts.iter().filter(|t| t.via_agent).map(|t| t.then(format!("read by {rel} from environment variable {name}"), caller, line)).collect());
        }
    }
    if s.args {
        fed.extend(passed.iter().map(|g| g.iter().filter(|t| t.via_agent).cloned().collect()));
    }
    if s.stdin {
        fed.push(stdin.iter().filter(|t| t.via_agent).map(|t| t.then(format!("piped into {rel}"), caller, line)).collect());
    }
    let taints = merge(fed.iter().map(|g| &g[..]));
    if taints.is_empty() {
        return;
    }
    // only now, for the few programs an agent's answer reaches, is the code read for what it does
    let (lands, place) = lands_in(path, &host.an.index);
    let Some((file, at)) = &place else { return };
    let what: Vec<&str> = LANDS.iter().copied().filter(|w| lands.contains(w)).collect();
    let said = match what.split_last() {
        Some((last, [])) => last.to_string(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => return,
    };
    // `gh` and git helpers read GH_TOKEN and GITHUB_TOKEN themselves: the program need not name them
    let cred = host.creds.iter().find(|c| s.env_read.contains(*c)).or_else(|| host.creds.iter().find(|c| matches!(c.as_str(), "GH_TOKEN" | "GITHUB_TOKEN" | "GH_ENTERPRISE_TOKEN")));
    let where_ = host.an.rel(file);
    let shown = if where_ == rel { rel.to_string() } else { format!("{where_} (run by {rel})") };
    let detail = match cred {
        Some(c) => format!("what decides how {shown} acts, and it {said} with the credential in {c}"),
        None => format!("what decides how {shown} acts, and it {said}"),
    };
    let kind = match (cred.is_some(), what[0] == LANDS[2]) {
        (true, _) => "maintainer-write",
        (false, true) => "git-write",
        (false, false) => "github-write",
    };
    out.sinks.push(Sink { kind, line: *at, detail, taints, file: Some(where_) });
}

/// `base`: line of the workflow where inline code starts (0 for a file, whose own lines are used).
#[allow(clippy::too_many_arguments)]
fn program_from(
    host: &mut RunHost,
    s: &Summary,
    rel: &str,
    line: usize,
    vars: &TMap,
    passed: &[Vec<Taint>],
    stdin: &[Taint],
    caller: &str,
    out: &mut Nested,
    base: usize,
) {
    let an = host.an;
    let Some(agent) = s.agent.clone() else { return };
    let inline = base > 0;
    let mut fed: Vec<Vec<Taint>> = Vec::new();
    for name in &s.env_read {
        if let Some(ts) = vars.get(name) {
            fed.push(ts.iter().map(|t| t.then(format!("read by {rel} from environment variable {name}"), caller, line)).collect());
        }
    }
    if s.args {
        fed.extend(passed.iter().cloned());
    }
    if s.stdin {
        fed.push(stdin.iter().map(|t| t.then(format!("piped into {rel}"), caller, line)).collect());
    }
    if s.reads_event {
        let text = format!("{rel} reads issue, pull request or comment text itself (the event file or the GitHub API)");
        fed.extend(an.event_taint("issue, pull request or comment text read by a script", text, host.cx, host.guard, caller, line).map(|t| vec![t]));
    }
    let taints = merge(fed.iter().map(|g| &g[..]));
    let at = if inline { caller.to_string() } else { s.agent_file.as_deref().map(|p| an.rel(p)).unwrap_or_else(|| rel.to_string()) };
    let what = if inline || at == rel { format!("{agent} in {rel}") } else { format!("{agent} in {at} (run by {rel})") };
    // lines of inline code count from where it starts in the workflow
    let at_line = if inline { base + s.line } else { s.line };
    let produced: Vec<Taint> =
        taints.iter().map(|t| t.then_agent(format!("{what} writes its answer under that text's influence"), &at, at_line)).collect();
    out.agents.push(AgentCall {
        cli: agent,
        line: at_line,
        taints,
        same_line: false,
        unsafe_flags: s.unsafe_flags,
        tools: s.tools,
        file: Some(at.clone()),
        what: Some(what),
    });
    if s.writes_output {
        match &s.output_names {
            Some(names) => names.iter().for_each(|n| add(&mut out.outputs, &n.to_lowercase(), &produced)),
            None => add(&mut out.outputs, "*", &produced),
        }
    }
    if let Some((file, sink_line, call)) = &s.exec_sink {
        let (where_, sink_at) = if inline { (at.clone(), base + sink_line) } else { (an.rel(file), *sink_line) };
        out.sinks.push(Sink {
            kind: "shell-exec",
            line: sink_at,
            detail: format!("run as a command by `{call}` in {}", if inline { rel.to_string() } else { where_.clone() }),
            taints: produced.clone(),
            file: Some(where_),
        });
    }
    out.produced = merge([&out.produced[..], &produced[..]]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_the_runs_of_ascii_word_characters() {
        let texts = [
            "",
            "echo \"$PROMPT_FILE\" > out_1.txt",
            "naïve café_x ü9 ${A}-${B_c}\t\nz",
            "--- ___ 0 ÄÖÜ日本語x日y",
            "a",
            "é",
        ];
        for t in texts {
            let old: Vec<&str> = t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).collect();
            assert_eq!(ascii_words(t).collect::<Vec<_>>(), old, "{t:?}");
        }
    }

    fn run(text: &str) -> Vec<String> {
        invocations(text).into_iter().map(|i| i.token).collect()
    }

    #[test]
    fn finds_scripts_that_are_run_not_merely_named() {
        assert_eq!(run("./scripts/review.sh \"$BODY\""), ["./scripts/review.sh"]);
        assert_eq!(run("FOO=1 python3 -u tools/triage.py --issue 3"), ["tools/triage.py"]);
        assert_eq!(run("cd x && bash \"$GITHUB_ACTION_PATH/run.sh\""), ["$GITHUB_ACTION_PATH/run.sh"]);
        assert_eq!(run("with_seat.sh python3 write.py"), ["with_seat.sh", "write.py"]);
        assert_eq!(run("OUT=$(node .github/scripts/ask.mjs)"), [".github/scripts/ask.mjs"]);
        assert!(run("chmod +x scripts/review.sh").is_empty());
        assert!(run("cat scripts/review.py | head").is_empty());
        assert!(run("git add src/main.ts").is_empty());
        assert!(run("SCRIPT=scripts/x.py").is_empty());
        assert!(run("curl -fsSL https://example.com/install.sh").is_empty());
        assert_eq!(run("python tool.py config.py"), ["tool.py"]);
    }

    #[test]
    fn model_answer_run_as_a_command() {
        let js = "const raw = data.choices[0].message.content;\nconst files = JSON.parse(raw);\nexecSync(`echo 'f=${JSON.stringify(files)}' >> $GITHUB_OUTPUT`);";
        assert_eq!(answer_executed(js), Some((3, "execSync".to_string())));
        let named_only = "const spec = data.choices[0].message.content;\nexecSync(`echo 'spec=/tmp/spec.txt' >> $GITHUB_OUTPUT`);";
        assert_eq!(answer_executed(named_only), None);
        let py = "cmd = resp.choices[0].message.content\nsubprocess.run(cmd, shell=True)";
        assert_eq!(answer_executed(py), Some((2, "subprocess.run".to_string())));
        let fstr = "fix = resp.choices[0].message.content\nos.system(f\"git commit -m '{fix}'\")";
        assert_eq!(answer_executed(fstr), Some((2, "os.system".to_string())));
        let argv = "name = resp.choices[0].message.content\nsubprocess.run([\"gh\", \"label\", name])";
        assert_eq!(answer_executed(argv), None);
        let regex = "const m = /x/.exec(raw);";
        assert_eq!(answer_executed(regex), None);
    }

    #[test]
    fn splits_arguments_like_a_shell() {
        assert_eq!(words(r#"--title "$TITLE" 'a b' c"#), ["--title", "$TITLE", "a b", "c"]);
    }
}

#[cfg(test)]
mod landing_tests {
    use super::*;

    fn lands(name: &str, text: &str) -> Vec<&'static str> {
        landing(Path::new(name), text).into_iter().map(|(w, _)| w).collect()
    }

    #[test]
    fn commands_in_code_count() {
        assert_eq!(lands("a.py", "subprocess.run([\"gh\", \"pr\", \"merge\", n])\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.sh", "if [ $# -gt 0 ]; then gh pr merge \"$1\" --squash; fi\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.js", "await exec(`gh pr merge ${n} --squash`);\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.js", "await github.request('PUT /repos/{owner}/{repo}/pulls/{n}/merge');\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "requests.put(f\"https://api.github.com/repos/o/r/pulls/{n}/merge\", headers=h)\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.js", "await octokit.pulls.createReview({ pull_number: n, event: 'APPROVE' });\n"), vec![LANDS[0]]);
        assert_eq!(lands("a.py", "review_event = \"APPROVE\" if ok else \"COMMENT\"\n"), vec![LANDS[0]]);
        assert_eq!(lands("a.py", "\"\"\"Helper.\"\"\"\nsubprocess.run([\"git\", \"push\", \"origin\", \"HEAD\"])\n"), vec![LANDS[2]]);
        assert_eq!(lands("a.py", "os.system(\"cd repo && git push origin main\")\n"), vec![LANDS[2]]);
        assert_eq!(lands("a.py", "subprocess.run(f\"GH_TOKEN={t} gh pr merge {n} --squash\", shell=True)\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.sh", "curl -X POST \"$API/pulls/$N/reviews\" -d '{\"event\": \"APPROVE\", \"body\": \"ok\"}'\n"), vec![LANDS[0]]);
        assert_eq!(lands("a.js", "await github.graphql(`mutation($id: ID!) { mergePullRequest(input: {pullRequestId: $id}) { clientMutationId } }`, {id});\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "url = f\"{api}/pulls/{n}/merge\"\n\n\n\n\nr = requests.put(url, headers=h)\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "target = f\"/repos/o/r/pulls/{n}/merge\"\n\n\n\n\napi.put(target)\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "os.system(\"GH_TOKEN=\" + t + \" gh pr merge \" + n)\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "MERGE_CMD = \"gh pr merge --squash --auto\"\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "pull_obj = repo.get_pull(n)\npull_obj.merge(merge_method=\"squash\")\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "def run_cmd(c):\n    return subprocess.run(c, shell=True)\nrun_cmd(f\"gh pr merge {n} --squash\")\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "from helpers import _run\n_run(\"git push origin HEAD:main\")\n"), vec![LANDS[2]]);
        assert_eq!(lands("a.py", "merge_args = \"gh pr merge --squash\".split()\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "def _exec(c):\n    return subprocess.run(c, shell=True)\ndef run_cmd(c):\n    logging.info(\"running %s\", c)\n    return _exec(c)\nrun_cmd(f\"gh pr merge {n}\")\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "def run_cmd(cmd):\n    \"\"\"Run it.\n\n    More.\n    \"\"\"\n    a = 1\n    b = 2\n    c = 3\n    d = 4\n    return subprocess.run(cmd, shell=True)\nrun_cmd(f\"gh pr merge {n}\")\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.js", "function sh(cmd) {\n  const a = 1;\n  const b = 2;\n  const c = 3;\n  const d = 4;\n  const e = 5;\n  const f = { x: `${a}` };\n  return execSync(cmd, f);\n}\nsh(`gh pr merge ${n} --squash`);\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "class Git:\n    def run(self, cmd):\n        return subprocess.run(cmd, shell=True)\ng = Git()\ng.run(\"git push origin HEAD:main\")\n"), vec![LANDS[2]]);
        assert_eq!(lands("a.js", "await $`gh pr merge ${n} --squash`;\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "subprocess.run(\n    [\n        \"bash\", \"-lc\",\n        \"gh pr merge \" + n,\n    ],\n)\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "ACTIONS = {\"accept\": \"gh pr merge --squash\", \"decline\": \"gh pr close\"}\nsubprocess.run(ACTIONS[d] + \" \" + n, shell=True)\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.py", "pr.create_review(body=v[\"note\"], event=v[\"event\"])\n"), vec![LANDS[0]]);
        assert_eq!(lands("a.js", "const m = `a ${v.replace(/`/g, \"\")} b`;\nexecSync(\"gh pr merge 1\");\n"), vec![LANDS[1]]);
        assert_eq!(lands("a.js", "const r = v.score / 2; const u = \"https://x/repos/o/r/pulls/1/merge\";\nawait fetch(u, { method: \"PUT\" });\n"), vec![LANDS[1]]);
    }

    #[test]
    fn odd_text_does_not_stop_the_scan() {
        let tails = [
            "MERGE_CMD = \"git push caf\u{e9}",
            "subprocess.run(\"git push caf\u{e9}",
            "x = \"gh pr merge \u{65e5}\\\u{65e5}",
            "y = '''git push \u{20ac}",
            "y = \"\"\"gh pr merge \u{20ac}\\",
            "run(`gh pr merge \u{e9}",
            "z = \"\\",
            "a = `${b.replace(/`\u{e9}",
        ];
        for tail in tails {
            for ext in ["a.py", "a.js", "a.sh", "a"] {
                for end in ["", "\n", "\nprint(1)\n"] {
                    let _ = landing(Path::new(ext), &format!("import os\n{tail}{end}"));
                }
            }
        }
    }

    #[test]
    fn long_lines_stay_quick() {
        let one_line = format!("x = ({}\n", "1, \"git push origin\", ".repeat(20_000));
        let t = std::time::Instant::now();
        let _ = landing(Path::new("a.py"), &one_line);
        let calls = format!("x = [{}]\n", "run_cmd(\"gh pr merge 1\"), ".repeat(20_000));
        assert_eq!(landing(Path::new("a.py"), &calls).into_iter().map(|(w, _)| w).collect::<Vec<_>>(), vec![LANDS[1]]);
        let tables: String = (0..15_000).map(|i| format!("T{i} = {{\"a\": \"gh pr merge 1\"}}\n")).collect();
        let _ = landing(Path::new("a.py"), &tables);
        assert!(t.elapsed().as_secs_f64() < 5.0, "{:?}", t.elapsed());
    }

    #[test]
    fn many_names_and_open_literals_stay_quick() {
        let t = std::time::Instant::now();
        // a regular expression's class that never closes, after every bracket
        let _ = landing(Path::new("a.js"), &format!("git push\n{}", "(/[".repeat(100_000)));
        // a receiver of merge() or put() that is new on every line
        let merges: String = (0..30_000).map(|i| format!("p{i}.merge(x)\n")).collect();
        assert!(lands("a.py", &merges).is_empty());
        let puts: String = (0..30_000).map(|i| format!("r{i}.put(u)\n")).collect();
        let _ = landing(Path::new("a.py"), &format!("u = f\"https://x/repos/o/r/pulls/{{n}}/merge\"\n{puts}"));
        // the merge endpoint over and over on one line, and brackets that never close
        let _ = landing(Path::new("a.py"), &"'pulls/1/merge' ".repeat(30_000));
        let _ = landing(Path::new("a.py"), &format!("{}\"git push x\"\n", "{".repeat(3000)).repeat(100));
        assert!(t.elapsed().as_secs_f64() < 5.0, "{:?}", t.elapsed());
        // still found once the work is spent: what is left is read as written
        let big = format!("{}\nexecSync(\"git push origin\");\n", "(/".repeat(200_000));
        assert_eq!(lands("a.js", &big), vec![LANDS[2]]);
    }

    #[test]
    fn words_about_commands_do_not() {
        assert!(lands("a.py", "if verdict == \"APPROVE\":\n    label = \"ok\"\n").is_empty());
        assert!(lands("a.py", "print(note)  # then: gh pr merge\n").is_empty());
        assert!(lands("a.py", "r = get(f\"https://api.github.com/repos/o/r/pulls/{n}/merge\")\n").is_empty());
        assert!(lands("a.js", "const u = \"https://example.test/x\"; // git push later\n").is_empty());
        assert!(lands("a.js", "/*\n gh pr merge --squash\n*/\nlog(1);\n").is_empty());
        assert!(lands("a.sh", "echo \"Run gh pr merge when ready\"\n").is_empty());
        assert!(lands("a.py", "q.put(x)\nr = Request(f\"https://api.github.com/repos/o/r/pulls/{n}/merge\", headers=h)\n").is_empty());
        assert!(lands("a.py", "msg = \"Thanks! A maintainer will review and run `gh pr merge` when ready.\"\n").is_empty());
        assert!(lands("a.js", "const msg = `Thanks! A maintainer will run gh pr merge after review.`;\n").is_empty());
        assert!(lands("a.js", "// mergePullRequest is done by hand\nlog(1);\n").is_empty());
        assert!(lands("a.py", "print(\"git push is done by the release job, not here\")\n").is_empty());
        assert!(lands("a.py", "raise SystemExit(f\"git push failed: {err}\")\n").is_empty());
        assert!(lands("a.py", "merged = requests.get(f\"https://x/repos/o/r/pulls/{n}/merge\").ok\nrequests.post(f\"https://x/repos/o/r/issues/{n}/comments\")\n").is_empty());
        assert!(lands("a.py", "\"\"\"Merging (mergePullRequest) is left to a maintainer.\"\"\"\nprint(1)\n").is_empty());
        assert!(lands("a.py", "p.add_argument(\"--mode\", choices=[\"comment\", \"--approve\"])\n").is_empty());
        assert!(lands("a.py", "q = queue.Queue(); q.put(v)\ns = requests.get(f\"https://x/repos/o/r/pulls/{n}/merge\")\n").is_empty());
        assert!(lands("a.py", "from helpers import show_command\nshow_command(\"git push origin main\")\n").is_empty());
        assert!(lands("a.py", "def run(msg):\n    x = 1\n    y = 2\n    z = 3\n    w = 4\n    v = 5\n    u = 6\n    t = 7\n    print(msg)\nrun(\"gh pr merge must be done by a maintainer\")\n").is_empty());
        assert!(lands("a.py", "pr_stats = pd.DataFrame(rows)\npr_frame = pr_stats.merge(pd.DataFrame(), how=\"left\")\n").is_empty());
        assert!(lands("a.py", "def run(msg):\n    print(msg)\nrun(\"gh pr merge must be done by a maintainer\")\n").is_empty());
        assert!(lands("a.py", "HELP_COMMAND = \"git push is never run here; a maintainer does it\"\n").is_empty());
        assert!(lands("a.js", "execSync(\"git log -1\"); console.log(\"git push happens in the release job\");\n").is_empty());
        assert!(lands("a.py", "cache = {}\nstatus_url = f\"https://x/repos/o/r/pulls/{n}/merge\"\ncache.put(status_url)\n").is_empty());
    }
}

