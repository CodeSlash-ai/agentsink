//! Classic GitHub Actions flaws, with no AI agent in the path (the GHA rules): an outsider's text
//! pasted into code by `${{ }}` (GHA001), a pull request's code run in a privileged job (GHA002),
//! artifacts of a fork's run used in a privileged job (GHA003), and an outsider's text written to
//! `$GITHUB_ENV` (GHA004).
//!
//! The walk over workflows, jobs and steps, the sources, the gates and the checkouts are the
//! engine's (`engine.rs`); this file holds the pieces of reading that only these rules need.

use crate::expr::{refs, split_top, strip_parens};
use crate::model::Taint;
use crate::rx;

/// What the GHA rules remember while the steps of one job are read.
#[derive(Default)]
pub struct JobState {
    /// The pull request's files are in the workspace: the checkout's taint, and the folder they
    /// were put in when it is not the workspace's root.
    pub tree: Option<(Taint, Option<String>)>,
    /// Artifacts of the triggering run unpacked over the workspace's root.
    pub art_root: Option<Taint>,
    /// The pull request was checked out by actions/checkout v7 or later without
    /// `allow-unsafe-pr-checkout`, which turns away a fork's pull request on these triggers.
    pub tree_blocked: bool,
    /// The `ref:` of that checkout, as written.
    pub tree_ref: String,
    /// Folders a later checkout filled with the repository's own files.
    pub trusted_dirs: Vec<String>,
    /// The artifact at the root was unpacked by a command that keeps files already there
    /// (`gh run download`, `unzip` without `-o`): it can only add files.
    pub art_root_adds: bool,
    /// ... and into folders of their own.
    pub art_dirs: Vec<(String, Taint)>,
    /// A zip of them saved by a script, not unpacked yet.
    pub art_zip: Option<Taint>,
    /// Steps that wrote what an artifact unpacked at the root holds to their outputs.
    /// (by step id and output name, lower case; `*` when the line does not show the name)
    pub art_outputs: std::collections::HashMap<(String, String), Vec<Taint>>,
    /// Variables a step set in `$GITHUB_ENV` from a file of such an artifact, by name in lower
    /// case: what `${{ env.NAME }}` holds in the later steps (until a step writes the name again).
    pub art_env: std::collections::HashMap<String, Taint>,
    /// Outputs of actions/github-script steps that read the pull request or issue back through
    /// the API and set a field its author wrote (a title, a branch name): step id, output name.
    pub api_outputs: std::collections::HashMap<(String, String), Vec<Taint>>,
    pub pwn_reported: bool,
    pub art_run_reported: bool,
    /// An earlier step checked the pull request's branch out of this repository by its name.
    pub name_checkout: bool,
    /// Ids of the steps that downloaded the triggering run's artifacts.
    pub art_ids: Vec<String>,
}

/// How a gate that checks the person who commented names them.
pub const COMMENTER: &str = "the person who commented";

/// The gate of a job that stops for a fork's pull request.
pub const FORK_GATE: &str = "a step that stops the job for a fork's pull request";

/// How a gate that lets one named account through begins.
pub const ONE_ACCOUNT: &str = "a step that lets only the account";

/// Variable names, looked up by the words of a line: one pass over the line, however many names.
#[derive(Default)]
struct Names(std::collections::HashSet<String>);

impl Names {
    /// Whether `l` names one of them as a whole word.
    fn in_line(&self, l: &str) -> bool {
        !self.0.is_empty() && l.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|w| !w.is_empty() && self.0.contains(w))
    }
    fn extend(&mut self, other: Names) {
        self.0.extend(other.0);
    }
}

/// Variables a script sets on lines that `source` matches: `NAME=...`, `const name = ...`.
fn vars_from(lines: &[&str], source: impl Fn(&str) -> bool) -> Names {
    Names(
        lines
            .iter()
            .filter(|l| source(l))
            .filter_map(|l| rx!(r"^\s*(?:export\s+|local\s+|readonly\s+|const\s+|let\s+|var\s+)?([A-Za-z_]\w*)\s*:?=").find(l).and_then(|m| m.get(1).map(|s| s.to_string())))
            .collect(),
    )
}

/// A line that opens a test: `if`, `elif`, `[ ... ] &&`, `test || ...`, `} else if (...)`.
pub fn opens_test(l: &str) -> bool {
    rx!(r"^\s*(?:\}\s*)?(?:if\b|elif\b|else\s+if\b|\[|test\b|unless\b)|\|\||&&").is_match(l)
}

/// Is the test on line `i` negated (`!=`, `!==`, `-ne`, `if !`, `!x.includes(...)`)?
pub fn negated_test(l: &str) -> bool {
    rx!(r"!==?|\s-ne\s|\bif\s+!|\[\[?\s+!|\(\s*!|!\s*\[|&&\s*!|\|\|\s*!|!\s*[\w.]+\.(?:includes|indexOf|has|some)\(").is_match(l)
}

/// Where the test on line `i` stops the job, as far as `fails` says: (when the test holds, when
/// it does not). A shell `if ... then ... else ... fi`, a JavaScript `if (...) { } else { }`, or
/// `test || exit 1` and `test && exit 1` on one line. Only a stop at the block's own level
/// counts, not one inside a test nested in it.
pub fn fail_sides(lines: &[&str], i: usize, fails: &dyn Fn(&str) -> bool) -> (bool, bool) {
    let first = lines[i];
    let starts_if = rx!(r"^\s*(?:\}\s*)?(?:if|elif|else\s+if)\b").is_match(first);
    if !starts_if {
        if let Some(at) = first.find("||") {
            if fails(&first[at..]) {
                return (false, true);
            }
            // `test || {` and the stop on the lines of the group
            if first[at + 2..].trim() == "{" {
                for l in lines.iter().skip(i + 1).take(20) {
                    if fails(l) {
                        return (false, true);
                    }
                    if l.trim_start().starts_with('}') {
                        break;
                    }
                }
            }
        }
        if let Some(at) = first.find("&&") {
            if fails(&first[at..]) {
                return (true, false);
            }
        }
        return (false, false);
    }
    let (mut then_f, mut else_f, mut in_else) = (false, false, false);
    if rx!(r"\bthen\b").is_match(first) || !first.contains('(') {
        // shell: what follows `then`, up to the `fi` of this `if`
        let after = first.split_once("then").map(|x| x.1).unwrap_or("");
        let mut depth = 0i32;
        for (k, l) in lines.iter().enumerate().skip(i).take(80) {
            let seg = if k == i { after } else { l };
            for part in seg.split(';') {
                let p = part.trim();
                if rx!(r"^(?:if|case)\b").is_match(p) {
                    depth += 1;
                    continue;
                }
                if rx!(r"^(?:fi|esac)\b").is_match(p) {
                    if depth == 0 {
                        return (then_f, else_f);
                    }
                    depth -= 1;
                    continue;
                }
                if depth == 0 && rx!(r"^(?:else|elif)\b").is_match(p) {
                    in_else = true;
                }
                if depth == 0 && fails(p) {
                    if in_else { else_f = true } else { then_f = true }
                }
            }
        }
        return (then_f, else_f);
    }
    // JavaScript: the braces of the `if`, then of an `else`; the `{` after the test's closing
    // parenthesis, not one inside it (`${context.repo.owner}`)
    let cond_end = {
        let from = first.find('(').unwrap_or(0);
        let mut depth = 0i32;
        let mut end = first.len();
        for (at, c) in first[from..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = from + at + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        end
    };
    let Some(open) = first[cond_end..].find('{').map(|o| o + cond_end) else {
        // one statement on the line of the test, after the test's closing parenthesis
        let from = first.find('(').unwrap_or(0);
        let mut depth = 0i32;
        let mut end = first.len();
        for (at, c) in first[from..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = from + at + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        return (fails(&first[end..]), false);
    };
    let (mut depth, mut started) = (0i32, false);
    for (k, l) in lines.iter().enumerate().skip(i).take(80) {
        let seg = if k == i { &first[open..] } else { l };
        if depth == 0 && started {
            // the block closed on an earlier line: an `else` may open on this one
            if !seg.trim_start().starts_with("else") {
                return (then_f, else_f);
            }
            in_else = true;
        }
        if depth <= 1 && fails(seg) {
            if in_else { else_f = true } else { then_f = true }
        }
        for (at, c) in seg.char_indices() {
            match c {
                '{' => {
                    depth += 1;
                    started = true;
                }
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        let rest = seg[at + 1..].trim_start();
                        if rest.starts_with("else") {
                            in_else = true;
                        } else if !rest.is_empty() {
                            return (then_f, else_f);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    (then_f, else_f)
}

/// A statement that fails the job: `exit 1`, `core.setFailed(...)`, `throw`.
pub fn stops_job(s: &str) -> bool {
    rx!(r"\bexit\s+[1-9]|setFailed\(|\bthrow\b|process\.exit\(\s*[1-9]").is_match(s)
}

/// Does a step's text stop the job for a fork's pull request? A test of the head repository
/// against this one (or of `isCrossRepository`, `head.repo.fork`) whose fork side fails the job:
/// `if [ "$HEAD" != "$GITHUB_REPOSITORY" ]; then exit 1`, or the same test with `==` and the
/// failure under `else`. A test whose failing side is the repository's own branches does not
/// count.
pub fn refuses_forks(t: &str) -> bool {
    if !stops_job(t) {
        return false;
    }
    let lines: Vec<&str> = t.lines().collect();
    let head_src = |l: &str| rx!(r"full_name|nameWithOwner|head\.repo\b|headRepository|head_repository").is_match(l) && !rx!(r"\b(?:if|elif)\b|==|!=|head\.repo\.fork\b").is_match(l);
    let heads = vars_from(&lines, head_src);
    let base_src = |l: &str| rx!(r"github\.repository\b|GITHUB_REPOSITORY|context\.repo\b|base\.repo\.full_name").is_match(l) && !rx!(r"head|\b(?:if|elif)\b|==|!=").is_match(l);
    let bases = vars_from(&lines, base_src);
    let cross_src = |l: &str| rx!(r"isCrossRepository|head\.repo\.fork\b").is_match(l) && !rx!(r"\b(?:if|elif)\b|==|!=").is_match(l);
    let mut crosses = vars_from(&lines, cross_src);
    // `const isFork = pr.head.repo.full_name !== pr.base.repo.full_name`: true for a fork
    crosses.extend(vars_from(&lines, |l| {
        rx!(r"head\.repo\.full_name|headRepository").is_match(l)
            && rx!(r"github\.repository\b|GITHUB_REPOSITORY|context\.repo\b|base\.repo\.full_name").is_match(l)
            && rx!(r"!==?").is_match(l)
            && !rx!(r"\b(?:if|elif)\b|\?").is_match(l)
    }));
    for (i, l) in lines.iter().enumerate() {
        if !opens_test(l) {
            continue;
        }
        let head = rx!(r"(?i)head_?repo|head\.repo\.full_name|head_repository|headRepository\.nameWithOwner").is_match(l) || heads.in_line(l);
        let base = rx!(r"github\.repository\b|GITHUB_REPOSITORY|context\.repo\b|base\.repo\.full_name").is_match(l) || bases.in_line(l);
        let cross = rx!(r"isCrossRepository|head\.repo\.fork\b").is_match(l) || crosses.in_line(l);
        let holds_for_fork = if head && base && rx!(r"!==?|==|\s=\s|\s-ne\s|\s-eq\s").is_match(l) {
            negated_test(l)
        } else if cross && !head {
            // `if [ "$CROSS" == "true" ]`, `if (pr.head.repo.fork)`: flips for `!=`, `false`, `!`
            let flips = [rx!(r"!==?|\s-ne\s").is_match(l), l.contains("false"), rx!(r"!\s*(?:\$?\{?[\w.]*(?:isCrossRepository|fork)|\$)").is_match(l) || rx!(r"\bif\s+!|\[\[?\s+!|\(\s*!").is_match(l)];
            flips.iter().filter(|f| **f).count() % 2 == 0
        } else {
            continue;
        };
        let (then_f, else_f) = fail_sides(&lines, i, &stops_job);
        // `if (isFork && !pr.maintainer_can_modify) fail` lets a fork through when the other term
        // is false; `if (!isFork || ok) {} else fail` does the same on the other side
        let (and, or) = joins(l, &|_| false);
        if (holds_for_fork && then_f && !and) || (!holds_for_fork && else_f && !or) {
            return true;
        }
    }
    false
}

/// Whether the condition of a test line joins a term that is not part of the check (`own` says
/// which are) with and (`&&`, `-a`) or with or (`||`, `-o`), not counting a one-line stop after it
/// (`[ ... ] || exit 1`). With no `own` terms, any second term counts.
fn joins(l: &str, own: &dyn Fn(&str) -> bool) -> (bool, bool) {
    let mut c = l;
    if let Some(m) = rx!(r";?\s*then\b").find(c) {
        c = &c[..m.start];
    }
    if let Some(m) = rx!(r"(?:\|\||&&)\s*(?:\{|\(|exit\b|return\b|throw\b|echo\b|core\.|printf\b|false\b|gh\b)").find(c) {
        c = &c[..m.start];
    }
    // a term naming the event (`[ "$GITHUB_EVENT_NAME" = "pull_request_target" ] && ...`) holds
    // for the event the finding is about, so it lets no one through
    let (mut terms, mut foreign, mut at) = (0, false, 0);
    for (s, e) in rx!(r"&&|\|\||\s-[ao]\s").spans(c).into_iter().chain([(c.len(), c.len())]) {
        let t = &c[at..s];
        if !rx!(r"(?i)event_?name").is_match(t) {
            terms += 1;
            foreign |= !own(t);
        }
        at = e;
    }
    let mixed = terms > 1 && foreign;
    (mixed && rx!(r"&&|\s-a\s").is_match(c), mixed && rx!(r"\|\||\s-o\s").is_match(c))
}

/// A permission level or association that means write access.
fn writer_word(l: &str) -> bool {
    rx!(r#"['"\s(|^]?(?:admin|write|maintain|OWNER|MEMBER|COLLABORATOR)['"\s)|$]?"#).is_match(l) && rx!(r"\b(?:admin|write|maintain|OWNER|MEMBER|COLLABORATOR)\b").is_match(l)
}

/// How a step that looks up who is asking stops the job: `Some(true)` when the side of a test that
/// fails is the one without write access (`if [ "$perm" != "admin" ]; then exit 1`,
/// `if (!allowed.includes(level)) throw ...`), `Some(false)` when the step can fail but its tests
/// do not show that (`if [ "$perm" == "none" ]; then exit 1` lets every reader through), None
/// when it never fails the job.
pub fn strict_check(t: &str) -> Option<bool> {
    if !stops_job(t) {
        return None;
    }
    let lines: Vec<&str> = t.lines().collect();
    let writers_named = writer_word(t);
    // `const allowed = ['admin', 'write'].includes(level)`, then `if (!allowed)`
    let verdicts = vars_from(&lines, |l| writer_word(l) && rx!(r"\.(?:includes|indexOf|has|some)\(|===?|!==?").is_match(l) && !rx!(r"\bif\b").is_match(l));
    for (i, l) in lines.iter().enumerate() {
        if !opens_test(l) {
            continue;
        }
        let list_test = rx!(r"\.(?:includes|indexOf|has|some)\(|\bgrep\b").is_match(l) && writers_named;
        if !writer_word(l) && !list_test && !verdicts.in_line(l) {
            continue;
        }
        let (then_f, else_f) = fail_sides(&lines, i, &stops_job);
        let neg = negated_test(l);
        // `if (!isWriter(p) && !override) fail` lets a reader through when the other term is false
        let (and, or) = joins(l, &|t| writer_word(t) || rx!(r"\.(?:includes|indexOf|has|some)\(|\bgrep\b|(?i)perm|role|association").is_match(t) || verdicts.in_line(t));
        if (neg && then_f && !and) || (!neg && else_f && !or) {
            return Some(true);
        }
    }
    // `case "$perm" in admin|write) ;; *) exit 1 ;; esac`
    if rx!(r"\bcase\b").is_match(t) && lines.iter().any(|l| writer_word(l) && l.contains(')')) && lines.iter().any(|l| l.trim_start().starts_with("*)") && stops_job(l)) {
        return Some(true);
    }
    Some(false)
}

/// A step that looks up the permission of who is asking and writes `NAME=true` to its outputs
/// only on the side of the test that has write access (`if [ "$p" == "admin" ]; then echo
/// "go=true" >> "$GITHUB_OUTPUT"`): the output's name. A job or step that requires it is behind
/// that check.
pub fn writer_flag(t: &str) -> Option<String> {
    if !t.contains("GITHUB_OUTPUT") || !rx!(r"collaborators|getCollaboratorPermissionLevel|author_association").is_match(t) || fixed_lookup(t) {
        return None;
    }
    let lines: Vec<&str> = t.lines().collect();
    let mark = |s: &str| rx!(r"\b[\w-]+=true\b").is_match(s) && s.contains("GITHUB_OUTPUT");
    for (i, l) in lines.iter().enumerate() {
        if !opens_test(l) || !writer_word(l) {
            continue;
        }
        let (then_m, else_m) = fail_sides(&lines, i, &mark);
        let neg = negated_test(l);
        if (!neg && then_m && !else_m) || (neg && else_m && !then_m) {
            return lines[i..].iter().find_map(|x| rx!(r"\b([\w-]+)=true\b").find(x).filter(|_| x.contains("GITHUB_OUTPUT")).and_then(|m| m.get(1)).map(|s| s.to_string()));
        }
    }
    None
}

/// Does this script text stop for whoever is not on a list of trusted people? A test of the
/// actor (`sender.login`, `$GITHUB_ACTOR`, `author_association`) whose side that stops the script
/// (`exit`) is the one of someone not on the list: `if ! grep -qx "$ACTOR" trusted.txt; then exit
/// 0`, `[[ " $TRUSTED " =~ " $ACTOR " ]] || exit 0`.
pub fn turns_away_untrusted(pre: &str) -> bool {
    let lines: Vec<&str> = pre.lines().collect();
    let actor = |l: &str| rx!(r"sender\.login|github\.actor|GITHUB_ACTOR|triggering_actor|author_association|(?i)\bactor\b").is_match(l);
    let actors = vars_from(&lines, |l| actor(l) && !opens_test(l));
    let stops = |s: &str| rx!(r"\bexit\b").is_match(s);
    lines.iter().enumerate().any(|(i, l)| {
        if !opens_test(l) || !(actor(l) || actors.in_line(l)) {
            return false;
        }
        let (then_f, else_f) = fail_sides(&lines, i, &stops);
        let neg = negated_test(l);
        let (and, or) = joins(l, &|t| actor(t) || actors.in_line(t) || rx!(r"\.(?:includes|indexOf|has|some)\(|\bgrep\b").is_match(t));
        (neg && then_f && !and) || (!neg && else_f && !or)
    })
}

/// A step that, for an author who is not allowed, writes `NAME=false` to its outputs and stops
/// (`exit 0`): the output's name, and the one account it lets through when it compares the author
/// with a single name. The failing side has to be the one of an author not on the list.
pub fn author_list_output(t: &str) -> Option<(String, Option<String>)> {
    if !t.contains("GITHUB_OUTPUT") || !rx!(r"\bexit\s+0\b").is_match(t) {
        return None;
    }
    if !rx!(r"author_association|\.user\.login|github\.actor|GITHUB_ACTOR|(?i:\bpr_?author\b|\bauthor\b)").is_match(t) || !rx!(r"(?i)allow|trusted|maintainer|collaborator|permission|author").is_match(t) {
        return None;
    }
    let name = rx!(r#"\b([A-Za-z_][\w-]*)=false['"]?\s*>>\s*['"]?\$\{?GITHUB_OUTPUT"#).find(t).and_then(|m| m.get(1).map(|s| s.to_string()))?;
    let lines: Vec<&str> = t.lines().collect();
    let turns_away = |s: &str| s.contains(&format!("{name}=false")) || rx!(r"\bexit\s+0\b").is_match(s);
    for (i, l) in lines.iter().enumerate() {
        if !opens_test(l) || !rx!(r"author_association|\.user\.login|github\.actor|GITHUB_ACTOR|(?i:\bpr_?author\b|\bauthor\b|allow|trusted)").is_match(l) {
            continue;
        }
        let (then_f, else_f) = fail_sides(&lines, i, &turns_away);
        let neg = negated_test(l);
        let (and, or) = joins(l, &|t| rx!(r"author_association|\.user\.login|github\.actor|GITHUB_ACTOR|\.(?:includes|indexOf|has|some)\(|\bgrep\b|(?i:\bpr_?author\b|\bauthor\b|allow|trusted)").is_match(t));
        if (neg && then_f && !and) || (!neg && else_f && !or) {
            // `!= "name"`, alone in the test: only that account is let through
            let sole = rx!(r#"!=\s*['"]([\w\[\]-]+)['"]"#).find(l).and_then(|m| m.get(1)).filter(|_| !rx!(r"&&|\|\||\s-[ao]\s").is_match(l) && rx!(r"!=").find_all(l).len() == 1).map(|s| s.to_string());
            return Some((name, sole));
        }
    }
    None
}

/// A job condition that keeps a fork's pull request out: the head repository is this one
/// (`head.repo.full_name == github.repository`), the head is not a fork
/// (`!github.event.pull_request.head.repo.fork`, `!(github.event_name == 'pull_request_target' &&
/// github.event.pull_request.head.repo.fork)`), in every branch of an `||` that is not another
/// event (`github.event_name == 'push'`).
pub fn if_refuses_forks(cond: &str) -> bool {
    if cond.trim().is_empty() || !(cond.contains("head.repo") || rx!(r"outputs\.[\w-]*(?:fork|cross[_-]?repo)").is_match(cond)) {
        return false;
    }
    let branches = crate::expr::or_branches(cond);
    // a requirement of the branch, as a whole term: not a part of an `||` inside it
    !branches.is_empty()
        && branches.iter().all(|b| {
            crate::expr::requirements(b).iter().any(|t| {
                let t = t.trim();
                let t = t.strip_prefix('(').and_then(|x| x.strip_suffix(')')).map(|x| x.trim()).filter(|x| !x.contains('(')).unwrap_or(t);
                rx!(r"^(?:github\.event\.pull_request\.head\.repo\.full_name\s*==\s*github\.repository|github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name)$").is_match(t)
                    || rx!(r"^(?:!\s*github\.event\.pull_request\.head\.repo\.fork|github\.event\.pull_request\.head\.repo\.fork\s*(?:==\s*false|!=\s*true))$").is_match(t)
                    || rx!(r"^!\s*\(\s*(?:github\.event_name\s*==\s*'pull_request_target'\s*&&\s*)?github\.event\.pull_request\.head\.repo\.fork\s*\)$").is_match(t)
                    || rx!(r"^[\w.-]*outputs\.[\w-]*(?:fork|cross[_-]?repo)[\w-]*\s*(?:==\s*'false'|!=\s*'true')$").is_match(t)
                    || rx!(r"^github\.event_name\s*==\s*'(?:push|schedule|workflow_dispatch|release|merge_group)'$").is_match(t)
            })
        })
}

/// The terms of a job's `if:` that every run of it meets, with their spaces evened out: worked
/// out once per job and handed to [`step_if_holds`] for each of its steps.
pub fn job_requirements(job_if: &str) -> std::collections::HashSet<String> {
    crate::expr::requirements(job_if).iter().map(|t| t.split_whitespace().collect::<Vec<_>>().join(" ")).filter(|t| !t.is_empty()).collect()
}

/// Whether a step's `if:` holds whenever the job runs on `events`: `Some(true)` with no `if:`, or
/// with a branch whose every term is a status check (`success()`, `always()`, `!cancelled()`), a
/// test of the event that one of `events` passes, or a term the job's own `if:` already requires
/// (`job`, from [`job_requirements`]); `Some(false)` when such a branch also leans on an output of
/// the workflow's steps or jobs or on its inputs, which an outsider may steer; None when the step
/// may be skipped for anyone (another event, a fixed account, a fork-named output that forks
/// fail). A check in a step that may be skipped vouches for nothing, and one that runs on a
/// condition only for some.
pub fn step_if_holds(step_if: &str, job: &std::collections::HashSet<String>, events: &[String], fork_outs: &std::collections::HashSet<String>) -> Option<bool> {
    if step_if.trim().trim_start_matches("${{").trim_end_matches("}}").trim().is_empty() {
        return Some(true);
    }
    // 0: holds, 1: holds when an output or input says so, 2: may be skipped
    let term = |t: &str| -> u8 {
        let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
        if rx!(r"^(?:success\(\)|always\(\)|!\s*cancelled\(\))$").is_match(&t) || job.contains(&t) {
            return 0;
        }
        // an output that a step sets from the pull request's head repository (`fork_outs`): the
        // step runs for forks, or forks skip it; one only named for a fork is any other output
        if let Some(r) = rx!(r"(?i)^((?:steps|needs)\.[\w-]+\.outputs\.[\w-]*(?:fork|cross[_-]?repo)[\w-]*)").find(&t).and_then(|m| m.get(1)) {
            if fork_outs.contains(&r.to_lowercase()) {
                return if rx!(r"^[\w.-]+\s*(?:==\s*'?true'?|!=\s*'?false'?)$").is_match(&t) { 0 } else { 2 };
            }
        }
        if rx!(r"^!?\s*\(?\s*(?:(?:steps|needs)\.[\w-]+\.outputs\.[\w-]+|(?:github\.event\.)?inputs\.[\w-]+)\b[^&|]*$").is_match(&t) {
            return 1;
        }
        match rx!(r"^github\.event_name\s*(==|!=)\s*'([\w-]+)'$").find(&t) {
            Some(m) => {
                // the events an outsider starts are the ones the finding is about
                let named = m.get(2).unwrap_or("");
                let outsider = rx!(r"^(?:pull_request_target|issue_comment|issues|workflow_run|pull_request_review(?:_comment)?|discussion(?:_comment)?|workflow_call)$").is_match(named);
                let has = events.iter().any(|e| e == named);
                let holds = if m.get(1) == Some("==") { has && (outsider || events.len() == 1) } else { !has || !outsider };
                if holds { 0 } else { 2 }
            }
            None => 2,
        }
    };
    let best = crate::expr::or_branches(step_if)
        .iter()
        .map(|b| {
            let reqs = crate::expr::requirements(b);
            if reqs.is_empty() { 2 } else { reqs.iter().map(|t| term(t)).max().unwrap_or(2) }
        })
        .min()
        .unwrap_or(2);
    match best {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

/// Outputs of a job's steps that say whether the pull request comes from a fork and are worked
/// out from its head repository (`steps.ID.outputs.NAME`, lower case): the step reads
/// `head.repo.fork`, `head.repo.full_name` or the like from an event that has them, or looks the
/// pull request up through the API. An output only named for a fork vouches for nothing.
pub fn fork_outputs(steps: &[(String, String)], events: &[String]) -> std::collections::HashSet<String> {
    // every event that reaches the step has to carry the field the step reads: on issue_comment
    // `github.event.pull_request` is empty, and a flag worked out from it says "not a fork"
    let pr_event = !events.is_empty() && events.iter().all(|e| rx!(r"^pull_request(?:_target|_review|_review_comment)?$").is_match(e));
    let run_event = !events.is_empty() && events.iter().all(|e| e == "workflow_run");
    let head = rx!(r"head\.repo\.(?:fork|full_name)|head_repository|isCrossRepository|headRepository|head\.repo\b");
    let mut out = std::collections::HashSet::new();
    for (id, t) in steps {
        if id.is_empty() || !rx!(r"(?i)fork|cross[_-]?repo").is_match(t) {
            continue;
        }
        // a comment says nothing about what the step writes
        let code: Vec<&str> = t.lines().filter(|l| !rx!(r"^\s*(?:#|//)").is_match(l)).collect();
        let t = code.join("\n");
        let reads = head.is_match(&t);
        let api = rx!(r"pulls\.get\b|\bgh\s+pr\s+view\b|\bgh\s+api\b[^\n]*pulls/").is_match(&t);
        let from_event = (pr_event && rx!(r"(?:github\.event|context\.payload)\.pull_request\.head").is_match(&t)) || (run_event && rx!(r"workflow_run\.head_repository").is_match(&t));
        if !(reads && (api || from_event)) {
            continue;
        }
        // what is written has to come from that read: the expression itself, or a variable (of
        // the script or of the step's `env:`) set from it; a constant or a misspelt name vouches
        // for nothing
        // a variable of the script or of the step's `env:` set from the head-repository read
        let set_from_read = |n: &str| {
            !matches!(n, "true" | "false" | "echo" | "GITHUB_OUTPUT" | "GITHUB_REPOSITORY" | "core" | "setOutput")
                && code.iter().any(|l| rx!(r"^\s*(?:export\s+|const\s+|let\s+|var\s+|local\s+)?([A-Za-z_]\w*)\s*[:=]").find(l).and_then(|m| m.get(1)) == Some(n) && head.is_match(l))
        };
        let from_read = |v: &str| head.is_match(v) || rx!(r"[A-Za-z_]\w*").find_all(v).iter().map(|m| m.as_str()).any(set_from_read);
        for (k, l) in code.iter().enumerate() {
            for m in rx!(r#"(?i)\b([\w-]*(?:fork|cross[_-]?repo)[\w-]*)=([^\n>]*)|setOutput\(\s*['"]([\w-]*(?:fork|cross[_-]?repo)[\w-]*)['"]\s*,([^\n]*)"#).find_all(l) {
                let (n, v) = match (m.get(1), m.get(3)) {
                    (Some(n), _) => (n, m.get(2).unwrap_or("")),
                    (None, Some(n)) => (n, m.get(4).unwrap_or("")),
                    _ => continue,
                };
                // `true` written on the fork side of a test of the head repository, `false` on
                // the other (`if [ "$HEAD" != "$GITHUB_REPOSITORY" ]; then echo is_fork=true`)
                let tested = rx!(r#"^\s*['"]?\s*(?:true|false)\b"#).find(v).map(|t| {
                    let says_fork = t.as_str().contains("true");
                    (0..k).rev().take(20).find_map(|j| {
                        let p = code[j];
                        if !opens_test(p) || !(head.is_match(p) || rx!(r"[A-Za-z_]\w*").find_all(p).iter().map(|m| m.as_str()).any(set_from_read)) {
                            return None;
                        }
                        let in_then = branch_of(&code, j, k)?;
                        Some(in_then == test_holds_for_fork(p) && says_fork || in_then != test_holds_for_fork(p) && !says_fork)
                    }).unwrap_or(false)
                }).unwrap_or(false);
                if from_read(v) || tested {
                    out.insert(format!("steps.{}.outputs.{}", id.to_lowercase(), n.to_lowercase()));
                }
            }
        }
    }
    out
}

/// Whether a test of the head repository holds for a fork's pull request: a comparison of its
/// name with this repository's holds for a fork when negated (`!=`, `!==`, `-ne`, `!`); a test of
/// `head.repo.fork` or `isCrossRepository` holds unless it is flipped (`!=`, `false`, `!`).
fn test_holds_for_fork(l: &str) -> bool {
    let cross = rx!(r"isCrossRepository|head\.repo\.fork\b").is_match(l) && !rx!(r"full_name|nameWithOwner|head_repository").is_match(l);
    if cross {
        let flips = [rx!(r"!==?|\s-ne\s").is_match(l), l.contains("false"), rx!(r"\bif\s+!|\[\[?\s+!|\(\s*!").is_match(l)];
        flips.iter().filter(|f| **f).count() % 2 == 0
    } else {
        negated_test(l)
    }
}

/// Where line `k` sits in the `if` opened on line `j`: `Some(true)` in its first branch,
/// `Some(false)` under its `else`, None outside it (after `fi` or its closing brace, or in a
/// nested `elif`). Shell `if ... then ... fi` and JavaScript `if (...) { } else { }`.
fn branch_of(lines: &[&str], j: usize, k: usize) -> Option<bool> {
    if k <= j {
        return None;
    }
    if rx!(r"\bthen\b").is_match(lines[j]) || !lines[j].contains('{') {
        let mut depth = 0i32;
        let mut in_else = false;
        for l in &lines[j + 1..k] {
            for part in l.split(';') {
                let p = part.trim();
                if rx!(r"^(?:if|case)\b").is_match(p) {
                    depth += 1;
                } else if rx!(r"^(?:fi|esac)\b").is_match(p) {
                    if depth == 0 {
                        return None;
                    }
                    depth -= 1;
                } else if depth == 0 && rx!(r"^elif\b").is_match(p) {
                    return None;
                } else if depth == 0 && rx!(r"^else\b").is_match(p) {
                    in_else = true;
                }
            }
        }
        return Some(!in_else);
    }
    let mut depth = lines[j].matches('{').count() as i32 - lines[j].matches('}').count() as i32;
    let mut in_else = false;
    for l in &lines[j + 1..k] {
        let t = l.trim_start();
        if depth == 1 && rx!(r"^\}\s*else\b").is_match(t) {
            if rx!(r"^\}\s*else\s+if\b").is_match(t) {
                return None;
            }
            in_else = true;
        }
        depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
        if depth <= 0 {
            return None;
        }
    }
    Some(!in_else)
}

/// The events a job or step `if:` lets through, of `events`: those every branch names with
/// `github.event_name == '...'`, or all of them when a branch names none.
pub fn events_allowed(cond: &str, events: &[String]) -> Vec<String> {
    let branches = crate::expr::or_branches(cond);
    let mut named = Vec::new();
    for b in &branches {
        let ev: Vec<String> = crate::expr::requirements(b)
            .iter()
            .filter_map(|t| rx!(r"^github\.event_name\s*==\s*'([\w-]+)'$").find(t.trim()).and_then(|m| m.get(1)).map(|e| e.to_string()))
            .collect();
        if ev.is_empty() {
            return events.to_vec();
        }
        named.extend(ev);
    }
    if branches.is_empty() {
        return events.to_vec();
    }
    events.iter().filter(|e| named.contains(e)).cloned().collect()
}

/// Whether every branch of a job's `if:` requires `want` to be true (`want == 'true'`,
/// `want == true`, or `want` alone): a branch without it runs whatever the output says.
pub fn every_branch_requires(cond: &str, want: &str) -> bool {
    let branches = crate::expr::or_branches(&cond.to_lowercase());
    !branches.is_empty()
        && branches.iter().all(|b| {
            crate::expr::requirements(b).iter().any(|t| {
                let t = t.split_whitespace().collect::<String>();
                let t = t.strip_prefix('(').and_then(|x| x.strip_suffix(')')).unwrap_or(&t);
                t == want || t == format!("{want}=='true'") || t == format!("{want}==true")
            })
        })
}

/// Whether every branch of a job's `if:` has a term that mentions `needle` (lowercase).
pub fn every_branch_mentions(cond: &str, needle: &str) -> bool {
    let branches = crate::expr::or_branches(&cond.to_lowercase());
    !branches.is_empty() && branches.iter().all(|b| crate::expr::requirements(b).iter().any(|t| t.contains(needle)))
}

/// The name a line writes to `$GITHUB_ENV` (`echo "NAME=..." >> $GITHUB_ENV`): the one in the
/// command whose output goes there, not another assignment on the line (`FOO=1; echo "X=..."`).
pub fn env_write_name(l: &str) -> Option<&str> {
    let mut at = 0;
    let mut segs = Vec::new();
    for (a, b) in rx!(r";|&&|\|\|").spans(l) {
        segs.push(&l[at..a]);
        at = b;
    }
    segs.push(&l[at..]);
    let seg = segs.into_iter().find(|s| s.contains("GITHUB_ENV"))?;
    rx!(r#"(?:^|\s)(?:echo|printf)\s+(?:-\w+\s+)*['"]?([A-Za-z_]\w*)="#).find(seg).and_then(|m| m.get(1))
}

/// Files a script checks against a pattern anchored at both ends that cannot take a newline,
/// and stops on when the check fails (`[[ "$(cat pr.txt)" =~ ^[0-9]+$ ]] || exit 1`,
/// `if ! [[ ... ]]; then exit 1`, or the stop under `else`), with the line of the check: what is
/// read from them after that is a number or a word, not lines of its own. A stop on the side
/// where the check holds (`if [[ ... ]]; then exit 1; fi`) lets everything else through.
pub fn checked_files(script: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = script.lines().collect();
    // a check in a function body or a subshell `( ... )` stops neither the script nor the job:
    // the depth of those open on the lines before
    let mut nest = 0i32;
    for (i, l) in lines.iter().enumerate() {
        let opens = rx!(r"^\s*(?:function\s+[\w-]+|[\w-]+\s*\(\s*\))|^\s*\((?:\s|$)").is_match(l);
        let outer = nest == 0 && !opens;
        // a body or subshell on one line closes there; a longer one at its last brace
        let bal = l.matches(['{', '(']).count() as i32 - l.matches(['}', ')']).count() as i32;
        if opens || nest > 0 {
            nest = (nest + bal).max(0);
        }
        if !outer || !l.contains("=~") {
            continue;
        }
        let Some(m) = rx!(r#"\$\(\s*(?:cat\s+|<\s*)['"]?([\w./-]+)['"]?\s*\)['"]?\s*=~\s*['"]?\^([^\s'"]*)\$"#).find(l) else { continue };
        if !m.get(2).map(one_line_pattern).unwrap_or(false) {
            continue;
        }
        let neg = rx!(r"(?:^|\bif|\belif|&&|\|\||;)\s*!\s*\[\[|\[\[\s*!\s").is_match(l);
        let (then_f, else_f) = fail_sides(&lines, i, &stops_job);
        let (and, or) = joins(l, &|_| false);
        if (!neg && else_f && !or) || (neg && then_f && !and) {
            out.extend(m.get(1).map(|f| (f.to_string(), i)));
        }
    }
    out
}

/// Does the script test `$name` against a pattern anchored at both ends that cannot take a
/// newline or a shell's special characters, and stop when the test fails (`[[ "$PR" =~ ^[0-9]+$
/// ]] || exit 1`, `if ! [[ ... ]]; then exit 1`, or the stop under `else`)? A stop on the side where
/// the test holds lets everything else through.
pub fn var_checked(script: &str, name: &str) -> bool {
    if name.is_empty() || !script.contains("=~") {
        return false;
    }
    let lines: Vec<&str> = script.lines().collect();
    for (i, l) in lines.iter().enumerate() {
        if !l.contains("=~") {
            continue;
        }
        let Some(m) = rx!(r#"\$\{?([A-Za-z_]\w*)\}?['"]?\s*=~\s*['"]?\^([^\s'"]*)\$"#).find(l) else { continue };
        if m.get(1) != Some(name) || !m.get(2).map(one_line_pattern).unwrap_or(false) {
            continue;
        }
        let neg = rx!(r"(?:^|\bif|\belif|&&|\|\||;)\s*!\s*\[\[|\[\[\s*!\s").is_match(l);
        let (then_f, else_f) = fail_sides(&lines, i, &stops_job);
        let (and, or) = joins(l, &|_| false);
        if (!neg && else_f && !or) || (neg && then_f && !and) {
            return true;
        }
    }
    false
}

/// Whether a regular expression (between `^` and `$`) only matches digits, word characters and
/// a few safe marks: no `.`, no negated class, no class that takes a space, a newline or a
/// control character (`\s`, `[:space:]`, `[:print:]`, `[:cntrl:]`).
fn one_line_pattern(p: &str) -> bool {
    let b = p.as_bytes();
    let (mut i, mut in_class, mut depth) = (0, false, 0i32);
    while i < b.len() {
        let c = b[i];
        if in_class && p[i..].starts_with("[:") {
            let Some(e) = p[i..].find(":]") else { return false };
            if !matches!(&p[i + 2..i + e], "digit" | "alnum" | "alpha" | "upper" | "lower" | "xdigit") {
                return false;
            }
            i += e + 2;
            continue;
        }
        match c {
            b'\\' => {
                if !matches!(b.get(i + 1), Some(b'd' | b'w' | b'.' | b'-' | b'_' | b'/')) {
                    return false;
                }
                i += 2;
                continue;
            }
            b'[' if !in_class => {
                if b.get(i + 1) == Some(&b'^') {
                    return false;
                }
                in_class = true;
            }
            b']' if in_class => in_class = false,
            b'.' | b'=' | b':' | b'@' if in_class => {}
            b'.' => return false,
            b'(' => depth += 1,
            b')' => depth -= 1,
            // `^a|b$` is `(^a)|(b$)`: each side is anchored at one end only
            b'|' if depth <= 0 => return false,
            c if c.is_ascii_alphanumeric() || b"_-/+*?{},|".contains(&c) => {}
            _ => return false,
        }
        i += 1;
    }
    !in_class
}

/// The file a line reads into a value (`$(cat FILE)`, `$(< FILE)`).
pub fn read_file(l: &str) -> Option<&str> {
    rx!(r#"\$\(\s*(?:cat\s+|<\s*)['"]?([\w./-]+)['"]?\s*\)"#).find(l).and_then(|m| m.get(1))
}

/// Whether a permission lookup asks about a fixed account (`collaborators/octocat/permission`,
/// `username: 'octocat'`) rather than whoever is asking.
pub fn fixed_lookup(t: &str) -> bool {
    let rest = rx!(r#"collaborators/([^/\s'"]+)/permission"#).find(t).and_then(|m| m.get(1)).map(|u| !u.contains('$') && !u.contains('{'));
    let js = rx!(r#"username\s*:\s*(['"])[\w-]+['"]"#).is_match(t) && t.contains("getCollaboratorPermissionLevel");
    rest.unwrap_or(false) || js
}

/// A script with its comments blanked out, line for line: shell `#` comments (`shell`) or
/// JavaScript `//` ones, each where it starts a line or follows a space, outside quotes. A stop
/// in a comment (`echo fork # exit 1`) stops nothing.
pub fn strip_comments(t: &str, shell: bool) -> String {
    let mut out = String::with_capacity(t.len());
    // a here-document's body is text, not commands, as in `command_lines`
    let mut doc_end: Option<String> = None;
    for (n, line) in t.split('\n').enumerate() {
        if n > 0 {
            out.push('\n');
        }
        if shell {
            if let Some(d) = &doc_end {
                if line.trim() == d {
                    doc_end = None;
                }
                continue;
            }
            if line.contains("<<") && !line.contains("<<<") {
                doc_end = rx!(r#"<<-?\s*['"\\]?([A-Za-z_][\w-]*)"#).find(line).and_then(|m| m.get(1)).map(|d| d.to_string());
            }
        }
        let b = line.as_bytes();
        let (mut q, mut cut) = (0u8, line.len());
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            if q != 0 {
                if c == b'\\' && q != b'\'' {
                    i += 1;
                } else if c == q {
                    q = 0;
                }
            } else if c == b'\'' || c == b'"' || (!shell && c == b'`') {
                q = c;
            } else if (i == 0 || b[i - 1] == b' ' || b[i - 1] == b'\t') && ((shell && c == b'#') || (!shell && c == b'/' && b.get(i + 1) == Some(&b'/'))) {
                cut = i;
                break;
            }
            i += 1;
        }
        out.push_str(&line[..cut]);
    }
    out
}

/// A label that asks for a mechanical action on the branch, not for a review.
pub fn mechanical_label(l: &str) -> bool {
    rx!(r"(?i)^(?:auto[-_ ]?)?(?:rebase|update[-_ ]?branch|update|sync|backport\b.*|merge|automerge)$").is_match(l.trim())
}

/// `KEY: ${{ ... }}` whose expressions give only a test's result (a comparison, `contains`).
pub fn env_line_is_test(line: &str, key: &str) -> bool {
    let Some(m) = rx!(r"^\s*([\w-]+)\s*:\s*(.+?)\s*$").find(line) else { return false };
    if m.get(1) != Some(key) {
        return false;
    }
    let v = m.get(2).unwrap_or("");
    let ex = crate::expr::expressions(v);
    if ex.is_empty() {
        return false;
    }
    let mut rest = v.to_string();
    for (_, b) in &ex {
        rest = rest.replacen(&format!("${{{{{b}}}}}"), "", 1);
    }
    rest.trim_matches(|c: char| c == '\'' || c == '"' || c.is_whitespace()).is_empty() && ex.iter().all(|(_, b)| value_refs(b).is_empty())
}

/// Is a character class (the text between `[` and `]`, without a leading `^`) made of letters,
/// digits, `_`, `-`, `.` and `/` only (and white space, where `ws`)?
fn safe_class(c: &str, ws: bool) -> bool {
    let mut rest = c.to_string();
    for r in ["a-z", "A-Z", "0-9", "\\d", "\\w", "\\/", "\\.", "\\-", "\\_"] {
        rest = rest.replace(r, "");
    }
    if ws {
        rest = rest.replace("\\s", "").replace(' ', "");
    }
    !c.is_empty() && rest.chars().all(|ch| matches!(ch, '_' | '-' | '.' | '/'))
}

/// The script's statement at `lines[at]` (with the lines that carry on its chain, `.replace(...)`)
/// cuts what it reads down to safe characters: `.replace(/[^a-z0-9-]/g, '')` (and, where the
/// class keeps white space, a replace of the white space too), or a match whose every capture is
/// a run of a safe class, the regex written inline or in a variable a few lines up.
pub fn js_sanitized(lines: &[String], at: usize) -> bool {
    let Some(first) = lines.get(at) else { return false };
    let mut stmt = first.clone();
    for l in lines.iter().skip(at + 1) {
        if l.trim_start().starts_with('.') {
            stmt.push_str(l.trim());
        } else {
            break;
        }
    }
    for m in rx!(r"\.replace(?:All)?\(\s*/\[\^([^\]]*)\]\+?/([a-z]*)\s*,\s*(?:''|\x22\x22|``|'-'|\x22-\x22)").find_all(&stmt) {
        let (class, flags) = (m.get(1).unwrap_or(""), m.get(2).unwrap_or(""));
        if !flags.contains('g') {
            continue;
        }
        let ws = class.contains("\\s") || class.contains(' ');
        if safe_class(class, ws) && (!ws || rx!(r"\.replace(?:All)?\(\s*/\\s\+?/g\s*,\s*['\x22`][\w-]['\x22`]").is_match(&stmt)) {
            return true;
        }
    }
    let regex = if let Some(m) = rx!(r"\b([A-Za-z_]\w*)\.exec\(").find(&stmt) {
        let name = m.get(1).unwrap_or("");
        lines[..at].iter().rev().take(6).find_map(|l| {
            rx!(r"\b([A-Za-z_]\w*)\s*=\s*/(.+)/[a-z]*\s*;?\s*$").find(l).filter(|d| d.get(1) == Some(name)).map(|d| d.get(2).unwrap_or("").to_string())
        })
    } else {
        rx!(r"\.match\(\s*/(.+?)/[a-z]*\s*\)").find(&stmt).map(|m| m.get(1).unwrap_or("").to_string())
    };
    let Some(re) = regex else { return false };
    let caps = rx!(r"(?<!\\)\((?!\?)([^()]*)\)").find_all(&re);
    !caps.is_empty()
        && !rx!(r"(?<!\\)\((?!\?)[^()]*\(").is_match(&re)
        && caps.iter().all(|c| {
            let g = c.get(1).unwrap_or("");
            g == "\\d+" || rx!(r"^\[([^\]^]+)\][+*]$").find(g).map(|k| safe_class(k.get(1).unwrap_or(""), false)).unwrap_or(false)
        })
}

pub const TITLE_PASTE: &str = "Outsider-controlled text is pasted into code by ${{ }} (expression injection)";
pub const TITLE_PWN: &str = "A pull request's code is run in a privileged job";
pub const TITLE_ARTIFACT: &str = "Artifacts of a fork's run are trusted by a privileged job";
pub const TITLE_ENV: &str = "Outsider-controlled text is written to $GITHUB_ENV";

pub const FIX_PASTE: &str = "Never write `${{ }}` of text an outsider controls inside code. Pass it through `env:` and use it as a quoted \"$VAR\" in the shell (`process.env.VAR` in actions/github-script).";
pub const FIX_PWN: &str = "Do not build, install or run a pull request's code in a job with secrets or a write token. Run it on `pull_request` (no secrets, read-only token) and move the privileged part to a separate job that only reads results as data; or gate the job on the pull request's author.";
pub const FIX_ARTIFACT: &str = "Treat what the earlier run uploaded as untrusted data: download it into a folder of its own outside the workspace (`${{ runner.temp }}`), never run it, and check each value (a number, a fixed list) before using it.";
pub const FIX_ENV: &str = "Do not write outsider text to `$GITHUB_ENV`. Keep it in a step output or a file and read it as data; if it must go to the environment, use a delimiter nobody can guess (`name<<$(openssl rand -hex 16)`).";

/// Units of text the GHA rules may look at for one workflow file, counted a byte at a time:
/// far above what real workflows need, and a bound on what a crafted one can cost.
pub const WORK_BUDGET: u64 = 8 * 1024 * 1024;

/// The context references of an expression whose text can be the expression's value, each with
/// whether it arrives through `toJSON` (and so on one line, its quotes escaped). A reference that
/// only feeds a test (`contains(...)`, a comparison, the condition of `a && b`) yields `true` or
/// `false`, never the text.
pub fn value_refs(body: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    collect(body, false, &mut out, 0);
    out
}

fn collect(expr: &str, json: bool, out: &mut Vec<(String, bool)>, depth: usize) {
    if depth > 24 {
        return;
    }
    let e = strip_parens(expr);
    if e.is_empty() {
        return;
    }
    let ors = split_top(e, "||");
    if ors.len() > 1 {
        for o in &ors {
            collect(o, json, out, depth + 1);
        }
        return;
    }
    let ands = split_top(e, "&&");
    if ands.len() > 1 {
        // the value of `a && b` is `b`, or a falsy `a`: an empty string, a false
        if let Some(last) = ands.last() {
            collect(last, json, out, depth + 1);
        }
        return;
    }
    if e.starts_with('!') || compares(e) {
        return;
    }
    if let Some(m) = rx!(r"(?s)^([A-Za-z]\w*)\s*\((.*)\)$").find(e) {
        let (name, args) = (m.get(1).unwrap_or("").to_lowercase(), m.get(2).unwrap_or(""));
        // the whole expression is one call (not `f(a).b`)
        if balanced(args) {
            match name.as_str() {
                "contains" | "startswith" | "endswith" | "success" | "failure" | "always" | "cancelled" | "hashfiles" => return,
                "tojson" => {
                    for r in refs(args) {
                        out.push((r, true));
                    }
                    return;
                }
                "format" | "join" | "fromjson" => {
                    for a in split_top(args, ",") {
                        collect(&a, json, out, depth + 1);
                    }
                    return;
                }
                _ => {}
            }
        }
    }
    for r in refs(e) {
        out.push((r, json));
    }
}

/// Are the parentheses of `s` balanced, quotes aside?
fn balanced(s: &str) -> bool {
    let (mut depth, mut quote) = (0i32, false);
    for c in s.chars() {
        match c {
            '\'' => quote = !quote,
            '(' if !quote => depth += 1,
            ')' if !quote => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

/// Does the expression compare at its top level (outside quotes and parentheses)?
fn compares(e: &str) -> bool {
    let b = e.as_bytes();
    let (mut depth, mut quote) = (0i32, false);
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'\'' => quote = !quote,
            b'(' if !quote => depth += 1,
            b')' if !quote => depth -= 1,
            b'=' | b'<' | b'>' if !quote && depth == 0 => return true,
            b'!' if !quote && depth == 0 && b.get(i + 1) == Some(&b'=') => return true,
            _ => {}
        }
    }
    false
}

/// A source that holds one line of text: a title, a branch or label name, a page name, an
/// author's name. It cannot end a here-document or a comment, so where those are the only ways
/// out it is harmless; bodies, comments and commit messages can hold newlines.
pub fn single_line(source: &str) -> bool {
    source == "github.head_ref"
        || rx!(r"\.(?:title|ref|label|head_branch|display_title|page_name|name|email)$").is_match(source)
}

/// Is the source one the GHA rules take as written by an outsider? Fields of the event, text
/// fetched about the item that started the run, items anyone can open; not what only an agent
/// reads (a pull request's files, an item it is pointed at), not a dispatch's payload (sending
/// one takes a token with write access), and not `workflow_run.pull_requests` (empty for forks).
pub fn outsider_source(source: &str) -> bool {
    if source.starts_with("github.event.client_payload") || source.starts_with("github.event.workflow_run.pull_requests") {
        return false;
    }
    if source.starts_with("github.") {
        return crate::expr::source_events(source).is_some();
    }
    matches!(
        source,
        "issue or pull request text fetched with `gh`"
            | "issues and pull requests anyone can open, read later by this job"
            | "issue, pull request or comment text in the event file"
            | "commit messages of merged changes"
    )
}

/// For each line of a script: is a one-line value pasted there unable to get out of what holds
/// it? True on a comment line and in the body of a here-document whose delimiter is quoted (the
/// shell expands nothing there and a single line cannot end it). `comment` is the language's
/// line-comment marker.
pub fn shut_lines(script: &str, comment: &str) -> Vec<bool> {
    let mut out = Vec::new();
    let mut quoted_doc: Option<String> = None;
    let mut open_doc: Option<String> = None;
    for line in script.split('\n') {
        let t = line.trim();
        if let Some(d) = &quoted_doc {
            if t == d {
                quoted_doc = None;
                out.push(true);
            } else {
                out.push(true);
            }
            continue;
        }
        if let Some(d) = &open_doc {
            if t == d {
                open_doc = None;
            }
            out.push(false);
            continue;
        }
        out.push(t.starts_with(comment));
        if comment == "#" && line.contains("<<") && !line.contains("<<<") {
            if let Some(m) = rx!(r#"<<-?\s*(['"])([A-Za-z_][\w-]*)['"]|<<-?\s*\\?([A-Za-z_][\w-]*)"#).find(line) {
                match (m.get(2), m.get(3)) {
                    (Some(d), _) if !d.is_empty() => quoted_doc = Some(d.to_string()),
                    (_, Some(d)) if !d.is_empty() => open_doc = Some(d.to_string()),
                    _ => {}
                }
            }
        }
    }
    out
}

/// What a line of a `run:` script runs out of the workspace, when it runs anything: a package
/// manager that runs the project's own scripts, a build or test tool that loads the project's
/// code, or a script file of the checkout. `dir` is a folder the commands must name to reach the
/// pull request's files (its checkout's `path:`), when it has one.
pub fn runs_workspace_code(line: &str, dir: Option<&str>) -> Option<String> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    // what is quoted is an argument, not a command (`echo "run npm install"`)
    let bare = rx!(r#""(?:[^"\\]|\\.)*"|'[^']*'"#).replace_all(t, |_| "\"\"".to_string());
    let at = r"(?:^|[;&|(`]\s*|\$\(\s*|\b(?:sudo(?:\s+-[A-Za-z]+)*|exec|time|then|do|else)\s+)(?:[A-Za-z_]\w*=[^\s`(]*\s+)*";
    let found = rx!(&format!(
        concat!(
            "{at}(",
            r"(?:npm|pnpm|yarn|bun|cnpm)\s+(?:install|i|ci|add)\b|yarn\s*(?:$|[;&|])|(?:npm|pnpm)\s+(?:run|run-script|test|t|start|exec|rebuild|pack)\b",
            r"|(?:yarn|bun|pnpm)\s+(?:run|test|build|lint|exec|start|compile|typecheck|check|dist)\b",
            r"|(?:python3?\s+-m\s+)?pip3?\s+install\b[^;&|]*?(?:\s\.(?:\[[^\]]*\])?(?:\s|$)|\s\./|\s-r\s|\s--requirement\b|\s-e\s|\s--editable\b)",
            r"|python3?\s+setup\.py\b|poetry\s+(?:install|run|build)\b|pipenv\s+(?:install|sync|run)\b|uv\s+(?:sync|run|build)\b|pdm\s+(?:install|sync|run)\b|hatch\s+(?:run|build)\b",
            r"|(?:python3?\s+-m\s+)?(?:pytest|tox|nox)\b",
            r"|make\b|cmake\b|\./configure\b|meson\s+setup\b|bazel(?:isk)?\s+(?:build|test|run)\b",
            r"|cargo\s+(?:build|test|run|check|clippy|bench|install\s+--path)\b|go\s+(?:generate|test|run)\b",
            r"|(?:\./)?gradlew\b|gradle\b|(?:\./)?mvnw\b|mvn\b|sbt\b",
            r"|docker\s+(?:build|buildx\s+build|compose\s+(?:build|up))\b|docker-compose\s+(?:build|up)\b",
            r"|bundle\s+(?:install|exec)\b|rake\b|composer\s+(?:install|update|run)\b",
            r"|dotnet\s+(?:build|test|run|restore|pack|publish)\b|msbuild\b",
            r"|pre-commit\s+run\b|deno\s+(?:task|run|test)\b|turbo\s+run\b|lerna\s+run\b|nx\s+(?:run|build|test|affected)\b",
            r"|mix\s+(?:compile|test|deps\.get)\b|swift\s+(?:build|test)\b|flutter\s+(?:test|build|pub\s+get)\b",
            r"|(?:bash|sh|zsh|python3?|node|ruby|perl|pwsh|tsx|ts-node)\s+(?:-[\w-]+\s+)*\.{{0,2}}/?(?:[\w.-]+/)*[\w.-]+\.(?:sh|bash|py|js|mjs|cjs|ts|rb|pl|ps1)\b",
            r"|\./(?:[\w.-]+/)*[\w.-]+",
            // what loads code or configuration from the folder it runs in: Python reading a
            // script from -c or stdin, or a module by -m, puts that folder first on sys.path;
            // package runners read .npmrc, bunfig.toml, package.json and node_modules/.bin there;
            // these tools load a JavaScript configuration file found there
            r"|python3?\s+(?:-[A-Za-z]+\s+)*(?:-c\b|-m\s+[\w.]+|-(?:\s|$))",
            r"|npx\b|bunx\b|bun\s+x\b|(?:pnpm|yarn)\s+dlx\b|(?:eslint|prettier|jest|vitest)\b",
            ")"
        ),
        at = at
    ))
    .find_all(&bare);
    for m in found {
        let cmd = m.get(1).unwrap_or("").trim().to_string();
        if cmd.is_empty() {
            continue;
        }
        // Python told not to put the folder on sys.path (-I, -P)
        if rx!(r"^python3?\s").is_match(&cmd) && rx!(r"^python3?\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*[IP]").is_match(&cmd) {
            continue;
        }
        // install scripts switched off
        if rx!(r"^(?:npm|pnpm|yarn|bun|cnpm)\b").is_match(&cmd) && rx!(r"--ignore-scripts\b|--mode[= ]skip-build").is_match(&bare) {
            continue;
        }
        // an install of named packages, or a global one, runs their scripts, not the project's
        if rx!(r"^(?:npm|pnpm|yarn|bun|cnpm)\s+(?:install|i|ci|add)\b").is_match(&cmd) {
            let segment = bare[m.end..].split(|c| matches!(c, ';' | '&' | '|' | ')')).next().unwrap_or("");
            if cmd.ends_with(" add") || segment.split_whitespace().any(|w| !w.starts_with('-') || w == "-g" || w == "--global") {
                continue;
            }
        }
        // a script run by absolute path, or out of the runner's folders, is not the checkout's
        if rx!(r"^(?:bash|sh|zsh|python3?|node|ruby|perl|pwsh|tsx|ts-node)\s").is_match(&cmd) || cmd.starts_with("./") {
            let target = cmd.rsplit(char::is_whitespace).next().unwrap_or("");
            if target.starts_with('/') || target.contains('$') || target.starts_with("../") || target.starts_with("./../") {
                continue;
            }
        }
        // pointed at a folder out of the workspace (`uv sync --directory "$RUNNER_TEMP/trusted"`)
        if rx!(r#"(?:--directory|--project|--cwd|--prefix|--manifest-path|--file|-C|-f)[= ]+['"]?(?:\$\{?RUNNER_TEMP|\$\{\{\s*runner\.temp|/tmp/|~/)"#).is_match(t) {
            continue;
        }
        if let Some(dir) = dir {
            // the pull request's files sit in a folder of their own: the line has to go there, by
            // `cd`, or the command has to name it (`make -C dir`, `pip install ./dir`); a script has
            // to be one of that folder's
            let d = dir.trim_matches('/');
            let into = |text: &str| text.split(|c: char| c.is_whitespace() || c == '=' || c == '"' || c == '\'').any(|w| {
                let w = w.trim_start_matches("./");
                w == d || w.starts_with(&format!("{d}/"))
            });
            let went = rx!(r"\bcd\s+[^;&|]+").find_all(&bare[..m.start]).iter().any(|c| into(c.as_str()));
            let script = rx!(r"^(?:bash|sh|zsh|python3?|node|ruby|perl|pwsh|tsx|ts-node)\s|^\./").is_match(&cmd);
            let segment = bare[m.start..].split(|c| matches!(c, ';' | '&' | '|')).next().unwrap_or("");
            // a tool that loads what it finds in the folder it runs in has to run there: naming the
            // folder as an argument is not enough
            let implicit = implicit_load(&cmd);
            let named = if implicit { false } else if script { into(&cmd) } else { into(segment) };
            if !d.is_empty() && !went && !named {
                continue;
            }
        }

        let shown: String = cmd.split_whitespace().take(4).collect::<Vec<_>>().join(" ");
        return Some(shown);
    }
    None
}

/// A command that loads code or configuration from the folder it runs in rather than running a
/// file of it by name (`python3 -c`, `python3 -`, `npx`, `bunx`, `eslint`).
pub fn implicit_load(cmd: &str) -> bool {
    rx!(r"^(?:python3?\s+(?:-[A-Za-z]+\s+)*(?:-c\b|-m\s|-(?:\s|$))|npx\b|bunx\b|bun\s+x\b|(?:pnpm|yarn)\s+dlx\b|(?:eslint|prettier|jest|vitest)\b)").is_match(cmd)
}

/// The folder a `cd` line moves to (quotes and a leading `./` taken off), if the line is one.
pub fn cd_target(line: &str) -> Option<String> {
    let m = rx!(r#"^\s*cd\s+['"]?([^\s'";&|]+)['"]?\s*$"#).find(line)?;
    Some(m.get(1).unwrap_or("").trim_start_matches("./").trim_end_matches('/').to_string())
}

/// Lines of a `run:` script that are commands, not here-document bodies or comments, each with
/// its index. Lines continued with `\` are joined onto the first.
pub fn command_lines(script: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut buf = String::new();
    let mut start = 0;
    let mut doc_end: Option<String> = None;
    for (i, raw) in script.split('\n').enumerate() {
        if let Some(d) = &doc_end {
            if raw.trim() == d {
                doc_end = None;
            }
            continue;
        }
        if buf.is_empty() {
            start = i;
            if raw.trim_start().starts_with('#') {
                continue;
            }
        }
        if let Some(head) = raw.trim_end().strip_suffix('\\') {
            buf.push_str(head);
            buf.push(' ');
            continue;
        }
        buf.push_str(raw);
        if buf.contains("<<") && !buf.contains("<<<") {
            if let Some(m) = rx!(r#"<<-?\s*['"\\]?([A-Za-z_][\w-]*)"#).find(&buf) {
                doc_end = m.get(1).map(|d| d.to_string());
            }
        }
        out.push((start, std::mem::take(&mut buf)));
    }
    if !buf.is_empty() {
        out.push((start, buf));
    }
    out
}

/// Does a `run:` script put a pull request's head in the working tree, and at which of its
/// command lines? `gh pr checkout`, or `git checkout` / `switch` / `reset --hard` / `merge` of a
/// ref named for the pull request (or of FETCH_HEAD right after fetching one). A fetch alone, a
/// `git show` or `git diff`, and a checkout of single paths (`git checkout FETCH_HEAD -- docs/`)
/// leave the files of the base where they are.
pub fn pr_checkout_line(lines: &[(usize, String)]) -> Option<usize> {
    pr_checkout_line_env(lines, &[])
}

/// Is `word` (a ref given to `git fetch` or `git checkout`) a pull request's branch named by
/// its name (`$PR_HEAD` set from `headRefName`, `${{ github.head_ref }}`), not by a commit or a
/// `refs/pull/` ref? Variables are looked up in the script's earlier lines, then in `env`.
fn branch_by_name(word: &str, before: &[(usize, String)], env: &[(String, String)]) -> bool {
    let w = word.trim_matches(|c| c == '"' || c == '\'');
    let w = w.trim_start_matches('+').trim_start_matches("refs/heads/");
    let w = w.split(':').next().unwrap_or("");
    let named = |t: &str| rx!(r"headRefName|\bhead\.ref\b|\bhead_ref\b|\bheadRef\b|\bhead_branch\b").is_match(t) && !rx!(r"(?i)sha|oid|refs/pull|pull/|merge").is_match(t);
    if w.contains("${{") {
        return named(w) && crate::expr::expressions(w).len() == 1 && w.starts_with("${{") && w.ends_with("}}");
    }
    let Some(m) = rx!(r"^\$\{?([A-Za-z_]\w*)\}?$").find(w) else { return false };
    let var = m.get(1).unwrap_or("");
    let def = before.iter().rev().find_map(|(_, l)| {
        rx!(r"^\s*(?:export\s+|local\s+)?([A-Za-z_]\w*)=(.*)$").find(l).filter(|d| d.get(1) == Some(var)).map(|d| d.get(2).unwrap_or("").to_string())
    });
    let def = def.or_else(|| env.iter().find(|(k, _)| k == var).map(|(_, v)| v.clone()));
    def.map(|d| named(&d)).unwrap_or(false)
}

/// [`pr_checkout_line`], with the step's and job's `env:` to look variables up in.
pub fn pr_checkout_line_env(lines: &[(usize, String)], env: &[(String, String)]) -> Option<usize> {
    let pr_ref = r"(?:[\w./${}-]*(?:pull/|refs/pull|pr[-_]?head|\bpr\b|HEAD_SHA|HEAD_REF|PR_SHA|PR_HEAD|PR_REF|PR_BRANCH|head\.sha|head\.ref|head_ref|pr-sha|pr_sha)[\w./${}-]*)";
    let mut fetched_pr = false;
    // local branches a fetch of a pull request's ref wrote (`git fetch origin pull/7/head:pr-7`)
    let mut pr_branches: Vec<String> = Vec::new();
    // (`${LOCAL}` and `$LOCAL` are one name)
    let bare = |w: &str| w.trim_matches(|c| c == '"' || c == '\'' || c == ';').trim_start_matches('+').trim_start_matches("refs/heads/").replace("${", "$").replace('}', "");
    // a fetch from another remote (a fork's), after which a branch's name finds its commits
    let mut other_remote = false;
    for (i, (_, l)) in lines.iter().enumerate() {
        if rx!(r"\bgh\s+pr\s+checkout\b").is_match(l) {
            return Some(i);
        }
        if rx!(r"\bgit\s+remote\s+add\b").is_match(l) {
            other_remote = true;
        }
        if rx!(r"\bgit\s+fetch\b").is_match(l) {
            fetched_pr = rx!(&format!(r"\bgit\s+fetch\b[^;&|]*{pr_ref}")).is_match(l);
            if let Some(m) = rx!(r"\bgit\s+fetch\b([^;&|]*)").find(l) {
                for w in m.get(1).unwrap_or("").split_whitespace() {
                    if let Some((src, dst)) = w.split_once(':') {
                        if rx!(r"(?:^|/)pull/").is_match(src) && !dst.is_empty() {
                            let d = bare(dst);
                            pr_branches.retain(|b| *b != d);
                            pr_branches.push(d);
                        }
                    }
                }
            }
            // the pull request's branch fetched by name from this repository: a fork's branch is
            // not there, so the fetch fails, or finds this repository's own branch of that name
            if let Some(m) = rx!(r"\bgit\s+fetch\b([^;&|]*)").find(l) {
                let args: Vec<&str> = m.get(1).unwrap_or("").split_whitespace().filter(|w| !w.starts_with('-')).collect();
                match args.split_first() {
                    Some((remote, refs)) if *remote == "origin" => {
                        if fetched_pr && !refs.is_empty() && refs.iter().all(|r| branch_by_name(r, &lines[..i], env)) {
                            fetched_pr = false;
                        }
                    }
                    Some(_) => other_remote = true,
                    None => {}
                }
            }
        }
        for m in rx!(r"\bgit\s+(?:checkout|switch|reset\s+--hard|merge)(?![\w-])[^;&|]*").find_all(l) {
            let cmd = m.as_str();
            if rx!(r"\s--\s").is_match(cmd) || cmd.trim_end().ends_with(" --") {
                continue; // single paths out of the ref
            }
            let words: Vec<&str> = cmd.split_whitespace().skip(2).filter(|w| !w.starts_with('-') && *w != "--hard").collect();
            if !pr_branches.is_empty() && words.iter().any(|w| pr_branches.contains(&bare(w))) {
                return Some(i);
            }
            if !other_remote && !words.is_empty() && words.iter().all(|w| branch_by_name(w, &lines[..i], env)) {
                continue; // a branch of this repository, by the pull request's branch's name
            }
            let names_pr = rx!(&format!(r"(?:\s|['\x22]){pr_ref}")).is_match(cmd);
            if names_pr || (fetched_pr && cmd.contains("FETCH_HEAD")) {
                return Some(i);
            }
        }
    }
    None
}

/// Can a checkout's `ref:` be a pull request's head on one of `events`? A branch of the
/// expression guarded by `github.event_name == 'x'` for another event is left out, so
/// `event_name == 'pull_request' && head.sha || base.sha` gives the base on pull_request_target.
pub fn ref_names_head(refv: &str, events: &[&str]) -> bool {
    let head = |t: &str| rx!(r"pull_request\.head\.|refs/pull/|pull/|github\.head_ref|workflow_run\.head_|merge_commit_sha|head[_-]?sha|pr[_-]?(?:sha|head|ref)").is_match(&t.to_lowercase());
    if !refv.contains("${{") {
        return head(refv);
    }
    let mut outside = String::new();
    let mut last = 0;
    for (off, body) in crate::expr::expressions(refv) {
        outside.push_str(&refv[last..off]);
        last = off + body.len() + 5;
        let live = |b: &str| -> bool {
            split_top(strip_parens(b), "&&").iter().all(|t| {
                let t = strip_parens(t);
                match rx!(r"^github\.event_name\s*(==|!=)\s*'([\w-]+)'$").find(t) {
                    Some(m) => {
                        let same = events.contains(&m.get(2).unwrap_or(""));
                        if m.get(1) == Some("==") { same || events.is_empty() } else { !(same && events.len() == 1) }
                    }
                    None => true,
                }
            })
        };
        for branch in split_top(strip_parens(body), "||") {
            if !live(&branch) {
                continue;
            }
            let ands = split_top(strip_parens(&branch), "&&");
            let value = ands.last().cloned().unwrap_or_default();
            if head(&value) {
                return true;
            }
        }
    }
    outside.push_str(refv.get(last..).unwrap_or(""));
    head(&outside)
}

/// A name a value passed through that says it holds no text: an id, a number, a hash, a URL, a
/// flag (`pr_number`, `head_sha`, `submission_id`, `is_draft`). What arrives under such a name
/// was picked out of the text, not the text itself.
pub fn textless_name(name: &str) -> bool {
    rx!(r"(?i)(?:^|[_-])(?:id|ids|sha|shas|number|num|nr|count|draft|date|time|size|ok|exists|enabled|skip|conclusion|outcome|digest|hash|port|pr|issue|index|run_url|is[_-]\w+|has[_-]\w+|should[_-]\w+)$|^(?:is|has|should)[A-Z_]|^skip[_-](?!.*(?:reason|message|msg|text|body|title|name))\w+$").is_match(name)
}

/// A name for what the base repository holds, not the pull request's author (`base_ref`,
/// `target_branch`, `head_repo`: a repository's name has no characters a shell reads).
pub fn base_name(name: &str) -> bool {
    rx!(r"(?i)^(?:base|default|target)(?:[_-]|$)|(?:^|[_-])(?:repo|repository|owner|full_name)$").is_match(name)
}

/// The names of the variables, outputs and inputs a taint went through, from its hops.
pub fn hop_names(hop: &str) -> Option<&str> {
    rx!(r"(?:step output|job output|output|input) `([\w-]+)`|environment variable ([A-Za-z_]\w*)|shell variable \$([A-Za-z_]\w*)").find(hop).and_then(|m| m.first_group())
}

/// Does the script test `$name` against a pattern anchored at both ends with no wildcard that
/// can take a newline (`[[ "$pr" =~ ^[0-9]+$ ]]`, `case`-free)? Such a value, if the script goes
/// on, is a number, a hash or a word, whichever way the test is used to stop it.
/// Is `$name` set by a `jq` filter that only reads fields of a fixed set of values (a pull
/// request's `.state`, `.merged`, `.draft`, a number, a hash)?
pub fn enum_var(script: &str, name: &str) -> bool {
    if name.is_empty() || !script.contains("jq") {
        return false;
    }
    for m in rx!(r#"(?m)^\s*(?:local\s+|export\s+)?([A-Za-z_]\w*)=["']?\$\([^\n]*?\bjq\s+(?:-\w+\s+)*'([^'\n]*)'"#).find_all(script) {
        if m.get(1) != Some(name) {
            continue;
        }
        let filter = m.get(2).unwrap_or("");
        // one path to a field that holds one line: a branch name, a title, a login
        if rx!(r"^\s*\.[A-Za-z_][\w.]*\.(?:ref|title|login|head_branch)\s*$|^\s*\.(?:title|head_branch)\s*$").is_match(filter) {
            return true;
        }
        let fields: Vec<&str> = rx!(r"\.([A-Za-z_]\w*)").find_all(filter).into_iter().filter_map(|f| f.get(1)).collect();
        return !fields.is_empty()
            && fields.iter().all(|f| textless_name(f) || rx!(r"^(?:state|merged|mergeable|mergeable_state|locked|status|conclusion|event|action)$").is_match(f));
    }
    false
}

/// Is this line `name=$(... | grep -o '<pattern>' ...)` with a pattern whose only repeated part
/// is a class of letters, digits, `_`, `-` or `@` (`'@[a-zA-Z0-9_-]\+'`)?
pub fn grep_narrowed(line: &str, name: &str) -> bool {
    let Some(m) = rx!(r#"^\s*(?:local\s+|export\s+)?([A-Za-z_]\w*)=["']?\$\(.*\bgrep\s+-[A-Za-z]*o[A-Za-z]*\s+(?:-\w+\s+)*['"]([^'"]+)['"]"#).find(line) else {
        return false;
    };
    if m.get(1) != Some(name) {
        return false;
    }
    let pat = m.get(2).unwrap_or("");
    // a choice of fixed words (`arch=(910|950|both)`)
    if rx!(r"^[A-Za-z0-9_@=:/\-]*\((?:[A-Za-z0-9_@=:/\-]+\|)*[A-Za-z0-9_@=:/\-]+\)[A-Za-z0-9_@=:/\-]*$").is_match(pat) {
        return true;
    }
    let outside = rx!(r"\[[^\]]*\]").replace_all(pat, |_| String::new());
    rx!(r"\[[A-Za-z0-9_@\\-]+\]").is_match(pat)
        && !pat.contains("[^")
        && rx!(r"^[A-Za-z0-9_@\-\\+*{},^$]*$").is_match(&outside)
        && !outside.contains("\\S")
        && !outside.contains("\\W")
}

pub fn checked_var(script: &str, name: &str) -> bool {
    if name.is_empty() || !script.contains("=~") {
        return false;
    }
    for m in rx!(r#"\$\{?([A-Za-z_]\w*)\}?"?\s*=~\s*['"]?\^([^\s'"]*)\$['"]?\s*\]\]"#).find_all(script) {
        if m.get(1) == Some(name) && !m.get(2).unwrap_or(".").contains('.') {
            return true;
        }
    }
    false
}

/// Is `$name` set from a command that leaves one line (`tr -d '\n'`, `head -1`, `jq -c`,
/// `base64 -w0`, or a function of the script named for it, `oneline`, `single_line`)?
pub fn flattened_var(script: &str, name: &str) -> bool {
    if name.is_empty() || !script.contains(name) {
        return false;
    }
    script.lines().any(|l| {
        let l = l.trim_start();
        // `name=${raw//[^a-zA-Z0-9.-]/}`: whatever is not in the class is dropped
        if l.strip_prefix(name).map(|r| rx!(r"^=\x22?\$\{\w+//\[\^").is_match(r)).unwrap_or(false) {
            return true;
        }
        let l = l.strip_prefix("local ").or_else(|| l.strip_prefix("export ")).unwrap_or(l);
        l.strip_prefix(name).map(|r| r.starts_with("=$(")).unwrap_or(false)
            && rx!(r"(?i)\btr\s+(?:-\w+\s+)*-d\b[^|)]*\\n|\btr\s+['\x22]\\n['\x22]|\bhead\s+-(?:n\s*)?1\b|\bjq\s+(?:-\w+\s+)*-c\b|--compact-output|\bbase64\b|one_?line|single_?line|flatten").is_match(l)
    })
}

/// Does a job's `if:` let in a `workflow_run` only when the run that triggered it was not for a
/// pull request? Each `||` branch either names another event or tests `workflow_run.event`
/// against `push`, `release`, `schedule` and the like.
pub fn run_not_pr(cond: &str) -> bool {
    // the run was for the commit the workflow runs on: the default branch's head
    if rx!(r"workflow_run\.head_sha\s*==\s*github\.sha\b").is_match(cond) && crate::expr::or_branches(cond).len() == 1 {
        return true;
    }
    if !cond.contains("workflow_run.event") {
        return false;
    }
    crate::expr::or_branches(cond).iter().all(|b| {
        let other_event = rx!(r"github\.event_name\s*==\s*'([\w-]+)'").find(b).and_then(|m| m.get(1)).map(|e| e != "workflow_run").unwrap_or(false);
        let not_pr = rx!(r"workflow_run\.event\s*==\s*'(?!pull_request)[\w-]+'|workflow_run\.event\s*!=\s*'pull_request'").is_match(b);
        other_event || not_pr
    })
}

/// actions/checkout from v7 on refuses a fork's pull request under `pull_request_target` and
/// `workflow_run` unless `allow-unsafe-pr-checkout` is set. Is this step such a checkout? A
/// version pinned by commit hash is not known and counts as allowed.
pub fn checkout_blocks_forks(uses: &str, allow: &str) -> bool {
    let Some(v) = uses.strip_prefix("actions/checkout@v") else { return false };
    let major: u32 = v.split(|c: char| !c.is_ascii_digit()).next().and_then(|n| n.parse().ok()).unwrap_or(0);
    let allow = allow.trim();
    major >= 7 && (allow.is_empty() || allow.eq_ignore_ascii_case("false"))
}

/// A job condition that lets only one named account start it (`github.actor == 'renovate[bot]'`,
/// `issue.user.id == 42`). An outsider cannot be that account, though tricks that make a bot act
/// on a fork's branch exist.
pub fn bot_only(cond: &str) -> Option<String> {
    let m = rx!(r"github\.(?:triggering_)?actor\s*==\s*'([^']+)'|github\.event\.(?:pull_request|issue|comment|sender)\.user\.(?:login|id)\s*==\s*'?([\w\[\]-]+)'?|github\.event\.sender\.(?:login|id)\s*==\s*'?([\w\[\]-]+)'?").find(cond)?;
    if crate::expr::or_branches(cond).len() > 1 {
        return None;
    }
    m.first_group().map(|s| s.to_string())
}

/// Whether the one account a job condition lets through ([`bot_only`]) is named only by who
/// caused the event (`github.actor`, `github.triggering_actor`, `github.event.sender`), with no
/// test of who wrote the item. On `pull_request_target` and `workflow_run` that is not the pull
/// request's author: a fork's author can have a bot (Dependabot in their fork) push to the branch
/// their pull request comes from, and the bot is then the actor of the event.
pub fn actor_only(cond: &str) -> bool {
    // a person's account cannot be made the actor by someone else; a bot's can
    bot_only(cond).map(|a| a.ends_with("[bot]") || matches!(a.as_str(), "49699333" | "41898282")).unwrap_or(false)
        && rx!(r"github\.(?:triggering_)?actor\s*==|github\.event\.sender\.(?:login|id)\s*==").is_match(cond)
        && !rx!(r"github\.event\.(?:pull_request|issue|comment)\.user\.(?:login|id)\s*==").is_match(cond)
}

/// Whether a job's `if:` is [`actor_only`] and still lets in `pull_request_target` or
/// `workflow_run` (of `events`, after its own `github.event_name` terms): then the test is no gate.
pub fn actor_gate_spoofable(cond: &str, events: &[String]) -> bool {
    actor_only(cond) && bot_spoofable_event(cond, events)
}

/// Can `pull_request_target` or `workflow_run` (of `events`) still start a job past `cond`, after
/// its `github.event_name == '...'` terms, and, for a condition of one branch, its `!=` terms?
fn bot_spoofable_event(cond: &str, events: &[String]) -> bool {
    let refused: Vec<String> = if crate::expr::or_branches(cond).len() <= 1 {
        crate::expr::requirements(cond)
            .iter()
            .filter_map(|t| rx!(r"^github\.event_name\s*!=\s*'([\w-]+)'$").find(t.trim()).and_then(|m| m.get(1)).map(|e| e.to_string()))
            .collect()
    } else {
        Vec::new()
    };
    events_allowed(cond, events).iter().any(|e| (e == "pull_request_target" || e == "workflow_run") && !refused.contains(e))
}

/// Whether an `environment:` written as an expression gives no environment (`''`) on a branch
/// where `github.actor` is a bot, on an event that a fork's author can make a bot cause: the
/// environment's reviewers then hold nothing for such a run.
pub fn env_skipped_for_bot(env: &str, cond: &str, events: &[String]) -> bool {
    env.contains("${{")
        && rx!(r"github\.(?:triggering_)?actor\s*!=\s*'[^']*\[bot\]'").is_match(env)
        && rx!(r#"\|\|\s*(?:''|"")\s*\}\}"#).is_match(env)
        && bot_spoofable_event(cond, events)
}

/// The note on a finding whose job only an `if:` of the kind [`actor_only`] keeps for one account.
pub const ACTOR_NOTE: &str = "The job's `if:` tests `github.actor` (who caused the event), not who wrote the pull request: on `pull_request_target` and `workflow_run` a fork's author can make a bot the actor (Dependabot pushing to the branch their pull request comes from), so the test is not counted as a check.";

/// What a `gh` command on this line reads that a pull request's author chose and the agent
/// rules' text sources leave out: its branch's name (`gh pr view --json headRefName`, `gh api
/// .../pulls/N --jq .head.ref`) or the names of the files it changes (`--json files`, `gh pr diff
/// --name-only`, `gh api .../pulls/N/files --jq '.[].filename'`). A filter that picks something
/// else (`.headRefOid`, `.number`) reads none of it.
pub fn gh_name_fetch(line: &str) -> Option<&'static str> {
    if !line.contains("gh ") || !rx!(r"\bgh\s+(?:pr\s|api\s)").is_match(line) {
        return None;
    }
    let what = |t: &str| -> Option<&'static str> {
        if rx!(r"headRefName|\.head\.(?:ref|label)\b|\bhead_ref\b").is_match(t) {
            Some("branch")
        } else if rx!(r"\bfiles\b|\bfilename\b|\.path\b").is_match(t) {
            Some("files")
        } else {
            None
        }
    };
    let filter = |rest: &str| rx!(r#"(?:--jq|-q|--template|-t)[= ]\s*("[^"]*"|'[^']*'|\S+)"#).find(rest).and_then(|m| m.get(1)).map(|f| f.to_string());
    if let Some(m) = rx!(r"\bgh\s+pr\s+(?:view|list)\b([^|;&\n]*)").find(line) {
        let rest = m.get(1).unwrap_or("");
        let fields = rx!(r"--json[= ]\s*(\S+)").find(rest).and_then(|j| j.get(1))?;
        return match filter(rest) {
            Some(f) => what(&f),
            None => what(fields),
        };
    }
    if rx!(r"\bgh\s+pr\s+diff\b[^|;&\n]*--name-only").is_match(line) {
        return Some("files");
    }
    if let Some(m) = rx!(r"\bgh\s+api\b([^|;&\n]*)").find(line) {
        let rest = m.get(1).unwrap_or("");
        let writes = rx!(r"(?:-X|--method)[= ]\s*(?i:post|patch|put|delete)|\s(?:-f|-F|--field|--raw-field|--input)\b").is_match(rest);
        if writes || !rx!(r"/pulls/[^\s/'\x22]+(?:/files)?(?:[?\s'\x22]|$)").is_match(rest) {
            return None;
        }
        // with no filter the whole pull request comes back as JSON, its text with it
        return filter(rest).and_then(|f| what(&f));
    }
    None
}

/// Outputs a `run:` script sets (`echo "name=..." >> "$GITHUB_OUTPUT"`) from what
/// [`gh_name_fetch`] reads, directly or through a variable set from it on an earlier line: the
/// output's name and what it holds.
pub fn gh_name_outputs(script: &str) -> Vec<(String, &'static str)> {
    // the variables held and the outputs found are capped, so a long script costs its length
    const KEEP: usize = 16;
    let mut vars: Vec<(String, &'static str)> = Vec::new();
    let mut out = Vec::new();
    for (_, l) in command_lines(script) {
        if !l.contains("GITHUB_OUTPUT") {
            if let Some(m) = rx!(r#"^\s*(?:export\s+|local\s+|readonly\s+)?([A-Za-z_]\w*)=["']?\$\("#).find(&l) {
                let name = m.get(1).unwrap_or("").to_string();
                vars.retain(|(v, _)| *v != name);
                if let Some(w) = gh_name_fetch(&l).filter(|_| !counts(&l)) {
                    if vars.len() == KEEP {
                        vars.remove(0);
                    }
                    vars.push((name, w));
                }
            }
            continue;
        }
        let Some(m) = rx!(r#"(?:^|[\s;'"])([A-Za-z_][\w-]*)=([^\n]*?)['"]?\s*>>\s*['"]?\$\{?GITHUB_OUTPUT"#).find(&l) else { continue };
        let (name, value) = (m.get(1).unwrap_or(""), m.get(2).unwrap_or(""));
        let held = gh_name_fetch(value).filter(|_| !counts(value)).or_else(|| {
            vars.iter().find(|(v, _)| names_var(value, v)).map(|(_, w)| *w)
        });
        if let Some(w) = held {
            out.push((name.to_string(), w));
            if out.len() == KEEP {
                break;
            }
        }
    }
    out
}

/// Does a line count what it reads rather than pass it on (`| wc -l`, `grep -c`, `| length`)?
fn counts(l: &str) -> bool {
    rx!(r"\|\s*wc\b|\bgrep\s+-\w*c|\blength\b|\btest\s|\[\[?\s").is_match(l)
}

/// Does `text` read the shell variable `name` (`$name`, `${name}`, `${name:-x}`)?
fn names_var(text: &str, name: &str) -> bool {
    text.match_indices('$').any(|(at, _)| {
        let rest = &text[at + 1..];
        let rest = rest.strip_prefix('{').unwrap_or(rest);
        rest.strip_prefix(name).map(|r| !r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')).unwrap_or(false)
    })
}

/// Does the line keep only safe characters of what it reads (`| tr -cd '[:digit:]'`, `tr -dc
/// 'a-zA-Z0-9_-'`): a class of letters, digits, `_`, `-` and `.`, everything else deleted?
pub fn tr_keeps_safe(l: &str) -> bool {
    rx!(r#"\btr\s+(?:-cd|-dc|-Cd|-dC|-c\s+-d|-d\s+-c)\s+['"]?([^'"\s)]+)"#).find(l).and_then(|m| m.get(1)).map(safe_chars).unwrap_or(false)
}

/// Is a character set (as `tr` or a bracket class writes it) only letters, digits, `_`, `-`, `.`?
pub fn safe_chars(c: &str) -> bool {
    let plain = c.replace("[:digit:]", "").replace("[:alpha:]", "").replace("[:alnum:]", "").replace("[:upper:]", "").replace("[:lower:]", "");
    let ch: Vec<char> = plain.chars().collect();
    let kind = |c: char| if c.is_ascii_digit() { 1 } else if c.is_ascii_lowercase() { 2 } else if c.is_ascii_uppercase() { 3 } else { 0 };
    let mut i = 0;
    while i < ch.len() {
        if i + 2 < ch.len() && ch[i + 1] == '-' {
            // a range: safe from a digit, lower or upper letter to one of the same kind (`A-z`
            // holds `[`, `\`, `^`, a backquote), or backwards, when it holds nothing
            let (lo, hi) = (ch[i], ch[i + 2]);
            if !(lo > hi || (kind(lo) != 0 && kind(lo) == kind(hi))) {
                return false;
            }
            i += 3;
            continue;
        }
        if !(ch[i].is_ascii_alphanumeric() || matches!(ch[i], '_' | '-' | '.')) {
            return false;
        }
        i += 1;
    }
    true
}

/// `name=${raw//[^CLASS]/}` with a CLASS of [`safe_chars`]: whatever else was in it is gone.
pub fn cut_to_safe(rest_after_name: &str) -> bool {
    rx!(r#"^="?\$\{\w+//\[\^((?:\[:\w+:\]|[^\]])*)\]/\}"#).find(rest_after_name).and_then(|m| m.get(1)).map(safe_chars).unwrap_or(false)
}

/// The note on code run from a checkout that actions/checkout v7 or later turns a fork away from.
pub const CHECKOUT_V7_NOTE: &str = "The checkout is actions/checkout v7 or later without `allow-unsafe-pr-checkout`, which turns away a fork's pull request under `pull_request_target` and `workflow_run`; a branch of this repository, pushed by someone with write access, still runs.";

/// The note on a pull request's code run on a self-hosted runner.
pub const SELF_HOSTED_NOTE: &str = "The job runs on a self-hosted runner: code run there can stay on the machine (a process, a changed tool, a planted credential) and reach every later job that runs on it, and the network it sits in, whatever this job's token allows.";

/// Whether a job's `runs-on` names a self-hosted runner: the `self-hosted` label, as a string,
/// in a list or under `labels:`.
pub fn self_hosted(runs_on: &[&str]) -> bool {
    // an expression counts only when every value it can give (each string after `&&`, and its
    // last) names the label: one branch may pick another runner for a fork
    let expr_self_hosted = |l: &str| {
        let lits: Vec<(usize, &str)> = rx!(r"'[^']*'").spans(l).into_iter().map(|(a, b)| (a, &l[a + 1..b - 1])).collect();
        let picked: Vec<&str> = lits
            .iter()
            .enumerate()
            .filter(|(i, (at, _))| *i + 1 == lits.len() || l[..*at].trim_end().ends_with("&&"))
            .map(|(_, (_, v))| *v)
            .collect();
        picked.len() >= 2 && picked.iter().all(|v| self_hosted(&[v]))
    };
    runs_on.iter().any(|l| l.contains("${{") && expr_self_hosted(l))
        || runs_on.iter().filter(|l| !l.contains("${{")).any(|l| l.split(|c: char| c == ',' || c.is_whitespace() || c == '[' || c == ']' || c == '"' || c == '\'').any(|w| w.eq_ignore_ascii_case("self-hosted")))
}

/// A job's name, or the file of the reusable workflow it calls, that says it decides who may go
/// on: an approval, a gate, a permission or actor check.
pub fn gate_name(name: &str) -> bool {
    rx!(r"(?i)approv|\bgate\b|[-_]gate|gate[-_]|permission|authori[sz]|trusted|member(?:ship)?\b|check[-_]?(?:actor|user|perm|access|auth|contributor|member)|verify[-_]?(?:actor|user|author)|\ballow").is_match(name)
}

/// Actions known to run one of their inputs as a script: (action, input, comment marker).
pub const CODE_INPUTS: &[(&str, &str, &str)] = &[
    ("nick-fields/retry", "command", "#"),
    ("nick-invision/retry", "command", "#"),
    ("wandalen/wretry.action", "command", "#"),
    ("appleboy/ssh-action", "script", "#"),
    ("azure/powershell", "inlinescript", "#"),
    ("azure/cli", "inlinescript", "#"),
    ("jannekem/run-python-script-action", "script", "#"),
    ("addnab/docker-run-action", "run", "#"),
    ("mathiasvr/command-output", "run", "#"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn names(body: &str) -> Vec<String> {
        value_refs(body).into_iter().map(|(r, _)| r).collect()
    }

    #[test]
    fn only_values_that_are_the_text() {
        assert_eq!(names(" github.event.issue.title "), ["github.event.issue.title"]);
        assert!(names(" contains(github.event.comment.body, '/deploy') ").is_empty());
        assert!(names("github.event.issue.title == 'x'").is_empty());
        assert!(names("!github.event.pull_request.head.ref").is_empty());
        assert!(names("startsWith(github.head_ref, 'release/')").is_empty());
        assert_eq!(names("github.event.pull_request && 'pr' || github.head_ref"), ["github.head_ref"]);
        assert_eq!(names("github.event.issue.title || 'none'"), ["github.event.issue.title"]);
        assert_eq!(names("format('{0}-{1}', github.head_ref, github.run_id)"), ["github.head_ref", "github.run_id"]);
        assert_eq!(value_refs("toJSON(github.event.issue.body)"), [("github.event.issue.body".to_string(), true)]);
        assert!(names("contains(github.event.pull_request.labels.*.name, 'ok') && 'yes' || 'no'").is_empty());
        assert_eq!(names("fromJSON(steps.a.outputs.list).title"), ["steps.a.outputs.list"]);
    }

    #[test]
    fn here_documents_and_comments_hold_one_line() {
        let s = "cat <<'EOF' > a.md\n${{ x }}\nEOF\necho ${{ x }}\n# ${{ x }}\ncat <<EOF\n${{ x }}\nEOF";
        assert_eq!(shut_lines(s, "#"), [false, true, true, false, true, false, false, false]);
    }

    #[test]
    fn commands_that_run_the_checkout() {
        assert!(runs_workspace_code("npm ci", None).is_some());
        assert!(runs_workspace_code("sudo -E ./ci/install.sh x86_64", None).is_some());
        assert!(runs_workspace_code("sudo -E apt-get install -y jq", None).is_none());
        assert!(runs_workspace_code("npm ci --ignore-scripts", None).is_none());
        assert!(runs_workspace_code("npm install -g some-cli", None).is_none());
        assert!(runs_workspace_code("npm install --no-audit", None).is_some());
        assert!(runs_workspace_code("echo \"npm install\"", None).is_none());
        assert!(runs_workspace_code("cd pr && yarn install", Some("pr")).is_some());
        assert!(runs_workspace_code("yarn install", Some("pr")).is_none());
        assert!(runs_workspace_code("node tools/compare.js pr/dist", Some("pr")).is_none());
        assert!(runs_workspace_code("bash pr/build.sh", Some("pr")).is_some());
        assert!(runs_workspace_code("make -C pr test", Some("pr")).is_some());
        assert!(runs_workspace_code("pip install -e .", None).is_some());
        assert!(runs_workspace_code("pip install requests", None).is_none());
        assert!(runs_workspace_code("bash scripts/build.sh", None).is_some());
        assert!(runs_workspace_code("bash /tmp/x.sh", None).is_none());
        assert!(runs_workspace_code("./gradlew build", None).is_some());
        assert!(runs_workspace_code("make test", None).is_some());
        assert!(runs_workspace_code("git log --format=make", None).is_none());
        assert!(runs_workspace_code("sudo make install", None).is_some());
    }

    #[test]
    fn sanitizers_and_gates() {
        let ls = |s: &str| s.lines().map(|l| l.to_string()).collect::<Vec<_>>();
        let a = ls("const slug = issue.title\n  .toLowerCase()\n  .replace(/[^a-z0-9\\s-]/g, '')\n  .replace(/\\s+/g, '-')\nconst x = 1");
        assert!(js_sanitized(&a, 0));
        let b = ls("const slug = issue.title\n  .replace(/[^a-z0-9\\s-]/g, '')\nconst x = 1");
        assert!(!js_sanitized(&b, 0));
        let c = ls("const slug = issue.title.replace(/[^a-z0-9-]/, '')");
        assert!(!js_sanitized(&c, 0));
        let d = ls("const regex = /^\\/go to ([a-zA-Z\\d\\/\\.\\-\\_]+)/;\nlet m = regex.exec(context.payload.comment.body);");
        assert!(js_sanitized(&d, 1));
        let e = ls("const regex = /^\\/go to (.+)/;\nlet m = regex.exec(context.payload.comment.body);");
        assert!(!js_sanitized(&e, 1));
        let f = ls("const m = context.payload.comment.body.match(/^\\/go ([\\w.-]+)$/)");
        assert!(js_sanitized(&f, 0));
        assert!(env_line_is_test("          GO: ${{ contains(fromJSON(env.list), github.event.sender.login) && github.event.comment.body == '/go' }}", "GO"));
        assert!(!env_line_is_test("          GO: ${{ contains(fromJSON(env.list), github.event.sender.login) && github.event.comment.body }}", "GO"));
        assert!(!env_line_is_test("          GO: x ${{ github.event.comment.body == '/go' }}", "GO"));
        assert!(refuses_forks("H=$(gh api x -q .head.repo.full_name)\nif [ \"$H\" != \"${{ github.repository }}\" ]; then\n  echo no\n  exit 1\nfi"));
        assert!(!refuses_forks("if [ \"$HEAD_REPO\" != \"$GITHUB_REPOSITORY\" ]; then\n  echo fork\nfi\nexit 1"));
        assert_eq!(author_list_output("if ! grep -qx \"$PR_AUTHOR\" allowed.txt; then\n  echo \"go=false\" >> \"$GITHUB_OUTPUT\"\n  exit 0\nfi"), Some(("go".to_string(), None)));
        // the side that turns the author away has to be the one of someone not on the list
        assert_eq!(author_list_output("if grep -qx \"$PR_AUTHOR\" allowed.txt; then\n  echo \"go=false\" >> \"$GITHUB_OUTPUT\"\n  exit 0\nfi"), None);
        assert_eq!(author_list_output("if [ \"$author\" != \"solo\" ]; then\n  echo \"go=false\" >> \"$GITHUB_OUTPUT\"\n  exit 0\nfi"), Some(("go".to_string(), Some("solo".to_string()))));
        // the fork's side of the test is the one that stops the job
        assert!(!refuses_forks("if [ \"$HEAD_REPO\" == \"$GITHUB_REPOSITORY\" ]; then\n  echo same; exit 1\nfi"));
        assert!(refuses_forks("if [ \"$HEAD_REPO\" == \"$GITHUB_REPOSITORY\" ]; then\n  echo same\nelse\n  exit 1\nfi"));
        assert!(refuses_forks("const baseRepo = `${context.repo.owner}/${context.repo.repo}`;\nconst headRepo = pr.data.head.repo ? pr.data.head.repo.full_name : null;\nif (headRepo !== baseRepo) {\n  const body = [\n    'no',\n  ].join('\\n');\n  await post(body);\n  core.setFailed('fork');\n  return;\n}"));
        assert!(refuses_forks("IS_FORK=$(gh pr view 1 --json isCrossRepository -q .isCrossRepository)\nif [ \"$IS_FORK\" = \"true\" ]; then exit 1; fi"));
        assert!(!refuses_forks("IS_FORK=$(gh pr view 1 --json isCrossRepository -q .isCrossRepository)\nif [ \"$IS_FORK\" = \"false\" ]; then exit 1; fi"));
        // a permission lookup holds when the side without write access is the one that stops
        assert_eq!(strict_check("p=$(gh api x --jq .permission)\nif [ \"$p\" != \"admin\" ]; then exit 1; fi"), Some(true));
        assert_eq!(strict_check("p=$(gh api x --jq .permission)\nif [ \"$p\" == \"none\" ]; then exit 1; fi"), Some(false));
        assert_eq!(strict_check("const allowed = ['admin', 'write'];\nif (!allowed.includes(level)) {\n  throw new Error('no');\n}"), Some(true));
        assert_eq!(strict_check("if (allowed.includes(level)) throw new Error(`no ${level}`);\nconst allowed = ['admin'];"), Some(false));
        assert_eq!(strict_check("gh api x --jq .permission | grep -qE '^(admin|write)$' || exit 1"), Some(true));
        assert_eq!(strict_check("echo ok"), None);
        assert_eq!(strip_comments("echo fork # exit 1\nexit 2 # done\necho '#x' \"a # b\" ${#v}", true), "echo fork \nexit 2 \necho '#x' \"a # b\" ${#v}");
        assert_eq!(strip_comments("fail(); // core.setFailed('x')\nconst u = 'https://x//y';", false), "fail(); \nconst u = 'https://x//y';");
        assert!(!stops_job(&strip_comments("echo fork # exit 1", true)));
        let ev = vec!["pull_request_target".to_string()];
        assert_eq!(strip_comments("cat > g.sh <<'EOS'\nexit 1\nEOS\necho ok", true), "cat > g.sh <<'EOS'\n\n\necho ok");
        assert_eq!(step_if_holds("", &Default::default(), &ev, &Default::default()), Some(true));
        assert_eq!(step_if_holds("${{ github.event_name == 'pull_request_target' }}", &Default::default(), &ev, &Default::default()), Some(true));
        assert_eq!(step_if_holds("github.event_name == 'push'", &Default::default(), &ev, &Default::default()), None);
        assert_eq!(step_if_holds("github.event.comment.user.login == 'nobody'", &Default::default(), &ev, &Default::default()), None);
        assert_eq!(step_if_holds("steps.f.outputs.should_run == 'true'", &Default::default(), &ev, &Default::default()), Some(false));
        assert_eq!(step_if_holds("inputs.pull-request != ''", &Default::default(), &ev, &Default::default()), Some(false));
        let fo: std::collections::HashSet<String> = ["steps.pr.outputs.is_fork".to_string()].into_iter().collect();
        assert_eq!(step_if_holds("steps.pr.outputs.is_fork != 'true'", &Default::default(), &ev, &fo), None);
        assert_eq!(step_if_holds("steps.pr.outputs.is_fork == 'true'", &Default::default(), &ev, &fo), Some(true));
        assert_eq!(step_if_holds("steps.pr.outputs.is_fork == 'true'", &Default::default(), &ev, &Default::default()), Some(false));
        let prt = vec!["pull_request_target".to_string()];
        let ic = vec!["issue_comment".to_string()];
        let st = vec![("meta".to_string(), "echo \"is_fork=${{ github.event.pull_request.head.repo.fork }}\" >> $GITHUB_OUTPUT".to_string())];
        assert!(fork_outputs(&st, &prt).contains("steps.meta.outputs.is_fork"));
        assert!(fork_outputs(&st, &ic).is_empty());
        let both = vec!["pull_request_target".to_string(), "issue_comment".to_string()];
        assert!(fork_outputs(&st, &both).is_empty());
        assert_eq!(events_allowed("github.event_name == 'pull_request_target' && x", &both), prt);
        let env = vec![("meta".to_string(), "echo \"is_fork=$HEAD_FORK\" >> $GITHUB_OUTPUT\nHEAD_FORK: ${{ github.event.pull_request.head.repo.fork }}".to_string())];
        assert!(fork_outputs(&env, &prt).contains("steps.meta.outputs.is_fork"));
        let typo = vec![("meta".to_string(), "echo \"is_fork=$HEAD_FROK\" >> $GITHUB_OUTPUT\nHEAD_FORK: ${{ github.event.pull_request.head.repo.fork }}".to_string())];
        assert!(fork_outputs(&typo, &prt).is_empty());
        let comment = vec![("meta".to_string(), "# was: ${{ github.event.pull_request.head.repo.fork }}\necho \"is_fork=false\" >> $GITHUB_OUTPUT".to_string())];
        assert!(fork_outputs(&comment, &prt).is_empty());
        let tested = vec![("pr".to_string(), "D=$(gh api repos/o/r/pulls/1)\nif [ \"$(echo \"$D\" | jq -r .head.repo.full_name)\" != o/r ]; then\n  echo \"is_fork=true\" >> $GITHUB_OUTPUT\nfi".to_string())];
        assert!(fork_outputs(&tested, &ic).contains("steps.pr.outputs.is_fork"));
        let side = |t: &str| fork_outputs(&[("pr".to_string(), t.to_string())], &prt).contains("steps.pr.outputs.is_fork");
        let h = "${{ github.event.pull_request.head.repo.full_name }}";
        assert!(side(&format!("if [ \"{h}\" != \"$GITHUB_REPOSITORY\" ]; then\n  echo \"is_fork=true\" >> $GITHUB_OUTPUT\nfi")));
        assert!(!side(&format!("if [ \"{h}\" == \"$GITHUB_REPOSITORY\" ]; then\n  echo \"is_fork=true\" >> $GITHUB_OUTPUT\nfi")));
        assert!(!side(&format!("if [ \"{h}\" != \"$GITHUB_REPOSITORY\" ]; then\n  echo fork\nelse\n  echo \"is_fork=true\" >> $GITHUB_OUTPUT\nfi")));
        assert!(side(&format!("if [ \"{h}\" == \"$GITHUB_REPOSITORY\" ]; then\n  echo \"is_fork=false\" >> $GITHUB_OUTPUT\nelse\n  echo \"is_fork=true\" >> $GITHUB_OUTPUT\nfi")));
        assert!(!side(&format!("if [ \"{h}\" != \"$GITHUB_REPOSITORY\" ]; then\n  echo fork\nfi\necho \"is_fork=false\" >> $GITHUB_OUTPUT")));
        assert!(!side("if (context.payload.pull_request.head.repo.full_name === `${context.repo.owner}/${context.repo.repo}`) {\n  core.setOutput('is_fork', 'true')\n}"));
        assert!(side("if (context.payload.pull_request.head.repo.full_name !== `${context.repo.owner}/${context.repo.repo}`) {\n  core.setOutput('is_fork', 'true')\n}"));
        let named = vec![("meta".to_string(), "echo \"is_fork=${{ contains(github.event.comment.body, 'x') }}\" >> $GITHUB_OUTPUT".to_string())];
        assert!(fork_outputs(&named, &prt).is_empty());
        assert_eq!(step_if_holds("success() && contains(github.event.comment.body, '/go')", &job_requirements("contains(github.event.comment.body, '/go')"), &ev, &Default::default()), Some(true));
        assert!(every_branch_requires("needs.check.outputs.ok == 'true' && x", "needs.check.outputs.ok"));
        assert!(!every_branch_requires("needs.check.outputs.ok == 'true' || startsWith(github.event.comment.body, '/force')", "needs.check.outputs.ok"));
        assert!(fixed_lookup("gh api repos/$R/collaborators/someone/permission"));
        assert_eq!(env_write_name("FOO=1; echo \"X=$(cat f)\" >> $GITHUB_ENV"), Some("X"));
        assert_eq!(env_write_name("echo \"PR=$(cat f)\" >> \"$GITHUB_ENV\""), Some("PR"));
        assert_eq!(env_write_name("cat f >> $GITHUB_ENV"), None);
        assert_eq!(checked_files("if ! [[ \"$(cat pr.txt)\" =~ ^[0-9]+$ ]]; then exit 1; fi"), vec![("pr.txt".to_string(), 0)]);
        assert_eq!(checked_files("x=1\n[[ \"$(cat pr.txt)\" =~ ^[0-9]+$ ]] || exit 1"), vec![("pr.txt".to_string(), 1)]);
        assert_eq!(checked_files("if [[ \"$(cat pr.txt)\" =~ ^[0-9]+$ ]]; then\n  echo ok\nelse\n  exit 1\nfi").len(), 1);
        assert!(checked_files("if ! [[ \"$(cat pr.txt)\" =~ ^.*$ ]]; then exit 1; fi").is_empty());
        assert!(checked_files("[[ \"$(cat pr.txt)\" =~ ^[0-9]+$ ]] && echo ok").is_empty());
        // the stop on the side where it is a number lets everything else through
        assert!(checked_files("if [[ \"$(cat pr.txt)\" =~ ^[0-9]+$ ]]; then exit 1; fi").is_empty());
        assert!(checked_files("[[ \"$(cat pr.txt)\" =~ ^[0-9]+$ ]] && exit 1").is_empty());
        assert!(checked_files("[[ \"$(cat pr.txt)\" =~ ^[[:alnum:][:space:]=_/]+$ ]] || exit 1").is_empty());
        assert!(checked_files("[[ \"$(cat pr.txt)\" =~ ^[[:print:]]+$ ]] || exit 1").is_empty());
        assert!(checked_files("[[ \"$(cat pr.txt)\" =~ ^\\s*[0-9]+$ ]] || exit 1").is_empty());
        assert_eq!(checked_files("[[ \"$(cat b.txt)\" =~ ^[[:alnum:]._/-]+$ ]] || exit 1").len(), 1);
        assert!(checked_files("[[ \"$(cat pr.txt)\" =~ ^[0-9]+|none$ ]] || exit 1").is_empty());
        assert_eq!(checked_files("[[ \"$(cat pr.txt)\" =~ ^([0-9]+|none)$ ]] || exit 1").len(), 1);
        // in a function or a subshell the stop ends that, not the job
        assert!(checked_files("check() { [[ \"$(cat pr.txt)\" =~ ^[0-9]+$ ]] || exit 1; }").is_empty());
        assert!(checked_files("( [[ \"$(cat pr.txt)\" =~ ^[0-9]+$ ]] || exit 1 )").is_empty());
        assert!(checked_files("check() {\n  [[ \"$(cat pr.txt)\" =~ ^[0-9]+$ ]] || exit 1\n}").is_empty());
        assert_eq!(checked_files("f() {\n  echo\n}\n[[ \"$(cat pr.txt)\" =~ ^[0-9]+$ ]] || exit 1").len(), 1);
        assert!(!fixed_lookup("gh api repos/$R/collaborators/$GITHUB_ACTOR/permission"));
        assert!(!fixed_lookup("gh api repos/$R/collaborators/${{ github.actor }}/permission"));
        assert_eq!(strict_check("if (!['admin', 'write'].includes(p) && !override) {\n  core.setFailed('no');\n  return;\n}"), Some(false));
        assert_eq!(strict_check("p=$(gh api x --jq .permission)\nif [ \"$p\" != \"admin\" ] && [ \"$p\" != \"write\" ]; then exit 1; fi"), Some(true));
        assert_eq!(strict_check("p=$(gh api x --jq .permission)\nif [ \"$GITHUB_EVENT_NAME\" = \"issue_comment\" ] && [ \"$p\" != \"admin\" ]; then exit 1; fi"), Some(true));
        assert!(!turns_away_untrusted("if ! grep -qx \"$GITHUB_ACTOR\" .github/trusted.txt && [ \"$SKIP\" != 1 ]; then\n  exit 0\nfi"));
        assert!(turns_away_untrusted("if [ \"$GITHUB_ACTOR\" != \"a\" ] && [ \"$GITHUB_ACTOR\" != \"b\" ]; then\n  exit 0\nfi"));
        assert_eq!(author_list_output("if ! grep -qx \"$PR_AUTHOR\" allowed.txt && [ -z \"$FORCE\" ]; then\n  echo \"go=false\" >> \"$GITHUB_OUTPUT\"\n  exit 0\nfi"), None);
        assert!(!refuses_forks("const isFork = pr.head.repo.full_name !== pr.base.repo.full_name;\nif (isFork) {\n  if (!trusted) {\n    core.setFailed('no');\n    return;\n  }\n}"));
        assert!(!refuses_forks("const isFork = !pr.head.repo || pr.head.repo.full_name !== pr.base.repo.full_name;\ncore.setFailed('x');"));
        assert!(turns_away_untrusted("if ! grep -qx \"$GITHUB_ACTOR\" .github/trusted.txt; then\n  exit 0\nfi"));
        assert!(!turns_away_untrusted("if grep -qx \"$GITHUB_ACTOR\" .github/trusted.txt; then\n  exit 0\nfi"));
        assert!(refuses_forks("is_fork=$(jq -r '.head.repo.fork' <<<\"$pr\")\nif [ \"$is_fork\" = \"true\" ]; then\n  gh pr comment x\n  exit 1\nfi"));
        assert!(refuses_forks("const isFork = !pr.data.head.repo || pr.data.head.repo.full_name !== pr.data.base.repo.full_name;\nif (isFork) {\n  core.setFailed('fork');\n  return;\n}"));
        assert!(refuses_forks("if (pr.head.repo.full_name !== `${context.repo.owner}/${context.repo.repo}`) {\n  throw new Error('no');\n}"));
        assert!(!refuses_forks("const isFork = pr.head.repo.full_name !== pr.base.repo.full_name;\nif (isFork && !pr.maintainer_can_modify) {\n  core.setFailed('no');\n  return;\n}"));
        assert!(refuses_forks("const isFork = pr.head.repo.full_name !== pr.base.repo.full_name;\nif (isFork || !ok) {\n  core.setFailed('no');\n  return;\n}"));
        assert!(!refuses_forks("if [ \"$HEAD_REPO\" == \"$GITHUB_REPOSITORY\" ] || [ \"$OK\" = 1 ]; then\n  echo go\nelse\n  exit 1\nfi"));
        assert!(refuses_forks("[ \"$HEAD_REPO\" == \"$GITHUB_REPOSITORY\" ] || exit 1"));
        assert!(refuses_forks("if [ \"$GITHUB_EVENT_NAME\" = \"pull_request_target\" ] && [ \"$HEAD_REPO\" != \"$GITHUB_REPOSITORY\" ]; then\n  exit 1\nfi"));
        assert!(refuses_forks("jq -e '.head.repo.full_name == env.GITHUB_REPOSITORY' <<< \"${pr}\" > /dev/null || {\n  echo no; exit 1;\n}"));
        assert!(turns_away_untrusted("[[ \" $TRUSTED \" =~ \" $GITHUB_ACTOR \" ]] || exit 0"));
        assert_eq!(strict_check("const allowed = ['admin', 'write'].includes(level.permission);\nif (!allowed) {\n  core.setFailed('no');\n  return;\n}"), Some(true));
        assert!(if_refuses_forks("${{ !cancelled() && !(github.event_name == 'pull_request_target' && github.event.pull_request.head.repo.fork) }}"));
        assert!(if_refuses_forks("github.event.pull_request.head.repo.full_name == github.repository"));
        assert!(!if_refuses_forks("github.event.pull_request.head.repo.fork"));
        assert!(!if_refuses_forks("github.event.pull_request.head.repo.full_name == github.repository || contains(github.event.pull_request.labels.*.name, 'ok')"));
        assert!(!if_refuses_forks("vars.X != '' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)"));
        assert!(runs_workspace_code("python3 - <<'PY'", None).is_some() && runs_workspace_code("python3 -c 'import x'", None).is_some());
        assert!(runs_workspace_code("python3 -I - <<'PY'", None).is_none() && runs_workspace_code("python3 -c 'import x' incoming/a", Some("incoming")).is_none());
        assert!(runs_workspace_code("cd incoming && python3 -", Some("incoming")).is_some() && runs_workspace_code("bunx tool --dir incoming", Some("incoming")).is_none());
        assert!(runs_workspace_code("bunx \"@x/y@1\" ci", None).is_some() && runs_workspace_code("npx eslint .", None).is_some());
        assert_eq!(cd_target("  cd \"./incoming/\"").as_deref(), Some("incoming"));
        assert!(mechanical_label("rebase") && mechanical_label("auto-rebase") && !mechanical_label("safe to test"));
    }

    #[test]
    fn non_ascii_expressions() {
        assert_eq!(crate::expr::split_top("a || é", "||"), vec!["a".to_string(), "é".to_string()]);
        assert_eq!(crate::expr::split_top("中文.body", "||"), vec!["中文.body".to_string()]);
        let _ = value_refs("中文.body");
        let _ = value_refs("github.event.issue.title || 'é' && é");
        assert!(ref_names_head("${{ é }}é${{ github.event.pull_request.head.sha }}", &[]));
    }

    #[test]
    fn grep_cut() {
        let l = "          USERNAME=$(jq -r '.issue.body' \"$GITHUB_EVENT_PATH\" | grep -o '@[a-zA-Z0-9_-]\\+' | head -n 1)";
        assert!(grep_narrowed(l, "USERNAME"));
        assert!(!grep_narrowed(l, "OTHER"));
        assert!(!grep_narrowed("X=$(echo \"$B\" | grep -o '[^ ]*')", "X"));
        assert!(!grep_narrowed("X=$(echo \"$B\" | grep -oE 'v.*')", "X"));
        assert!(grep_narrowed("  arch=\"$(echo \"$B\" | grep -oE 'arch=(910|950|both)' | head -1)\"", "arch"));
        assert!(!grep_narrowed("  arch=\"$(echo \"$B\" | grep -oE 'arch=(9.0|both)' | head -1)\"", "arch"));
    }

    #[test]
    fn enum_fields() {
        let s = "phase=\"$(jq -r 'if .merged then \"merged\" else .state end' pr.json)\"\nbody=$(jq -r '.body' pr.json)\n";
        assert!(enum_var(s, "phase"));
        assert!(!enum_var(s, "body"));
        assert!(!enum_var(s, "other"));
        assert!(enum_var("H=$(echo \"$D\" | jq -r '.head.ref')", "H") && !enum_var("H=$(echo \"$D\" | jq -r '.head.body')", "H"));
    }

    #[test]
    fn pull_request_checkouts() {
        let lines = |s: &str| command_lines(s);
        assert_eq!(runs_workspace_code("PR=`cat ./NR`", None), None);
        assert_eq!(runs_workspace_code("bash ../trusted/hooks/gate.sh --owed x", None), None);
        assert_eq!(pr_checkout_line(&lines("git fetch origin refs/pull/7/head:pr-head\nBASE=$(git merge-base origin/main pr-head)")), None);
        assert!(checked_var("if ! [[ \"${pr_number}\" =~ ^[0-9]+$ ]]; then exit 1; fi", "pr_number"));
        assert!(!checked_var("[[ \"$t\" =~ ^v.*$ ]]", "t"));
        assert!(run_not_pr("github.event_name == 'workflow_dispatch' || (github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'release')"));
        assert!(!run_not_pr("github.event.workflow_run.event == 'pull_request'"));
        assert!(base_name("BASE_REF") && base_name("head_repo") && !base_name("head_ref"));
        assert!(flattened_var("  where=$(oneline \"$(printf x)\")", "where"));
        assert!(!flattened_var("where=$(jq -r .body f)", "where"));
        assert!(flattened_var("M=${RAW//[^a-zA-Z0-9\\-\\.]/}", "M"));
        assert!(gate_name("check-membership") && gate_name("check_auth"));
        assert!(checkout_blocks_forks("actions/checkout@v7", "") && !checkout_blocks_forks("actions/checkout@v7", "true") && !checkout_blocks_forks("actions/checkout@v4", "") && !checkout_blocks_forks("actions/checkout@3d3c42e5", ""));
        assert!(flattened_var("C=$(gh pr view 1 --json commits -q '.commits[].oid' | tr '\\n' ' ')", "C"));
        assert_eq!(pr_checkout_line(&lines("gh pr checkout 7\nmake")), Some(0));
        assert_eq!(pr_checkout_line(&lines("PR_HEAD=$(gh pr view 7 --json headRefName -q .headRefName)\ngit fetch origin \"$PR_HEAD\"\ngit checkout \"$PR_HEAD\"")), None);
        assert_eq!(pr_checkout_line(&lines("PR_HEAD=$(gh pr view 7 --json headRefOid -q .headRefOid)\ngit fetch origin \"$PR_HEAD\"\ngit checkout \"$PR_HEAD\"")), Some(2));
        assert_eq!(pr_checkout_line(&lines("PR_HEAD=$(gh pr view 7 --json headRefName -q .headRefName)\ngit remote add fork \"$URL\"\ngit fetch fork \"$PR_HEAD\"\ngit checkout \"$PR_HEAD\"")), Some(3));
        assert_eq!(pr_checkout_line_env(&lines("git fetch origin \"+refs/heads/$HEAD_REF:refs/remotes/origin/$HEAD_REF\"\ngit checkout \"$HEAD_REF\""), &[("HEAD_REF".to_string(), "${{ github.head_ref }}".to_string())]), None);
        assert_eq!(pr_checkout_line(&lines("git fetch origin pull/7/head:pr-head\ngit diff main...pr-head")), None);
        assert_eq!(pr_checkout_line(&lines("git fetch origin pull/${N}/head:${LOCAL}\ngit checkout ${LOCAL}")), Some(1));
        assert_eq!(pr_checkout_line(&lines("git fetch origin \"+refs/pull/$N/head:refs/heads/review\"\ngit switch review")), Some(1));
        assert_eq!(pr_checkout_line(&lines("git fetch origin pull/${N}/head:${LOCAL}\ngit checkout main")), None);
        assert_eq!(pr_checkout_line(&lines("NAME=\"${BASE}-${N}\";\ngit fetch origin pull/${N}/head:${NAME};\ngit checkout $NAME;")), Some(2));
        assert_eq!(pr_checkout_line(&lines("git fetch origin +refs/pull/7/head\ngit checkout FETCH_HEAD -- spec.emu img/")), None);
        assert_eq!(pr_checkout_line(&lines("git fetch origin pull/7/head\ngit checkout FETCH_HEAD")), Some(1));
        assert_eq!(pr_checkout_line(&lines("git fetch origin pull/7/head:pr\ngit fetch origin main\ngit checkout -f FETCH_HEAD")), None);
        assert!(ref_names_head("${{ github.event.pull_request.head.sha }}", &["pull_request_target"]));
        assert!(!ref_names_head("${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.event.pull_request.base.sha }}", &["pull_request_target"]));
        assert!(ref_names_head("refs/pull/${{ github.event.number }}/merge", &["pull_request_target"]));
        assert!(textless_name("pr_number") && textless_name("head_sha") && textless_name("SUBMISSION_ID") && !textless_name("branch") && !textless_name("title"));
        assert_eq!(bot_only("github.actor == 'renovate[bot]'").as_deref(), Some("renovate[bot]"));
        assert_eq!(bot_only("github.event.issue.state == 'open' && github.event.issue.user.id == 42").as_deref(), Some("42"));
        assert_eq!(bot_only("github.actor == 'a' || github.event_name == 'push'"), None);
        assert!(actor_only("github.actor == 'dependabot[bot]'") && actor_only("${{ github.triggering_actor == 'renovate[bot]' }}"));
        assert!(!actor_only("github.actor == 'dependabot[bot]' && github.event.pull_request.user.login == 'dependabot[bot]'"));
        assert!(!actor_only("github.event.pull_request.user.login == 'dependabot[bot]'"));
        assert_eq!(gh_name_fetch("B=$(gh pr view 7 --json headRefName --jq .headRefName)"), Some("branch"));
        assert_eq!(gh_name_fetch("S=$(gh pr view 7 --json headRefName,headRefOid -q .headRefOid)"), None);
        assert_eq!(gh_name_fetch("gh api repos/o/r/pulls/7/files --jq '.[].filename'"), Some("files"));
        assert_eq!(gh_name_fetch("gh api repos/o/r/pulls/7 --jq .head.sha"), None);
        assert_eq!(gh_name_fetch("gh pr diff 7 --name-only"), Some("files"));
        assert_eq!(gh_name_outputs("B=$(gh pr view 7 --json headRefName -q .headRefName)\necho \"branch=$B\" >> \"$GITHUB_OUTPUT\""), vec![("branch".to_string(), "branch")]);
        assert_eq!(gh_name_outputs("echo \"files=$(gh pr diff 7 --name-only | tr '\\n' ' ')\" >> $GITHUB_OUTPUT"), vec![("files".to_string(), "files")]);
        assert!(gh_name_outputs("N=$(gh pr view 7 --json files --jq '.files | length')\necho \"n=$N\" >> $GITHUB_OUTPUT").is_empty());
        assert!(gh_name_outputs("B=$(gh pr view 7 --json headRefName -q .headRefName)\necho \"ok=$BX\" >> $GITHUB_OUTPUT").is_empty());
        assert!(tr_keeps_safe("pr=$(cat f | tr -cd '[:digit:]')") && tr_keeps_safe("x=$(cat f | tr -dc 'a-zA-Z0-9_-')") && !tr_keeps_safe("x=$(cat f | tr -d '\\n')") && !tr_keeps_safe("x=$(cat f | tr -cd '[:print:]')"));
        assert!(var_checked("PR=$(cat f)\n[[ \"$PR\" =~ ^[0-9]+$ ]] || exit 1", "PR"));
        assert!(var_checked("if ! [[ \"${PR}\" =~ ^pr-[0-9]+$ ]]; then\n  exit 1\nfi", "PR"));
        assert!(!var_checked("if [[ \"$PR\" =~ ^[0-9]+$ ]]; then\n  echo bad\n  exit 1\nfi", "PR"));
        assert!(!var_checked("[[ \"$PR\" =~ ^.+$ ]] || exit 1", "PR"));
        assert!(self_hosted(&["self-hosted"]) && self_hosted(&["[self-hosted, linux]"]) && self_hosted(&["Self-Hosted", "x64"]) && !self_hosted(&["ubuntu-latest"]) && !self_hosted(&["my-self-hosted-pool"]));
        assert!(!self_hosted(&["${{ github.event.pull_request.head.repo.fork && 'ubuntu-latest' || 'self-hosted' }}"]));
        assert!(self_hosted(&["${{ fromJSON(contains(fromJSON(needs.a.outputs.b || '[]'), matrix.s) && '[\"self-hosted\",\"big\"]' || '[\"self-hosted\",\"small\"]') }}"]));
        assert!(!self_hosted(&["${{ matrix.os }}"]) && !self_hosted(&["${{ inputs.big && 'self-hosted' || 'ubuntu-latest' }}"]));
        assert!(!actor_only("github.actor == 'maintainer-alice'") && actor_only("github.event.sender.id == 49699333"));
        let ev = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(actor_gate_spoofable("github.actor == 'dependabot[bot]'", &ev(&["pull_request_target"])));
        assert!(!actor_gate_spoofable("github.event_name == 'issue_comment' && github.actor == 'a[bot]'", &ev(&["pull_request_target", "issue_comment"])));
        assert!(!actor_gate_spoofable("github.actor == 'dependabot[bot]'", &ev(&["push"])));
        assert!(!actor_gate_spoofable("github.event_name != 'pull_request_target' && github.actor == 'a[bot]'", &ev(&["pull_request_target", "issue_comment"])));
        assert!(env_skipped_for_bot("${{ github.actor != 'dependabot[bot]' && 'review' || '' }}", "", &ev(&["pull_request_target"])));
        assert!(!env_skipped_for_bot("${{ github.actor != 'dependabot[bot]' && 'review' || 'review-bots' }}", "", &ev(&["pull_request_target"])));
        assert!(cut_to_safe("=${RAW//[^0-9]/}") && cut_to_safe("=\"${RAW//[^[:alnum:]_-]/}\""));
        assert!(!cut_to_safe("=${RAW//[^[:print:]]/}") && !cut_to_safe("=${RAW//[^a-z$();|]/}") && !cut_to_safe("=${RAW//[^.-z]/}"));
        assert!(!cut_to_safe("=${RAW//[^A-z]/}") && !cut_to_safe("=${RAW//[^0-z]/}") && !tr_keeps_safe("x=$(cat f | tr -cd 'A-z')"));
        assert!(tr_keeps_safe("x=$(cat f | tr -dc 'a-zA-Z0-9._-')") && cut_to_safe("=${RAW//[^a-zA-Z0-9_-.]/}"));
        // a long script's variables and outputs are capped: its cost is its length
        let long: String = (0..400).map(|i| format!("X{i}=$(gh pr view 1 --json headRefName --jq .headRefName)\necho \"o{i}=$X{i}\" >> $GITHUB_OUTPUT\n")).collect();
        assert_eq!(gh_name_outputs(&long).len(), 16);
        assert!(gate_name("check-actor-permissions") && gate_name("wait_approve") && gate_name("pr-gate.yml") && !gate_name("build"));
    }

    #[test]
    fn sources() {
        assert!(single_line("github.event.issue.title") && single_line("github.head_ref") && single_line("github.event.pull_request.head.ref"));
        assert!(!single_line("github.event.issue.body") && !single_line("github.event.head_commit.message"));
        assert!(outsider_source("github.event.issue.title") && !outsider_source("github.event.client_payload.x"));
        assert!(!outsider_source("files of the pull request's branch"));
    }
}
