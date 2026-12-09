//! GitHub Actions expressions: context references, attacker-controlled sources, `if:` trust gates.

use crate::rx;
use std::collections::BTreeSet;

/// (byte offset, body) of every `${{ ... }}` in the text.
pub fn expressions(text: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = text[from..].find("${{") {
        let start = from + i;
        let Some(j) = text[start + 3..].find("}}") else { break };
        out.push((start, &text[start + 3..start + 3 + j]));
        from = start + 3 + j + 2;
    }
    out
}

/// Context references in an expression body, lower-cased, in dotted form.
pub fn refs(body: &str) -> Vec<String> {
    thread_local! { static SEEN: std::cell::RefCell<std::collections::HashMap<String, Vec<String>>> = Default::default(); }
    if let Some(hit) = SEEN.with(|s| s.borrow().get(body).cloned()) {
        return hit;
    }
    let out = refs_uncached(body);
    SEEN.with(|s| s.borrow_mut().insert(body.to_string(), out.clone()));
    out
}

fn refs_uncached(body: &str) -> Vec<String> {
    let b = rx!(r#"\[\s*['"]([^'"\]]+)['"]\s*\]"#).replace_all(body, |m| format!(".{}", m.get(1).unwrap_or("")));
    let b = rx!(r"'(?:[^']|'')*'").replace_all(&b, |_| "''".to_string());
    rx!(r#"(?<![\w.'"-])[A-Za-z_][\w-]*(?:\.[\w*-]+|\[\s*['"][^'"\]]+['"]\s*\])+"#)
        .find_all(&b)
        .iter()
        .map(|m| m.as_str().to_lowercase())
        .collect()
}

const ISSUE: &[&str] = &["issues", "issue_comment"];
const PR: &[&str] = &["pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment"];
const COMMENT: &[&str] = &["issue_comment", "pull_request_review_comment", "discussion_comment", "commit_comment"];
const DISC: &[&str] = &["discussion", "discussion_comment"];
const PUSH: &[&str] = &["push"];
const WFRUN: &[&str] = &["workflow_run"];
const REVIEW: &[&str] = &["pull_request_review"];
const GOLLUM: &[&str] = &["gollum"];
/// Sent through the API by whoever holds a token with write access: often another workflow or a bot passing on what an outsider wrote.
const DISPATCH: &[&str] = &["repository_dispatch"];

/// Events an outsider can fire without write access to the repository.
pub const EXTERNAL_EVENTS: &[&str] = &[
    "issues", "issue_comment", "pull_request", "pull_request_target", "pull_request_review",
    "pull_request_review_comment", "discussion_comment", "commit_comment", "discussion", "gollum", "fork", "watch",
    "workflow_run", "repository_dispatch",
];
/// Events where a fork's run gets a read-only token and no secrets.
pub const FORK_LIMITED: &[&str] = &["pull_request", "pull_request_review", "pull_request_review_comment"];
/// Events whose text is written by someone other than the issue or pull request author.
pub const COMMENTER_EVENTS: &[&str] =
    &["issue_comment", "pull_request_review", "pull_request_review_comment", "discussion_comment", "commit_comment"];

pub fn is_external(event: &str) -> bool {
    EXTERNAL_EVENTS.contains(&event)
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// Events on which `r` is attacker-controlled, or None when it is not a source.
pub fn source_events(r: &str) -> Option<BTreeSet<String>> {
    if r == "github.event" || r == "github" {
        return Some(set(EXTERNAL_EVENTS));
    }
    let table: [(&crate::rx::Rx, &[&str]); 19] = [
        (rx!(r"^github\.event\.issue\.(title|body)$"), ISSUE),
        (rx!(r"^github\.event\.issue$"), ISSUE),
        (rx!(r"^github\.event\.pull_request\.(title|body)$"), PR),
        (rx!(r"^github\.event\.pull_request\.head\.(ref|label)$"), PR),
        (rx!(r"^github\.event\.pull_request$"), PR),
        (rx!(r"^github\.head_ref$"), PR),
        (rx!(r"^github\.event\.comment\.body$"), COMMENT),
        (rx!(r"^github\.event\.comment$"), COMMENT),
        (rx!(r"^github\.event\.review\.body$"), REVIEW),
        (rx!(r"^github\.event\.review$"), REVIEW),
        (rx!(r"^github\.event\.discussion\.(title|body)$"), DISC),
        (rx!(r"^github\.event\.discussion$"), DISC),
        (rx!(r"^github\.event\.pages\.\*\.page_name$"), GOLLUM),
        (rx!(r"^github\.event\.head_commit\.(message|author\.(name|email))$"), PUSH),
        (rx!(r"^github\.event\.commits\.\*\.(message|author\.(name|email))$"), PUSH),
        (rx!(r"^github\.event\.workflow_run\.(head_branch|display_title)$"), WFRUN),
        (rx!(r"^github\.event\.workflow_run\.head_commit\.message$"), WFRUN),
        (rx!(r"^github\.event\.workflow_run\.pull_requests\.\*\.head\.ref$"), WFRUN),
        (rx!(r"^github\.event\.client_payload(?:\..+)?$"), DISPATCH),
    ];
    table.iter().find(|(p, _)| p.is_match(r)).map(|(_, ev)| set(ev))
}

// ---------------------------------------------------------------- trust gates

fn split_top(expr: &str, op: &str) -> Vec<String> {
    let bytes = expr.as_bytes();
    let (mut parts, mut depth, mut start, mut i, mut quote) = (Vec::new(), 0i32, 0usize, 0usize, false);
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'\'' {
            quote = !quote;
        } else if !quote {
            if ch == b'(' {
                depth += 1;
            } else if ch == b')' {
                depth -= 1;
            } else if depth == 0 && expr[i..].starts_with(op) {
                parts.push(expr[start..i].trim().to_string());
                start = i + op.len();
                i += op.len();
                continue;
            }
        }
        i += 1;
    }
    parts.push(expr[start..].trim().to_string());
    parts
}

fn strip_parens(expr: &str) -> &str {
    let mut e = expr.trim();
    'outer: while e.starts_with('(') && e.ends_with(')') {
        let mut depth = 0i32;
        for (i, ch) in e.char_indices() {
            if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
            }
            if depth == 0 && i < e.len() - 1 {
                break 'outer;
            }
        }
        e = e[1..e.len() - 1].trim();
    }
    e
}

fn atom_trusted(atom: &str, commenters: bool) -> bool {
    let low = atom.to_lowercase();
    if commenters
        && rx!(r"github\.event\.(issue|pull_request)\.(author_association|user\.login)|head\.repo\.").is_match(&low)
        && !rx!(r"github\.event\.(comment|review)\.(author_association|user\.login)|github\.(triggering_)?actor|sender\.login")
            .is_match(&low)
    {
        return false; // vouches for the issue / PR author, but a commenter wrote the text
    }
    if low.starts_with('!') {
        return rx!(r"^!\s*github\.event\.pull_request\.head\.repo\.fork$").is_match(&low);
    }
    if rx!(r"^contains\(\s*fromjson\(\s*'\[[^\]]*\]'\s*\)\s*,\s*github\.(?:(?:triggering_)?actor|event\.(?:sender|comment\.user|review\.user|issue\.user|pull_request\.user)\.login)\s*\)$")
        .is_match(&low)
    {
        return !low.contains("[bot]"); // a fixed list of user names
    }
    if low.contains("author_association") {
        let values: Vec<String> =
            rx!(r#"['"]([A-Z_]+)['"]"#).find_all(atom).iter().map(|m| m.get(1).unwrap_or("").to_string()).collect();
        return !values.is_empty()
            && values.iter().all(|v| ["OWNER", "MEMBER", "COLLABORATOR"].contains(&v.as_str()))
            && !atom.contains("!=");
    }
    if let Some(m) = rx!(r"github\.(?:triggering_)?actor\s*==\s*'([^']+)'|'([^']+)'\s*==\s*github\.(?:triggering_)?actor").find(atom)
    {
        return !m.get(1).or(m.get(2)).unwrap_or("").ends_with("[bot]");
    }
    if rx!(r"github\.event\.(sender|comment\.user|issue\.user|pull_request\.user)\.login\s*==\s*'[^']+'").is_match(&low) {
        return !low.contains("[bot]");
    }
    // the person compared with the repository owner, or with a name kept in a repository variable
    let who = r"github\.(?:(?:triggering_)?actor|event\.(?:sender|comment\.user|review\.user|issue\.user|pull_request\.user)\.login)";
    let fixed = r"(?:github\.repository_owner|vars\.\w+)";
    if rx!(&format!(r"{who}\s*==\s*{fixed}|{fixed}\s*==\s*{who}")).is_match(&low) {
        return true;
    }
    // a list of allowed names kept in a repository variable: contains(format(',{0},', vars.X), format(',{0},', login))
    if low.starts_with("contains(") && low.contains("vars.") && rx!(who).is_match(&low) && !low.contains("github.event.comment.body") {
        return true;
    }
    // the run that finished came from a branch of this repository, not from a fork
    // (the repository the run belongs to, `github.event.workflow_run.repository.full_name` or
    // `github.event.repository.full_name`, is this one too)
    if rx!(concat!(
        r"workflow_run\.head_repository\.full_name\s*==\s*github\.(?:event\.(?:workflow_run\.)?repository\.full_name|repository)\b",
        r"|github\.(?:event\.(?:workflow_run\.)?repository\.full_name|repository)\s*==\s*github\.event\.workflow_run\.head_repository\.full_name"
    ))
        .is_match(&low)
    {
        return true;
    }
    if rx!(r"head\.repo\.full_name\s*==\s*github\.repository|github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name")
        .is_match(&low)
    {
        return true;
    }
    // a private repository has no outsiders; a run that a push, a timer or a maintainer's dispatch
    // started was not started from a fork
    if rx!(r"^github\.event\.repository\.private(?:\s*==\s*true)?$|workflow_run\.event\s*==\s*'(?:push|schedule|workflow_dispatch)'").is_match(&low) {
        return true;
    }
    rx!(r"head\.repo\.fork\s*==\s*false").is_match(&low)
}

fn trusted(expr: &str, commenters: bool) -> bool {
    let e = strip_parens(expr);
    let ors = split_top(e, "||");
    if ors.len() > 1 {
        return ors.iter().all(|o| trusted(o, commenters));
    }
    let ands = split_top(e, "&&");
    if ands.len() > 1 {
        return ands.iter().any(|a| trusted(a, commenters));
    }
    atom_trusted(e, commenters)
}

#[derive(PartialEq, Clone, Copy)]
enum Verdict {
    /// Cannot be true on this event.
    Dead,
    /// True only for people the repository trusts.
    Trusted,
    Open,
}

/// What a condition means on one event: `github.event_name == 'issues' && ...` cannot hold on a
/// comment, so that branch says nothing about comments.
/// Does the atom vouch for whoever commented or reviewed, rather than for the pull request's author?
fn names_commenter(atom: &str) -> bool {
    rx!(r"github\.event\.(?:comment|review)\.|github\.(?:triggering_)?actor|sender\.login").is_match(&atom.to_lowercase())
}

/// `who`: 0 = whoever triggered the run, 1 = a commenter wrote the text, 2 = the pull request's
/// author wrote the files and somebody else may have commented.
fn verdict(expr: &str, event: &str, who: u8) -> Verdict {
    let e = strip_parens(expr);
    let ors = split_top(e, "||");
    if ors.len() > 1 {
        let live: Vec<Verdict> = ors.iter().map(|o| verdict(o, event, who)).filter(|v| *v != Verdict::Dead).collect();
        return if live.is_empty() {
            Verdict::Dead
        } else if live.iter().all(|v| *v == Verdict::Trusted) {
            Verdict::Trusted
        } else {
            Verdict::Open
        };
    }
    let ands = split_top(e, "&&");
    if ands.len() > 1 {
        let parts: Vec<Verdict> = ands.iter().map(|a| verdict(a, event, who)).collect();
        return if parts.contains(&Verdict::Dead) {
            Verdict::Dead
        } else if parts.contains(&Verdict::Trusted) {
            Verdict::Trusted
        } else {
            Verdict::Open
        };
    }
    // `false && (...)`: a job switched off by hand
    if e.eq_ignore_ascii_case("false") {
        return Verdict::Dead;
    }
    if let Some(m) = rx!(r"^github\.event_name\s*(==|!=)\s*'([\w-]+)'$").find(e) {
        let same = m.get(2) == Some(event);
        return if (m.get(1) == Some("==")) == same { Verdict::Open } else { Verdict::Dead };
    }
    let ok = if who == 2 { atom_trusted(e, false) && !names_commenter(e) } else { atom_trusted(e, who == 1) };
    if ok {
        Verdict::Trusted
    } else {
        Verdict::Open
    }
}

fn body(cond: &str) -> String {
    let b = cond.trim();
    match rx!(r"(?s)^\$\{\{(.*?)\}\}$").find(b) {
        Some(m) => m.get(1).unwrap_or("").trim().to_string(),
        None => b.to_string(),
    }
}

/// Events on which this `if:` lets only trusted users through (or never runs at all).
///
/// A branch of the form `github.event_name == 'issues' && ...` is only held against that event,
/// so one condition can guard comments while leaving newly opened issues open.
pub fn gated_events(cond: &str, triggers: &BTreeSet<String>) -> BTreeSet<String> {
    let b = body(cond);
    if b.is_empty() {
        return BTreeSet::new();
    }
    if b.to_lowercase() == "false" {
        return triggers.clone();
    }
    let mut gated = BTreeSet::new();
    for event in triggers {
        let commenters = COMMENTER_EVENTS.contains(&event.as_str());
        if verdict(&b, event, u8::from(commenters)) != Verdict::Open {
            gated.insert(event.clone());
        }
    }
    gated
}

/// Events on which the `if:` vouches for the author of the pull request, not just for whoever
/// commented on it: what counts when the job goes on to read that pull request's files.
pub fn author_gated_events(cond: &str, triggers: &BTreeSet<String>) -> BTreeSet<String> {
    let b = body(cond);
    if b.is_empty() {
        return BTreeSet::new();
    }
    if b.to_lowercase() == "false" {
        return triggers.clone();
    }
    triggers
        .iter()
        .filter(|event| {
            let who = if COMMENTER_EVENTS.contains(&event.as_str()) { 2 } else { 0 };
            verdict(&b, event, who) != Verdict::Open
        })
        .cloned()
        .collect()
}

/// Reason text when an `if:` only lets trusted users through on every external event, else None.
pub fn trust_gate(cond: &str, triggers: &BTreeSet<String>) -> Option<String> {
    // asked again for every step that a composite action or a called workflow brings along
    type Seen = std::collections::HashMap<(String, BTreeSet<String>), Option<String>>;
    thread_local! { static SEEN: std::cell::RefCell<Seen> = Default::default(); }
    if cond.trim().is_empty() {
        return None;
    }
    let key = (cond.to_string(), triggers.clone());
    if let Some(hit) = SEEN.with(|s| s.borrow().get(&key).cloned()) {
        return hit;
    }
    let out = trust_gate_uncached(cond, triggers);
    SEEN.with(|s| s.borrow_mut().insert(key, out.clone()));
    out
}

fn trust_gate_uncached(cond: &str, triggers: &BTreeSet<String>) -> Option<String> {
    let b = body(cond);
    if b.is_empty() {
        return None;
    }
    if b.to_lowercase() == "false" {
        return Some("`if: false` means this never runs".to_string());
    }
    let external: BTreeSet<String> = triggers.iter().filter(|t| is_external(t)).cloned().collect();
    let ok = if external.is_empty() { trusted(&b, false) } else { external.is_subset(&gated_events(cond, &external)) };
    if !ok {
        return None;
    }
    let flat = b.split_whitespace().collect::<Vec<_>>().join(" ");
    let short: String = flat.chars().take(80).collect();
    Some(format!("`if:` only lets trusted users through ({short})"))
}

/// An `if:` that leans on a home-made authorisation result the scanner cannot evaluate.
/// Jobs named in `needs.<job>.outputs.` by this condition.
pub fn needed_outputs(cond: &str) -> Vec<String> {
    if !cond.contains("needs.") {
        return Vec::new();
    }
    rx!(r"needs\.([\w-]+)\.outputs\.").find_all(cond).iter().filter_map(|m| m.get(1).map(|s| s.to_lowercase())).collect()
}

/// Does this text check who is asking: their association, their permission, a list of names, a fork?
pub fn checks_person(text: &str) -> bool {
    ["author_association", "ollaborator", "head.repo", "head_repository", "includes(", "allowed", "allowlist", "ALLOWED"].iter().any(|w| text.contains(w))
        && rx!(concat!(
            r"author_association|getCollaboratorPermissionLevel|collaborators/[^\s\x22']+/permission|checkCollaborator",
            r"|head\.repo\.(?:full_name|fork)|head_repository|HEAD_REPOSITORY",
            r"|\.includes\([^)]*(?i:login|actor|user)|(?i:allowed_?users|allowlist|allowed_?actors)"
        ))
        .is_match(text)
}

/// The top-level `||` branches of a condition.
pub fn or_branches(cond: &str) -> Vec<String> {
    let b = body(cond);
    split_top(strip_parens(&b), "||")
}

/// The requirements of a condition: its top-level `&&` terms. Empty when the condition is an
/// `||` at the top, where no single term has to hold.
pub fn requirements(cond: &str) -> Vec<String> {
    // most steps have no `if:` at all, and the rest are asked about several times
    if cond.trim().is_empty() {
        return vec![String::new()];
    }
    thread_local! { static SEEN: std::cell::RefCell<std::collections::HashMap<String, Vec<String>>> = Default::default(); }
    if let Some(hit) = SEEN.with(|s| s.borrow().get(cond).cloned()) {
        return hit;
    }
    let out = requirements_uncached(cond);
    SEEN.with(|s| s.borrow_mut().insert(cond.to_string(), out.clone()));
    out
}

fn requirements_uncached(cond: &str) -> Vec<String> {
    let b = body(cond);
    let e = strip_parens(&b);
    if split_top(e, "||").len() > 1 {
        return Vec::new();
    }
    split_top(e, "&&").iter().map(|t| strip_parens(t).to_string()).collect()
}

/// Does the condition insist that the needed job `job` succeeded? Only a requirement of its own
/// counts (`... && needs.job.result == 'success'`): inside an `||` another branch can let the
/// job run without it.
pub fn requires_success(cond: &str, job: &str) -> bool {
    cond.contains(".result")
        && requirements(cond).iter().any(|part| {
            rx!(r"^needs\.([\w-]+)\.result\s*==\s*'success'$").find(part).and_then(|m| m.get(1)).map(|j| j.eq_ignore_ascii_case(job)).unwrap_or(false)
        })
}

/// Does the condition make the job wait for `job` alone to finish, whether it succeeded or was
/// skipped (`... && (needs.job.result == 'success' || needs.job.result == 'skipped')`)?
pub fn waits_for(cond: &str, job: &str) -> bool {
    cond.contains(".result")
        && requirements(cond).iter().any(|part| {
            let ors = split_top(part, "||");
            let mut success = false;
            let all = ors.iter().all(|o| match rx!(r"^needs\.([\w-]+)\.result\s*==\s*'(success|skipped)'$").find(strip_parens(o)) {
                Some(m) if m.get(1).map(|j| j.eq_ignore_ascii_case(job)).unwrap_or(false) => {
                    success |= m.get(2) == Some("success");
                    true
                }
                _ => false,
            });
            all && success
        })
}

/// Does this condition hold only for runs that come from outside: a head repository that is not
/// this one, a fork? A job with such a condition is skipped for the repository's own people.
pub fn only_outsiders(cond: &str) -> bool {
    requirements(cond).iter().any(|t| {
        rx!(r"^github\.event\.(?:workflow_run\.head_repository|pull_request\.head\.repo)\.full_name\s*!=\s*github\.repository$|^github\.repository\s*!=\s*github\.event\.(?:workflow_run\.head_repository|pull_request\.head\.repo)\.full_name$|^github\.event\.pull_request\.head\.repo\.fork(?:\s*==\s*true)?$")
            .is_match(t)
    })
}

/// The name of an environment that is there to hold runs for a reviewer's approval. Either the
/// environment is named for that (`manual-approval`, `external-contributors`), or it is given
/// only to runs from outside (`${{ <head repo is not this one> && 'name' || ... }}`, or any
/// environment on a job that runs only for outsiders: `outsiders_only`). An environment named
/// after what the job does (`pr-review`, `production`) says nothing about approval.
pub fn approval_environment(value: &str, outsiders_only: bool) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let plain = |n: &str| rx!(r"^[\w .-]+$").is_match(n) && !is_external(n);
    let named = |n: &str| {
        rx!(r"(?i)(?:^|[\s_.-])(?:approval|approvals|approve|manual[\s_.-]approval|external[\s_.-]contributors?|external[\s_.-]prs?|untrusted|fork[\s_.-]prs?)(?:$|[\s_.-])").is_match(n)
            && !rx!(r"(?i)(?:^|[\s_.-])(?:no|non|not|auto|skip|un|without)[\s_.-]?approv").is_match(n)
    };
    if value.contains("${{") {
        // given to outsiders only: the name follows a test that the head repository is another one
        let m = rx!(r"(?:!=\s*github\.repository|head\.repo\.fork(?:\s*==\s*true)?)\s*\)*\s*&&\s*'([^']+)'").find(value)?;
        return m.get(1).filter(|n| plain(n) && named(n)).map(|n| n.to_string());
    }
    if !plain(value) {
        return None;
    }
    let named = named(value);
    (named || outsiders_only).then(|| value.to_string())
}

pub fn soft_gate(cond: &str) -> Option<String> {
    rx!(concat!(
        r"(?i)(?:needs|steps)\.[\w-]+\.outputs\.[\w-]*(?:authoriz|allowed|permitted|trusted|is_maintainer|is_member|is_collaborator|has_permission|has_write|has_access|approved|should_run|qualified|eligible|can_run|safe_to_run|ok_to_test)[\w-]*",
        // a pull request that was merged went past whoever merged it
        r"|github\.event\.pull_request\.merged(?:\s*==\s*true)?(?!\s*[!=]=\s*false)"
    ))
    .find_all(cond)
    .into_iter()
    // a job or step named for counting or filtering runs (a daily limit, a debounce, a change
    // filter) answers "should this run", not "may this person ask"
    .find(|m| !rx!(r"(?i)(?:needs|steps)\.[\w-]*(?:limit|budget|quota|rate|debounce|throttle|cooldown|dedup|changes|changed|filter|paths|skip|schedule|cache)[\w-]*\.outputs\.").is_match(m.as_str()))
    .map(|m| m.as_str().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tr(items: &[&str]) -> BTreeSet<String> {
        set(items)
    }

    #[test]
    fn trust_gate_table() {
        let cases: &[(&str, bool)] = &[
            ("github.event.comment.author_association == 'OWNER'", true),
            ("${{ github.event.comment.author_association == 'MEMBER' && contains(github.event.comment.body, '/go') }}", true),
            ("contains(fromJSON('[\"OWNER\",\"MEMBER\"]'), github.event.issue.author_association)", true),
            ("github.event.comment.author_association == 'OWNER' || contains(github.event.comment.body, '/ai')", false),
            ("(github.event.comment.author_association == 'OWNER' || github.actor == 'alice') && github.event.issue.pull_request", true),
            ("github.event.comment.author_association != 'NONE'", false),
            ("contains(fromJSON('[\"OWNER\",\"CONTRIBUTOR\"]'), github.event.comment.author_association)", false),
            ("github.actor == 'dependabot[bot]'", false),
            ("github.actor == github.repository_owner", true),
            ("github.event.pull_request.head.repo.full_name == github.repository", true),
            ("contains(github.event.comment.body, '@bot')", false),
            ("contains(fromJSON('[\"alice\", \"bob\"]'), github.event.comment.user.login)", true),
            ("contains(fromJSON('[\"alice\", \"dependabot[bot]\"]'), github.actor)", false),
            ("", false),
        ];
        for (cond, gated) in cases {
            assert_eq!(trust_gate(cond, &BTreeSet::new()).is_some(), *gated, "{cond}");
        }
    }

    #[test]
    fn refs_ignore_string_literals_and_normalise_brackets() {
        assert_eq!(
            refs("contains(github.event['issue'].body, 'steps.x.outputs.y') && steps.A.outputs.B"),
            vec!["github.event.issue.body", "steps.a.outputs.b"]
        );
    }

    #[test]
    fn guard_on_issue_author_does_not_vouch_for_commenters() {
        let cond = "github.event.issue.author_association == 'OWNER'";
        assert!(trust_gate(cond, &tr(&["issues"])).is_some());
        assert!(trust_gate(cond, &tr(&["issue_comment"])).is_none());
        assert!(trust_gate("github.event.comment.author_association == 'OWNER'", &tr(&["issue_comment"])).is_some());
    }

    #[test]
    fn disabled_job_and_custom_gate() {
        assert!(trust_gate("false", &BTreeSet::new()).is_some());
        assert!(soft_gate("needs.authorize.outputs.IS_AUTHORIZED == 'true'").is_some());
        assert!(soft_gate("needs.build.outputs.version != ''").is_none());
    }
}
