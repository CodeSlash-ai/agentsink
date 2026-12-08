//! GitLab CI, experimental: `.gitlab-ci.yml` and the files it includes with `include: local`.
//!
//! What is read: jobs with `script:` / `before_script:` / `after_script:` (through `extends:`,
//! `default:` and `!reference`), `variables:` that pass a predefined variable on under another
//! name, and the `rules:` / `only:` / `except:` / `when:` that decide which pipelines a job is in.
//! The scripts go through the same shell reader as a GitHub `run:` step.
//!
//! The facts below are from GitLab's documentation, read in December 2026.
//!
//! Predefined variables (https://docs.gitlab.com/ci/variables/predefined_variables/):
//! `CI_MERGE_REQUEST_TITLE` "The title of the merge request", `CI_MERGE_REQUEST_DESCRIPTION`
//! "The description of the merge request" (first 2,700 characters), and
//! `CI_MERGE_REQUEST_SOURCE_BRANCH_NAME` are set in merge request pipelines. `CI_COMMIT_MESSAGE`
//! "The full commit message", `CI_COMMIT_TITLE`, `CI_COMMIT_DESCRIPTION`, `CI_COMMIT_AUTHOR`
//! ("`Name <email>` format"), `CI_COMMIT_REF_NAME` "The branch or tag name for which project is
//! built", `CI_COMMIT_BRANCH` (branch pipelines only), `CI_COMMIT_TAG` and `CI_COMMIT_TAG_MESSAGE`
//! (tag pipelines only) are set from the commit or ref the pipeline runs for.
//! `CI_COMMIT_REF_SLUG` is cleaned for use in URLs and host names, so it is not a source.
//!
//! Merge request pipelines (https://docs.gitlab.com/ci/pipelines/merge_request_pipelines/): a
//! pipeline for a merge request from a fork "Is created and runs in the fork (source) project, not
//! the parent (target) project" and "Uses the fork project's CI/CD configuration, resources, and
//! project CI/CD variables". A member of the parent project can run it in the parent project from
//! the merge request's Pipelines tab, after a warning ("Fork merge requests can contain malicious
//! code that tries to steal secrets in the parent project"); the projects API setting
//! `ci_allow_fork_pipelines_to_run_in_parent_project` turns that off. "Merge request pipelines
//! from forked repositories cannot access these protected resources" (protected variables and
//! runners), and others can only when "Allow merge request pipelines to access protected variables
//! and runners" is on. None of these settings is in the repository.
//!
//! Variables (https://docs.gitlab.com/ci/variables/): a protected variable "is only available in
//! pipelines that run on protected branches or protected tags"; "By default, pipelines from forked
//! projects can't access the CI/CD variables available to the parent project", and when a fork's
//! merge request pipeline is run in the parent project "all variables become available to the
//! pipeline".
//!
//! Which pipelines a job is in (https://docs.gitlab.com/ci/jobs/job_rules/ and
//! https://docs.gitlab.com/ci/yaml/): `CI_PIPELINE_SOURCE` is `merge_request_event` "For pipelines
//! created when a merge request is created or updated" (also `push`, `schedule`, `web`, `api`,
//! `trigger` "For pipelines created by using a trigger token", ...). Rules are evaluated in order
//! and "When a match is found, no more rules are checked"; if none matches, "the job is not added
//! to the pipeline". A job with no `rules:` "runs in all cases except merge requests"; with the
//! deprecated keywords the default is `only: [branches, tags]`, and `merge_requests` is one of
//! the values of `only:` / `except:` (https://docs.gitlab.com/ci/yaml/deprecated_keywords/).
//! `workflow: rules` decides which pipelines exist at all, and is enough by itself to get merge
//! request pipelines: the file "must include job rules or workflow rules that match"
//! `CI_PIPELINE_SOURCE == "merge_request_event"` (merge request pipelines page, prerequisites).
//! So a job with no rules of its own is read as being in every pipeline the workflow rules make.
//!
//! The job token (https://docs.gitlab.com/ci/jobs/ci_job_token/): `CI_JOB_TOKEN` "receives the
//! same access level as the user that triggered the pipeline, but has access to fewer resources
//! than a personal access token", is sent as `--header "JOB-TOKEN: $CI_JOB_TOKEN"`, and can push
//! to the repository only when a project setting allows it (off by default).
//!
//! Not read: includes from other projects, remote files, templates and components; project and
//! group variables (they are not in the repository); `rules:changes` / `rules:exists`; dotenv
//! reports and artifacts between jobs; trigger payloads (`TRIGGER_PAYLOAD`), which only someone
//! holding a trigger token can send.

use crate::ci::{self, Facts, Reach, Script, Source, System};
use crate::engine::Analyzer;
use crate::model::Taint;
use crate::omap::OMap;
use crate::rx;
use crate::shell::TMap;
use crate::yaml::{self, YMap, Y};
use std::path::{Path, PathBuf};

const SYSTEM: System = System {
    tag: "experimental: GitLab CI support",
    request: "merge_request",
    settings: "Who gets this far is decided by project settings the scanner cannot see. A fork's merge request pipeline runs in the fork, with the fork's own variables, unless a member starts it in this project (the merge request's Pipelines tab; the `ci_allow_fork_pipelines_to_run_in_parent_project` setting), and protected variables reach merge request pipelines only when \"Allow merge request pipelines to access protected variables and runners\" is on (Settings > CI/CD > Variables). Check both, and who holds the Developer role.",
    pushed: "Arrives with a push: it takes the Developer role to push a branch here, so an outsider's words only get in through a commit that was merged.",
    fix_agent: "Keep outsider text away from this agent: run the job only for protected branches, or only for merge requests from this project (`$CI_MERGE_REQUEST_SOURCE_PROJECT_PATH == $CI_MERGE_REQUEST_PROJECT_PATH`), or take away the agent's tools, tokens and variables and treat what it writes as untrusted.",
    pasted: "",
};

const fn src(name: &'static str, what: &'static str, request_only: bool) -> Source {
    Source { name, what, request_only, in_request: true }
}

const SOURCES: [Source; 11] = [
    src("CI_MERGE_REQUEST_TITLE", "the merge request's title", true),
    src("CI_MERGE_REQUEST_DESCRIPTION", "the merge request's description", true),
    src("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME", "the name of the merge request's source branch", true),
    src("CI_COMMIT_MESSAGE", "the message of the commit the pipeline runs for", false),
    src("CI_COMMIT_TITLE", "the first line of the commit message", false),
    src("CI_COMMIT_DESCRIPTION", "the commit message after its first line", false),
    src("CI_COMMIT_AUTHOR", "the commit's author name and email", false),
    src("CI_COMMIT_REF_NAME", "the branch or tag name", false),
    src("CI_COMMIT_BRANCH", "the branch name", false),
    src("CI_COMMIT_TAG", "the tag name", false),
    src("CI_COMMIT_TAG_MESSAGE", "the tag's message", false),
];

/// Top-level keys that are not jobs.
const RESERVED: [&str; 12] =
    ["default", "include", "stages", "variables", "workflow", "spec", "image", "services", "cache", "before_script", "after_script", "types"];
const SCRIPT_KEYS: [&str; 3] = ["script", "before_script", "after_script"];
const MAX_INCLUDES: usize = 8;
const MAX_EXTENDS: usize = 11;

pub fn files(root: &Path) -> Vec<PathBuf> {
    [".gitlab-ci.yml", ".gitlab-ci.yaml"].iter().map(|n| root.join(n)).filter(|p| p.is_file()).take(1).collect()
}

/// One key of a top-level entry, with the file it was written in.
#[derive(Clone)]
struct Part {
    key: String,
    value: Y,
    file: String,
}

/// A top-level entry: a job, a hidden job, `default`, `variables`, `workflow`. A value that is
/// not a mapping is kept as one part with an empty key.
struct Entry {
    name: String,
    parts: Vec<Part>,
}

fn entry<'a>(table: &'a [Entry], name: &str) -> Option<&'a Entry> {
    table.iter().find(|e| e.name == name)
}

fn part<'a>(parts: &'a [Part], key: &str) -> Option<&'a Part> {
    parts.iter().find(|p| p.key == key)
}

fn put(parts: &mut Vec<Part>, new: Part) {
    match parts.iter_mut().find(|p| p.key == new.key) {
        // `variables:` of a job and of what it extends are merged key by key
        Some(cur) if new.key == "variables" && cur.value.as_map().is_some() && new.value.as_map().is_some() => {
            let mut merged: YMap = cur.value.as_map().cloned().unwrap_or_default();
            for (k, v) in new.value.as_map().map(|m| m.entries.clone()).unwrap_or_default() {
                match merged.entries.iter_mut().find(|(have, _)| *have == k) {
                    Some(slot) => slot.1 = v,
                    None => merged.entries.push((k, v)),
                }
            }
            cur.value = Y::Map(merged);
        }
        Some(cur) => *cur = new,
        None => parts.push(new),
    }
}

/// Does `name` match a file-name pattern with `*` in it?
fn glob(pattern: &str, name: &str) -> bool {
    let mut bits = pattern.split('*');
    let first = bits.next().unwrap_or("");
    let Some(mut rest) = name.strip_prefix(first) else { return false };
    let bits: Vec<&str> = bits.collect();
    for (i, bit) in bits.iter().enumerate() {
        if i + 1 == bits.len() {
            return rest.ends_with(bit);
        }
        match rest.find(bit) {
            Some(at) => rest = &rest[at + bit.len()..],
            None => return false,
        }
    }
    rest.is_empty()
}

/// Local files an `include:` names, and a description of each include that is not local.
fn includes(inc: &Y) -> (Vec<String>, Vec<String>) {
    let (mut local, mut other) = (Vec::new(), Vec::new());
    let items: Vec<&Y> = match inc {
        Y::Seq(v, _) => v.iter().collect(),
        Y::Null => Vec::new(),
        one => vec![one],
    };
    for item in items {
        match item {
            Y::Str(s) if s.s.starts_with("http://") || s.s.starts_with("https://") => other.push(format!("remote: {}", s.s)),
            Y::Str(s) => local.push(s.s.clone()),
            Y::Map(m) => match m.get("local") {
                Some(l) if l.is_str() => local.push(l.text().to_string()),
                _ => {
                    let said: Vec<String> = m.iter().filter(|(_, v)| v.is_str()).map(|(k, v)| format!("{k}: {}", v.text())).collect();
                    other.push(said.join(", "));
                }
            },
            _ => {}
        }
    }
    (local, other)
}

fn load(an: &Analyzer, path: &Path, table: &mut Vec<Entry>, seen: &mut Vec<PathBuf>, depth: usize) {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if seen.contains(&path) || depth > MAX_INCLUDES {
        return;
    }
    seen.push(path.clone());
    let Some(doc) = yaml::load(&path) else { return };
    let Some(top) = doc.as_map() else { return };
    let rel = an.rel(&path);
    an.note_script(&rel);
    // included files first: what the including file says about the same job wins
    let (local, other) = includes(doc.get("include"));
    for o in other {
        an.unresolved.borrow_mut().insert(format!("include `{o}` in {rel}"));
    }
    for name in local {
        let target = an.root.join(name.trim_start_matches('/'));
        if !name.contains('*') {
            if target.is_file() {
                load(an, &target, table, seen, depth + 1);
            } else {
                an.unresolved.borrow_mut().insert(format!("include `local: {name}` in {rel}"));
            }
            continue;
        }
        // `ci/*.yml`: a pattern in the file name; patterns in folder names are not followed
        let (dir, pattern) = (target.parent().map(|d| d.to_path_buf()).unwrap_or_default(), target.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string());
        if dir.to_string_lossy().contains('*') {
            an.unresolved.borrow_mut().insert(format!("include `local: {name}` in {rel}"));
            continue;
        }
        let mut found: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_file() && p.file_name().and_then(|n| n.to_str()).map(|n| glob(&pattern, n)).unwrap_or(false)).collect())
            .unwrap_or_default();
        found.sort();
        for f in found {
            load(an, &f, table, seen, depth + 1);
        }
    }
    for (name, value) in top.iter().filter(|(k, _)| k.as_str() != "include") {
        let at = match table.iter().position(|e| e.name == *name) {
            Some(i) => i,
            None => {
                table.push(Entry { name: name.clone(), parts: Vec::new() });
                table.len() - 1
            }
        };
        match value.as_map() {
            Some(m) => {
                table[at].parts.retain(|p| !p.key.is_empty());
                for (k, v) in m.iter() {
                    put(&mut table[at].parts, Part { key: k.clone(), value: v.clone(), file: rel.clone() });
                }
            }
            None => table[at].parts = vec![Part { key: String::new(), value: value.clone(), file: rel.clone() }],
        }
    }
}

/// A job's keys with those of the jobs it `extends:` underneath.
fn resolve(table: &[Entry], name: &str, depth: usize) -> Vec<Part> {
    let Some(e) = entry(table, name) else { return Vec::new() };
    let mut out: Vec<Part> = Vec::new();
    if depth < MAX_EXTENDS {
        let parents: Vec<String> = match part(&e.parts, "extends").map(|p| &p.value) {
            Some(Y::Str(s)) => vec![s.s.clone()],
            Some(Y::Seq(v, _)) => v.iter().filter(|x| x.is_str()).map(|x| x.text().to_string()).collect(),
            _ => Vec::new(),
        };
        for parent in parents.iter().filter(|p| p.as_str() != name) {
            for p in resolve(table, parent, depth + 1) {
                put(&mut out, p);
            }
        }
    }
    for p in e.parts.iter().filter(|p| p.key != "extends" && !p.key.is_empty()) {
        put(&mut out, p.clone());
    }
    out
}

/// `!reference [.setup, script]` arrives as a list of two names: the part it points at.
fn reference<'a>(table: &'a [Entry], items: &[Y]) -> Option<&'a Part> {
    if items.len() != 2 || !items.iter().all(|x| x.is_str()) || !SCRIPT_KEYS.contains(&items[1].text()) {
        return None;
    }
    part(&entry(table, items[0].text())?.parts, items[1].text())
}

/// The commands of a `script:` value, added to `out`.
fn commands(table: &[Entry], value: &Y, file: &str, out: &mut Script, depth: usize) {
    match value {
        Y::Str(s) => out.push(s, file),
        Y::Seq(items, _) if depth < 6 => match reference(table, items) {
            Some(target) => commands(table, &target.value, &target.file, out, depth + 1),
            None => items.iter().for_each(|x| commands(table, x, file, out, depth + 1)),
        },
        _ => {}
    }
}

/// Is the variable named in the text, as `$NAME`, `${NAME}` or a bare word?
fn names(text: &str, name: &str) -> bool {
    let b = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut from = 0;
    while let Some(i) = text[from..].find(name) {
        let (a, z) = (from + i, from + i + name.len());
        if !(a > 0 && word(b[a - 1])) && !(z < b.len() && word(b[z])) {
            return true;
        }
        from = z;
    }
    false
}

/// What one `if:` of a rule lets through.
struct Cond {
    request: bool,
    explicit: bool,
    branch: bool,
}

/// One test of a condition that is false in every merge request pipeline: a variable that is
/// empty there (`CI_COMMIT_BRANCH`, `CI_COMMIT_TAG`) tested bare or against something that is
/// not empty, another pipeline source, or a merge request variable required to be empty.
/// `!=`, `== null` and `== ""` are the opposite: true exactly where the variable is empty.
fn not_in_requests(test: &str) -> bool {
    let t = test.trim().trim_start_matches('(').trim_end_matches(')').trim();
    rx!(concat!(
        r#"^\$\{?CI_COMMIT_(?:BRANCH|TAG)\}?$"#,
        r#"|^\$\{?CI_COMMIT_(?:BRANCH|TAG)\}?\s*==\s*(?:"[^"]+"|'[^']+'|\$\{?CI_DEFAULT_BRANCH\}?)$"#,
        r#"|^\$\{?CI_COMMIT_(?:BRANCH|TAG)\}?\s*=~\s*/.+/[a-z]*$"#,
        r#"|^\$\{?CI_COMMIT_REF_PROTECTED\}?\s*==\s*["']true["']$"#,
        r#"|^\$\{?CI_MERGE_REQUEST_\w+\}?\s*==\s*(?:null|""|'')$"#
    ))
    .is_match(t)
        || rx!(r#"^\$\{?CI_PIPELINE_SOURCE\}?\s*(?:==\s*["']([\w-]+)["']|!=\s*["'](merge_request_event)["'])$"#)
            .find(t)
            .map(|m| m.get(2).is_some() || m.get(1) != Some("merge_request_event"))
            .unwrap_or(false)
}

fn cond(text: &str) -> Cond {
    if text.trim().is_empty() {
        return Cond { request: true, explicit: false, branch: true };
    }
    // with `||` any one side is enough, so nothing is ruled out
    let either = text.contains("||");
    if !either && text.split("&&").any(not_in_requests) {
        return Cond { request: false, explicit: false, branch: true };
    }
    // a test that names merge requests, and is not turned round
    let named = !rx!(r#"!=\s*["']merge_request_event|CI_MERGE_REQUEST_\w+\}?\s*==\s*(?:null|""|'')"#).is_match(text)
        && (text.contains("merge_request_event") || text.contains("CI_MERGE_REQUEST_"));
    Cond { request: true, explicit: named, branch: either || !named }
}

/// A condition that holds only for a merge request whose source branch is in this project.
fn same_project(text: &str) -> bool {
    // the names end where they end: `$CI_PROJECT_ID_OVERRIDE` is some other variable
    !text.contains("||")
        && rx!(concat!(
            r"\$\{?CI_MERGE_REQUEST_SOURCE_PROJECT_(?:PATH|ID)\}?\s*==\s*\$\{?CI_(?:MERGE_REQUEST_)?PROJECT_(?:PATH|ID)\}?(?:\W|$)",
            r"|\$\{?CI_(?:MERGE_REQUEST_)?PROJECT_(?:PATH|ID)\}?\s*==\s*\$\{?CI_MERGE_REQUEST_SOURCE_PROJECT_(?:PATH|ID)\}?(?:\W|$)"
        ))
        .is_match(text)
}

const WHY_SAME_PROJECT: &str = "the job's rules let in only merge requests whose source branch is in this project, which takes the Developer role to push";
const WHY_MANUAL: &str = "the job is started by hand (`when: manual`): a project member decides when it runs";

fn rules_reach(rules: &Y, manual_job: bool) -> Reach {
    let mut reach = Reach::default();
    let mut guards: Vec<Option<String>> = Vec::new();
    let mut closed = false;
    for rule in rules.as_seq().map(|v| v.iter().collect::<Vec<_>>()).unwrap_or_default() {
        // a list inside the list is a `!reference` to rules kept elsewhere. It is not followed,
        // so what it lets in is unknown: the job may be in any pipeline, with nothing in the way
        if matches!(rule, Y::Seq(_, _)) {
            reach.branch = true;
            if !closed {
                reach.request = true;
                guards.push(None);
            }
            continue;
        }
        let (text, when) = (rule.get("if").text(), rule.get("when").text());
        let c = cond(text);
        if when == "never" {
            // `if: merge request` then `when: never`: no later rule lets one in. A narrower test
            // (`$CI_MERGE_REQUEST_TITLE =~ /^Draft/`), or one that also needs `changes:` or
            // `exists:` to hold, only turns some of them away.
            let narrowed = ["changes", "exists", "variables"].iter().any(|k| !matches!(rule.get(k), Y::Null));
            if !narrowed && rx!(r#"^\s*\(?\s*\$CI_PIPELINE_SOURCE\s*==\s*["']merge_request_event["']\s*\)?\s*$|^\s*\$CI_MERGE_REQUEST_I?ID\s*$"#).is_match(text) {
                closed = true;
            }
            continue;
        }
        if c.request && !closed {
            reach.request = true;
            reach.explicit |= c.explicit;
            guards.push(if same_project(text) {
                Some(WHY_SAME_PROJECT.to_string())
            } else if when == "manual" || (when.is_empty() && manual_job) {
                Some(WHY_MANUAL.to_string())
            } else {
                None
            });
        }
        reach.branch |= c.branch;
    }
    if reach.request && guards.iter().all(|g| g.is_some()) {
        reach.guard = guards.into_iter().next().flatten();
    }
    reach
}

fn only_reach(only: &Y, except: &Y, manual_job: bool) -> Reach {
    let refs = |y: &Y| -> Vec<String> {
        let list = if y.as_map().is_some() { y.get("refs") } else { y };
        match list {
            Y::Str(s) => vec![s.s.clone()],
            Y::Seq(v, _) => v.iter().map(|x| x.text().to_string()).collect(),
            _ => Vec::new(),
        }
    };
    let (yes, no) = (refs(only), refs(except));
    let mut conds = Vec::new();
    only.get("variables").strings(&mut conds);
    let request = yes.iter().any(|r| r == "merge_requests") && !no.iter().any(|r| r == "merge_requests");
    let guard = if !request {
        None
    // the entries under `only: variables:` are alternatives: every one has to be the test
    } else if !conds.is_empty() && conds.iter().all(|c| same_project(c)) {
        Some(WHY_SAME_PROJECT.to_string())
    } else if manual_job {
        Some(WHY_MANUAL.to_string())
    } else {
        None
    };
    // with no `only:` the job is in branch and tag pipelines
    Reach { request, explicit: request, branch: yes.is_empty() || yes.iter().any(|r| r != "merge_requests"), guard }
}

/// Which pipelines the job is in: its own rules, inside what `workflow: rules` lets exist.
fn reach_of(job: &[Part], table: &[Entry]) -> Reach {
    let manual = part(job, "when").map(|p| p.value.text() == "manual").unwrap_or(false);
    let workflow = entry(table, "workflow").and_then(|e| part(&e.parts, "rules")).map(|p| rules_reach(&p.value, false));
    let own = match (part(job, "rules"), part(job, "only"), part(job, "except")) {
        (Some(r), _, _) => Some(rules_reach(&r.value, manual)),
        (None, None, None) => None,
        (None, only, except) => Some(only_reach(only.map(|p| &p.value).unwrap_or(&yaml::NULL), except.map(|p| &p.value).unwrap_or(&yaml::NULL), manual)),
    };
    match (own, workflow) {
        (Some(own), None) => own,
        // a job with no rules of its own is in every pipeline the workflow rules create
        (None, Some(mut wf)) => {
            if wf.request && wf.guard.is_none() && manual {
                wf.guard = Some(WHY_MANUAL.to_string());
            }
            wf
        }
        (None, None) => Reach { request: false, explicit: false, branch: true, guard: None },
        (Some(own), Some(wf)) => {
            let request = own.request && wf.request;
            Reach { request, explicit: request && (own.explicit || wf.explicit), branch: own.branch && wf.branch, guard: if request { own.guard.or(wf.guard) } else { None } }
        }
    }
}

/// Credentials the job's own text shows it using.
fn credentials(job: &[Part], globals: &[(String, Y, String)]) -> Vec<String> {
    let mut said: Vec<&str> = Vec::new();
    for p in job.iter().filter(|p| SCRIPT_KEYS.contains(&p.key.as_str()) || p.key == "variables") {
        p.value.strings(&mut said);
    }
    let text = said.join("\n");
    let mut out = Vec::new();
    if names(&text, "CI_JOB_TOKEN") {
        out.push("the job token (`CI_JOB_TOKEN`), which acts with the access of whoever started the pipeline".to_string());
    }
    let mut vars: Vec<String> = Vec::new();
    for m in rx!(r"\$\{?([A-Za-z_]\w*)").find_all(&text) {
        vars.push(m.get(1).unwrap_or("").to_string());
    }
    if let Some(own) = part(job, "variables").and_then(|p| p.value.as_map()) {
        vars.extend(own.iter().map(|(k, _)| k.clone()));
    }
    vars.extend(globals.iter().map(|(k, _, _)| k.clone()));
    vars.sort();
    vars.dedup();
    let secrets: Vec<String> = vars.into_iter().filter(|v| v != "CI_JOB_TOKEN" && ci::secret_like(v)).map(|v| format!("`{v}`")).collect();
    if !secrets.is_empty() {
        out.push(format!("variables named like credentials ({})", secrets.join(", ")));
    }
    if part(job, "id_tokens").is_some() {
        out.push("ID tokens for other services (`id_tokens:`)".to_string());
    }
    if part(job, "secrets").is_some() {
        out.push("secrets from a vault (`secrets:`)".to_string());
    }
    out
}

/// `glab` and API calls that change the project.
fn write_sink(text: &str) -> Option<(&'static str, &'static str)> {
    if text.contains("glab") {
        if rx!(r"\bglab\s+(?:mr|issue)\s+(?:note|comment)\b").is_match(text) {
            return Some(("comment", "posted as a comment"));
        }
        if rx!(concat!(
            r"\bglab\s+mr\s+(?:approve|merge|update|create|close|reopen|rebase|revoke|delete)\b",
            r"|\bglab\s+issue\s+(?:update|create|close|reopen|delete)\b",
            r"|\bglab\s+(?:release|label|variable|repo|schedule|ci|api)\s+\w+"
        ))
        .is_match(text)
        {
            return Some(("ci-write", "passed to a `glab` command that changes the project"));
        }
    }
    if rx!(r"\b(?:curl|wget)\b").is_match(text) && rx!(r"JOB-TOKEN|PRIVATE-TOKEN|CI_JOB_TOKEN|CI_API_V4_URL|/api/v4/").is_match(text) {
        if rx!(r"/notes\b|/discussions\b").is_match(text) {
            return Some(("comment", "posted as a comment through the GitLab API"));
        }
        if rx!(r"(?:-X|--request)[= ]*(?:POST|PUT|PATCH|DELETE)|\s(?:-d|--data(?:-\w+)?|--form|-F)\b").is_match(text) {
            return Some(("ci-write", "sent to the GitLab API in a request that changes the project"));
        }
    }
    None
}

/// The variables a script starts with that hold outsider text: the predefined ones it names, and
/// `variables:` that pass one on.
fn seed(script: &Script, reach: &Reach, vars: &[(String, Y, String)]) -> TMap {
    let mut env: TMap = OMap::new();
    for s in &SOURCES {
        let Some(line) = script.first_mention(|l| names(l, s.name)) else { continue };
        if let Some(t) = ci::source_in_script(&SYSTEM, s, reach, line) {
            env.insert(s.name, vec![t]);
        }
    }
    for (name, value, file) in vars {
        let v = if value.as_map().is_some() { value.get("value") } else { value };
        let (text, line) = (v.text(), v.line());
        if !text.contains('$') || line == 0 {
            continue;
        }
        let ts: Vec<Taint> = SOURCES
            .iter()
            .filter(|s| names(text, s.name))
            .filter_map(|s| ci::source_taint(&SYSTEM, s, reach, file, line))
            .map(|t| t.then(format!("given to variable `{name}` in `variables:`"), file, line))
            .collect();
        if !ts.is_empty() {
            env.insert(name.clone(), ts);
        }
    }
    env
}

/// Read one `.gitlab-ci.yml` and everything it includes from this repository.
pub fn scan(an: &Analyzer, path: &Path) {
    let mut table: Vec<Entry> = Vec::new();
    load(an, path, &mut table, &mut Vec::new(), 0);
    let globals: Vec<(String, Y, String)> =
        entry(&table, "variables").map(|e| e.parts.iter().filter(|p| !p.key.is_empty()).map(|p| (p.key.clone(), p.value.clone(), p.file.clone())).collect()).unwrap_or_default();
    // `default:` and the older top-level form of the same two keys
    let fallback = |key: &str| -> Option<Part> {
        entry(&table, "default")
            .and_then(|e| part(&e.parts, key))
            .or_else(|| entry(&table, key).and_then(|e| e.parts.first()))
            .cloned()
    };
    for e in table.iter().filter(|e| !e.name.starts_with('.') && !RESERVED.contains(&e.name.as_str())) {
        let job = resolve(&table, &e.name, 0);
        let Some(main) = part(&job, "script") else { continue };
        let reach = reach_of(&job, &table);
        let facts = Facts { system: &SYSTEM, reach, credentials: credentials(&job, &globals), notes: Vec::new() };
        let mut vars = globals.clone();
        if let Some(own) = part(&job, "variables") {
            for (k, v) in own.value.as_map().map(|m| m.entries.clone()).unwrap_or_default() {
                vars.retain(|(have, _, _)| *have != k);
                vars.push((k, v, own.file.clone()));
            }
        }
        // `before_script` and `script` run in one shell; `after_script` in a shell of its own,
        // which sees the files the first one left but not its variables
        let mut script = Script::default();
        if let Some(before) = part(&job, "before_script").cloned().or_else(|| fallback("before_script")) {
            commands(&table, &before.value, &before.file, &mut script, 0);
        }
        commands(&table, &main.value, &main.file, &mut script, 0);
        let mut files: TMap = OMap::new();
        if !script.is_empty() {
            ci::run_script(an, &facts, &script, &seed(&script, &facts.reach, &vars), &mut files, &|_: &str, _: usize| Vec::new(), write_sink);
        }
        let mut after = Script::default();
        if let Some(a) = part(&job, "after_script").cloned().or_else(|| fallback("after_script")) {
            commands(&table, &a.value, &a.file, &mut after, 0);
        }
        if !after.is_empty() {
            ci::run_script(an, &facts, &after, &seed(&after, &facts.reach, &vars), &mut files, &|_: &str, _: usize| Vec::new(), write_sink);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reach(doc: &str) -> Reach {
        let y = yaml::parse(doc).unwrap();
        let mut table = Vec::new();
        for (name, value) in y.as_map().unwrap().iter() {
            let parts = value.as_map().map(|m| m.iter().map(|(k, v)| Part { key: k.clone(), value: v.clone(), file: "f".into() }).collect()).unwrap_or_default();
            table.push(Entry { name: name.clone(), parts });
        }
        reach_of(&resolve(&table, "job", 0), &table)
    }

    #[test]
    fn which_pipelines_a_job_is_in() {
        let plain = reach("job:\n  script: [x]\n");
        assert!(!plain.request && plain.branch);
        let mr = reach("job:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n");
        assert!(mr.request && mr.explicit && !mr.branch && mr.guard.is_none());
        let main = reach("job:\n  script: [x]\n  rules:\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n");
        assert!(!main.request && main.branch);
        let own = reach("job:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\" && $CI_MERGE_REQUEST_SOURCE_PROJECT_PATH == $CI_PROJECT_PATH\n");
        assert!(own.request && own.guard.is_some());
        let never = reach("job:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n    - when: always\n");
        assert!(!never.request && never.branch);
        let draft = reach("job:\n  script: [x]\n  rules:\n    - if: $CI_MERGE_REQUEST_TITLE =~ /^Draft/\n      when: never\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n");
        assert!(draft.request && draft.explicit && draft.guard.is_none());
        // tests that are true where the branch variable is empty, which is in merge request pipelines
        for open in [
            "$CI_COMMIT_BRANCH != $CI_DEFAULT_BRANCH",
            "$CI_COMMIT_BRANCH == null",
            "$CI_COMMIT_TAG == null",
            "$CI_COMMIT_REF_PROTECTED == \"false\"",
            "$CI_PIPELINE_SOURCE == \"push\" || $CI_PIPELINE_SOURCE =~ /^merge_request/",
            "$CI_COMMIT_BRANCH == \"\"",
        ] {
            assert!(cond(open).request, "{open}");
        }
        for shut in [
            "$CI_COMMIT_BRANCH",
            "$CI_COMMIT_TAG =~ /^v/",
            "$CI_COMMIT_BRANCH == \"main\" && $RUN_AI == \"yes\"",
            "$CI_PIPELINE_SOURCE == \"schedule\"",
            "$CI_PIPELINE_SOURCE != \"merge_request_event\"",
            "$CI_MERGE_REQUEST_IID == null",
        ] {
            assert!(!cond(shut).request, "{shut}");
        }
        // a never-rule that also needs `changes:` turns away only some merge requests
        let changes = reach("job:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      changes: [docs/**/*]\n      when: never\n    - if: $CI_MERGE_REQUEST_IID\n");
        assert!(changes.request && changes.guard.is_none());
        // rules behind a `!reference` are not read: nothing is concluded from them
        let behind = reach("job:\n  script: [x]\n  rules:\n    - [.mr_rules, rules]\n");
        assert!(behind.request && !behind.explicit && behind.guard.is_none());
        let mixed = reach("job:\n  script: [x]\n  rules:\n    - [.mr_rules, rules]\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\" && $CI_MERGE_REQUEST_SOURCE_PROJECT_PATH == $CI_PROJECT_PATH\n");
        assert!(mixed.request && mixed.guard.is_none());
        // alternatives under `only: variables:`
        let any = reach("job:\n  script: [x]\n  only:\n    refs: [merge_requests]\n    variables:\n      - $CI_MERGE_REQUEST_SOURCE_PROJECT_PATH == $CI_PROJECT_PATH\n      - $CI_MERGE_REQUEST_LABELS =~ /ai-review/\n");
        assert!(any.request && any.guard.is_none());
        let all = reach("job:\n  script: [x]\n  only:\n    refs: [merge_requests]\n    variables:\n      - $CI_MERGE_REQUEST_SOURCE_PROJECT_PATH == $CI_PROJECT_PATH\n");
        assert!(all.guard.is_some());
        // variable names end at a word boundary
        assert!(same_project("$CI_MERGE_REQUEST_SOURCE_PROJECT_ID == $CI_PROJECT_ID") && same_project("${CI_PROJECT_PATH} == ${CI_MERGE_REQUEST_SOURCE_PROJECT_PATH} && $X"));
        assert!(!same_project("$CI_MERGE_REQUEST_SOURCE_PROJECT_ID == $CI_PROJECT_ID_OVERRIDE") && !same_project("$CI_PROJECT_ID == $CI_MERGE_REQUEST_SOURCE_PROJECT_ID_X"));
        let manual = reach("job:\n  script: [x]\n  only: [merge_requests]\n  when: manual\n");
        assert!(manual.request && manual.guard.is_some() && !manual.branch);
        let wf = reach("workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n    - if: $CI_COMMIT_BRANCH\njob:\n  script: [x]\n");
        assert!(wf.request && wf.explicit && wf.branch);
        let both = reach("workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH\njob:\n  script: [x]\n  rules:\n    - if: $CI_MERGE_REQUEST_IID\n");
        assert!(!both.request);
    }

    #[test]
    fn extends_and_reference() {
        let y = yaml::parse(".base:\n  script: [echo base]\n  variables:\n    A: one\n.setup:\n  script: [echo setup]\njob:\n  extends: .base\n  variables:\n    B: two\n  before_script:\n    - [.setup, script]\n    - echo own\n").unwrap();
        let mut table = Vec::new();
        for (name, value) in y.as_map().unwrap().iter() {
            let parts = value.as_map().unwrap().iter().map(|(k, v)| Part { key: k.clone(), value: v.clone(), file: "f".into() }).collect();
            table.push(Entry { name: name.clone(), parts });
        }
        let job = resolve(&table, "job", 0);
        assert_eq!(part(&job, "variables").unwrap().value.as_map().unwrap().entries.len(), 2);
        let mut s = Script::default();
        commands(&table, &part(&job, "before_script").unwrap().value, "f", &mut s, 0);
        commands(&table, &part(&job, "script").unwrap().value, "f", &mut s, 0);
        assert_eq!(s.text, "echo setup\necho own\necho base\n");
    }

    #[test]
    fn names_whole_variables_and_patterns() {
        assert!(names("echo \"$CI_COMMIT_TAG\"", "CI_COMMIT_TAG") && !names("echo $CI_COMMIT_TAG_MESSAGE", "CI_COMMIT_TAG"));
        assert!(glob("*.yml", "a.yml") && glob("ci-*.yml", "ci-x.yml") && !glob("*.yml", "a.yaml") && glob("a.yml", "a.yml"));
        assert_eq!(write_sink("glab mr note 3 -m \"$A\"").map(|s| s.0), Some("comment"));
        assert_eq!(write_sink("glab mr update 3 --label \"$A\"").map(|s| s.0), Some("ci-write"));
        assert_eq!(write_sink("curl --header \"JOB-TOKEN: $CI_JOB_TOKEN\" -X POST \"$CI_API_V4_URL/projects/1/labels\" -d \"name=$A\"").map(|s| s.0), Some("ci-write"));
        assert_eq!(write_sink("glab mr view 3"), None);
    }
}
