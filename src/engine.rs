//! Taint propagation over GitHub Actions workflows.
//!
//! Sources are fields of the triggering event an outsider writes (issue body, PR title, ...).
//! Taint moves through `env:`, step outputs, job outputs, reusable-workflow inputs and outputs,
//! composite-action inputs and outputs, shell variables, files and called scripts. When it enters
//! an AI agent it comes out the other side as "agent output steered by the attacker", and that is
//! what the sinks look for.

use crate::model::{merge, merge2, sev_rank, sev_shift, Finding, Hop, Taint};
use crate::omap::OMap;
use crate::shell::{self, TMap};
use crate::yaml::{load, load_shared, YMap, Y};
use crate::rx::Rx;
use crate::{expr, rx, scripts, specs};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const MAX_DEPTH: usize = 5;
/// Key under which a job's file map remembers that the workspace holds a pull request's files.
const WORKSPACE: &str = "\u{0}workspace";
/// Set beside WORKSPACE when the outsider's files were checked out into a folder of their own
/// (`path:`), which leaves the root of the workspace the repository's.
const SUBDIR: &str = "\u{0}workspace-subdir";
const PR_FILES: &str = "files of the pull request's branch";
const FETCHED: &str = "issue or pull request text fetched with `gh`";
const COMMITS: &str = "commit messages of merged changes";
const STORED: &str = "issues and pull requests anyone can open, read later by this job";
const STORED_TITLES: &str = "titles of issues and pull requests anyone can open, listed by the agent";
const ARTIFACT: &str = "artifacts of the run that triggered this workflow";
const RUN_LOGS: &str = "logs of earlier workflow runs";
const RUN_LOGS_OPEN: &str = "logs of workflow runs an outsider can start";
const TOLD: &str = "issue or pull request text the agent fetches itself";
const POINTED: &str = "issue or pull request the agent is pointed at by number";
/// First hop of a checkout written as the triggering run's own head.
const RUN_HEAD: &str = "actions/checkout of the head of the triggering run (`github.event.workflow_run.head_*`)";
const READ_BY_ACTION: &str = "issue, pull request or comment text read by the action";

const FIX_AGENT: &str = "Keep outsiders away from this agent: gate the job on `author_association` being OWNER, MEMBER or COLLABORATOR, or remove the agent's tools, secrets and write permissions and treat what it returns as untrusted.";
const FIX_CODE: &str = "Never execute model output. Pass it through `env:` and use it as a quoted \"$VAR\" argument, and check it against a fixed allow-list first.";
const FIX_WRITE: &str = "Check the model's output against a fixed allow-list (for example the repository's known labels) before passing it on, and give the job only the one permission that operation needs.";

/// Third-party actions whose inputs change the repository.
const SINK_ACTIONS: &[(&str, &str)] = &[
    ("peter-evans/create-or-update-comment", "comment"),
    ("marocchino/sticky-pull-request-comment", "comment"),
    ("thollander/actions-comment-pull-request", "comment"),
    ("actions-ecosystem/action-create-comment", "comment"),
    ("peter-evans/create-pull-request", "github-write"),
    ("peter-evans/create-issue-from-file", "github-write"),
    ("actions-ecosystem/action-add-labels", "github-write"),
    ("softprops/action-gh-release", "github-write"),
    ("stefanzweifel/git-auto-commit-action", "git-write"),
    ("ad-m/github-push-action", "git-write"),
    ("ncipollo/release-action", "github-write"),
];

pub struct JobCtx {
    pub writes: Vec<String>,
    pub implicit_perms: bool,
    pub secrets: BTreeSet<String>,
    /// Everything the job's steps say, for finding the prompt files they render or point at.
    pub text: String,
    /// Environment variables the workflow or the job sets to a fixed value that no step changes.
    pub consts: Vec<(String, String)>,
    /// Variables of the workflow's or the job's `env:` that carry a credential (see `step_creds`).
    pub creds: Vec<String>,
    /// The workflow's and the job's `env:` as written, the job's over the workflow's.
    pub env_text: HashMap<String, String>,
    /// The token can be exchanged for an OIDC identity token (`id-token: write`).
    pub id_token: bool,
    /// For the GHA rules: the job runs on a self-hosted runner (`runs-on: [self-hosted, ...]`).
    pub self_hosted: bool,
    /// For the GHA rules: the job's `if:` lets one account through by `github.actor` alone, on
    /// `pull_request_target` or `workflow_run`, where a fork's author can make a bot the actor.
    pub actor_only: bool,
}

impl JobCtx {
    /// Secrets beyond the key the agent needs to reach its model.
    fn other_secrets(&self) -> bool {
        self.secrets.iter().any(|s| !model_key(s))
    }
    pub fn privileged(&self) -> bool {
        !self.writes.is_empty() || self.implicit_perms || self.other_secrets()
    }
    pub fn describe(&self) -> String {
        let mut bits = Vec::new();
        if !self.writes.is_empty() {
            let mut w = self.writes.clone();
            w.sort();
            bits.push(format!("token with write access to {}", w.join(", ")));
        } else if self.implicit_perms {
            bits.push("no `permissions:` block, so the token has the repository's default (often write) access".to_string());
        }
        if !self.secrets.is_empty() {
            bits.push(format!("secrets {}", self.secrets.iter().cloned().collect::<Vec<_>>().join(", ")));
        }
        bits.join("; ")
    }
    fn notes(&self) -> Vec<String> {
        let d = self.describe();
        if d.is_empty() {
            Vec::new()
        } else {
            vec![format!("The job runs with: {d}.")]
        }
    }
}

/// Trigger name -> its `types:` list when it has one.
pub type Triggers = OMap<Option<Vec<String>>>;

/// What stays fixed while one list of steps runs.
#[derive(Clone)]
pub struct Ctx {
    pub file: String,
    pub triggers: Triggers,
    pub unknown_caller: bool,
    pub inputs: TMap,
    pub needs: OMap<TMap>,
    pub guard: Option<String>,
    /// Custom authorisation check on the job that cannot be evaluated.
    pub soft: Option<String>,
    /// Events on which the job's `if:` keeps outsiders out.
    pub gated: BTreeSet<String>,
    /// Events on which the `if:` vouches for the pull request's author (a check on the commenter does not).
    pub gated_author: BTreeSet<String>,
    /// Folder of the composite action being read, for `$GITHUB_ACTION_PATH`.
    pub action_dir: Option<PathBuf>,
    /// A label the job's `if:` requires and that no issue template applies by itself.
    pub needs_label: Option<String>,
    /// A label whose presence the job tests while its author can still change what is read
    /// (new commits, an edited body): the approval outlives what was approved.
    pub sticky_label: Option<String>,
    /// The workflow whose run logs this job reads, when it names one, and whether an outsider
    /// can start that workflow.
    pub run_logs: Option<(bool, String)>,
    /// On `workflow_run`: whether a workflow it follows runs for pull requests (and so for a
    /// fork's), `Some(false)` when every one it names is found and none does, None when unknown.
    pub run_upstream: Option<bool>,
    /// For the GHA rules only: the checks the job, a job it needs or the job that called this
    /// workflow makes before going on (an environment, a gate job, a label, a bot-only `if:`, a
    /// step that stops the job), each with the line from which it holds: 0 for the whole job, the
    /// line of the next step for a step's check.
    pub classic_gate: Vec<(String, usize)>,
    /// For the GHA rules only: `soft` is a check they read for themselves, with its place, its
    /// test and its `if:` (a permission lookup in the job), or an output of a checking job that a
    /// branch of the job's `if:` does without; they do not lower a finding for it.
    pub classic_unsoft: bool,
    /// For the GHA rules only: `workflow_run` lists its branches by name, with no pattern, so
    /// the triggering run's branch is one of them.
    pub run_branches_fixed: bool,
    /// For the GHA rules only: the job's `if:` lets in only triggering runs that were not for a
    /// pull request (`github.event.workflow_run.event == 'release'`).
    pub run_not_pr: bool,
    /// For the GHA rules only: the check the job waits for (`soft`) lets a label through, on a
    /// trigger that runs again when the author pushes: the label stays on what comes after.
    pub soft_sticky: bool,
    /// For the GHA rules only: in a called workflow, the write scopes the calling job's own
    /// `permissions:` block grants (the token here gets no more than that).
    pub call_perms: Option<Vec<String>>,
}

/// What changes as steps run.
#[derive(Default)]
pub struct Level {
    pub env: TMap,
    pub steps: OMap<TMap>,
    /// Steps of this job that check who is asking, or that only run when such a step allowed it.
    pub checked: BTreeSet<String>,
    /// Steps that fetch who is asking (a permission, the author's association) without testing it.
    pub asked: BTreeSet<String>,
}

struct Call {
    inputs: TMap,
    triggers: Triggers,
    guard: Option<String>,
    secrets: BTreeSet<String>,
    gated: BTreeSet<String>,
    gated_author: BTreeSet<String>,
    /// A check in the calling job that the scanner could not fully read (see `Ctx.soft`).
    soft: Option<String>,
    run_upstream: Option<bool>,
    classic_gate: Vec<(String, usize)>,
    run_branches_fixed: bool,
    run_not_pr: bool,
    perms: Option<Vec<String>>,
}

struct WfState {
    needs: OMap<TMap>,
    job_gates: HashMap<String, BTreeSet<String>>,
    /// Jobs whose own steps check who is asking.
    checkers: BTreeSet<String>,
    /// Jobs that only run past a check the scanner cannot fully read, and what that check is.
    job_soft: HashMap<String, String>,
    /// Each job's own condition.
    job_if: HashMap<String, String>,
    /// What earlier jobs uploaded: artifact name, then each tainted file by its path inside it.
    artifacts: Vec<(String, Vec<(String, Vec<Taint>)>)>,
    /// For the GHA rules: the check each job, or a job it needs, makes before going on.
    classic_gates: HashMap<String, Vec<String>>,
    /// For the GHA rules: outputs a job sets to `true` only for someone with write access, with
    /// the check's name; a job that needs it and requires the output is behind the check.
    flag_gates: HashMap<String, Vec<(String, String)>>,
    /// Jobs whose text tests a label's name.
    label_checkers: BTreeSet<String>,
}

pub struct Analyzer {
    pub root: PathBuf,
    /// owner/repo -> local checkout, so `uses: owner/repo/path@ref` can be followed offline.
    pub repos: Vec<(String, PathBuf)>,
    findings: RefCell<Vec<Finding>>,
    /// Where each finding sits in `findings`, by its dedup key: a second report of one finds it
    /// without a pass over all the others.
    finding_at: RefCell<HashMap<String, usize>>,
    pub unresolved: RefCell<BTreeSet<String>>,
    pub files_scanned: RefCell<Vec<String>>,
    pub agent_steps: Cell<usize>,
    /// Times the triggers and gates of the calling job were consulted to build a source.
    pub cx_reads: Cell<u64>,
    /// Bytes of shell script followed so far for the workflow in hand, and the most allowed
    /// (0: no limit). See `scripts::shell_script`.
    pub script_work: Cell<u64>,
    pub script_budget: u64,
    /// Position, among the files scanned, of the workflow file being analysed.
    pub origin: Cell<usize>,
    /// Findings given so far by the workflow file at `stamped.0` (see `Finding::first`).
    stamped: Cell<(usize, usize)>,
    pub index: scripts::Index,
    pub follow_scripts: bool,
    /// Units of text the GHA rules have looked at for the workflow in hand (see
    /// `classic::WORK_BUDGET`); past the budget they stop looking.
    pub classic_work: Cell<u64>,
    /// What the GHA rules remember about each job whose steps are being read, innermost last.
    classic_jobs: RefCell<Vec<crate::classic::JobState>>,
    /// The lines of the workflow file in hand, read once when a step pins an action by commit
    /// hash: the version is in the comment after it (`@3d3c42e... # v7.0.1`).
    classic_lines: RefCell<Option<(String, Vec<String>)>>,
    /// For the GHA rules: outputs of a workflow's jobs set from what only they follow (an
    /// artifact's file, a branch name looked up with `gh`), by workflow file, job and output (lower
    /// case), for `${{ needs.JOB.outputs.NAME }}` in the jobs that need them.
    classic_needs: RefCell<HashMap<(String, String, String), Vec<Taint>>>,
}

fn canon(p: &Path) -> PathBuf {
    crate::cache::canonical(p).unwrap_or_else(|| normalize(p))
}

/// Lexical clean-up of a path that may not exist.
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

fn origin_name(root: &Path) -> Option<String> {
    let cfg = std::fs::read(root.join(".git").join("config")).ok()?;
    let cfg = String::from_utf8_lossy(&cfg).to_string();
    rx!(r#"(?ms)\[remote "origin"\][^\[]*?url\s*=\s*\S*?[:/]([\w.-]+/[\w.-]+?)(?:\.git)?\s*$"#)
        .find(&cfg)
        .and_then(|m| m.get(1).map(|s| s.to_string()))
}

fn guarded(ts: Vec<Taint>, guard: &Option<String>) -> Vec<Taint> {
    match guard {
        None => ts,
        Some(g) => ts
            .into_iter()
            .map(|mut t| {
                // what a pull request's or issue's author wrote is cleared where it is read, by a
                // check on the author: a later check on who commented does not vouch for it
                if t.guard.is_none() && t.source != PR_FILES && t.source != FETCHED {
                    t.guard = Some(g.clone());
                }
                t
            })
            .collect(),
    }
}

fn triggers_of(wf: &Y) -> Triggers {
    let mut out: Triggers = OMap::new();
    match wf.get("on") {
        Y::Str(s) => out.insert(s.s.clone(), None),
        Y::Bool(b) => out.insert(if *b { "true" } else { "false" }, None),
        Y::Seq(items, _) => items.iter().for_each(|e| out.insert(e.text().to_string(), None)),
        Y::Map(m) => {
            for (k, v) in m.iter() {
                let types = v.get("types").as_seq().filter(|l| !l.is_empty()).map(|l| l.iter().map(|x| x.text().to_string()).collect());
                out.insert(k.clone(), types);
            }
        }
        _ => {}
    }
    out
}

fn trigger_set(t: &Triggers) -> BTreeSet<String> {
    t.iter().map(|(k, _)| k.clone()).collect()
}

fn needs_of(job: &Y) -> Vec<String> {
    match job.get("needs") {
        Y::Str(s) => vec![s.s.clone()],
        Y::Seq(items, _) => items.iter().map(|x| x.text().to_string()).collect(),
        _ => Vec::new(),
    }
}

fn perms(job: &Y, wf: &Y) -> (Vec<String>, bool) {
    let p = match job.as_map().and_then(|m| m.get("permissions")) {
        Some(p) => p,
        None => match wf.as_map().and_then(|m| m.get("permissions")) {
            Some(p) => p,
            None => return (Vec::new(), true),
        },
    };
    match p {
        Y::Str(s) if s.s == "write-all" => (vec!["everything".to_string()], false),
        // `id-token` lets the job ask for an identity token and `copilot-requests` lets it call
        // Copilot: neither writes to the repository
        Y::Map(m) => (
            m.iter().filter(|(k, v)| v.text() == "write" && *k != "id-token" && *k != "copilot-requests").map(|(k, _)| k.clone()).collect(),
            false,
        ),
        _ => (Vec::new(), false),
    }
}

/// Does a prompt name this file (by its base name, as a whole word)?
fn prompt_mentions(prompt: &str, fname: &str) -> bool {
    let base = fname.rsplit('/').next().unwrap_or("");
    if base.chars().count() < 4 || base.contains('$') || !base.contains('.') {
        return false;
    }
    let ok = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    let mut from = 0;
    while let Some(i) = prompt[from..].find(base) {
        let (a, b) = (from + i, from + i + base.len());
        let before = prompt[..a].chars().next_back().map(ok).unwrap_or(false);
        let after = prompt[b..].chars().next().map(ok).unwrap_or(false);
        if !before && !after {
            return true;
        }
        from = a + base.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    false
}

/// Is `name` in `text` as an identifier of its own (not a property, not part of a longer name)?
fn has_word(text: &str, name: &str) -> bool {
    let part = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    text.match_indices(name).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + name.len()..].chars().next();
        !before.map(|c| part(c) || c == '.').unwrap_or(false) && !after.map(part).unwrap_or(false)
    })
}

/// Most bytes of shell script followed for one workflow file, counting a script again each time
/// it is called: far above what glue scripts come to, and a bound on the time a repository whose
/// workflows drive a large shell program can take.
pub const SCRIPT_BUDGET: u64 = 4 * 1024 * 1024;

/// Names of step outputs that carry bookkeeping (counts, costs, run states) rather than text.
/// Numbers, links and ids are left out on purpose: a model can be asked to write those.
fn bookkeeping(name: &str) -> bool {
    let n = name.to_lowercase();
    rx!(r"(?:^|[_-])(?:tokens?|cost|usage|duration|elapsed|count|total|exit[_-]?code|session[_-]?id|success|conclusion|outcome|turns|num[_-]\w+)$").is_match(&n)
}

impl Analyzer {
    pub fn new(root: &Path, repos: &[(String, PathBuf)], name: Option<&str>) -> Analyzer {
        let root = canon(root);
        let mut map: Vec<(String, PathBuf)> = repos.iter().map(|(k, v)| (k.to_lowercase(), canon(v))).collect();
        if let Some(n) = name.map(|s| s.to_string()).or_else(|| origin_name(&root)) {
            if !map.iter().any(|(k, _)| *k == n.to_lowercase()) {
                map.push((n.to_lowercase(), root.clone()));
            }
        }
        let mut roots = vec![root.clone()];
        for (_, p) in &map {
            if !roots.contains(p) {
                roots.push(p.clone());
            }
        }
        Analyzer {
            root,
            repos: map,
            findings: RefCell::new(Vec::new()),
            finding_at: RefCell::new(HashMap::new()),
            unresolved: RefCell::new(BTreeSet::new()),
            files_scanned: RefCell::new(Vec::new()),
            agent_steps: Cell::new(0),
            cx_reads: Cell::new(0),
            stamped: Cell::new((usize::MAX, 0)),
            script_work: Cell::new(0),
            script_budget: std::env::var("AGENTSINK_SCRIPT_BUDGET").ok().and_then(|v| v.parse::<u64>().ok()).map(|kb| kb * 1024).unwrap_or(SCRIPT_BUDGET),
            origin: Cell::new(0),
            index: scripts::Index::new(roots),
            follow_scripts: true,
            classic_work: Cell::new(0),
            classic_jobs: RefCell::new(Vec::new()),
            classic_lines: RefCell::new(None),
            classic_needs: RefCell::new(HashMap::new()),
        }
    }

    // ------------------------------------------------------------------ entry

    pub fn workflow_files(&self) -> Vec<PathBuf> {
        let dir = self.root.join(".github").join("workflows");
        let mut out: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yml") | Some("yaml")))
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        out
    }

    pub fn run(&self, files: Option<Vec<PathBuf>>) -> Vec<Finding> {
        let files = files.filter(|f| !f.is_empty()).unwrap_or_else(|| self.workflow_files());
        let called = self.called_workflows(&files);
        self.run_part(&files, &called, 0);
        self.sorted_findings()
    }

    /// Local workflows that some job in `files` calls with `uses:`.
    pub fn called_workflows(&self, files: &[PathBuf]) -> Vec<PathBuf> {
        let mut called: Vec<PathBuf> = Vec::new();
        for f in files {
            let Ok(text) = std::fs::read_to_string(f) else { continue };
            if !text.contains("uses:") {
                continue;
            }
            for line in text.lines() {
                // `uses: ./.github/workflows/x.yml` or `- uses: owner/repo/.github/workflows/x.yml@ref`
                let t = line.trim_start().trim_start_matches("- ").trim_start();
                let Some(rest) = t.strip_prefix("uses:") else { continue };
                let name = rest.trim().trim_matches(|c| c == '"' || c == '\'');
                let name = name.split(|c: char| c.is_whitespace() || c == '#' || c == '"' || c == '\'').next().unwrap_or("");
                if !name.contains("workflows/") {
                    continue;
                }
                if let Some(target) = self.local(name) {
                    if !called.contains(&target) {
                        called.push(target);
                    }
                }
            }
        }
        called
    }

    /// Analyse some of the workflow files; `called` lists the workflows reached through a caller.
    pub fn run_part(&self, files: &[PathBuf], called: &[PathBuf], first: usize) {
        for (i, f) in files.iter().enumerate() {
            self.origin.set(first + i);
            let started = std::time::Instant::now();
            let _t = crate::prof::phase("file");
            let Some(wf) = load(f) else { continue };
            if wf.get("jobs").as_map().is_none() {
                continue;
            }
            let triggers = triggers_of(&wf);
            let only_called = !triggers.is_empty() && triggers.iter().all(|(k, _)| k == "workflow_call");
            if only_called && called.contains(&canon(f)) {
                continue; // analysed through its callers, with their triggers and inputs
            }
            self.script_work.set(0);
            self.classic_work.set(0);
            self.classic_needs.borrow_mut().clear();
            if f.to_string_lossy().ends_with(".lock.yml") {
                if let Ok(text) = std::fs::read_to_string(f) {
                    let names: Vec<String> = triggers.iter().map(|(k, _)| k.to_string()).collect();
                    crate::ghaw::check(self, &self.rel(f), &text, &wf, &names);
                }
            }
            self.workflow(f, &wf, None, 0);
            if crate::prof::on() {
                crate::prof::file(started.elapsed(), format!("{} work={}", self.rel(f), self.script_work.get()));
            }
            if std::env::var("AGENTSINK_WORK").is_ok() {
                eprintln!("WORK {} {}", self.script_work.get(), f.display());
            }
            if self.over_budget() {
                self.unresolved.borrow_mut().insert(format!("shell scripts called by other scripts in {}, past the script budget (--script-budget)", self.rel(f)));
                eprintln!(
                    "agentsink: {}: script budget of {} KB reached; from there on only the scripts the workflow calls directly were read, not the scripts they call (raise with --script-budget KB, 0 for no limit)",
                    self.rel(f),
                    self.script_budget / 1024
                );
            }
        }
    }

    /// A step that posts an agent mention (`@claude ...`) as a comment under a personal or app
    /// token. A comment from that account starts the agent's own workflow as a trusted user, so
    /// the agent's check on who asked passes for an item an outsider opened. (A comment posted
    /// with the job's own token starts no workflow.)
    fn summons(&self, st: &Y, cx: &Ctx, guard: &Option<String>, line: usize) {
        let code = format!("{}\n{}", st.get("run").text(), st.get("with").get("script").text());
        if !code.contains('@') || line == 0 {
            return;
        }
        let Some(m) = rx!(r#"(?:--body(?:=|\s+)|-b\s+|\bbody\s*[:=]\s*)["'`]\s*(@(?:claude|codex|copilot|gemini-cli|gemini|opencode|cursoragent|cursor|jules|openhands-agent|openhands|devin|qwen)\b)"#).find(&code)
        else {
            return;
        };
        let mention = m.get(1).unwrap_or("@agent").to_string();
        let token = [st.get("env").get("GH_TOKEN"), st.get("env").get("GITHUB_TOKEN"), st.get("with").get("github-token"), st.get("with").get("token")]
            .iter()
            .map(|v| v.text().to_string())
            .find(|v| !v.is_empty())
            .unwrap_or_default();
        if token.is_empty() || rx!(r"github\.token|secrets\.GITHUB_TOKEN\b").is_match(&token) {
            return;
        }
        let token = token.trim_matches(|c: char| c == '$' || c == '{' || c == '}' || c.is_whitespace()).to_string();
        let reach = match self.event_taint("an event outsiders can fire", String::new(), cx, guard, &cx.file, line) {
            Some(t) if t.guard.is_none() => format!("on {}", t.events.iter().cloned().collect::<Vec<_>>().join(", ")),
            Some(_) => return,
            None if cx.triggers.contains("schedule") && rx!(r"\bgh\s+(?:issue|pr)\s+list\b|issues\.listForRepo|pulls\.list\b").is_match(&code) => {
                "on a timer, for the open issues or pull requests it lists".to_string()
            }
            None => return,
        };
        if cx.soft.is_some() {
            return;
        }
        // is there a workflow here that answers that mention?
        let answered = self.workflow_files().iter().any(|f| {
            std::fs::read_to_string(f).map(|t| t.contains("issue_comment") && t.contains(&mention) && self.rel(f) != cx.file).unwrap_or(false)
        });
        let message = format!(
            "This step posts `{mention}` as a comment with `{token}` {reach}. A comment from that account starts the agent's workflow as a trusted user, on an item anyone may have opened."
        );
        let mut notes = Vec::new();
        if answered {
            notes.push(format!("A workflow in this repository runs on comments that contain `{mention}`."));
        }
        self.keep(Finding {
            rule: "AWI004",
            severity: if answered { "high" } else { "medium" },
            title: "Workflow calls an AI agent in under a trusted identity".to_string(),
            file: cx.file.clone(),
            line,
            message: message.clone(),
            path: vec![Hop { text: message, file: cx.file.clone(), line }],
            fix: "Check who opened the item before posting the mention, or post it with the job's own token and start the agent from this workflow instead.".to_string(),
            source: "an item outsiders can open".to_string(),
            notes,
            suppressed: None,
            confidence: if answered { "high" } else { "medium" },
            order: self.origin.get(),
            first: (0, 0),
            anchor: String::new(),
        });
    }

    /// A job that hands an outsider-reachable event to a reusable workflow in another repository
    /// which, by its name or the secrets it is given, runs an agent. The scan cannot read it, so
    /// it says so instead of saying nothing.
    fn unread_agent_workflow(&self, uses: &str, job: &Y, cx: &Ctx) {
        if uses.starts_with("./") || !uses.contains(".github/workflows/") {
            return;
        }
        let path = uses.split('@').next().unwrap_or("").to_lowercase();
        let file = path.rsplit('/').next().unwrap_or("");
        let strong = rx!(r"claude|gemini|opencode|llm|gpt").is_match(file);
        let weak = rx!(r"codex|copilot|\bai[-_]|[-_]ai\b").is_match(file) && !file.contains("codex-preview");
        let mut text = Vec::new();
        job.get("secrets").strings(&mut text);
        let keyed = text.iter().any(|t| rx!(r"(?i)ANTHROPIC|OPENAI|CLAUDE|GEMINI|OPENCODE|CODEX|OPENROUTER").is_match(t));
        let inherits = job.get("secrets").text() == "inherit";
        if !(strong || keyed || (weak && inherits)) || uses.starts_with("$/") {
            return;
        }
        let line = job.get("uses").line();
        let Some(t) = self.event_taint("an event outsiders can fire", String::new(), cx, &None, &cx.file, line) else { return };
        // on pull_request alone a fork's run has no secrets, so a keyed agent cannot run for an outsider
        if t.guard.is_some() || cx.soft.is_some() || line == 0 || t.events.iter().all(|e| e == "pull_request") {
            return;
        }
        let events = t.events.iter().cloned().collect::<Vec<_>>().join(", ");
        let message = format!(
            "`{uses}` looks like it runs an AI agent and is called on {events} with no check on who fired it; the called workflow is in another repository, so this scan cannot tell whether it checks."
        );
        self.keep(Finding {
            rule: "AWI111",
            severity: "low",
            title: "AI agent runs in a workflow this scan cannot read".to_string(),
            file: cx.file.clone(),
            line,
            message: message.clone(),
            path: vec![Hop { text: message, file: cx.file.clone(), line }],
            fix: "Check who started the run in the calling job, or scan the called repository too (--repo-map owner/repo=path).".to_string(),
            source: "configuration".to_string(),
            notes: Vec::new(),
            suppressed: None,
            confidence: "medium",
            order: self.origin.get(),
            first: (0, 0),
            anchor: String::new(),
        });
    }

    /// What the repository's own agent settings files say (Claude Code's `.claude/settings*.json`).
    pub fn agent_settings(&self) -> String {
        let mut out = String::new();
        for name in [".claude/settings.json", ".claude/settings.local.json"] {
            if let Ok(t) = std::fs::read_to_string(self.root.join(name)) {
                out.push_str(&t);
            }
        }
        out
    }

    /// Is the Codex permission profile `name` defined, in a configuration file kept in this
    /// repository, as read-only with no network?
    fn codex_profile(&self, name: &str) -> bool {
        if !rx!(r"^[\w-]+$").is_match(name) {
            return false;
        }
        // every file that defines the profile has to define it as read-only
        let mut verdicts: Vec<bool> = Vec::new();
        for dir in [".github", ".codex", ".github/codex", ".github/workflows"] {
            let Ok(rd) = std::fs::read_dir(self.root.join(dir)) else { continue };
            for p in rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().and_then(|e| e.to_str()) == Some("toml")).take(20) {
                if let Ok(t) = std::fs::read_to_string(&p) {
                    if t.len() < 100_000 && t.contains(&format!("[permissions.{name}")) {
                        verdicts.push(specs::codex_profile_read_only(&t, name));
                    }
                }
            }
        }
        !verdicts.is_empty() && verdicts.iter().all(|v| *v)
    }

    /// Workflows of this repository: display name, file name, whether someone without write
    /// access can start one (by opening an issue or a pull request, or commenting), and whether a
    /// pull request starts it.
    fn workflow_names(&self) -> std::sync::Arc<Vec<(String, String, bool, bool)>> {
        static NAMES: crate::cache::Shared<PathBuf, std::sync::Arc<Vec<(String, String, bool, bool)>>> = crate::cache::Shared::new();
        NAMES.get_or(&self.root, || {
            let mut out = Vec::new();
            for path in self.workflow_files() {
                // read as text: the name and the triggers sit at the top level of the file
                let Ok(text) = std::fs::read_to_string(&path) else { continue };
                let name = rx!(r#"(?m)^name:\s*["']?([^"'\n#]+?)["']?\s*(?:#.*)?$"#).find(&text).and_then(|m| m.get(1)).unwrap_or("").trim().to_string();
                let mut on = String::new();
                let mut inside = false;
                for line in text.lines() {
                    if rx!(r#"^["']?on["']?\s*:"#).is_match(line) {
                        inside = true;
                        on.push_str(line);
                    } else if inside {
                        if !line.is_empty() && !line.starts_with(char::is_whitespace) && !line.starts_with('#') {
                            break;
                        }
                        on.push('\n');
                        on.push_str(line);
                    }
                }
                // closed only when every trigger is a timer, a manual start, a push or a release
                let mut events: Vec<String> = rx!(r"(?m)^\s{1,4}([a-z_]+)\s*:").find_all(&on).iter().filter_map(|m| m.get(1).map(|s| s.to_string())).collect();
                events.extend(rx!(r"[a-z_]+").find_all(on.lines().next().unwrap_or("").split_once(':').map(|(_, v)| v).unwrap_or("")).iter().map(|m| m.as_str().to_string()));
                const OPEN: [&str; 15] = [
                    "issues", "issue_comment", "pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment",
                    "discussion", "discussion_comment", "workflow_run", "merge_group", "fork", "watch", "gollum", "check_run", "check_suite",
                ];
                let open = events.iter().any(|e| OPEN.contains(&e.as_str()));
                let pr = events.iter().any(|e| matches!(e.as_str(), "pull_request" | "pull_request_target" | "pull_request_review" | "pull_request_review_comment"));
                let file = path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
                out.push((name, file, open, pr));
            }
            std::sync::Arc::new(out)
        })
    }

    /// On `workflow_run`: does a workflow it follows run for pull requests? `Some(false)` only
    /// when every workflow it names is found in this repository and none does; None when one is
    /// not found (another repository, a pattern) or none is named.
    fn run_upstream(&self, wf: &Y) -> Option<bool> {
        let names: Vec<String> = match wf.get("on").get("workflow_run").get("workflows") {
            Y::Seq(items, _) => items.iter().map(|x| x.text().trim().to_string()).collect(),
            Y::Str(s) => vec![s.s.trim().to_string()],
            _ => return None,
        };
        if names.is_empty() {
            return None;
        }
        let known = self.workflow_names();
        let mut all = true;
        for n in &names {
            match known.iter().find(|(name, file, _, _)| (!name.is_empty() && name == n) || file == n) {
                Some((_, _, _, true)) => return Some(true),
                Some(_) => {}
                None => all = false,
            }
        }
        all.then_some(false)
    }

    /// The workflow whose runs a job reads the logs of, when the job names it: `Some((open, name))`,
    /// `open` when an outsider can start that workflow. None when no workflow is named.
    fn named_runs(&self, strings: &[&str]) -> Option<(bool, String)> {
        let names = self.workflow_names();
        // each way of naming a workflow, with the first workflow it names
        let mut by_piece: HashMap<&str, usize> = HashMap::new();
        for (i, (name, file, _, _)) in names.iter().enumerate() {
            let stem = file.strip_suffix(".yml").or(file.strip_suffix(".yaml"));
            for key in [Some(name.as_str()).filter(|n| !n.is_empty()), Some(file.as_str()), stem].into_iter().flatten() {
                by_piece.entry(key).or_insert(i);
            }
        }
        let lookup = |piece: &str| -> Option<(bool, String)> {
            let piece = piece.trim();
            if piece.len() < 2 || piece.len() > 80 {
                return None;
            }
            by_piece.get(piece).map(|i| &names[*i]).map(|(name, file, open, _)| (*open, if name.is_empty() { file.clone() } else { name.clone() }))
        };
        // the command says which workflow: `--workflow X`, `-w X`, `workflows/<file>/runs`
        let mut said = false;
        let mut variable = false;
        let mut hit: Option<(bool, String)> = None;
        for s in strings {
            for m in rx!(r#"(?:--workflow|\s-w)[= ]\s*(?:"([^"\n]+)"|'([^'\n]+)'|([^\s"']+))|workflows/([\w.-]+)/runs"#).find_all(s) {
                said = true;
                let v = m.first_group().unwrap_or("");
                if v.contains('$') {
                    variable = true;
                } else if let Some(found) = lookup(v) {
                    if found.0 {
                        return Some(found);
                    }
                    hit.get_or_insert(found);
                }
            }
        }
        if said && !variable {
            return hit;
        }
        // otherwise a name held in a variable, a matrix value or the prompt
        for s in strings {
            for piece in s.split(|c| matches!(c, ',' | '\n' | '/' | '"' | '\'')) {
                if let Some(found) = lookup(piece) {
                    if found.0 {
                        return Some(found);
                    }
                    hit.get_or_insert(found);
                }
            }
        }
        hit
    }

    pub fn over_budget(&self) -> bool {
        self.script_budget > 0 && self.script_work.get() > self.script_budget
    }

    /// Would `work` in all stay within the budget? A remembered script answer is used only then:
    /// a run that stays within it was never cut short, so it costs what it cost when remembered,
    /// while one the budget stops part-way costs only the part it got through.
    pub fn fits(&self, work: u64) -> bool {
        self.script_budget == 0 || work <= self.script_budget
    }

    pub fn sorted_findings(&self) -> Vec<Finding> {
        let mut out = self.findings.borrow().clone();
        out.sort_by(|a, b| {
            sev_rank(b.severity).cmp(&sev_rank(a.severity)).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)).then(a.order.cmp(&b.order)).then(a.first.cmp(&b.first))
        });
        out
    }

    /// Take in what another analyzer of the same repository found (files are analysed in parallel).
    pub fn absorb(&self, findings: Vec<Finding>, unresolved: BTreeSet<String>, scanned: Vec<String>, agent_steps: usize) {
        for f in findings {
            self.merge_in(f);
        }
        self.unresolved.borrow_mut().extend(unresolved);
        for f in scanned {
            self.mark_scanned(&f);
        }
        self.agent_steps.set(self.agent_steps.get() + agent_steps);
    }

    pub fn take(&self) -> (Vec<Finding>, BTreeSet<String>, Vec<String>, usize) {
        (self.findings.take(), self.unresolved.take(), self.files_scanned.take(), self.agent_steps.get())
    }

    pub fn keep(&self, mut f: Finding) {
        let (at, n) = self.stamped.get();
        let n = if at == self.origin.get() { n } else { 0 };
        f.first = (self.origin.get(), n);
        self.stamped.set((self.origin.get(), n + 1));
        self.merge_in(f);
    }

    /// One finding in: a second report of the same finding keeps the better of the two.
    fn merge_in(&self, f: Finding) {
        let fp = f.dedup_key();
        let mut all = self.findings.borrow_mut();
        let mut at = self.finding_at.borrow_mut();
        // the findings were taken since: the places are stale
        if all.len() < at.len() || (all.is_empty() && !at.is_empty()) {
            at.clear();
        }
        match at.get(&fp).copied().filter(|i| *i < all.len()).and_then(|i| all.get_mut(i)) {
            None => {
                at.insert(fp, all.len());
                all.push(f);
            }
            Some(cur) => {
                let same_kind = cur.suppressed.is_some() == f.suppressed.is_some();
                let better = (cur.suppressed.is_some() && f.suppressed.is_none())
                    || (same_kind && sev_rank(f.severity) > sev_rank(cur.severity))
                    || (same_kind && sev_rank(f.severity) == sev_rank(cur.severity) && f.order < cur.order);
                let first = cur.first.min(f.first);
                if better {
                    *cur = f;
                }
                cur.first = first;
            }
        }
    }

    // ---------------------------------------------------------------- helpers

    pub fn rel(&self, path: &Path) -> String {
        let path = canon(path);
        if let Ok(r) = path.strip_prefix(&self.root) {
            return r.to_string_lossy().to_string();
        }
        for (name, base) in &self.repos {
            if let Ok(r) = path.strip_prefix(base) {
                return format!("{}:{}", name, r.to_string_lossy());
            }
        }
        path.to_string_lossy().to_string()
    }

    /// Record a script file that was read.
    pub fn note_script(&self, file: &str) {
        self.mark_scanned(file);
    }

    /// Does an issue template put this label on new issues by itself? Then anyone gets it.
    fn template_applies(&self, label: &str) -> bool {
        let dir = self.root.join(".github").join("ISSUE_TEMPLATE");
        let Ok(rd) = std::fs::read_dir(dir) else { return false };
        rd.filter_map(|e| e.ok()).any(|e| {
            std::fs::read_to_string(e.path())
                .map(|t| t.lines().any(|l| l.trim_start().starts_with("labels") && l.contains(label)) || {
                    // a YAML list under `labels:`
                    let mut on = false;
                    t.lines().any(|l| {
                        let tl = l.trim_start();
                        if tl.starts_with("labels") {
                            on = true;
                            return false;
                        }
                        if on && tl.starts_with('-') {
                            return tl.contains(label);
                        }
                        on = false;
                        false
                    })
                })
                .unwrap_or(false)
        })
    }

    fn mark_scanned(&self, file: &str) {
        let mut fs = self.files_scanned.borrow_mut();
        if !fs.iter().any(|f| f == file) {
            fs.push(file.to_string());
        }
    }

    /// Local path of a `uses:` target: `./path`, or `owner/repo/path@ref` when that repo is known.
    fn local(&self, uses: &str) -> Option<PathBuf> {
        if uses.starts_with("./") {
            return Some(canon(&self.root.join(uses.split('@').next().unwrap_or(""))));
        }
        let m = rx!(r"^([\w.-]+/[\w.-]+)/(.+?)(?:@.*)?$").find(uses)?;
        let repo = m.get(1)?.to_lowercase();
        let base = self.repos.iter().find(|(k, _)| *k == repo).map(|(_, p)| p)?;
        Some(canon(&base.join(m.get(2)?)))
    }

    fn ref_taints(&self, r: &str, cx: &Ctx, lv: &Level, ln: usize) -> Vec<Taint> {
        let parts: Vec<&str> = r.split('.').collect();
        let head = parts[0];
        let from_outs = |outs: Option<&TMap>, whole_ok: bool| -> Vec<Taint> {
            let Some(outs) = outs else { return Vec::new() };
            let empty: Vec<Taint> = Vec::new();
            if parts.len() >= 4 && parts[2] == "outputs" {
                // a counter, a cost or an id among an agent's outputs is not the model's words
                let any = if bookkeeping(parts[3]) { &empty } else { outs.get("*").unwrap_or(&empty) };
                return merge2(outs.get(parts[3]).unwrap_or(&empty), any);
            }
            if whole_ok {
                return merge(outs.values().map(|v| &v[..]));
            }
            Vec::new()
        };
        if head == "env" && parts.len() >= 2 {
            return lv.env.iter().find(|(k, _)| k.to_lowercase() == parts[1]).map(|(_, v)| v.clone()).unwrap_or_default();
        }
        if head == "steps" && parts.len() >= 2 {
            let whole = (parts.len() == 3 && parts[2] == "outputs") || parts.len() == 2;
            return from_outs(lv.steps.get(parts[1]), whole);
        }
        if (head == "needs" || head == "jobs") && parts.len() >= 2 {
            let whole = parts.len() <= 3 && (parts.len() == 2 || parts[2] == "outputs");
            return from_outs(cx.needs.get(parts[1]), whole);
        }
        if head == "inputs" && parts.len() >= 2 {
            return cx.inputs.get(parts[1]).cloned().unwrap_or_default();
        }
        if r.starts_with("github.event.inputs.") && parts.len() >= 4 {
            return cx.inputs.get(parts[3]).cloned().unwrap_or_default();
        }
        let Some(events) = expr::source_events(r) else { return Vec::new() };
        let live: BTreeSet<String> =
            if cx.unknown_caller { events } else { events.into_iter().filter(|e| cx.triggers.contains(e)).collect() };
        if live.is_empty() {
            return Vec::new();
        }
        let hops = vec![Hop { text: format!("an outsider writes `{r}`"), file: cx.file.clone(), line: ln }];
        let open: BTreeSet<String> = live.difference(&cx.gated).cloned().collect();
        if !open.is_empty() {
            return vec![Taint { source: r.to_string(), events: open, hops, via_agent: false, guard: cx.guard.clone() }];
        }
        let why = cx.guard.clone().unwrap_or_else(|| {
            format!("the job's `if:` keeps outsiders out on {}", live.iter().cloned().collect::<Vec<_>>().join(", "))
        });
        vec![Taint { source: r.to_string(), events: live, hops, via_agent: false, guard: Some(why) }]
    }

    /// Taints of every expression inside a YAML scalar, with correct line numbers.
    fn value_taints(&self, value: &Y, cx: &Ctx, lv: &Level, guard: &Option<String>) -> Vec<Taint> {
        let s = value.text();
        if s.is_empty() {
            return Vec::new();
        }
        let mut groups: Vec<Vec<Taint>> = Vec::new();
        for (off, body) in expr::expressions(s) {
            let ln = value.as_ystr().map(|y| y.line_of(s[..off].matches('\n').count())).unwrap_or(0);
            for r in expr::refs(body) {
                groups.push(self.ref_taints(&r, cx, lv, ln));
            }
        }
        guarded(merge(groups.iter().map(|g| &g[..])), guard)
    }

    fn line_taints(&self, s: &str, ln: usize, cx: &Ctx, lv: &Level, guard: &Option<String>) -> Vec<Taint> {
        let mut groups: Vec<Vec<Taint>> = Vec::new();
        for (_, body) in expr::expressions(s) {
            for r in expr::refs(body) {
                groups.push(self.ref_taints(&r, cx, lv, ln));
            }
        }
        guarded(merge(groups.iter().map(|g| &g[..])), guard)
    }

    /// Taint for something that reads the triggering issue, pull request or comment by itself,
    /// when an outsider can fire one of the workflow's triggers.
    pub fn event_taint(&self, source: &str, text: String, cx: &Ctx, gate: &Option<String>, file: &str, ln: usize) -> Option<Taint> {
        self.cx_reads.set(self.cx_reads.get() + 1);
        let mut live: BTreeSet<String> = cx.triggers.iter().map(|(k, _)| k.clone()).filter(|k| expr::is_external(k)).collect();
        if live.is_empty() && cx.unknown_caller {
            live = expr::EXTERNAL_EVENTS.iter().map(|s| s.to_string()).collect();
        }
        let open: BTreeSet<String> = live.difference(&cx.gated).cloned().collect();
        let gated_out = !live.is_empty() && open.is_empty();
        let live = if open.is_empty() { live } else { open };
        if live.is_empty() {
            return None;
        }
        let why = cx
            .guard
            .clone()
            .or(gate.clone())
            .or(if gated_out { Some("the job's `if:` keeps outsiders out".to_string()) } else { None });
        Some(Taint {
            source: source.to_string(),
            events: live,
            hops: vec![Hop { text, file: file.to_string(), line: ln }],
            via_agent: false,
            guard: why,
        })
    }

    /// Event fields named after `prefix` in a piece of code (`.issue.body` after the event file,
    /// `context.payload.comment.body`), as taints. A whole object (`.issue`) counts as its body.
    fn payload_taints(&self, text: &str, dotted: &Rx, how: &str, cx: &Ctx, lv: &Level, file: &str, ln: usize) -> Vec<Taint> {
        let mut groups: Vec<Vec<Taint>> = Vec::new();
        for m in dotted.find_all(text) {
            let path = m.get(1).unwrap_or("");
            let mut r = format!("github.event.{path}");
            if matches!(path, "issue" | "pull_request" | "comment" | "review" | "discussion") {
                r.push_str(".body");
            }
            let mut ts = self.ref_taints(&r, cx, lv, ln);
            for t in &mut ts {
                t.hops = vec![Hop { text: format!("an outsider writes `{r}`, {how}"), file: file.to_string(), line: ln }];
            }
            groups.push(ts);
        }
        merge(groups.iter().map(|g| &g[..]))
    }

    /// Attacker text a shell line reads while the job runs.
    pub fn fetched_taints(&self, text: &str, ln: usize, cx: &Ctx, lv: &Level, guard: &Option<String>, file: &str) -> Vec<Taint> {
        let mut groups: Vec<Vec<Taint>> = Vec::new();
        if text.contains("GITHUB_EVENT_PATH") {
            let named = self.payload_taints(text, rx!(r"(?<![\w\])])\.((?:[a-z_]+\.)*[a-z_]+)\b(?!\s*\()"), "read here from the event file", cx, lv, file, ln);
            let whole = rx!(r#"\bcat\s+"?\$\{?GITHUB_EVENT_PATH|<\s*"?\$\{?GITHUB_EVENT_PATH|\bjq\s+(?:-\w+\s+)*(?:'\.'|"\."|\.)\s"#).is_match(text);
            if named.is_empty() && whole {
                let how = "the whole event, with the issue, pull request or comment text in it, is read from the event file".to_string();
                groups.extend(self.event_taint("issue, pull request or comment text in the event file", how, cx, &None, file, ln).map(|t| vec![t]));
            }
            groups.push(named);
        }
        let mut stored = specs::gh_stored(text);
        if let Some(what) = specs::gh_fetch(text) {
            let how = format!("`{what}` fetches text an outsider wrote");
            // a check on who commented says nothing about who wrote the issue or pull request
            let mut as_author = cx.clone();
            as_author.gated = cx.gated_author.clone();
            let vouched = cx.gated.is_subset(&cx.gated_author);
            if !vouched {
                as_author.guard = None;
            }
            let t = self.event_taint(FETCHED, how, &as_author, if vouched { guard } else { &None }, file, ln);
            // on a timer nobody triggers the job, but the item it reads was still written by anyone
            if t.is_none() && cx.triggers.contains("schedule") {
                if what == "gh run view --log" {
                    // whose runs? Logs of a workflow only a timer or a maintainer starts hold no
                    // outsider's text; logs of one a pull request or an issue starts do
                    let (source, how) = match &cx.run_logs {
                        Some((false, _)) => (None, String::new()),
                        Some((true, name)) => (Some(RUN_LOGS_OPEN), format!("`{what}` reads the logs of `{name}` runs, which an outsider can start and fill")),
                        None => (Some(RUN_LOGS), format!("`{what}` reads the logs of earlier runs, which hold whatever those runs printed")),
                    };
                    if let Some(source) = source {
                        groups.push(vec![Taint {
                            source: source.to_string(),
                            events: ["stored".to_string()].into_iter().collect(),
                            hops: vec![Hop { text: how, file: file.to_string(), line: ln }],
                            via_agent: false,
                            guard: None,
                        }]);
                    }
                } else {
                    stored = Some(what);
                }
            }
            groups.extend(t.map(|t| vec![t]));
        }
        // Commit messages read out of the history: on the default branch they include what
        // outside contributors wrote in changes that were merged. A format that prints only
        // hashes, dates or names carries none of that.
        let runs_log = |l: &str| rx!(r"\bgit\s+(?:log|shortlog)\b").is_match(l) && !rx!(r"Bash\(|allowed-?_?[Tt]ools|disallowed").is_match(l);
        if text.contains("git ") && text.lines().any(runs_log) {
            let joined = text.replace("\\\n", " ");
            let line = joined.lines().find(|l| runs_log(l)).unwrap_or("");
            let format = rx!(r#"--(?:pretty|format)(?:=|\s+)(?:format:|tformat:)?("[^"]*"|'[^']*'|\S+)"#).find(line).and_then(|m| m.get(1));
            let words = format.map(|f| rx!(r"%[sbBN]|oneline|short|medium|full|raw").is_match(f)).unwrap_or(true);
            if words && !rx!(r"\|\s*wc\b|--count\b|-1\s+--format=%[HhcaC]").is_match(line) {
                groups.push(vec![Taint {
                    source: COMMITS.to_string(),
                    events: ["stored".to_string()].into_iter().collect(),
                    hops: vec![Hop {
                        text: "`git log` reads commit messages, some written by outside contributors whose changes were merged".to_string(),
                        file: file.to_string(),
                        line: ln,
                    }],
                    via_agent: false,
                    guard: None,
                }]);
            }
        }
        if let Some(what) = stored {
            groups.push(vec![Taint {
                source: "issues and pull requests anyone can open, read later by this job".to_string(),
                events: ["stored".to_string()].into_iter().collect(),
                hops: vec![Hop {
                    text: format!("`{what}` reads issues or pull requests that anyone may have written, whatever started this job"),
                    file: file.to_string(),
                    line: ln,
                }],
                via_agent: false,
                guard: None,
            }]);
        }
        guarded(merge(groups.iter().map(|g| &g[..])), guard)
    }

    /// An agent that is told, or given the tools, to read the issue or pull request itself: no
    /// attacker text passes through the workflow file, but the agent reads it all the same.
    /// `text` is everything the step says: its prompt, its tool lists, the prompt file it points at.
    fn fetched_by_agent(&self, text: &str, name: &str, cx: &Ctx, gate: &Option<String>, ln: usize) -> Option<Taint> {
        let told = (text.contains("gh") || text.contains("mcp__github"))
            && rx!(concat!(
                r"\bgh\s+(?:issue|pr)\s+(?:view|diff|list)\b|\bgh\s+search\s+(?:issues|prs)\b|\bgh\s+api\b[^\n]*/(?:issues|pulls)\b",
                r"|Bash\(gh(?:[ :*)]|\s+(?:issue|pr|api))",
                r"|mcp__github__(?:get_issue|get_issue_comments|issue_read|get_pull_request|pull_request_read|list_issues|search_issues)"
            ))
            .is_match(text);
        // an agent started with a GitHub MCP server holds the same tools without the workflow naming them
        let told = told
            || ((text.contains("server-github") || text.contains("github-mcp-server"))
                && text.lines().filter(|l| !l.trim_start().starts_with('#')).any(|l| {
                    rx!(r#"\bnpx\b[^\n]*@modelcontextprotocol/server-github\b|\bdocker\s+run\b[^\n]*github-mcp-server|--with-extension[^\n]*(?:server-github|github-mcp-server)|"[^"\n]*(?:server-github|github-mcp-server)[^"\n]*""#).is_match(l)
                }));
        if told {
            let how = format!("{name} is told, or given the tools, to read the issue or pull request itself");
            let t = self.event_taint(TOLD, how, cx, gate, &cx.file, ln);
            if t.is_some() || !cx.triggers.contains("schedule") {
                return t;
            }
            // On a timer nobody starts the job, but a prompt that sends the agent through the open
            // issues or pull requests has it read what anyone wrote. A list narrowed to one author
            // or to merged pull requests is not that.
            // read each command whole (continued lines joined); a list narrowed to an author, an
            // app, a label, an assignee, merged items or another repository is not everyone's text
            let joined = text.replace("\\\n", " ");
            // a list narrowed by a label is the maintainers' own, unless the agent is then sent to
            // read the comments on those items, which anyone can write
            let reads_comments = rx!(r"/comments\b|--comments\b|--json[= ]\s*\S*comments").is_match(&joined);
            let line = joined.lines().find(|l| {
                rx!(r"\bgh\s+(?:issue|pr)\s+list\b|\bgh\s+search\s+(?:issues|prs)\b|\bgh\s+api\b[^\n]*/(?:issues|pulls)(?:[?\s\x22']|$|/[^\s/]+/comments)").is_match(l)
                    && !rx!(r"--author\b|(?:^|[\s\x22'])author:|--app\b|--state[= ]+merged|is:merged|--assignee\b|(?:--repo|\s-R)[= ]\s*(?![^\n]{0,24}[Gg]ithub)\S|(?:-X|--method)[= ]\s*(?i:post|patch|put|delete)").is_match(l)
                    && (reads_comments || !rx!(r"--label\b|\s-l\s|\blabel:").is_match(l))
            });
            let lists = line.is_some();
            // only titles unless the command asks for the text or the agent is also sent to read single items
            let texty = line.map(|l| rx!(r"--json[= ]\s*\S*(?:body|comments|reviews)|\bgh\s+api\b").is_match(l)).unwrap_or(false)
                || rx!(r"\bgh\s+(?:issue|pr)\s+(?:view|diff)\b").is_match(&joined);
            let source = if texty { STORED } else { STORED_TITLES };
            return lists.then(|| Taint {
                source: source.to_string(),
                events: ["stored".to_string()].into_iter().collect(),
                hops: vec![Hop {
                    text: format!("{name} is told to go through the open issues or pull requests, which anyone may have written"),
                    file: cx.file.clone(),
                    line: ln,
                }],
                via_agent: false,
                guard: gate.clone(),
            });
        }
        // on a timer, an agent sent to read the logs of a workflow that outsiders can start
        if let (true, Some((true, wf))) = (cx.triggers.contains("schedule") && !cx.triggers.iter().any(|(k, _)| expr::is_external(k)), &cx.run_logs) {
            let sent = rx!(r"(?i)\bgh\s+run\s+(?:view|list|download)\b|\b(?:latest|last|most\s+recent|failed|failing|previous)\s+(?:workflow\s+)?runs?\b|\brun\s+logs?\b|\blogs?\s+of\s+(?:the\s+|that\s+|a\s+)?(?:\w+\s+)?(?:run|workflow)").is_match(text);
            if text.contains("log") && rx!(r"(?i)\blogs?\b").is_match(text) && sent {
                return Some(Taint {
                    source: RUN_LOGS.to_string(),
                    events: ["stored".to_string()].into_iter().collect(),
                    hops: vec![Hop {
                        text: format!("{name} is sent to read the logs of `{wf}` runs, a workflow that an outsider can start and whose logs they can fill"),
                        file: cx.file.clone(),
                        line: ln,
                    }],
                    via_agent: false,
                    guard: gate.clone(),
                });
            }
        }
        let pointed = text.contains("github.event")
            && rx!(r"github\.event\.(?:issue|pull_request)\.(?:number|html_url)|github\.event\.issue\.pull_request\.url|github\.event\.(?:comment|review)\.html_url").is_match(text);
        if pointed {
            let how = format!("{name} is given the number of the issue or pull request and can look it up");
            // too weak a sign to hold against runs from forks, which get no secrets and a read-only token
            let mut t = self.event_taint(POINTED, how, cx, gate, &cx.file, ln)?;
            t.events.retain(|e| !expr::FORK_LIMITED.contains(&e.as_str()));
            return (!t.events.is_empty()).then_some(t);
        }
        None
    }

    /// Text of the repository files a step points its agent at: `prompt-file`, and the command file
    /// behind a `/name` prompt.
    fn prompt_files(&self, values: &str) -> String {
        let mut out = String::new();
        let mut names: Vec<String> = rx!(r"(?m)^\s*/([\w-]+)").find_all(values).iter().filter_map(|m| m.get(1)).map(|n| format!(".claude/commands/{n}.md")).collect();
        names.extend(rx!(r"([\w./-]+\.(?:md|txt|prompt|toml|yml|yaml))\b").find_all(values).iter().filter_map(|m| m.get(1)).map(|n| n.to_string()));
        // only files that are prompts by their place or name, not every file the step mentions
        names.retain(|n| {
            let l = n.to_lowercase();
            ["prompt", "agent", "instruction", ".claude/", "command", "skill"].iter().any(|w| l.contains(w))
        });
        for n in names.into_iter().take(12) {
            let p = self.root.join(n.trim_start_matches("./"));
            if p.starts_with(&self.root) && std::fs::metadata(&p).map(|m| m.is_file() && m.len() < 200_000).unwrap_or(false) {
                out.push_str(&std::fs::read_to_string(&p).unwrap_or_default());
                out.push('\n');
            }
        }
        out
    }

    // --------------------------------------------------------------- findings

    fn grade(&self, base: &'static str, t: &Taint, cx: &Ctx, notes: &mut Vec<String>) -> &'static str {
        let mut sev = base;
        if !t.events.is_empty() && t.events.iter().all(|e| expr::FORK_LIMITED.contains(&e.as_str())) {
            sev = sev_shift(sev, -2);
            notes.push("Only reachable through pull_request-type events, where runs from forks get a read-only token and no secrets; it takes someone who can push a branch, or a repository that passes secrets to fork runs.".to_string());
        }
        if t.source == POINTED {
            sev = sev_shift(sev, -1);
            notes.push("The prompt carries only the number: whether the agent goes on to read the text depends on its instructions and tools.".to_string());
        }
        if !t.events.is_empty() && t.events.iter().all(|e| e == "push") {
            sev = sev_shift(sev, -2);
            notes.push("Arrives with a push: it takes write access to push here, so an outsider's words only get in through a commit a maintainer merged.".to_string());
        }
        if !t.events.is_empty() && t.events.iter().all(|e| e == "repository_dispatch") {
            sev = sev_shift(sev, -1);
            notes.push("Arrives through `repository_dispatch`, which takes a token with write access to send; what it carries is often passed on from somewhere an outsider can write.".to_string());
        }
        let label_only = !t.events.is_empty()
            && t.events.iter().all(|e| match cx.triggers.get(e) {
                Some(Some(types)) => types.iter().all(|x| x == "labeled" || x == "unlabeled"),
                _ => false,
            });
        if t.source == PR_FILES && !t.events.is_empty() && t.events.is_subset(&cx.gated) {
            sev = sev_shift(sev, -1);
            notes.push("Runs only when a trusted person comments or reviews; the files the agent then reads are still the pull request author's.".to_string());
        }
        if t.source == FETCHED && !t.events.is_empty() && t.events.is_subset(&cx.gated) && matches!(sev, "high" | "critical") {
            sev = sev_shift(sev, -1);
            notes.push("Runs only when a trusted person comments or reviews; the issue or pull request it then fetches was still written by its author.".to_string());
        }
        if label_only || cx.needs_label.is_some() {
            sev = sev_shift(sev, -1);
            notes.push("Runs only after someone with triage rights adds a label; the text it then reads is still the outsider's.".to_string());
        }
        if t.source == STORED_TITLES {
            sev = sev_shift(sev, -1);
            notes.push("The list the agent is sent to gives titles, not the full text.".to_string());
        }
        if t.source == FETCHED && !t.events.is_empty() && t.events.is_subset(&cx.gated) && sev == "high" && matches!(base, "critical") {
            sev = "medium";
        }
        if t.source == RUN_LOGS {
            sev = sev_shift(sev, -1);
            notes.push("The text is the logs of earlier workflow runs: an outsider's words are in them only when one of those runs was started by a pull request or an issue and printed them.".to_string());
        }
        if t.source == COMMITS {
            sev = sev_shift(sev, -2);
            notes.push("The text is commit messages of changes a maintainer merged: an outsider's words get in only through an accepted contribution.".to_string());
        }
        if let Some(label) = &cx.sticky_label {
            notes.push(format!("The job tests that the label `{label}` is on the item, and it also runs when the author pushes new commits or edits the text: the label was given to an earlier version, and nothing takes it off."));
        }
        sev
    }

    #[allow(clippy::too_many_arguments)]
    fn report(
        &self,
        rule: &'static str,
        base: &'static str,
        title: &str,
        message: String,
        taints: &[Taint],
        cx: &Ctx,
        file: &str,
        ln: usize,
        fix: &str,
        notes: Vec<String>,
        confidence: &'static str,
    ) {
        if taints.is_empty() {
            return;
        }
        let open: Vec<&Taint> = taints.iter().filter(|t| t.guard.is_none()).collect();
        let cands: Vec<&Taint> = if open.is_empty() { taints.iter().collect() } else { open.clone() };
        // grade every way in and report the worst one (the first of equals)
        let mut best: Option<(&'static str, &Taint, Vec<String>)> = None;
        for cand in cands {
            let mut cn = Vec::new();
            let sev = self.grade(base, cand, cx, &mut cn);
            if best.as_ref().map(|b| sev_rank(sev) > sev_rank(b.0)).unwrap_or(true) {
                best = Some((sev, cand, cn));
            }
        }
        let (mut sev, t, grade_notes) = best.unwrap();
        let mut notes = notes;
        notes.extend(grade_notes);
        let others: BTreeSet<&str> = taints.iter().filter(|o| o.source != t.source).map(|o| o.source.as_str()).collect();
        if !others.is_empty() {
            notes.push(format!(
                "Also reachable from: {}",
                others.iter().map(|o| format!("`{o}`")).collect::<Vec<_>>().join(", ")
            ));
        }
        let mut confidence = confidence;
        if let Some(soft) = &cx.soft {
            // a check the scanner cannot read takes a finding down to medium, not out of sight
            if matches!(sev, "high" | "critical") {
                sev = sev_shift(sev, -1);
            }
            confidence = "medium";
            if soft.starts_with("environment `") {
                notes.push(format!("The job, or one it waits for, runs in the {soft}. If that environment requires reviewers, a maintainer approves each run before it starts; its protection rules are not in the repository, so check them."));
            } else {
                notes.push(format!("The job only runs when `{soft}` allows it. That looks like a home-made authorisation check; the scanner cannot tell who it lets through, so read it before trusting this result."));
            }
        }
        if cx.unknown_caller {
            sev = sev_shift(sev, -1);
            confidence = "low";
            notes.push("This workflow is only started by `workflow_call` and no caller is in this repository, so whether an outsider can reach it depends on the caller.".to_string());
        }
        let mut path = t.hops.clone();
        path.push(Hop { text: message.clone(), file: file.to_string(), line: ln });
        let f = Finding {
            rule,
            severity: sev,
            title: title.to_string(),
            file: file.to_string(),
            line: ln,
            message,
            path,
            fix: fix.to_string(),
            source: t.source.clone(),
            notes,
            suppressed: if open.is_empty() { t.guard.clone() } else { None },
            confidence,
            order: self.origin.get(),
            first: (0, 0),
            anchor: String::new(),
        };
        self.keep(f);
    }

    fn report_sink(&self, kind: &str, detail: &str, taints: &[Taint], cx: &Ctx, jc: &JobCtx, file: &str, ln: usize) {
        let taints: Vec<Taint> = taints.iter().filter(|t| t.via_agent).cloned().collect();
        if taints.is_empty() {
            return;
        }
        let msg = format!("Text an AI agent produced from attacker-controlled input is {detail}.");
        if matches!(kind, "shell-injection" | "shell-exec" | "env-injection" | "js-injection") {
            let base = if jc.privileged() { "critical" } else { "high" };
            self.report("AWI002", base, "AI agent output is executed as code", msg, &taints, cx, file, ln, FIX_CODE, jc.notes(), "high");
        } else {
            let base = match kind {
                "comment" => "low",
                "network" => "medium",
                // an approval or merge is the review the repository relies on
                "pr-approval" => "high",
                // approved, merged or pushed with a maintainer's or an app's own credential
                "maintainer-write" => "high",
                _ if jc.privileged() => "medium",
                _ => "low",
            };
            self.report("AWI003", base, "AI agent output steers a privileged operation", msg, &taints, cx, file, ln, FIX_WRITE, jc.notes(), "high");
        }
    }

    // ---------------------------------------------------------------- workflow

    fn workflow(&self, path: &Path, wf: &Y, call: Option<Call>, depth: usize) -> TMap {
        let _prof = crate::prof::phase("workflow");
        let file = self.rel(path);
        self.mark_scanned(&file);
        let own = triggers_of(wf);
        let is_call = call.is_some();
        let own_upstream = if own.contains("workflow_run") { self.run_upstream(wf) } else { None };
        let own_fixed = own.contains("workflow_run") && {
            let b = wf.get("on").get("workflow_run").get("branches");
            let names = b.as_seq().map(|v| v.iter().map(|x| x.text().to_string()).collect::<Vec<_>>()).unwrap_or_default();
            !names.is_empty() && names.iter().all(|n| !n.is_empty() && !n.contains(['*', '?', '[', '!', '+']))
        };
        let (triggers, guard, gated, gated_author, inputs, call_secrets, call_soft, run_upstream, classic_gate, run_branches_fixed, call_not_pr, call_perms) = match call {
            Some(c) => (c.triggers, c.guard, c.gated, c.gated_author, c.inputs, Some(c.secrets), c.soft, c.run_upstream, c.classic_gate, c.run_branches_fixed, c.run_not_pr, c.perms),
            None => {
                // it follows only workflows named for a gate (an approval, a trusted check): what
                // starts it has passed that gate, which this scanner does not read
                let gate = own.contains("workflow_run").then(|| {
                    let w = wf.get("on").get("workflow_run").get("workflows");
                    let names: Vec<String> = match w.as_seq() {
                        Some(v) => v.iter().map(|x| x.text().to_string()).collect(),
                        None => vec![w.text().to_string()],
                    };
                    let names: Vec<String> = names.into_iter().filter(|n| !n.is_empty()).collect();
                    (!names.is_empty() && names.iter().all(|n| crate::classic::gate_name(n))).then(|| format!("the workflow `{}` it follows", names[0]))
                });
                (own, None, BTreeSet::new(), BTreeSet::new(), OMap::new(), None, None, own_upstream, gate.flatten().map(|g| (g, 0)).into_iter().collect::<Vec<_>>(), own_fixed, false, None)
            }
        };
        let unknown = !is_call && !triggers.is_empty() && triggers.iter().all(|(k, _)| k == "workflow_call");
        let mut st = WfState { needs: OMap::new(), job_gates: HashMap::new(), checkers: BTreeSet::new(), job_soft: HashMap::new(), job_if: HashMap::new(), artifacts: Vec::new(), classic_gates: HashMap::new(), flag_gates: HashMap::new(), label_checkers: BTreeSet::new() };
        for (id, job) in wf.get("jobs").as_map().map(|m| m.iter().collect::<Vec<_>>()).unwrap_or_default() {
            let mut text = Vec::new();
            job.strings(&mut text);
            if text.iter().any(|s| expr::checks_person(s)) {
                st.checkers.insert(id.to_lowercase());
            }
            if self.classic_spend(text.iter().map(|s| s.len() + 16).sum()) && text.iter().any(|s| rx!(r"label\??\.name|labels\b[^\n]{0,80}\bname\b").is_match(s)) {
                st.label_checkers.insert(id.to_lowercase());
            }
        }
        let base = Ctx {
            file,
            triggers,
            unknown_caller: unknown,
            inputs,
            needs: OMap::new(),
            guard,
            soft: call_soft,
            gated,
            gated_author,
            action_dir: None,
            needs_label: None,
            sticky_label: None,
            run_logs: None,
            run_upstream,
            classic_gate,
            classic_unsoft: false,
            run_branches_fixed,
            run_not_pr: call_not_pr,
            soft_sticky: false,
            call_perms,
        };
        let mut wf_level = Level::default();
        self.env_into(wf.get("env"), &base, &Level::default(), &mut wf_level.env, &None);

        let jobs: Vec<(&String, &Y)> =
            wf.get("jobs").as_map().map(|m| m.iter().filter(|(_, v)| v.as_map().is_some()).collect()).unwrap_or_default();
        let mut done: Vec<&str> = Vec::new();
        while done.len() < jobs.len() {
            let mut ready: Vec<usize> = (0..jobs.len())
                .filter(|&i| {
                    !done.contains(&jobs[i].0.as_str())
                        && needs_of(jobs[i].1).iter().all(|n| done.contains(&n.as_str()) || !jobs.iter().any(|(k, _)| *k == n))
                })
                .collect();
            if ready.is_empty() {
                ready = (0..jobs.len()).filter(|&i| !done.contains(&jobs[i].0.as_str())).take(1).collect();
            }
            for i in ready {
                self.job(jobs[i].0, jobs[i].1, wf, &base, &wf_level.env, &mut st, call_secrets.as_ref(), depth);
                done.push(jobs[i].0.as_str());
            }
        }

        let mut outputs: TMap = OMap::new();
        let mut cx = base.clone();
        cx.needs = st.needs.clone();
        if let Some(outs) = wf.get("on").get("workflow_call").get("outputs").as_map() {
            for (name, o) in outs.iter() {
                let v = if o.as_map().is_some() { o.get("value") } else { o };
                let ts = self.value_taints(v, &cx, &wf_level, &None);
                if !ts.is_empty() {
                    outputs.insert(name.to_lowercase(), ts);
                }
            }
        }
        outputs
    }

    fn env_into(&self, env: &Y, cx: &Ctx, lv: &Level, into: &mut TMap, guard: &Option<String>) {
        let Some(m) = env.as_map() else { return };
        for (k, v) in m.iter() {
            let ts = self.value_taints(v, cx, lv, guard);
            if ts.is_empty() {
                into.remove(k);
            } else {
                let ln = v.line();
                into.insert(k.clone(), ts.iter().map(|t| t.then(format!("stored in environment variable {k}"), &cx.file, ln)).collect());
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn job(&self, jid: &str, job: &Y, wf: &Y, base: &Ctx, wf_env: &TMap, st: &mut WfState, call_secrets: Option<&BTreeSet<String>>, depth: usize) {
        let _prof = crate::prof::phase("job");
        let (writes, implicit_perms) = perms(job, wf);
        let mut strings = Vec::new();
        job.strings(&mut strings);
        let mut secrets: BTreeSet<String> = BTreeSet::new();
        for s in strings.iter() {
            if !s.contains("secrets.") {
                continue;
            }
            for m in rx!(r"secrets\.([A-Za-z_]\w*)").find_all(s) {
                secrets.insert(m.get(1).unwrap_or("").to_string());
            }
        }
        secrets.remove("GITHUB_TOKEN");
        if let Some(cs) = call_secrets {
            secrets.extend(cs.iter().cloned());
        }
        // `env: USE_AI: false` at the top, and a step with `if: env.USE_AI == 'true'`: switched off
        let mut consts: Vec<(String, String)> = Vec::new();
        for level in [wf.get("env"), job.get("env")] {
            if let Some(map) = level.as_map() {
                for (k, v) in map.iter() {
                    consts.retain(|(n, _)| n != k);
                    let val = v.text();
                    if !val.contains("${{") && matches!(v, Y::Str(_) | Y::Bool(_)) {
                        consts.push((k.to_string(), val.to_string()));
                    }
                }
            }
        }
        // names are matched whatever their case, so two spellings of one name settle nothing
        let mut spellings: HashMap<String, usize> = HashMap::new();
        for (n, _) in &consts {
            *spellings.entry(n.to_lowercase()).or_default() += 1;
        }
        consts.retain(|(n, _)| spellings.get(&n.to_lowercase()) == Some(&1));
        // and the value is fixed only if no step could change the environment: a write to
        // GITHUB_ENV, `core.exportVariable`, a program or an action whose doings are not in view
        // (asked only when some step's `if:` reads the environment at all)
        let asked = !consts.is_empty() && job.get("steps").as_seq().map(|v| v.iter().any(|step| step.get("if").text().contains("env."))).unwrap_or(false);
        if !asked {
            consts.clear();
        }
        let could_set = asked && job.get("steps").as_seq().map(|v| &v[..]).unwrap_or(&[]).iter().any(|step| {
            let uses = step.get("uses").text().to_lowercase();
            let known = ["actions/checkout@", "actions/setup-", "actions/cache", "actions/upload-artifact", "actions/download-artifact", "actions/github-script@"];
            let mut said = Vec::new();
            step.strings(&mut said);
            (!uses.is_empty() && !known.iter().any(|k| uses.starts_with(k)))
                || said.iter().any(|t| t.contains("GITHUB_ENV") || t.contains("exportVariable") || t.to_lowercase().contains("github.env") || t.contains("GITHUB_\"\"ENV"))
                || (uses.starts_with("actions/github-script@") && said.iter().any(|t| t.contains("require(") || t.contains("import(")))
                || !plain_commands(step.get("run").text())
        });
        if could_set {
            consts.clear();
        }
        let mut creds = step_creds(wf);
        creds.extend(step_creds(job));
        let env_text: HashMap<String, String> = [wf.get("env"), job.get("env")]
            .iter()
            .filter_map(|l| l.as_map())
            .flat_map(|m| m.iter().map(|(k, v)| (k.to_string(), v.text().to_string())))
            .collect();
        let id_token = {
            let p = job.as_map().and_then(|m| m.get("permissions")).or_else(|| wf.as_map().and_then(|m| m.get("permissions")));
            match p {
                Some(Y::Str(s)) => s.s == "write-all",
                Some(p @ Y::Map(_)) => p.get("id-token").text() == "write",
                _ => false,
            }
        };
        let self_hosted = {
            let mut labels = Vec::new();
            job.get("runs-on").strings(&mut labels);
            crate::classic::self_hosted(&labels)
        };
        let actor_only = base.triggers.iter().any(|(k, _)| k == "pull_request_target" || k == "workflow_run") && crate::classic::actor_only(job.get("if").text());
        let jc = JobCtx { writes, implicit_perms, secrets: secrets.clone(), text: strings.join("\n"), consts, creds, env_text, id_token, self_hosted, actor_only };
        // run logs the job reads, or sends an agent to read: which workflow's? Its name is looked
        // for where a name can stand: the command, a variable, a matrix value, the prompt (not in
        // the names of steps, which can say anything)
        let reads_runs = strings.iter().any(|s| {
            (s.contains("gh run") && rx!(r"\bgh\s+run\s+(?:view|list|download)\b").is_match(s))
                || s.contains("actions/runs")
                || (s.contains("log") && s.contains("workflow") && rx!(r"(?i)\blogs?\b").is_match(s) && rx!(r"(?i)\bruns?\b").is_match(s))
        });
        let run_logs = if reads_runs {
            let mut places: Vec<&str> = Vec::new();
            wf.get("env").strings(&mut places);
            job.get("env").strings(&mut places);
            job.get("strategy").strings(&mut places);
            for st in job.get("steps").as_seq().map(|l| l.iter().collect::<Vec<_>>()).unwrap_or_default() {
                for key in ["env", "with", "run"] {
                    st.get(key).strings(&mut places);
                }
            }
            self.named_runs(&places)
        } else {
            None
        };
        let cond = job.get("if").text();
        let tset = trigger_set(&base.triggers);
        let mut gated = base.gated.clone();
        gated.extend(expr::gated_events(cond, &tset));
        // a skipped job skips the jobs that need it, unless they say `always()`; and a job that
        // says `always()` but insists the needed job succeeded is skipped with it all the same
        let runs_anyway = rx!(r"always\(\)|cancelled\(\)|failure\(\)").is_match(cond);
        let insists = |n: &str| expr::requires_success(cond, n);
        for n in needs_of(job) {
            if !runs_anyway || insists(&n) {
                if let Some(g) = st.job_gates.get(&n.to_lowercase()) {
                    gated.extend(g.iter().cloned());
                }
            }
        }
        st.job_gates.insert(jid.to_lowercase(), gated.clone());
        st.job_if.insert(jid.to_lowercase(), cond.to_string());
        let external: BTreeSet<String> = tset.iter().filter(|t| expr::is_external(t)).cloned().collect();
        let mut guard = base.guard.clone();
        if guard.is_none() && !external.is_empty() && external.is_subset(&gated) {
            guard = Some(
                expr::trust_gate(cond, &tset).unwrap_or_else(|| "a job this one needs only runs for trusted users".to_string()),
            );
        }
        let mut cx = base.clone();
        cx.guard = guard.clone();
        cx.needs = st.needs.clone();
        cx.gated_author = gated.iter().filter(|e| !expr::COMMENTER_EVENTS.contains(&e.as_str())).cloned().collect();
        cx.gated_author.extend(base.gated_author.iter().cloned());
        cx.gated_author.extend(expr::author_gated_events(cond, &tset));
        cx.gated = gated;
        cx.soft = base.soft.clone().or_else(|| expr::soft_gate(cond)).or_else(|| {
            // the job asks GitHub what the person may do before going on
            let mut text = Vec::new();
            job.strings(&mut text);
            text.iter()
                .any(|s| {
                    (s.contains("ollaborator") || s.contains("collaborators/"))
                        && rx!(r"getCollaboratorPermissionLevel|collaborators/[^\s\x22']+/permission|checkCollaborator\b").is_match(s)
                })
                .then(|| lookup_gates(job))
                .unwrap_or(false)
                .then(|| "a collaborator-permission check inside the job".to_string())
        });
        let soft_before_cond = cx.soft.is_some();
        if cx.soft.is_none() {
            // the condition leans on an output of a job that checks who is asking
            cx.soft = expr::needed_outputs(cond)
                .into_iter()
                .find(|j| st.checkers.contains(j))
                .map(|j| format!("needs.{j}.outputs"));
        }
        if cx.soft.is_none() {
            // an environment named for approvals holds the job until a reviewer lets it go, when
            // the environment is set up that way (its rules are not in the repository)
            let env = job.get("environment");
            let name = if env.as_map().is_some() { env.get("name").text() } else { env.text() };
            cx.soft = expr::approval_environment(name, expr::only_outsiders(cond)).map(|n| format!("environment `{n}`"));
        }
        if cx.soft.is_none() {
            // a job this one needs went past such a check, and this one is skipped when that one is
            let skipped_for_insiders = |n: &str| st.job_if.get(&n.to_lowercase()).map(|c| expr::only_outsiders(c)).unwrap_or(false);
            cx.soft = needs_of(job)
                .into_iter()
                .filter(|n| !runs_anyway || insists(n) || (expr::waits_for(cond, n) && skipped_for_insiders(n)))
                .find_map(|n| st.job_soft.get(&n.to_lowercase()).cloned());
        }
        if let Some(soft) = &cx.soft {
            st.job_soft.insert(jid.to_lowercase(), soft.clone());
        }
        cx.classic_unsoft = match cx.soft.as_deref() {
            // in this job or a job it needs (whose checks come in `classic_gate`), not the caller's
            Some(s @ "a collaborator-permission check inside the job") => base.soft.as_deref() != Some(s),
            // an output this job's own `if:` leans on (not one a needed job's `if:` did)
            Some(s) if !soft_before_cond && s.starts_with("needs.") && s.ends_with(".outputs") && cond.to_lowercase().contains(&s.to_lowercase()) => {
                !crate::classic::every_branch_mentions(cond, &s.to_lowercase())
            }
            _ => base.classic_unsoft,
        };
        cx.soft_sticky = cx.soft.as_deref().and_then(|s| s.strip_prefix("needs.")).and_then(|s| s.split(".outputs").next()).map(|j| st.label_checkers.contains(j)).unwrap_or(false)
            && cx.triggers.iter().any(|(k, types)| k == "pull_request_target" && types.as_ref().map(|ts| ts.iter().any(|t| t == "synchronize")).unwrap_or(true));
        cx.run_logs = run_logs;
        cx.classic_gate = base.classic_gate.clone();
        let events: Vec<String> = cx.triggers.iter().map(|(k, _)| k.clone()).collect();
        let (own_gates, flags) = self.classic_gate_of(jid, job, cond, st, &events);
        cx.classic_gate.extend(own_gates);
        // a job that may fail and let the jobs after it run anyway vouches for nothing to them
        let may_fail = !matches!(job.get("continue-on-error").text().trim(), "" | "false");
        if !flags.is_empty() && !may_fail {
            st.flag_gates.insert(jid.to_lowercase(), flags);
        }
        cx.run_not_pr = base.run_not_pr || crate::classic::run_not_pr(cond);
        // a job that needs this one runs after every step of it
        if may_fail {
            // no checks to pass on, not even the job's name
            st.classic_gates.insert(jid.to_lowercase(), Vec::new());
        } else if !cx.classic_gate.is_empty() {
            st.classic_gates.insert(jid.to_lowercase(), cx.classic_gate.iter().map(|(g, _)| g.clone()).collect());
        }
        cx.needs_label = base.needs_label.clone();
        cx.sticky_label = base.sticky_label.clone();
        if cx.needs_label.is_none() && cx.sticky_label.is_none() {
            let all = rx!(r"contains\(\s*(?:toJSON\()?github\.event\.(?:issue|pull_request)\.labels\.\*\.name\)?\s*,\s*'([^']+)'\s*\)|github\.event\.label\.name\s*==\s*'([^']+)'")
                .find_all(cond);
            // a label the job refuses (`!contains(...)`, or anything inside a negated group) is
            // not one it waits for; nor is a label beside a branch that runs without it
            let negated_before = |at: usize| {
                let (mut depth, mut i) = (0i32, at);
                let b = cond.as_bytes();
                while i > 0 {
                    i -= 1;
                    match b[i] {
                        b')' => depth += 1,
                        b'(' if depth > 0 => depth -= 1,
                        b'(' => {
                            if cond[..i].trim_end().ends_with('!') {
                                return true;
                            }
                        }
                        _ => {}
                    }
                }
                cond[..at].trim_end().ends_with('!')
            };
            let open_branch = expr::or_branches(cond).iter().any(|b| rx!(r"^!\s*contains\([^()]*labels[^()]*\)$").is_match(b.trim()));
            let found = if open_branch { None } else { all.iter().find(|m| !negated_before(m.start)) };
            if let Some(m) = found {
                let label = m.first_group().unwrap_or("").to_string();
                // The label being present is not the label being added: where the job also runs
                // when the author pushes commits or edits the text, the approval given with the
                // label covers whatever comes after it.
                let negated = cond[..m.start].trim_end().trim_end_matches('(').trim_end().ends_with('!');
                let presence = m.get(1).map(|g| !g.is_empty()).unwrap_or(false) && !negated;
                let on_labelling = rx!(r"github\.event\.action\s*==\s*'labeled'|github\.event\.label\.name").is_match(cond);
                let moving = cx.triggers.iter().any(|(k, types)| {
                    (k == "pull_request_target" || k == "issues")
                        && match types {
                            None => true,
                            Some(ts) => ts.iter().any(|t| t == "synchronize" || t == "edited"),
                        }
                });
                if !label.is_empty() && !negated && !self.template_applies(&label) {
                    if presence && !on_labelling && moving {
                        cx.sticky_label = Some(label);
                    } else {
                        cx.needs_label = Some(label);
                    }
                }
            }
        }
        // a job that waits for a label passes that wait on to the jobs that need it
        if cx.classic_gate.is_empty() {
            if let Some(l) = cx.needs_label.as_ref().or(cx.sticky_label.as_ref()) {
                st.classic_gates.insert(jid.to_lowercase(), vec![format!("the label `{l}`")]);
            }
        }
        let mut lv = Level { env: wf_env.clone(), steps: OMap::new(), checked: BTreeSet::new(), asked: BTreeSet::new() };
        let before = Level { env: wf_env.clone(), steps: OMap::new(), checked: BTreeSet::new(), asked: BTreeSet::new() };
        self.env_into(job.get("env"), &cx, &before, &mut lv.env, &guard);

        let uses = job.get("uses").text();
        if !uses.is_empty() {
            let target = self.local(uses);
            let callee = target.as_ref().filter(|t| t.is_file()).and_then(|t| load_shared(t));
            let ok = callee.as_ref().map(|c| c.get("jobs").as_map().is_some()).unwrap_or(false);
            if !ok || depth >= MAX_DEPTH {
                self.unresolved.borrow_mut().insert(uses.to_string());
                self.unread_agent_workflow(uses, job, &cx);
                return;
            }
            let (target, callee) = (target.unwrap(), callee.unwrap());
            let mut inputs: TMap = OMap::new();
            if let Some(with) = job.get("with").as_map() {
                for (k, v) in with.iter() {
                    let ts = self.value_taints(v, &cx, &lv, &None);
                    if !ts.is_empty() {
                        let text = format!("passed to input `{k}` of reusable workflow {}", self.rel(&target));
                        inputs.insert(k.to_lowercase(), ts.iter().map(|t| t.then(text.clone(), &cx.file, v.line())).collect());
                    }
                }
            }
            let mut sec = secrets;
            if job.get("secrets").text() == "inherit" {
                sec.insert("(inherited secrets)".to_string());
            }
            let call = Call {
                inputs,
                triggers: cx.triggers.clone(),
                guard,
                secrets: sec,
                gated: cx.gated.clone(),
                gated_author: cx.gated_author.clone(),
                soft: cx.soft.clone(),
                run_upstream: cx.run_upstream,
                run_branches_fixed: cx.run_branches_fixed,
                run_not_pr: cx.run_not_pr,
                perms: if jc.implicit_perms { cx.call_perms.clone() } else { Some(jc.writes.clone()) },
                classic_gate: {
                    // the called workflow runs after every step of this job
                    let mut g: Vec<(String, usize)> = cx.classic_gate.iter().map(|(g, _)| (g.clone(), 0)).collect();
                    if g.is_empty() {
                        g.extend(cx.needs_label.as_ref().or(cx.sticky_label.as_ref()).map(|l| (format!("the label `{l}`"), 0)));
                    }
                    g
                },
            };
            let outs = self.workflow(&target, &callee, Some(call), depth + 1);
            if !outs.is_empty() {
                st.needs.insert(jid.to_lowercase(), outs);
            }
            return;
        }

        let mut files: TMap = OMap::new();
        shell::new_files_map();
        // what an earlier job of this workflow uploaded and this one downloads: the files keep
        // what they held, whichever job reads them
        if !st.artifacts.is_empty() {
            for step in job.get("steps").as_seq().map(|v| &v[..]).unwrap_or(&[]) {
                if !step.get("uses").text().to_lowercase().starts_with("actions/download-artifact") {
                    continue;
                }
                let with = step.get("with");
                // another repository's or another run's artifacts are not this workflow's
                if !with.get("run-id").text().is_empty() || !with.get("repository").text().is_empty() {
                    continue;
                }
                let want = with.get("name").text();
                let dir = artifact_path(with.get("path").text());
                let line = step.get("uses").line();
                for (name, held) in &st.artifacts {
                    let named = !want.is_empty() && !want.contains("${{");
                    if named && !name.contains("${{") && name != want {
                        continue;
                    }
                    for (rel, ts) in held {
                        let ts: Vec<Taint> = ts.iter().map(|t| t.then(format!("downloaded again from artifact `{name}`"), &cx.file, line)).collect();
                        let mut keys = vec![if dir.is_empty() { rel.clone() } else { format!("{dir}/{rel}") }];
                        if !dir.is_empty() {
                            // read as a group (`git apply incoming/*.patch`, `for f in incoming/*`)
                            keys.push(format!("{dir}/*"));
                            if with.get("path").text().trim().starts_with("./") {
                                keys.push(format!("./{dir}/{rel}"));
                            }
                        }
                        if want.is_empty() {
                            // without a name every artifact lands in a folder of its own
                            keys.push(if dir.is_empty() { format!("{name}/{rel}") } else { format!("{dir}/{name}/{rel}") });
                        }
                        for key in keys {
                            let cur = files.get(&key).cloned().unwrap_or_default();
                            files.insert(key, merge2(&cur, &ts));
                        }
                    }
                }
            }
        }
        self.classic_jobs.borrow_mut().push(crate::classic::JobState::default());
        self.steps(job.get("steps"), &cx, &mut lv, &mut files, &jc, depth);
        let done = self.classic_jobs.borrow_mut().pop();
        // the job's outputs that pass on what its steps set from an artifact or a `gh` lookup
        if let (Some(done), Some(m)) = (done, job.get("outputs").as_map()) {
            if !done.art_outputs.is_empty() || !done.api_outputs.is_empty() {
                for (name, v) in m.iter() {
                    let text = v.text();
                    if !self.classic_spend(text.len() + 64) {
                        break;
                    }
                    let mut ts: Vec<Taint> = Vec::new();
                    for m in rx!(r"steps\.([\w-]+)\.outputs\.([\w-]+)").find_all(&text.to_lowercase()) {
                        let (id, out) = (m.get(1).unwrap_or(""), m.get(2).unwrap_or(""));
                        for key in [(id.to_string(), out.to_string()), (id.to_string(), "*".to_string())] {
                            ts.extend(done.art_outputs.get(&key).into_iter().flatten().cloned());
                        }
                        ts.extend(done.api_outputs.get(&(id.to_string(), out.to_string())).into_iter().flatten().cloned());
                    }
                    if !ts.is_empty() {
                        let ts = ts.iter().map(|t| t.then(format!("exported as job output `{name}`"), &cx.file, v.line())).collect();
                        self.classic_needs.borrow_mut().insert((cx.file.clone(), jid.to_lowercase(), name.to_lowercase()), ts);
                    }
                }
            }
        }
        for step in job.get("steps").as_seq().map(|v| &v[..]).unwrap_or(&[]) {
            if !step.get("uses").text().to_lowercase().starts_with("actions/upload-artifact") {
                continue;
            }
            let with = step.get("with");
            let name = if with.get("name").text().is_empty() { "artifact".to_string() } else { with.get("name").text().to_string() };
            let line = step.get("uses").line();
            let mut held: Vec<(String, Vec<Taint>)> = Vec::new();
            for raw in with.get("path").text().lines() {
                let raw = raw.trim();
                if raw.is_empty() || raw.starts_with('!') {
                    continue;
                }
                let whole = artifact_path(raw);
                let (base, glob) = match whole.find('*') {
                    Some(at) => (whole[..at].trim_end_matches('/').to_string(), true),
                    None => (whole.clone(), false),
                };
                for (k, ts) in files.iter() {
                    if ts.is_empty() || k.starts_with('\u{0}') || k.starts_with('\u{1}') || k.starts_with('-') || k.ends_with('/') {
                        continue;
                    }
                    let key = artifact_path(k);
                    let rel = if key == base && !glob {
                        key.rsplit('/').next().unwrap_or(&key).to_string()
                    } else if base.is_empty() || base == "." {
                        key.clone()
                    } else if let Some(rest) = key.strip_prefix(&format!("{base}/")) {
                        rest.to_string()
                    } else if glob && key.starts_with(&base) && !base.is_empty() {
                        key.rsplit('/').next().unwrap_or(&key).to_string()
                    } else {
                        continue;
                    };
                    let ts: Vec<Taint> = ts.iter().map(|t| t.then(format!("uploaded in artifact `{name}`"), &cx.file, line)).collect();
                    held.push((rel, ts));
                }
            }
            if !held.is_empty() {
                st.artifacts.push((name, held));
            }
        }
        crate::config::check(self, job, wf, &cx, &jc);
        let mut outs: TMap = OMap::new();
        if let Some(m) = job.get("outputs").as_map() {
            for (name, v) in m.iter() {
                let ts = self.value_taints(v, &cx, &lv, &None);
                if !ts.is_empty() {
                    outs.insert(
                        name.to_lowercase(),
                        ts.iter().map(|t| t.then(format!("exported as job output `{name}`"), &cx.file, v.line())).collect(),
                    );
                }
            }
        }
        if !outs.is_empty() {
            st.needs.insert(jid.to_lowercase(), outs);
        }
    }

    // ------------------------------------------------------------------- steps

    fn steps(&self, steps: &Y, cx: &Ctx, lv: &mut Level, files: &mut TMap, jc: &JobCtx, depth: usize) {
        let Some(list) = steps.as_seq() else { return };
        for st in list {
            if st.as_map().is_some() {
                self.step(st, cx, lv, files, jc, depth);
            }
        }
    }

    /// Does this step put a pull request's own files in the workspace? On a trigger that carries
    /// secrets and a write token, an agent that then reads the workspace reads the outsider's files
    /// (code comments, CLAUDE.md, AGENTS.md and the like) as if they were instructions.
    fn untrusted_checkout(&self, st: &Y, cx: &Ctx, jc: &JobCtx, guard: &Option<String>, ln: usize) -> Option<Taint> {
        let uses = st.get("uses").text().to_lowercase();
        let mut after_run = false;
        let how = if uses.starts_with("actions/checkout") {
            let with = format!("{} {}", without_comparisons(st.get("with").get("ref").text()), without_comparisons(st.get("with").get("repository").text()));
            let after = cx.triggers.contains("workflow_run");
            // `ref: ${{ env.HEAD_SHA }}`, the variable set from `github.event.workflow_run.head_sha`
            let (raw_ref, raw_repo) = (without_comparisons(st.get("with").get("ref").text()), without_comparisons(st.get("with").get("repository").text()));
            let refv = without_comparisons(&with_env(&raw_ref, st, jc));
            let repo = without_comparisons(&with_env(&raw_repo, st, jc));
            let own_head = rx!(r"github\.event\.workflow_run\.head_[\w.]*");
            let rest = |t: &str| own_head.replace_all(t, |_| String::new());
            // through a variable only the head's commit or repository counts: a branch name with no
            // repository is a branch of this repository
            let own = own_head.is_match(&with) || rx!(r"workflow_run\.head_(?:sha|commit|repository)").is_match(&format!("{refv} {repo}"));
            // and nothing else picks the checkout: what is left is written out or this repository
            let other = rx!(r"\b(?:[A-Za-z_][\w-]*\.)+[\w-]+|\b\w+\(").find_all(&format!("{} {}", rest(&refv), rest(&repo))).iter().any(|m| {
                !rx!(r"^(?:github\.(?:repository|repository_owner|event\.repository\.[\w.]+|event\.workflow_run\.repository\.[\w.]+)|format\()$").is_match(m.as_str())
            });
            if after && own && !run_head_named(&rest(&refv), &rest(&repo)) && !other {
                Some(RUN_HEAD)
            } else if rx!(r"pull_request\.head\.|refs/pull/|github\.head_ref|workflow_run\.head_|merge_commit_sha").is_match(&with) {
                Some("actions/checkout with the pull request's ref")
            } else if after && self.run_head_checkout(st, &format!("{raw_ref} {refv}"), &format!("{raw_repo} {repo}")) {
                after_run = true;
                Some("actions/checkout of the head of the run that triggered this workflow")
            } else {
                None
            }
        } else {
            let run = st.get("run").text();
            (run.contains("pr checkout") || run.contains("pull/") || run.contains("FETCH_HEAD") || (run.contains("gh") && run.contains("checkout")) || (run.contains("git fetch") && run.contains("HEAD_")) || run.contains("PR_SHA") || run.contains("PR_REF") || run.contains("PR_HEAD"))
                .then(|| {
                    rx!(r"\bgh\s+pr\s+checkout\b|\bgit\s+checkout\s+FETCH_HEAD").is_match(run)
                        // `git fetch origin "$HEAD_SHA"` and a checkout of it: the head worked out by hand
                        || (rx!(r"\bgit\s+fetch\b[^\n]*\$\{?\w*(?:HEAD_SHA|PR_SHA|PR_HEAD|HEAD_REF|PR_REF)\w*").is_match(run)
                            && rx!(r"\bgit\s+(?:checkout|switch|reset|merge)\b[^\n]*(?:FETCH_HEAD|\$\{?\w*(?:HEAD_SHA|PR_SHA|PR_HEAD|HEAD_REF|PR_REF)\w*)").is_match(run))
                        // a fetch into a ref of its own puts nothing in the workspace until it is checked out
                        || (rx!(r"\bgit\s+fetch\s+(?:-\S+\s+)*\S+\s+[\x22']?\+?(?:refs/)?pull/").is_match(run)
                            && (!rx!(r"pull/[^\s\x22':]+:\S").is_match(run) || rx!(r"\bgit\s+(?:checkout|switch|worktree\s+add|merge|reset)\b").is_match(run)))
                })
                .unwrap_or(false)
                .then_some("a checkout of the pull request's branch")
        }?;
        self.pr_files(how, after_run, cx, guard, ln)
    }

    /// The taint of a pull request's files put in the workspace by a checkout (`how`), on the
    /// triggers where that meets a privileged job.
    fn pr_files(&self, how: &str, after_run: bool, cx: &Ctx, guard: &Option<String>, ln: usize) -> Option<Taint> {
        // on pull_request alone a fork's run has no secrets and a read-only token
        if !cx.unknown_caller && cx.triggers.iter().all(|(k, _)| !expr::is_external(k) || expr::FORK_LIMITED.contains(&k.as_str())) {
            return None;
        }
        let text = if after_run {
            format!("{how}, which a pull request from a fork can start, puts files written by that pull request's author in the workspace")
        } else {
            format!("{how} puts files written by the pull request's author in the workspace")
        };
        // a check on who commented says nothing about who wrote the files
        let mut as_author = cx.clone();
        as_author.gated = cx.gated_author.clone();
        let vouched = cx.gated.is_subset(&cx.gated_author);
        if !vouched {
            as_author.guard = None;
        }
        let guard = if vouched { guard.clone() } else { None };
        let mut t = self.event_taint(PR_FILES, text, &as_author, &guard, &cx.file, ln)?;
        t.events.retain(|e| !expr::FORK_LIMITED.contains(&e.as_str()) && (!after_run || e == "workflow_run"));
        (!t.events.is_empty()).then_some(t)
    }

    /// On `issue_comment`, a checkout whose ref is an output set from the pull request's head
    /// looked up through the API (`pulls.get(...)` and `core.setOutput('sha', pr.head.sha)`, or
    /// `gh pr view --json headRefOid`), directly or through one variable: the pull request's code.
    /// For the GHA rules only.
    fn api_head_checkout(&self, st: &Y, cx: &Ctx, guard: &Option<String>, ln: usize) -> Option<Taint> {
        if !cx.triggers.iter().any(|(k, _)| k == "issue_comment") {
            return None;
        }
        let refv = st.get("with").get("ref").text();
        let out = rx!(r"(?:steps|needs)\.[\w-]+\.outputs\.([\w-]+)").find(refv).and_then(|m| m.get(1)).map(|s| s.to_string())?;
        let repov = st.get("with").get("repository").text();
        if !repov.trim().is_empty() && !rx!(r"(?i)head|fork|outputs|github\.repository\b").is_match(repov) {
            return None;
        }
        let lines = self.classic_raw_lines(&cx.file, 1, usize::MAX);
        if !self.classic_spend(lines.len() * 32) {
            return None;
        }
        // the head's commit; its branch's name only with the head's repository (a name alone is
        // a branch of this repository)
        let named_repo = rx!(r"(?i)head|fork").is_match(repov);
        let head = |l: &str| {
            (rx!(r"\.head\.sha\b|headRefOid|\.head_sha\b").is_match(l) || (named_repo && rx!(r"\.head\.ref\b|headRefName").is_match(l)))
                && !rx!(r"github\.event\.[\w.]*head").is_match(l)
        };
        let lookup = lines.iter().any(|l| rx!(r"pulls\.get\b|\bgh\s+pr\s+view\b|\bgh\s+api\b[^\n]*/pulls/").is_match(l));
        if !lookup {
            return None;
        }
        let set_js = [format!("setOutput('{out}'"), format!("setOutput(\"{out}\""), format!("setOutput(`{out}`")];
        let set_sh = format!("{out}=");
        // what the line gives the output: from its name up to the next output or the redirection
        let value = |l: &str| -> Option<String> {
            if let Some(p) = set_js.iter().find(|p| l.contains(p.as_str())) {
                let rest = &l[l.find(p.as_str()).unwrap_or(0) + p.len()..];
                return Some(rest.split(')').next().unwrap_or("").to_string());
            }
            if !l.contains("GITHUB_OUTPUT") {
                return None;
            }
            let at = l.match_indices(&set_sh).find(|(at, _)| !l[..*at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-')).map(|(at, _)| at)?;
            let rest = &l[at + set_sh.len()..];
            let end = [rest.find(">>"), rest.find(", \""), rest.find(",\""), rest.find(';'), rest.find("\\n")].into_iter().flatten().min().unwrap_or(rest.len());
            Some(rest[..end].to_string())
        };
        let found = lines.iter().enumerate().any(|(i, l)| {
            let Some(v) = value(l) else { return false };
            if head(&v) {
                return true;
            }
            let l = v.as_str();
            // one variable on the way: `sha=$SHA` with `SHA=$(gh pr view ... headRefOid ...)` above
            // (`const sha = pr.head.sha` and `core.setOutput('sha', sha)` in JavaScript)
            rx!(r"([A-Za-z_]\w*)").find_all(l).iter().filter_map(|m| m.get(1)).any(|v| {
                lines[i.saturating_sub(40)..i].iter().any(|p| {
                    let p = p.trim_start();
                    let p = ["export ", "local ", "const ", "let ", "var "].iter().find_map(|k| p.strip_prefix(k)).unwrap_or(p);
                    (p.starts_with(&format!("{v}=")) || p.starts_with(&format!("{v} ="))) && head(p)
                })
            })
        });
        if !found {
            return None;
        }
        self.pr_files("actions/checkout of the pull request's head, looked up through the API,", false, cx, guard, ln)
    }

    /// In a `workflow_run` workflow, does this checkout take a pull request's head worked out at run
    /// time rather than written as `github.event.workflow_run.head_*`? Signs: the repository is a
    /// value named for a head's repository or a fork (`needs.x.outputs.head_repo`); the ref is a
    /// value named for a head's commit (`env.HEAD_SHA`: a fork's commit can be fetched from this
    /// repository); or the step opts into checking out a fork's pull request
    /// (`allow-unsafe-pr-checkout`, which actions/checkout otherwise refuses). Only the name is
    /// read, not what the value was set to. A ref named for a branch, with no such repository, is
    /// a branch of this repository; any other repository expression (`vars.X`,
    /// `github.repository_owner`, the event's own repository) is not taken as a fork's.
    fn run_head_checkout(&self, st: &Y, refv: &str, repo: &str) -> bool {
        let with = st.get("with");
        let unsafe_ok = with.get("allow-unsafe-pr-checkout").text().trim().to_lowercase();
        // an opt-in written for other events (`github.event_name == 'pull_request_target'`) is off here
        let other_event = unsafe_ok.contains("event_name") && !unsafe_ok.contains("workflow_run");
        if !unsafe_ok.is_empty() && unsafe_ok != "false" && !other_event {
            return true;
        }
        run_head_named(refv, repo) || rx!(r"workflow_run\.head_(?:sha|commit|repository)").is_match(&format!("{refv} {repo}"))
    }

    /// The checkout's files as an agent step sees them: the step's own gate clears them only when
    /// it vouches for the pull request's author.
    fn vouched_files(&self, ws: &[Taint], cx: &Ctx, gate: &Option<String>) -> Vec<Taint> {
        if cx.gated.is_subset(&cx.gated_author) {
            guarded(ws.to_vec(), gate)
        } else {
            ws.to_vec()
        }
    }

    /// Does this step fetch what the run that triggered this workflow left behind? On
    /// `workflow_run` that run may have been started by a fork's pull request, so its artifacts
    /// are an outsider's files, and here they meet this job's token and secrets.
    fn untrusted_artifact(&self, st: &Y, cx: &Ctx, guard: &Option<String>, ln: usize) -> Option<Taint> {
        if !cx.triggers.iter().any(|(k, _)| k == "workflow_run") {
            return None;
        }
        let uses = st.get("uses").text().to_lowercase();
        let with = st.get("with");
        let from_trigger = |v: &str| v.contains("workflow_run");
        let fetched = if uses.starts_with("actions/download-artifact") {
            from_trigger(with.get("run-id").text())
        } else if uses.starts_with("dawidd6/action-download-artifact") {
            from_trigger(with.get("run_id").text()) || !with.get("workflow").text().is_empty()
        } else {
            let run = st.get("run").text();
            run.contains("gh run download") || (run.contains("actions/runs/") && run.contains("/artifacts"))
        };
        if !fetched {
            return None;
        }
        let text = "files downloaded here were written by the run that triggered this workflow, which a fork's pull request can start".to_string();
        let mut t = self.event_taint(ARTIFACT, text, cx, guard, &cx.file, ln)?;
        t.events.retain(|e| e == "workflow_run");
        (!t.events.is_empty()).then_some(t)
    }

    fn step(&self, st: &Y, cx: &Ctx, lv: &mut Level, files: &mut TMap, jc: &JobCtx, depth: usize) {
        let _prof = crate::prof::phase("step");
        // a step whose `if:` requires an environment variable to have a value the workflow never gives it
        let switched_off = || {
            expr::requirements(st.get("if").text()).iter().find_map(|t| {
                let m = rx!(r"^env\.(\w+)\s*(==|!=)\s*'([^']*)'$").find(t)?;
                let (name, lit) = (m.get(1)?, m.get(3)?);
                let (_, val) = jc.consts.iter().find(|(n, _)| n.eq_ignore_ascii_case(name))?;
                let holds = val.eq_ignore_ascii_case(lit) == (m.get(2) == Some("=="));
                (!holds && st.get("env").as_map().map(|m| !m.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))).unwrap_or(true)).then(|| format!("`env.{name}` is fixed to '{val}' in this workflow, so this step never runs"))
            })
        };
        let guard = cx.guard.clone().or_else(switched_off).or_else(|| expr::trust_gate(st.get("if").text(), &trigger_set(&cx.triggers)));
        // A step that checks who is asking (or that a trust condition guards) vouches for the steps
        // whose own `if:` leans on its outputs, and so on down the chain.
        let step_if = st.get("if").text();
        let sid = st.get("id").text().to_lowercase();
        // only where the step's answer is a requirement of its own, and not where the step runs
        // because the answer was "this comes from outside"
        let leans_on: Option<String> = expr::requirements(step_if)
            .iter()
            .filter(|t| !rx!(r"(?i)outputs\.[\w-]*(?:fork|external|cross|untrusted|outsider)[\w-]*\s*(?:==\s*'true'|!=\s*'false')").is_match(t))
            .flat_map(|t| rx!(r"steps\.([\w-]+)\.(?:outputs|outcome|conclusion)").find_all(t).iter().filter_map(|m| m.get(1).map(|s| s.to_lowercase())).collect::<Vec<_>>())
            .find(|id| lv.checked.contains(id))
            // or the condition itself tests what a step fetched: `steps.who.outputs.assoc == 'OWNER'`
            .or_else(|| {
                expr::requirements(step_if)
                    .iter()
                    .filter(|t| rx!(r"'(?:OWNER|MEMBER|COLLABORATOR|admin|write|maintain)'|\x22(?:OWNER|MEMBER|COLLABORATOR)\\?\x22").is_match(t) && !rx!(r"!=\s*'|!\s*contains").is_match(t))
                    .flat_map(|t| rx!(r"steps\.([\w-]+)\.outputs").find_all(t).iter().filter_map(|m| m.get(1).map(|s| s.to_lowercase())).collect::<Vec<_>>())
                    .find(|id| lv.asked.contains(id))
            });
        if !sid.is_empty() {
            let mut text = Vec::new();
            st.strings(&mut text);
            let own_gate = expr::trust_gate(step_if, &trigger_set(&cx.triggers)).is_some() || rx!(r"head\.repo\.fork\s*==\s*false").is_match(step_if);
            // only a real question about the person counts here: a permission lookup, the author's
            // association, an approval check (a bot filter or a quota is not one)
            // and only when the answer is compared with something: a step that copies the
            // association into an output or the prompt, and names no role, tests nothing
            let names_role = text.iter().any(|t| rx!(r#"\b(?:OWNER|MEMBER|COLLABORATOR|CONTRIBUTOR)\b|["'|(](?:admin|write|maintain|triage)["'|)]"#).is_match(t));
            let fetches = text.iter().any(|t| rx!(r"getCollaboratorPermissionLevel|collaborators/[^\s\x22']+/permission|checkCollaborator\b|author_association").is_match(t));
            let asks = text.iter().any(|t| rx!(r"check-approval").is_match(t)) || (names_role && fetches);
            if fetches && !names_role {
                lv.asked.insert(sid.clone());
            }
            // or the step works out whether the pull request comes from this repository
            let same_repo = text.iter().any(|t| {
                (t.contains("github.repository") || t.contains("GITHUB_REPOSITORY"))
                    && rx!(r"head\.repo\.full_name|headRepository\b|head_repository\b|isCrossRepository").is_match(t)
                    && rx!(r#"(?:!=|==|-ne\b|-eq\b)\s*"?\$\{\{\s*github\.repository\s*\}\}|(?:!=|==)\s*"?\$\{?GITHUB_REPOSITORY|isCrossRepository"#).is_match(t)
            });
            if own_gate || leans_on.is_some() || asks || same_repo {
                lv.checked.insert(sid);
            }
        }
        let softened;
        let cx = match (&cx.soft, &leans_on) {
            (None, Some(id)) => {
                softened = Ctx { soft: Some(format!("steps.{id}.outputs")), classic_unsoft: false, ..cx.clone() };
                &softened
            }
            _ => cx,
        };
        let first_line = [st.get("uses").line(), st.get("run").line(), st.line()].into_iter().find(|l| *l > 0).unwrap_or(0);
        self.summons(st, cx, &guard, first_line);
        let checkout = self.untrusted_checkout(st, cx, jc, &guard, first_line);
        let artifact = self.untrusted_artifact(st, cx, &guard, first_line);
        self.classic_step(st, cx, jc, &guard, checkout.as_ref(), artifact.as_ref(), first_line);
        if let Some(t) = checkout {
            let sub = st.get("with").get("path").text().trim_matches(|c| c == '.' || c == '/');
            if sub.is_empty() || sub.contains('$') {
                files.remove(SUBDIR);
            } else {
                files.insert(SUBDIR, vec![t.clone()]);
            }
            files.insert(WORKSPACE, vec![t]);
        }
        if let Some(t) = artifact {
            // the folder it was unpacked into, for steps that read single files out of it
            let dir = st.get("with").get("path").text().trim_start_matches("./").trim_end_matches('/').to_string();
            if !dir.is_empty() && !dir.contains('$') && dir != "." {
                files.insert(format!("{dir}/"), vec![t.clone()]);
            }
            let cur = files.get(WORKSPACE).cloned().unwrap_or_default();
            files.insert(WORKSPACE, merge2(&cur, &[t]));
        }
        // a model's verdict deciding whether a pull request is approved or merged
        let cond = st.get("if").text();
        if cond.contains("outputs.") {
            let wrapped = if cond.contains("${{") { cond.to_string() } else { format!("${{{{ {cond} }}}}") };
            let verdict: Vec<Taint> = self.line_taints(&wrapped, st.get("if").line(), cx, lv, &guard).into_iter().filter(|t| t.via_agent).collect();
            if !verdict.is_empty() {
                let mut parts = Vec::new();
                st.strings(&mut parts);
                if parts.iter().any(|p| {
                    rx!(r"\bgh\s+pr\s+(?:review\b[^\n]*--approve|merge\b)|pulls\.merge\b|enablePullRequestAutoMerge|(?s:createReview\b.{0,400}APPROVE)|\bauto-?merge\b")
                        .is_match(p)
                }) {
                    self.report_sink("pr-approval", "what decides whether this step approves or merges a pull request", &verdict, cx, jc, &cx.file, first_line);
                }
            }
        }
        let sid = st.get("id").text().to_lowercase();
        let mut step_env: TMap = OMap::new();
        self.env_into(st.get("env"), cx, lv, &mut step_env, &guard);
        let mut env = lv.env.clone();
        env.extend_from(&step_env);
        if let Some(m) = st.get("env").as_map() {
            for (k, _) in m.iter() {
                if !step_env.contains(k) {
                    env.remove(k);
                }
            }
        }
        let mut genv: TMap = OMap::new();
        for (k, v) in env.iter() {
            genv.insert(k.clone(), guarded(v.clone(), &guard));
        }
        let env = genv;
        let with = st.get("with").as_map();
        let uses = st.get("uses").text();
        let ln = [st.get("uses").line(), st.get("run").line(), st.line()].into_iter().find(|l| *l > 0).unwrap_or(0);

        let ul = uses.to_lowercase();
        if ul.starts_with("actions/github-script") {
            if let Some(script) = with.and_then(|m| m.get("script")) {
                self.classic_paste(script, "//", "the JavaScript of actions/github-script", st, cx, lv, jc, &guard);
            }
        } else if let Some((action, input, comment)) = crate::classic::CODE_INPUTS.iter().find(|(a, _, _)| ul.starts_with(&format!("{a}@"))) {
            if let Some((key, v)) = with.and_then(|m| m.iter().find(|(k, _)| k.to_lowercase() == *input)) {
                self.classic_paste(v, comment, &format!("the `{key}` input of {action}, which it runs as a script"), st, cx, lv, jc, &guard);
            }
        } else if uses.is_empty() && st.get("run").is_str() {
            self.classic_paste(st.get("run"), "#", "the script of this `run:` step", st, cx, lv, jc, &guard);
        }
        if !uses.is_empty() {
            if let Some(spec) = specs::match_action(uses) {
                self.agent_action(spec, with, &sid, &step_env, cx, lv, files, jc, &guard, ln);
            } else if self.local(uses).is_some() {
                self.composite(uses, with, &sid, &env, cx, lv, files, jc, &guard, depth);
            } else if uses.to_lowercase().starts_with("actions/github-script") {
                self.github_script(with, &sid, &env, cx, lv, files, jc, &guard);
            } else if let Some((_, kind)) = SINK_ACTIONS.iter().find(|(a, _)| uses.to_lowercase().starts_with(a)) {
                if let Some(w) = with {
                    for (k, v) in w.iter() {
                        let ts = self.value_taints(v, cx, lv, &guard);
                        let detail = format!("passed to input `{k}` of {}", uses.split('@').next().unwrap_or(""));
                        let at = if v.line() > 0 { v.line() } else { ln };
                        self.report_sink(kind, &detail, &ts, cx, jc, &cx.file, at);
                    }
                }
            }
            return;
        }
        if st.get("run").is_str() {
            self.run_step(st, &sid, &env, cx, lv, files, jc, &guard, depth);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn agent_action(
        &self,
        spec: &specs::AgentSpec,
        with: Option<&YMap>,
        sid: &str,
        step_env: &TMap,
        cx: &Ctx,
        lv: &mut Level,
        files: &TMap,
        jc: &JobCtx,
        guard: &Option<String>,
        ln: usize,
    ) {
        self.agent_steps.set(self.agent_steps.get() + 1);
        let gate = guard.clone().or_else(|| spec.gate(with));
        let get = |k: &str| with.and_then(|m| m.get(k)).unwrap_or(&crate::yaml::NULL);
        let at = |v: &Y| if v.line() > 0 { v.line() } else { ln };
        let mut fed: Vec<Vec<Taint>> = Vec::new();
        let keys = spec.prompt_keys(with);
        for k in &keys {
            let v = get(k);
            let ts = self.value_taints(v, cx, lv, &gate);
            fed.push(ts.iter().map(|t| t.then(format!("placed in the `{k}` input of {}", spec.name), &cx.file, at(v))).collect());
        }
        let mut file_keys = keys.clone();
        for x in ["prompt-file", "prompt_file"] {
            if with.map(|m| m.has(x)).unwrap_or(false) {
                file_keys.push(x.to_string());
            }
        }
        for k in &file_keys {
            let v = get(k);
            for (fname, ts) in files.iter() {
                if prompt_mentions(v.text(), fname) {
                    fed.push(
                        guarded(ts.clone(), &gate)
                            .iter()
                            .map(|t| t.then(format!("{} is pointed at that file by its `{k}` input", spec.name), &cx.file, at(v)))
                            .collect(),
                    );
                }
            }
        }
        // the prompt file itself, or a prompt file the job renders it from, tells the agent to read
        // a file that holds an outsider's text
        if !files.is_empty() && files.iter().any(|(f, _)| f != WORKSPACE) {
            let named: String = ["prompt-file", "prompt_file"].iter().map(|k| get(k).text()).collect::<Vec<_>>().join("\n");
            let mut pointed = String::new();
            for n in named.split_whitespace().take(4) {
                let p = self.root.join(n.trim_start_matches("./"));
                if p.starts_with(&self.root) && std::fs::metadata(&p).map(|m| m.is_file() && m.len() < 200_000).unwrap_or(false) {
                    pointed.push_str(&std::fs::read_to_string(&p).unwrap_or_default());
                    pointed.push('\n');
                }
            }
            if !named.trim().is_empty() || keys.iter().any(|k| !get(k).text().is_empty()) {
                pointed.push_str(&self.prompt_files(&jc.text));
            }
            if !pointed.is_empty() {
                for (fname, ts) in files.iter() {
                    if fname != WORKSPACE && prompt_mentions(&pointed, fname) {
                        fed.push(
                            guarded(ts.clone(), &gate)
                                .iter()
                                .map(|t| t.then(format!("{} is told to read that file by its prompt file", spec.name), &cx.file, ln))
                                .collect(),
                        );
                    }
                }
            }
        }
        let tools = spec.tools(with);
        if tools {
            for (k, ts) in step_env.iter() {
                fed.push(
                    guarded(ts.clone(), &gate)
                        .iter()
                        .map(|t| t.then(format!("exposed to {} as environment variable {k}", spec.name), &cx.file, ln))
                        .collect(),
                );
            }
        }
        if tools && (!spec.implicit_context || cx.triggers.contains("schedule")) {
            let mut said = String::new();
            if let Some(m) = with {
                for (_, v) in m.iter() {
                    said.push_str(v.text());
                    said.push('\n');
                }
            }
            let pointed_at = self.prompt_files(&said);
            said.push_str(&pointed_at);
            if let Some(t) = self.fetched_by_agent(&said, spec.name, cx, &gate, ln) {
                // an action that reads the triggering item itself is covered below; on a timer
                // only what its prompt sends it to read counts
                if !spec.implicit_context || t.events.contains("stored") {
                    fed.push(vec![t]);
                }
            }
        }
        if spec.implicit_context {
            let text = format!("{} reads the triggering issue, pull request or comment itself", spec.name);
            if let Some(t) = self.event_taint(READ_BY_ACTION, text, cx, &gate, &cx.file, ln) {
                fed.push(vec![t]);
            }
        }
        if let Some(ws) = files.get(WORKSPACE) {
            fed.push(
                self.vouched_files(ws, cx, &gate)
                    .iter()
                    .map(|t| t.then(format!("{} works in that checkout and reads its files", spec.name), &cx.file, ln))
                    .collect(),
            );
        }
        let mut taints = merge(fed.iter().map(|g| &g[..]));
        if taints.is_empty() {
            return;
        }
        // The action's own check is on whoever started the run. Issues read off a list were written
        // by whoever opened them, and a run on a timer has nobody to check.
        // Nor does the check run on every event (read from each action's source, Dec 2026):
        // claude-code-action checks the person on issue, pull request, comment and review events
        // and, on `workflow_run`, also whoever started the earlier run, but not on a dispatch;
        // opencode only on issue, comment and review events. (The action's own read of the
        // triggering item is left as it was.) On `workflow_run` the check covers whoever started
        // the earlier run, so what that run carries (its event fields, artifacts and logs) but not
        // issue or pull request text looked up through it, which may be someone else's.
        if guard.is_none() {
            if let Some(own) = spec.gate(with) {
                let left_behind = |t: &Taint| [TOLD, POINTED, FETCHED].contains(&t.source.as_str());
                let unchecked = |e: &str, t: &Taint| match spec.kind {
                    specs::Kind::Claude => !actor_checked(e) && (e != "workflow_run" || left_behind(t)),
                    specs::Kind::OpenCode => !actor_checked(e),
                    _ => false,
                };
                for t in taints.iter_mut() {
                    if t.guard.as_deref() == Some(own.as_str())
                        && (t.source != READ_BY_ACTION || t.events.iter().all(|e| e == "stored"))
                        && !t.events.is_empty()
                        && t.events.iter().all(|e| e == "stored" || unchecked(e, t))
                    {
                        t.guard = None;
                    }
                }
            }
        }
        // The other way round for text the author wrote and a step fetched: where the author is the
        // one who started the run (an issue or pull request event, not a comment on it), the
        // action's check on that person does vouch for it. So does claude-code-action's check on
        // `workflow_run`, which covers whoever started the earlier run, for that run's own head
        // (`github.event.workflow_run.head_*`) and nothing else: a pull request looked up another
        // way, or text fetched from it, may be someone else's.
        let mut behind_commenter = false;
        if let Some(own) = gate.as_ref() {
            for t in taints.iter_mut() {
                let run_head = spec.kind == specs::Kind::Claude && t.source == PR_FILES && t.hops.first().map(|h| h.text.starts_with(RUN_HEAD)).unwrap_or(false);
                let by_author = !t.events.is_empty()
                    && t.events.iter().all(|e| matches!(e.as_str(), "issues" | "pull_request" | "pull_request_target") || (e == "workflow_run" && run_head));
                if t.guard.is_none() && (t.source == FETCHED || t.source == PR_FILES) && by_author {
                    t.guard = Some(own.clone());
                }
            }
            // what is left open is the author's text on runs a checked commenter started (text a
            // dispatch carries, which takes a write token to send, is graded down on its own)
            let open: Vec<&Taint> = taints.iter().filter(|t| t.guard.is_none() && !t.events.iter().all(|e| e == "repository_dispatch")).collect();
            behind_commenter = !open.is_empty()
                && open.iter().all(|t| (t.source == FETCHED || t.source == PR_FILES) && !t.events.is_empty() && !t.events.is_subset(&cx.gated) && t.events.iter().all(|e| e != "stored"));
        }
        if tools {
            let mut notes = jc.notes();
            let mut base = if jc.privileged() { "high" } else { "medium" };
            if behind_commenter {
                base = sev_shift(base, -1);
                notes.push("The action only runs for a commenter or reviewer with write access; the issue or pull request it is then handed was still written by its author.".to_string());
            }
            let profile = with.and_then(|m| m.get("permission-profile")).map(|v| v.text()).unwrap_or("");
            let locked = spec.restricted(with).or_else(|| {
                let widened = with
                    .map(|m| m.iter().any(|(k, v)| matches!(k.as_str(), "sandbox" | "codex-args" | "safety-strategy") && rx!(r"danger|bypass|unsafe|workspace-write|full-auto|yolo").is_match(v.text())))
                    .unwrap_or(false);
                // in an outsider's checkout the configuration file may be the outsider's
                let root_is_ours = files.get(WORKSPACE).is_none() || files.get(SUBDIR).is_some();
                (spec.name == "OpenAI Codex Action" && !profile.is_empty() && !profile.starts_with(':') && !widened && root_is_ours && self.codex_profile(profile))
                    .then(|| format!("it runs in the Codex permission profile `{profile}`, which this repository defines as reading files only, with no network"))
            });
            if let Some(locked) = locked {
                base = sev_shift(base, -1);
                notes.push(format!("Rated one level lower because {locked}. Check that each allowed tool is safe when the agent passes it hostile arguments."));
            }
            self.report(
                "AWI001",
                base,
                "Untrusted text reaches an AI agent that can act",
                format!("Attacker-controlled text reaches {}, which can run tools in this job.", spec.name),
                &taints,
                cx,
                &cx.file,
                ln,
                FIX_AGENT,
                notes,
                "high",
            );
        }
        if !sid.is_empty() {
            let derived: Vec<Taint> = taints
                .iter()
                .map(|t| t.then_agent(format!("{} writes its answer under that text's influence", spec.name), &cx.file, ln))
                .collect();
            let mut outs: TMap = OMap::new();
            for o in spec.outputs {
                outs.insert(o.to_lowercase(), derived.clone());
            }
            lv.steps.insert(sid, outs);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_step(&self, st: &Y, sid: &str, env: &TMap, cx: &Ctx, lv: &mut Level, files: &mut TMap, jc: &JobCtx, guard: &Option<String>, depth: usize) {
        let _prof = crate::prof::phase("run_step");
        let run = st.get("run").as_ystr().unwrap();
        let workdir = st.get("working-directory").text().to_string();
        // actions/ai-inference also leaves its answer in a file and gives the path as `response-file`:
        // reading that path, written out or through an environment variable, reads the model's answer
        let mut step_text = Vec::new();
        st.strings(&mut step_text);
        if step_text.iter().any(|t| t.contains("outputs.response-file")) {
            let pat = rx!(r"\$\{\{\s*steps\.([\w-]+)\.outputs\.response-file\s*\}\}");
            let answer = |id: &str| lv.steps.get(&id.to_lowercase()).and_then(|o| o.get("response")).cloned().unwrap_or_default();
            for m in pat.find_all(&run.s) {
                let ts = answer(m.get(1).unwrap_or(""));
                if !ts.is_empty() {
                    files.insert(m.as_str().to_string(), ts);
                }
            }
            if let Some(envs) = st.get("env").as_map() {
                for (k, v) in envs.iter() {
                    if let Some(m) = pat.find(v.text()) {
                        let ts = answer(m.get(1).unwrap_or(""));
                        if !ts.is_empty() {
                            files.insert(format!("${k}"), ts.clone());
                            files.insert(format!("${{{k}}}"), ts);
                        }
                    }
                }
            }
        }
        let res = {
            // a step's own `env:` comes on top of the job's and the workflow's
            let mut creds = step_creds(st);
            let own: std::collections::HashSet<String> = st.get("env").as_map().map(|m| m.iter().map(|(k, _)| k.clone()).collect()).unwrap_or_default();
            creds.extend(jc.creds.iter().filter(|c| !own.contains(*c)).cloned());
            let mut host = RunHost { an: self, cx, lv, guard, depth, stack: Vec::new(), workdir, script_dir: None, in_script: None, creds };
            shell::analyze_in_place(&run.s, &|off| run.line_of(off), env, &mut host, &cx.file, files)
        };
        for call in &res.agents {
            self.agent_steps.set(self.agent_steps.get() + 1);
            if !call.tools {
                continue;
            }
            let from_tree: Vec<Taint> = files
                .get(WORKSPACE)
                .map(|ws| ws.iter().map(|t| t.then(format!("`{}` works in that checkout and reads its files", call.cli), &cx.file, call.line)).collect())
                .unwrap_or_default();
            let mut call_taints = merge2(&call.taints, &from_tree);
            // a tool allow-list that leaves out `gh` and the GitHub tools: the agent cannot fetch
            let own = shell::command_at(&run.s, |off| run.line_of(off), call.line).unwrap_or_else(|| run.s.clone());
            let cannot_fetch = specs::cannot_fetch(&call.cli, &own);
            if call_taints.is_empty() && call.file.is_none() && !cannot_fetch {
                // nothing flows in through the script: is the agent sent to fetch it?
                let mut said = step_text.join("\n");
                let pointed_at = self.prompt_files(&said);
                said.push_str(&pointed_at);
                call_taints.extend(self.fetched_by_agent(&said, &format!("`{}`", call.cli), cx, guard, call.line));
            }
            let mut notes = jc.notes();
            if call.unsafe_flags {
                notes.push("The agent is started with its permission checks switched off.".to_string());
            }
            let file = call.file.as_deref().unwrap_or(&cx.file);
            let what = call.what.clone().unwrap_or_else(|| format!("the `{}` command", call.cli));
            let mut base = if jc.privileged() { "high" } else { "medium" };
            // how the command is started: in this step (its script and the variables it sets), or
            // in the script file that holds it
            let started = match &call.file {
                None => {
                    // the call's own command, unless its flags are kept in a variable set elsewhere in the step
                    let mut text = shell::command_at(&run.s, |off| run.line_of(off), call.line)
                        .filter(|own| !rx!(r#"\$\{?\w*(?i:ARGS|FLAGS|OPTS|OPTIONS|EXTRA|PARAMS)\w*"#).is_match(own))
                        .unwrap_or_else(|| run.s.clone());
                    if let Some(envs) = st.get("env").as_map() {
                        for (k, v) in envs.iter().filter(|(k, _)| k.contains("PERMISSION") || k.contains("CONFIG")) {
                            text.push_str(&format!("\n{k}: {}", v.text()));
                        }
                    }
                    Some(text)
                }
                Some(f) => {
                    let whole = std::fs::read_to_string(self.root.join(f)).ok();
                    if f.ends_with(".sh") || f.ends_with(".bash") {
                        whole.map(|t| shell::command_at(&t, |off| off + 1, call.line).unwrap_or(t))
                    } else {
                        whole
                    }
                }
            };
            let program = call.file.as_deref().map(|f| !f.ends_with(".sh") && !f.ends_with(".bash")).unwrap_or(false);
            // files of an outsider's branch can carry agent settings of their own, which only a
            // denial on the command line overrides
            let limit = match &started {
                Some(text) if from_tree.is_empty() => specs::cli_limits(&call.cli, text, &self.agent_settings(), program),
                // the checkout's own `.claude/settings.json` can carry hooks, which run whatever
                // the tool list says: a denial counts only when project settings are left out
                Some(text)
                    if call.cli.trim_matches('`') != "claude"
                        || rx!(r"--bare\b|--setting-sources[= ]+(?:user|\x22\x22|'')").is_match(text)
                        || rx!(r"\brm\s+-\w*r\w*\s[^\n]*\.claude\b").is_match(&jc.text) =>
                {
                    specs::cli_denied(&call.cli, text).map(|why| (1, why))
                }
                Some(_) => None,
                None => None,
            };
            if !specs::known_cli(&call.cli) && !call.unsafe_flags {
                base = sev_shift(base, -1);
                notes.push(format!("Rated one level lower because `{}` is a program of this project's own: it is started the way agents are (a model, then a prompt), but the scanner does not know what tools it has.", call.cli));
            }
            if let Some((by, why)) = limit {
                base = sev_shift(base, -by);
                notes.push(format!("Rated {} lower because {why}.", if by == 1 { "one level" } else { "two levels" }));
            }
            self.report(
                "AWI001",
                base,
                "Untrusted text reaches an AI agent that can act",
                format!("Attacker-controlled text reaches {what}, which can run tools in this job."),
                &call_taints,
                cx,
                file,
                call.line,
                FIX_AGENT,
                notes,
                if call.same_line { "high" } else { "medium" },
            );
        }
        for sink in &res.sinks {
            self.report_sink(sink.kind, &sink.detail, &sink.taints, cx, jc, sink.file.as_deref().unwrap_or(&cx.file), sink.line);
        }
        self.classic_env(run, &res.sinks, cx, jc);
        if !sid.is_empty() && !res.outputs.is_empty() {
            let mut outs: TMap = OMap::new();
            for (k, v) in res.outputs.iter() {
                outs.insert(
                    k.to_lowercase(),
                    v.iter()
                        .map(|t| {
                            // a hop inside a called script has that file's line numbers, not this one's
                            let at = t.hops.last().filter(|h| h.file == cx.file).map(|h| h.line).unwrap_or(run.line);
                            t.then(format!("written to step output `{k}`"), &cx.file, at)
                        })
                        .collect(),
                );
            }
            lv.steps.insert(sid, outs);
        }
        for (k, v) in res.env_writes.iter() {
            if k != "*" {
                lv.env.insert(k.clone(), v.clone());
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn github_script(&self, with: Option<&YMap>, sid: &str, env: &TMap, cx: &Ctx, lv: &mut Level, files: &mut TMap, jc: &JobCtx, guard: &Option<String>) {
        let Some(script) = with.and_then(|m| m.get("script")) else { return };
        let s = script.text();
        if s.is_empty() {
            return;
        }
        // `${{ toJSON(x) }}` arrives as a quoted JavaScript literal: data, not code.
        let (mut pasted, mut quoted): (Vec<Vec<Taint>>, Vec<Vec<Taint>>) = (Vec::new(), Vec::new());
        let mut dline = 0;
        for (off, body) in expr::expressions(s) {
            let ln = script.as_ystr().map(|y| y.line_of(s[..off].matches('\n').count())).unwrap_or(0);
            let ts: Vec<Vec<Taint>> = expr::refs(body).iter().map(|r| self.ref_taints(r, cx, lv, ln)).collect();
            let ts = guarded(merge(ts.iter().map(|g| &g[..])), guard);
            if rx!(r"(?is)^\s*tojson\(.*\)\s*$").is_match(body) {
                quoted.push(ts.iter().map(|t| t.then("passed to actions/github-script as a quoted value", &cx.file, ln)).collect());
            } else {
                if dline == 0 && ts.iter().any(|t| t.via_agent) {
                    dline = ln;
                }
                pasted.push(ts);
            }
        }
        let direct = merge(pasted.iter().map(|g| &g[..]));
        let quoted = merge(quoted.iter().map(|g| &g[..]));
        self.report_sink("js-injection", "pasted into the JavaScript of actions/github-script by ${{ }}", &direct, cx, jc, &cx.file, dline);
        let mut groups: Vec<&[Taint]> = Vec::new();
        for (k, ts) in env.iter() {
            let dot = format!("process.env.{k}");
            let hit = s.match_indices(&dot).any(|(i, _)| {
                !s[i + dot.len()..].chars().next().map(|c| c.is_alphanumeric() || c == '_').unwrap_or(false)
            }) || s.contains(&format!("process.env['{k}']"))
                || s.contains(&format!("process.env[\"{k}\"]"));
            if hit {
                groups.push(ts);
            }
        }
        let used: Vec<Taint> =
            merge(groups).iter().map(|t| t.then("read from process.env in actions/github-script", &cx.file, script.line())).collect();
        let used = merge2(&used, &quoted);
        if !used.is_empty() && rx!(r"github\.(rest|graphql|request)|octokit|exec\.(exec|getExecOutput)").is_match(s) {
            let kind = if rx!(r"createComment|createReview|updateComment").is_match(s)
                && !rx!(r"addLabels|merge|update\(|createRelease|dispatch").is_match(s)
            {
                "comment"
            } else {
                "github-write"
            };
            self.report_sink(kind, "passed to a GitHub API call in actions/github-script", &used, cx, jc, &cx.file, script.line());
        }
        // the issue or pull request read through the API (or out of the event) and written to a
        // file: the file holds its author's text for whatever reads it next
        if s.contains("writeFile") && rx!(r"\b(?:body|title)\b").is_match(s) {
            let mut text: Vec<Taint> = Vec::new();
            if let Some(m) = rx!(r"\b(?:issues|pulls)\.(?:get|listComments|listReviews|listReviewComments|listForRepo|list)\b\s*[(,]").find(s) {
                let ln = script.as_ystr().map(|y| y.line_of(s[..m.start].matches('\n').count())).unwrap_or(script.line());
                text = self.fetched_taints("gh issue view 0 --json body", ln, cx, lv, guard, &cx.file);
                for t in text.iter_mut() {
                    if let Some(h) = t.hops.first_mut() {
                        h.text = "actions/github-script reads the issue or pull request back through the API: text its author wrote".to_string();
                    }
                }
            }
            if s.contains("payload") {
                let from_event = self.payload_taints(s, rx!(r"context\??\.payload\??\.((?:(?:issue|pull_request|comment|review|discussion)\??\.)(?:body|title))\b"), "read here from the event payload", cx, lv, &cx.file, script.line());
                text = merge2(&text, &guarded(from_event, guard));
            }
            if !text.is_empty() {
                for m in rx!(r#"writeFile(?:Sync)?\(\s*['"`]([\w./-]+)['"`]"#).find_all(s) {
                    // what is written has to be the text, not a count or a flag made from it
                    let call: String = s[m.end..].chars().take(300).collect();
                    let call = call.split(");").next().unwrap_or("");
                    if !rx!(r"\b(?:body|title)\b|JSON\.stringify|\.data\b").is_match(call) || rx!(r"\.length\b|\.includes\(|\.number\b").is_match(call) {
                        continue;
                    }
                    let target = m.get(1).unwrap_or("").trim_start_matches("./").to_string();
                    let ln = script.as_ystr().map(|y| y.line_of(s[..m.start].matches('\n').count())).unwrap_or(script.line());
                    let written: Vec<Taint> = text.iter().map(|t| t.then(format!("written to file {target}"), &cx.file, ln)).collect();
                    let cur = files.get(&target).cloned().unwrap_or_default();
                    files.insert(target, merge2(&cur, &written));
                }
            }
        }
        if !sid.is_empty() {
            let flowing = merge2(&direct, &used);
            let names: Vec<String> = rx!(r#"core\.setOutput\(\s*['"]([\w-]+)['"]"#)
                .find_all(s)
                .iter()
                .map(|m| m.get(1).unwrap_or("").to_string())
                .collect();
            let returns = s.contains("return");
            let mut outs: TMap = OMap::new();
            if !flowing.is_empty() {
                for n in names {
                    outs.insert(n.to_lowercase(), flowing.clone());
                }
                if returns {
                    outs.insert("result", flowing.clone());
                }
            }
            for (name, ts) in self.js_payload_outputs(script, cx, lv, guard).iter() {
                let cur = outs.get(name).cloned().unwrap_or_default();
                outs.insert(name.clone(), merge2(&cur, ts));
            }
            // the issue or pull request read back through the API is its author's text all the
            // same, though no `github.event` field is named
            if (s.contains("issues.") || s.contains("pulls.")) && rx!(r"\b(?:body|title)\b").is_match(s) {
                if let Some(m) = rx!(r"\b(?:issues|pulls)\.(?:get|listComments|listReviews|listReviewComments|listForRepo|list)\b\s*[(,]").find(s) {
                    let ln = script.as_ystr().map(|y| y.line_of(s[..m.start].matches('\n').count())).unwrap_or(script.line());
                    let mut api = self.fetched_taints("gh issue view 0 --json body", ln, cx, lv, guard, &cx.file);
                    for t in api.iter_mut() {
                        if let Some(h) = t.hops.first_mut() {
                            h.text = "actions/github-script reads the issue or pull request back through the API: text its author wrote".to_string();
                        }
                    }
                    if !api.is_empty() {
                        let texty = rx!(r"(?i)body|title|text|content|comment|context|description|prompt|details|issue|diff|message|data");
                        let names: Vec<String> =
                            rx!(r#"core\.setOutput\(\s*['"]([\w-]+)['"]"#).find_all(s).iter().map(|m| m.get(1).unwrap_or("").to_string()).collect();
                        // an output carries the text only when its value is the text: not a count, a flag or a number
                        let carries = |n: &str| {
                            s.lines().any(|l| {
                                l.contains("setOutput") && l.contains(n) && rx!(r"\.body\b|\.title\b|\bbody\b|\btitle\b|\.data\b|JSON\.stringify").is_match(l)
                                    && !rx!(r"\.length\b|\.includes\(|\.test\(|\.match\(|\.number\b").is_match(l)
                            })
                        };
                        for n in names.into_iter().filter(|n| texty.is_match(n) && carries(n)) {
                            let cur = outs.get(&n.to_lowercase()).cloned().unwrap_or_default();
                            outs.insert(n.to_lowercase(), merge2(&cur, &api));
                        }
                        if (rx!(r"\breturn\s+[^;\n]*(?:\.data\b|\.body\b|\.title\b|\bbody\b|\btitle\b)").is_match(s) && !rx!(r"\breturn\s+[^;\n]*(?:\.length|\.includes\(|\.number\b|\.id\b)").is_match(s))
                            || rx!(r"(?s)\breturn\s*\{[^}]{0,400}\b(?:body|title)\s*:").is_match(s)
                        {
                            let cur = outs.get("result").cloned().unwrap_or_default();
                            outs.insert("result", merge2(&cur, &api));
                        }
                    }
                }
            }
            if !outs.is_empty() {
                lv.steps.insert(sid, outs);
            }
        }
        // a script that calls a model or starts an agent itself
        if self.follow_scripts {
            let nested = {
                let mut host = RunHost { an: self, cx, lv, guard, depth: 0, stack: Vec::new(), workdir: String::new(), script_dir: None, in_script: None, creds: Vec::new() };
                scripts::inline(&mut host, s, "js", "the script of actions/github-script", script.line().saturating_sub(1), env, &[])
            };
            if let Some(nested) = nested {
                for call in &nested.agents {
                    self.agent_steps.set(self.agent_steps.get() + 1);
                    if call.tools && !call.taints.is_empty() {
                        let what = call.what.clone().unwrap_or_else(|| call.cli.clone());
                        self.report(
                            "AWI001",
                            if jc.privileged() { "high" } else { "medium" },
                            "Untrusted text reaches an AI agent that can act",
                            format!("Attacker-controlled text reaches {what}, which can run tools in this job."),
                            &call.taints,
                            cx,
                            &cx.file,
                            call.line,
                            FIX_AGENT,
                            jc.notes(),
                            "medium",
                        );
                    }
                }
                for sink in &nested.sinks {
                    self.report_sink(sink.kind, &sink.detail, &sink.taints, cx, jc, &cx.file, sink.line);
                }
                if !sid.is_empty() && !nested.produced.is_empty() {
                    let mut outs = lv.steps.get(sid).cloned().unwrap_or_default();
                    let names: Vec<String> = nested.outputs.iter().map(|(k, _)| k.clone()).collect();
                    for n in names {
                        let cur = outs.get(&n).cloned().unwrap_or_default();
                        outs.insert(n.clone(), merge2(&cur, nested.outputs.get(&n).map(|v| &v[..]).unwrap_or(&[])));
                    }
                    if s.contains("return") {
                        let cur = outs.get("result").cloned().unwrap_or_default();
                        outs.insert("result", merge2(&cur, &nested.produced));
                    }
                    lv.steps.insert(sid, outs);
                }
            }
        }
    }

    /// Outputs of an actions/github-script step that carry text read from `context.payload`.
    ///
    /// Line-based: follows `const x = context.payload.issue.body`, objects (`const issue =
    /// context.payload.issue` then `issue.title`), destructuring and variables built from those,
    /// into `core.setOutput(name, ...)` and `return`.
    fn js_payload_outputs(&self, script: &Y, cx: &Ctx, lv: &Level, guard: &Option<String>) -> TMap {
        let mut outs: TMap = OMap::new();
        let s = script.text();
        if !s.contains("context") || !s.contains("payload") {
            return outs;
        }
        let how = "read here from the event payload";
        let source = |path: &str, ln: usize| -> Vec<Taint> {
            if !path.contains('.') {
                return Vec::new(); // a whole object; its fields are followed where they are used
            }
            let r = format!("github.event.{}", path.replace('?', ""));
            let mut ts = self.ref_taints(&r, cx, lv, ln);
            for t in &mut ts {
                t.hops = vec![Hop { text: format!("an outsider writes `{r}`, {how}"), file: cx.file.clone(), line: ln }];
            }
            guarded(ts, guard)
        };
        let mut objects: Vec<(String, String)> = Vec::new(); // variable -> payload object it holds
        let mut vars: TMap = OMap::new();
        let lines: Vec<&str> = s.split('\n').collect();
        let mut i = 0;
        while i < lines.len() {
            let ln = script.as_ystr().map(|y| y.line_of(i)).unwrap_or(0);
            let mut text = lines[i].to_string();
            // a call that runs over several lines is read as one
            if rx!(r"core\.setOutput\(|\breturn\b").is_match(&text) {
                let mut j = i;
                while text.matches('(').count() > text.matches(')').count() && j + 1 < lines.len() && j < i + 12 {
                    j += 1;
                    text.push(' ');
                    text.push_str(lines[j].trim());
                }
                i = j;
            }
            i += 1;
            if text.trim_start().starts_with("//") {
                continue;
            }
            if let Some(m) = rx!(r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:github\.)?context\??\.payload\b((?:\??\.\w+)*)").find(&text) {
                let base = m.get(2).unwrap_or("").replace('?', "");
                let base = base.trim_start_matches('.');
                for item in m.get(1).unwrap_or("").split(',') {
                    let item = item.split('=').next().unwrap_or("").trim();
                    let (key, alias) = item.split_once(':').map(|(k, a)| (k.trim(), a.trim())).unwrap_or((item, item));
                    if key.is_empty() || !rx!(r"^\w+$").is_match(alias) {
                        continue;
                    }
                    if base.is_empty() {
                        objects.push((alias.to_string(), key.to_string()));
                    } else {
                        let ts = source(&format!("{base}.{key}"), ln);
                        if !ts.is_empty() {
                            vars.insert(alias, ts);
                        }
                    }
                }
                continue;
            }
            if let Some(m) =
                rx!(r"(?:^|\s)(\w+)\s*=\s*(?:github\.)?context\??\.payload\??\.(\w+)\s*(?:\|\|\s*\{\s*\}\s*)?;?\s*$").find(&text)
            {
                objects.push((m.get(1).unwrap_or("").to_string(), m.get(2).unwrap_or("").to_string()));
                continue;
            }
            let mut here: Vec<Vec<Taint>> = Vec::new();
            for m in rx!(r"context\??\.payload\??\.((?:\w+\??\.)*\w+)").find_all(&text) {
                here.push(source(m.get(1).unwrap_or(""), ln));
            }
            for m in rx!(r"(?<![\w.])(\w+)\??\.((?:\w+\??\.)*\w+)").find_all(&text) {
                if let Some((_, obj)) = objects.iter().find(|(v, _)| v == m.get(1).unwrap_or("")) {
                    here.push(source(&format!("{obj}.{}", m.get(2).unwrap_or("")), ln));
                }
            }
            for m in rx!(r"(?<![\w.'\x22])([A-Za-z_$][\w$]*)\b(?!\s*:)").find_all(&text) {
                if let Some(ts) = vars.get(m.get(1).unwrap_or("")) {
                    here.push(ts.clone());
                }
            }
            let here = merge(here.iter().map(|g| &g[..]));
            if let Some(m) = rx!(r"^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*\+?=(?!=)").find(&text) {
                let name = m.get(1).unwrap_or("");
                if !here.is_empty() {
                    let cur = vars.get(name).cloned().unwrap_or_default();
                    vars.insert(name, merge2(&cur, &here));
                } else if !text[m.end..].trim().is_empty() && !text.contains("+=") {
                    vars.remove(name);
                }
            }
            if here.is_empty() {
                continue;
            }
            for m in rx!(r#"core\.setOutput\(\s*['"`]([\w-]+)['"`]\s*,(.*)"#).find_all(&text) {
                // only what is inside this call counts, not the rest of the line
                let arg = m.get(2).unwrap_or("");
                let mut inside: Vec<Vec<Taint>> = Vec::new();
                for t in &here {
                    let named = vars.iter().any(|(v, ts)| ts.iter().any(|x| x.source == t.source) && has_word(arg, v));
                    let direct = arg.contains("payload") || objects.iter().any(|(v, _)| arg.contains(&format!("{v}.")) || arg.contains(&format!("{v}?.")));
                    if named || direct {
                        inside.push(vec![t.clone()]);
                    }
                }
                let ts = merge(inside.iter().map(|g| &g[..]));
                if !ts.is_empty() {
                    let name = m.get(1).unwrap_or("").to_lowercase();
                    let cur = outs.get(&name).cloned().unwrap_or_default();
                    let ts: Vec<Taint> = ts.iter().map(|t| t.then(format!("set as step output `{name}`"), &cx.file, ln)).collect();
                    outs.insert(name, merge2(&cur, &ts));
                }
            }
            if rx!(r"^\s*return\b").is_match(&text) {
                let cur = outs.get("result").cloned().unwrap_or_default();
                let ts: Vec<Taint> = here.iter().map(|t| t.then("returned as the step's `result` output", &cx.file, ln)).collect();
                outs.insert("result", merge2(&cur, &ts));
            }
        }
        outs
    }

    #[allow(clippy::too_many_arguments)]
    fn composite(&self, uses: &str, with: Option<&YMap>, sid: &str, env: &TMap, cx: &Ctx, lv: &mut Level, files: &mut TMap, jc: &JobCtx, guard: &Option<String>, depth: usize) {
        let _prof = crate::prof::phase("composite");
        let base = self.local(uses);
        let action_file = base.as_ref().and_then(|b| ["action.yml", "action.yaml"].iter().map(|n| b.join(n)).find(|p| p.is_file()));
        let action = action_file.as_ref().and_then(|f| load_shared(f));
        let runs = action.as_ref().map(|a| a.get("runs"));
        let is_composite = runs.map(|r| r.as_map().is_some() && r.get("using").text() == "composite").unwrap_or(false);
        if !is_composite || depth >= MAX_DEPTH {
            if action_file.is_none() {
                self.unresolved.borrow_mut().insert(uses.to_string());
            }
            return;
        }
        let (action_file, action) = (action_file.unwrap(), action.unwrap());
        let afile = self.rel(&action_file);
        self.mark_scanned(&afile);
        let mut inputs: TMap = OMap::new();
        if let Some(w) = with {
            for (k, v) in w.iter() {
                let ts = self.value_taints(v, cx, lv, guard);
                if !ts.is_empty() {
                    let text = format!("passed to input `{k}` of composite action {afile}");
                    inputs.insert(k.to_lowercase(), ts.iter().map(|t| t.then(text.clone(), &cx.file, v.line())).collect());
                }
            }
        }
        let mut inner_cx = cx.clone();
        inner_cx.file = afile.clone();
        inner_cx.inputs = inputs;
        inner_cx.needs = OMap::new();
        inner_cx.guard = guard.clone();
        inner_cx.action_dir = action_file.parent().map(|p| p.to_path_buf());
        let mut inner = Level { env: env.clone(), steps: OMap::new(), checked: BTreeSet::new(), asked: BTreeSet::new() };
        self.steps(action.get("runs").get("steps"), &inner_cx, &mut inner, files, jc, depth + 1);
        let mut outs: TMap = OMap::new();
        if let Some(m) = action.get("outputs").as_map() {
            for (name, o) in m.iter() {
                let v = if o.as_map().is_some() { o.get("value") } else { &crate::yaml::NULL };
                let ts = self.value_taints(v, &inner_cx, &inner, &None);
                if !ts.is_empty() {
                    outs.insert(
                        name.to_lowercase(),
                        ts.iter().map(|t| t.then(format!("returned as output `{name}` of {afile}"), &afile, o.line())).collect(),
                    );
                }
            }
        }
        if !sid.is_empty() && !outs.is_empty() {
            lv.steps.insert(sid, outs);
        }
    }
}

/// Connects the script reader to the workflow being analysed.
pub struct RunHost<'a> {
    pub an: &'a Analyzer,
    pub cx: &'a Ctx,
    pub lv: &'a Level,
    pub guard: &'a Option<String>,
    pub depth: usize,
    /// Script files currently being read, to stop recursion.
    pub stack: Vec<PathBuf>,
    pub workdir: String,
    pub script_dir: Option<PathBuf>,
    /// Display path of the script being read, when inside one.
    pub in_script: Option<String>,
    /// Environment variables of the step that hold a credential other than the job's
    /// GITHUB_TOKEN or a model key: a personal access token, an app's token or key.
    pub creds: Vec<String>,
}

impl<'a> shell::Host for RunHost<'a> {
    fn expr_taints(&mut self, text: &str, line: usize) -> Vec<Taint> {
        if self.in_script.is_some() {
            return Vec::new(); // `${{ }}` means nothing inside a script file
        }
        self.an.line_taints(text, line, self.cx, self.lv, self.guard)
    }
    fn agent_hop(&mut self, t: &Taint, cli: &str, line: usize) -> Taint {
        let file = self.in_script.as_deref().unwrap_or(&self.cx.file);
        t.then_agent(format!("`{cli}` writes its answer under that text's influence"), file, line)
    }
    fn runtime_taints(&mut self, text: &str, line: usize) -> Vec<Taint> {
        let file = self.in_script.clone().unwrap_or_else(|| self.cx.file.clone());
        self.an.fetched_taints(text, line, self.cx, self.lv, self.guard, &file)
    }
    fn inline(&mut self, code: &str, ext: &str, line: usize, vars: &TMap, here: &[Taint]) -> Option<shell::Nested> {
        if !self.an.follow_scripts || self.in_script.is_some() {
            return None;
        }
        scripts::inline(self, code, ext, "code written inline in this step", line, vars, here)
    }
    fn call(&mut self, text: &str, line: usize, vars: &TMap, files: &mut TMap, here: &[Taint]) -> Option<shell::Nested> {
        if !self.an.follow_scripts {
            return None;
        }
        scripts::follow(self, text, line, vars, files, here)
    }
}

/// A secret named for a model provider's key. One named as a personal access token or a GitHub
/// token (`CLAUDE_BOT_PAT`, `LLM_GH_TOKEN`) is not, whatever else its name says.
fn model_key(name: &str) -> bool {
    rx!(r"(?i)ANTHROPIC|CLAUDE|OPENAI|CODEX|OPENCODE|GEMINI|GOOGLE_API|VERTEX|MISTRAL|OPENROUTER|FIREWORKS|GROQ|TOGETHER|DEEPSEEK|XAI_|GROK|COHERE|PERPLEXITY|CEREBRAS|DASHSCOPE|QWEN|MOONSHOT|ZHIPU|BIGMODEL|LLM|MODEL").is_match(name)
        && !rx!(r"(?i)(?:^|_)PAT(?:_|$)|(?:^|_)(?:GH|GITHUB|BOT)_TOKEN$").is_match(name)
}

/// A checkout's ref and repository name a pull request's head, its commit or a fork's repository.
fn run_head_named(refv: &str, repo: &str) -> bool {
    rx!(r"(?i)head[_-]?repo(?:sitory)?\b|\bpr[_-]?repo\b|\bfork").is_match(repo)
        || rx!(r"(?i)head[_-]?sha\b|\bpr[_-]?(?:sha|head)\b").is_match(refv)
}

/// A `with:` value with each `env.X` it reads put in place by what the step, the job or the
/// workflow sets X to (one level): `${{ env.HEAD_SHA }}` reads as
/// `${{ ${{ github.event.workflow_run.head_sha }} }}`.
fn with_env(text: &str, st: &Y, jc: &JobCtx) -> String {
    if !text.contains("env.") {
        return text.to_string();
    }
    rx!(r"\benv\.([A-Za-z_]\w*)").replace_all(text, |m| {
        let name = m.get(1).unwrap_or("");
        let own = st.get("env").get(name).text();
        if !own.is_empty() {
            own.to_string()
        } else {
            // a variable set at run time (`$GITHUB_ENV`) keeps its name
            jc.env_text.get(name).cloned().unwrap_or_else(|| m.as_str().to_string())
        }
    })
}

/// An expression with its comparisons taken out: `a.head_repository.full_name == github.repository
/// && github.repository || 'x/y'` names no head's repository as a value.
fn without_comparisons(text: &str) -> String {
    if !text.contains("==") && !text.contains("!=") {
        return text.to_string();
    }
    rx!(r"[\w.\[\]*-]+\s*[!=]=\s*(?:'[^']*'|[\w.\[\]*-]+)").replace_all(text, |_| String::new())
}

/// Is this an event on which an agent action's check of who started the run means anything? Not
/// on a run that another run, a dispatch or a timer started (`stored`: read later by such a job).
fn actor_checked(event: &str) -> bool {
    !matches!(event, "workflow_run" | "repository_dispatch" | "stored" | "schedule" | "push" | "workflow_dispatch")
}

/// Variables of a step's (or a job's, or a workflow's) `env:` that carry a credential of the
/// repository's own: a secret that is neither GITHUB_TOKEN nor a model key, or a token a step
/// minted (an app token). A secret named as a personal access token (`CLAUDE_BOT_PAT`) is one
/// whatever else its name says.
fn step_creds(st: &Y) -> Vec<String> {
    let Some(env) = st.get("env").as_map() else { return Vec::new() };
    env.iter()
        .filter(|(_, v)| {
            let v = v.text();
            rx!(r"secrets\.(\w+)").find_all(v).iter().any(|m| m.get(1).map(|n| n != "GITHUB_TOKEN" && !model_key(n)).unwrap_or(false))
                || rx!(r"steps\.[\w-]+\.outputs\.(?:token|app[_-]?token)\b").is_match(v)
        })
        .map(|(k, _)| k.clone())
        .collect()
}

/// Can the permission lookup in this job stop anything? A step that only fetches the answer, to
/// print it or to hand it to the prompt, is not a check: the lookup counts when its step fails
/// on what it found, when what it found picks the agent's tools or is written to a variable a
/// later `if:` reads, or when it is an action whose inner workings are not in view. (A later
/// step whose own `if:` reads the lookup's output is handled where that step is read.)
fn lookup_gates(job: &Y) -> bool {
    let Some(steps) = job.get("steps").as_seq() else { return true };
    let ifs: Vec<&str> = steps.iter().map(|st| st.get("if").text()).collect();
    let mut found = false;
    for st in steps {
        let mut whole = Vec::new();
        st.strings(&mut whole);
        // seen at all, prompt included: a job that holds one is not "out of view"
        found |= whole.iter().any(|s| rx!(r"getCollaboratorPermissionLevel|collaborators/[^\s\x22']+/permission|checkCollaborator\b").is_match(s));
        if st.get("continue-on-error").text() == "true" {
            continue;
        }
        // what the step runs and is given, apart from a prompt (which may only talk about it)
        let mut text: Vec<&str> = Vec::new();
        st.get("run").strings(&mut text);
        st.get("env").strings(&mut text);
        if let Some(with) = st.get("with").as_map() {
            for (k, v) in with.iter() {
                if !rx!(r"(?i)prompt|instruction").is_match(k) {
                    v.strings(&mut text);
                }
            }
        }
        if !text.iter().any(|s| rx!(r"getCollaboratorPermissionLevel|collaborators/[^\s\x22']+/permission|checkCollaborator\b").is_match(s)) {
            continue;
        }
        found = true;
        let code: Vec<String> = text.iter().map(|s| rx!(r"(?m)(?:^|\s)(?:#|//)[^\n]*$").replace_all(s, |_| String::new())).collect();
        // it fails on the answer: a role is compared, and the step exits or ends on the test
        let compares = code.iter().any(|s| rx!(r#"["'|(](?:admin|write|maintain|triage|read|none)["'|)]"#).is_match(s));
        let exits = code.iter().any(|s| rx!(r"\bexit\s+[1-9$\x22]|core\.setFailed|process\.exit\(\s*[1-9]|\bthrow\s|\braise\s|sys\.exit\(|\breturn\s+1\b").is_match(s));
        let ends_on_test = code.iter().any(|s| {
            s.lines().rev().find(|l| !l.trim().is_empty()).map(|l| rx!(r"\bgrep\s+-\w*q|^\s*\[\[?\s.*\]\]?\s*$|^\s*test\s").is_match(l)).unwrap_or(false)
        });
        let stops = compares && (exits || ends_on_test);
        let uses = st.get("uses").text().to_lowercase();
        let opaque = !uses.is_empty() && !uses.starts_with("actions/github-script");
        let id = st.get("id").text().to_lowercase();
        // a variable it writes for later steps, and a later `if:` that reads that variable
        let through_env = code.iter().any(|s| {
            s.lines().filter(|l| l.contains("GITHUB_ENV")).any(|l| {
                rx!(r"\b([A-Za-z_]\w*)=").find_all(l).iter().filter_map(|m| m.get(1)).any(|name| {
                    let needle = format!("env.{}", name.to_lowercase());
                    ifs.iter().any(|c| c.to_lowercase().contains(&needle))
                })
            })
        });
        // or what it found picks the tools the agent gets (`--allowedTools "Read${{ steps.trust.outputs.more }}"`)
        let picks_tools = !id.is_empty() && {
            let needle = format!("steps.{id}.");
            steps.iter().any(|other| {
                other.get("with").as_map().map(|m| {
                    m.iter().any(|(k, v)| {
                        !rx!(r"(?i)prompt|instruction").is_match(k)
                            && v.text().to_lowercase().contains(&needle)
                            && (rx!(r"(?i)tools|rules|sandbox|permission").is_match(k) || rx!(r"(?i)allowed.?tools|disallowed|--tools\b|permission-mode").is_match(v.text()))
                    })
                }).unwrap_or(false)
            })
        };
        if stops || opaque || through_env || picks_tools {
            return true;
        }
    }
    // no step holds it (a called workflow's inputs, say): not in view, so given the benefit
    !found
}

/// A path as steps and artifact actions both write it: no `./`, no trailing slash, and the
/// runner's folders spelled one way.
fn artifact_path(p: &str) -> String {
    let p = p.trim().trim_matches(|c| c == '"' || c == '\'');
    let p = rx!(r"\$\{\{\s*runner\.temp\s*\}\}|\$\{RUNNER_TEMP\}").replace_all(p, |_| "$RUNNER_TEMP".to_string());
    let p = rx!(r"(?:\$\{\{\s*github\.workspace\s*\}\}|\$\{?GITHUB_WORKSPACE\}?)/?").replace_all(&p, |_| String::new());
    let p = rx!(r"\$\{(\w+)\}").replace_all(&p, |m| format!("${}", m.get(1).unwrap_or("")));
    p.trim_start_matches("./").trim_end_matches('/').to_string()
}

/// Does a `run:` script use nothing but everyday commands that cannot set the job's environment
/// behind the scanner's back? A program, a build tool or a script of the repository could.
fn plain_commands(run: &str) -> bool {
    const KNOWN: &[&str] = &[
        "echo", "printf", "git", "gh", "jq", "curl", "cat", "mkdir", "test", "true", "false", "exit", "set", "cd", "ls", "grep", "sed", "awk", "tr", "cut", "head", "tail", "sort", "uniq",
        "wc", "date", "sleep", "rm", "cp", "mv", "touch", "tee", "read", "export", "local", "return", "continue", "break", ":", "if", "then", "else", "elif", "fi", "for", "do", "done",
        "while", "until", "case", "esac", "in", "{", "}", "[[", "[", "!", "basename", "dirname", "base64", "sha256sum", "diff", "pwd", "unset", "shift", "wait",
    ];
    // an alias can make `git` run anything, and `awk` can start a program
    if run.contains("alias.") || run.contains("system(") || run.contains("core.hooksPath") {
        return false;
    }
    let bare = rx!(r#""(?:[^"\\]|\\.)*"|'[^']*'"#).replace_all(run, |_| "\"\"".to_string());
    bare.split(|c| matches!(c, '\n' | ';' | '|' | '&' | '(' | '`')).all(|seg| {
        let mut words = seg.split_whitespace().skip_while(|w| rx!(r"^[A-Za-z_]\w*\+?=").is_match(w));
        match words.next() {
            None => true,
            Some(w) => KNOWN.contains(&w) || w.ends_with(')') || w.starts_with('#'),
        }
    })
}

/// The GHA rules (`classic.rs`): flaws with no AI agent in them, found with the same sources,
/// gates and grading as the agent rules.
impl Analyzer {
    /// Charge `n` units of the GHA rules' work for this workflow file; false once it is spent.
    fn classic_spend(&self, n: usize) -> bool {
        let before = self.classic_work.get();
        let used = before.saturating_add(n as u64);
        self.classic_work.set(used);
        if used <= crate::classic::WORK_BUDGET {
            return true;
        }
        if before <= crate::classic::WORK_BUDGET {
            let file = self.files_scanned.borrow().last().cloned().unwrap_or_default();
            self.unresolved.borrow_mut().insert(format!("the rest of {file} for the GHA rules, past their work budget"));
        }
        false
    }

    /// How bad it is to run an outsider's code in this job: high with a secret, a write token or
    /// an OIDC token, or with no `permissions:` block (the default may be write); medium with a
    /// read-only token and nothing else.
    fn classic_power(&self, jc: &JobCtx) -> (&'static str, Vec<String>) {
        let mut notes = jc.notes();
        if jc.id_token {
            notes.push("The job can ask for an OIDC identity token (`id-token: write`), which cloud accounts and registries may trust.".to_string());
        }
        if !jc.writes.is_empty() || !jc.secrets.is_empty() || jc.id_token {
            ("high", notes)
        } else if jc.implicit_perms {
            notes.push("With no `permissions:` block the token gets the repository's default access: write for repositories set up before February 2023 unless changed, read-only since. Rated as write; check the setting.".to_string());
            ("high", notes)
        } else {
            notes.push("The token is read-only and the job holds no secrets; code run here can still poison the Actions cache and act as the workflow.".to_string());
            ("medium", notes)
        }
    }

    /// Report a GHA finding through the agent rules' grading. On `workflow_run`, text and files
    /// of the triggering run count only when that run can come from a pull request.
    #[allow(clippy::too_many_arguments)]
    fn classic_report(&self, rule: &'static str, title: &str, message: String, taints: Vec<Taint>, cx: &Ctx, jc: &JobCtx, ln: usize, fix: &str, shift: i32, extra: Vec<String>) {
        // past the work budget a check may have stopped half way (a filter or a gate not read):
        // what it would say is not reported
        if self.classic_work.get() > crate::classic::WORK_BUDGET {
            return;
        }
        // a called workflow with no `permissions:` of its own gets what the calling job allows
        let capped;
        let jc = match (&cx.call_perms, jc.implicit_perms) {
            (Some(w), true) => {
                capped = JobCtx {
                    writes: w.clone(),
                    implicit_perms: false,
                    secrets: jc.secrets.clone(),
                    text: String::new(),
                    consts: Vec::new(),
                    creds: Vec::new(),
                    env_text: HashMap::new(),
                    id_token: jc.id_token,
                    self_hosted: jc.self_hosted,
                    actor_only: jc.actor_only,
                };
                &capped
            }
            _ => jc,
        };
        // the job runs only after a check that stops it for a fork's pull request: the code it
        // checks out was pushed by someone with write access
        // a permission lookup in the job is read here with its place and its test (see
        // `classic_gate_of`), not as a check of the whole job
        let unsoft;
        let cx = if cx.classic_unsoft && cx.soft.is_some() {
            unsoft = Ctx { soft: None, ..cx.clone() };
            &unsoft
        } else {
            cx
        };
        // only the checks made before the line of the finding
        let gates: Vec<&String> = cx.classic_gate.iter().filter(|(_, from)| *from <= ln).map(|(g, _)| g).collect();
        if rule == "GHA002" && gates.iter().any(|g| g.as_str() == crate::classic::FORK_GATE) {
            return;
        }
        // the job checks the commenter before going on, and the text is that person's comment
        if rule != "GHA002"
            && gates.iter().any(|g| g.contains(crate::classic::COMMENTER))
            && taints.iter().all(|t| t.source == "github.event.comment.body" || t.source == "github.event.comment")
        {
            return;
        }
        let (mut base, mut notes) = self.classic_power(jc);
        if rule == "GHA002" && jc.self_hosted {
            // the runner outlives the job: what the code leaves there (a process, a changed tool,
            // a credential file) is met by every later job on it, whatever its token
            base = "critical";
            notes.push(crate::classic::SELF_HOSTED_NOTE.to_string());
        }
        if jc.actor_only {
            notes.push(crate::classic::ACTOR_NOTE.to_string());
        }
        let from_run = |t: &Taint| !t.events.is_empty() && t.events.iter().all(|e| e == "workflow_run");
        let taints: Vec<Taint> = taints.into_iter().filter(|t| !(from_run(t) && (cx.run_upstream == Some(false) || cx.run_not_pr))).collect();
        if taints.is_empty() || ln == 0 {
            return;
        }
        if taints.iter().all(from_run) && cx.run_upstream.is_none() {
            base = sev_shift(base, -1);
            notes.push("The workflow it follows was not found in this repository (or is named by a pattern), so whether a fork's pull request can start it is not known.".to_string());
        }
        base = sev_shift(base, shift);
        notes.extend(extra);
        // text that went through a script's own processing on the way (a github-script's
        // result, several commands of a shell script): what is left of it is not seen
        if rule != "GHA002" && !taints.is_empty() && taints.iter().all(|t| {
            let through = t.hops.iter().filter(|h| h.text.starts_with("read from shell variable") || h.text.starts_with("read back from file")).count();
            t.hops.iter().any(|h| h.text.starts_with("returned as the step's")) || through >= 3
        }) {
            base = sev_shift(base, -1);
            notes.push("The text went through a script's own processing on the way here (a github-script's result, or several commands of a shell script); the scanner does not see what that keeps of it, so check that it can still carry quotes or newlines.".to_string());
        }
        // a label that asks for a mechanical action (`rebase`) on a branch whose name is pasted
        // into a script holding a personal token: whoever adds it is asked to start the job, not
        // to read the branch's name, where the code is
        if rule == "GHA001"
            && cx.needs_label.as_deref().map(crate::classic::mechanical_label).unwrap_or(false)
            && taints.iter().all(|t| rx!(r"(?:\.head\.ref|\bhead_ref|\.head_branch)$").is_match(&t.source))
            && jc.secrets.iter().any(|s| !s.eq_ignore_ascii_case("GITHUB_TOKEN") && !model_key(s))
        {
            base = sev_shift(base, 1);
            notes.push(format!("The label `{}` asks for a mechanical action: whoever adds it is not asked to read the branch's name, which is where the code is.", cx.needs_label.as_deref().unwrap_or("")));
        }
        if cx.soft.is_none() && cx.needs_label.is_none() {
            let gate = gates.first().map(|g| g.to_string()).or_else(|| cx.sticky_label.as_ref().map(|l| format!("the label `{l}`")));
            if let Some(g) = gate {
                base = sev_shift(base, -1);
                notes.push(format!("The job only runs past {g}; if that is a review by a maintainer, it holds only as long as they read what they let through."));
            }
            // a check that lets one named account through: an outsider is not that account
            if let Some(g) = gates.iter().find(|g| g.starts_with(crate::classic::ONE_ACCOUNT)) {
                base = sev_shift(base, -1);
                notes.push(format!("The job goes on only for {}.", g.trim_start_matches("a step that lets only ").trim_end_matches(" through")));
            }
        }
        if rule == "GHA002" && cx.soft_sticky {
            // the check lets a label through, and the label stays when the author pushes again
            let mut c = cx.clone();
            c.soft = None;
            notes.push("The job waits for a check that lets a labelled pull request through, and runs again when its author pushes: the label stays on commits nobody looked at.".to_string());
            self.report(rule, base, title, message, &taints, &c, &cx.file, ln, fix, notes, "high");
            return;
        }
        self.report(rule, base, title, message, &taints, cx, &cx.file, ln, fix, notes, "high");
    }

    /// Lines `from..=to` (1-based) of a workflow file as written, read once per file and charged
    /// to the work budget.
    fn classic_raw_lines(&self, file: &str, from: usize, to: usize) -> Vec<String> {
        let mut cache = self.classic_lines.borrow_mut();
        if cache.as_ref().map(|(f, _)| f != file).unwrap_or(true) && self.classic_spend(4096) {
            let text = std::fs::read_to_string(self.root.join(file)).unwrap_or_default();
            let _ = self.classic_spend(text.len());
            *cache = Some((file.to_string(), text.lines().map(|l| l.to_string()).collect()));
        }
        match cache.as_ref().filter(|(f, _)| f == file) {
            Some((_, ls)) if from >= 1 && from <= to => ls.iter().skip(from - 1).take(to - from + 1).cloned().collect(),
            _ => Vec::new(),
        }
    }

    /// The checks a job makes before going on, as the GHA rules see them: an environment of any
    /// name (its reviewers are not in the repository), a needed job that is named for a check or
    /// went past one, a bot-only `if:` or one that keeps forks out, or a step that stops the job
    /// (a permission lookup, a fork's head, a list of authors). Each comes with the line from
    /// which it holds: 0 for the whole job, the line of the next step for a step's check, as what
    /// runs before that step is not behind it.
    fn classic_gate_of(&self, jid: &str, job: &Y, cond: &str, st: &WfState, events: &[String]) -> (Vec<(String, usize)>, Vec<(String, String)>) {
        let mut out: Vec<(String, usize)> = Vec::new();
        let mut st_flags: Vec<(String, String)> = Vec::new();
        let env = job.get("environment");
        let env = if env.as_map().is_some() { env.get("name").text() } else { env.text() };
        // an environment chosen by an expression that gives none when `github.actor` is a bot holds
        // no run that a fork's author made a bot the actor of
        let bot_skips = env.contains("${{") && rx!(r"github\.(?:triggering_)?actor\s*!=").is_match(env) && events.iter().any(|e| e == "pull_request_target" || e == "workflow_run");
        if !env.trim().is_empty() && !bot_skips {
            out.push((format!("the environment `{}`", env.trim()), 0));
        }
        if crate::classic::gate_name(jid) && !job.get("uses").text().is_empty() {
            out.push((format!("the job `{jid}`"), 0));
        }
        let uses = job.get("uses").text();
        if !uses.is_empty() && crate::classic::gate_name(uses.rsplit('/').next().unwrap_or("")) {
            out.push((format!("`{uses}`"), 0));
        }
        let anyway = rx!(r"always\(\)|cancelled\(\)|failure\(\)").is_match(cond);
        for n in needs_of(job) {
            let ln = n.to_lowercase();
            if anyway && !cond.to_lowercase().contains(&format!("needs.{ln}.")) {
                continue;
            }
            if let Some(gs) = st.classic_gates.get(&ln) {
                out.extend(gs.iter().map(|g| (g.clone(), 0)));
            } else if crate::classic::gate_name(&n) {
                out.push((format!("the job `{n}`"), 0));
            }
            // an output that job sets only for someone with write access, which this job requires
            for (flag, g) in st.flag_gates.get(&ln).map(|v| &v[..]).unwrap_or(&[]) {
                let want = format!("needs.{ln}.outputs.{}", flag.to_lowercase());
                if crate::classic::every_branch_requires(cond, &want) {
                    out.push((g.clone(), 0));
                }
            }
        }
        if crate::classic::if_refuses_forks(cond) {
            out.push((crate::classic::FORK_GATE.to_string(), 0));
        }
        if let Some(bot) = crate::classic::bot_only(cond) {
            // `github.actor` on the events a fork's author can make a bot cause is no check
            let spoofable = events.iter().any(|e| e == "pull_request_target" || e == "workflow_run") && crate::classic::actor_only(cond);
            if !spoofable {
                out.push((format!("an `if:` that only lets the account `{bot}` start the job"), 0));
            }
        }
        let steps = job.get("steps").as_seq().map(|v| &v[..]).unwrap_or(&[]);
        let start = |s: &Y| [s.get("uses").line(), s.get("run").line(), s.line()].into_iter().find(|l| *l > 0).unwrap_or(0);
        // the terms of the job's `if:`, worked out once for all its steps
        let mut job_reqs: Option<std::collections::HashSet<String>> = None;
        // outputs of its steps that tell a fork's pull request from the head repository
        let fork_outs = {
            // the events that reach the job
            let job_events = crate::classic::events_allowed(cond, events);
            let mut outs = std::collections::HashSet::new();
            for s in steps {
                let mut t = Vec::new();
                s.get("run").strings(&mut t);
                s.get("with").get("script").strings(&mut t);
                let mut t: Vec<String> = t.into_iter().map(|x| x.to_string()).collect();
                // (what its `env:` hands the script: `HEAD_FORK: ${{ ...head.repo.fork }}`)
                if let Some(m) = s.get("env").as_map() {
                    t.extend(m.iter().map(|(k, v)| format!("{k}: {}", v.text())));
                }
                let t = t.join("\n");
                if rx!(r"(?i)fork|cross[_-]?repo").is_match(&t) && self.classic_spend(t.len()) {
                    // (not by the setter's own `if:`: a setter skipped for an event leaves its
                    // output empty, and a gate on it skipped)
                    outs.extend(crate::classic::fork_outputs(&[(s.get("id").text().to_string(), t)], &job_events));
                }
            }
            outs
        };
        for (i, step) in steps.iter().enumerate() {
            // what runs before the next step is not behind this step's check
            let from = steps.get(i + 1).map(start).filter(|l| *l > 0).unwrap_or(usize::MAX);
            let (mut run, mut script, mut env) = (Vec::new(), Vec::new(), Vec::new());
            step.get("run").strings(&mut run);
            step.get("with").get("script").strings(&mut script);
            step.get("env").strings(&mut env);
            if !self.classic_spend(run.iter().chain(&script).chain(&env).map(|x| x.len()).sum()) {
                return (out, st_flags);
            }
            // a stop in a comment stops nothing
            let mut text: Vec<String> = run.iter().map(|x| crate::classic::strip_comments(x, true)).collect();
            text.extend(script.iter().map(|x| crate::classic::strip_comments(x, false)));
            text.extend(env.iter().map(|x| x.to_string()));
            let t = text.join("\n");
            // a step that may fail and let the job go on, or that may be skipped, checks nothing
            if !matches!(step.get("continue-on-error").text().trim(), "" | "false") {
                continue;
            }
            // a step that runs only for a fork's pull request and stops the job there; when the
            // output is only named for a fork, it stops the job on some condition
            let only_forks = rx!(r"((?:steps|needs)\.[\w-]+\.outputs\.[\w-]*(?:fork|cross[_-]?repo)[\w-]*)\s*(?:==\s*'?true'?|!=\s*'?false'?)").find(step.get("if").text()).and_then(|m| m.get(1)).map(|r| r.to_lowercase());
            if let Some(r) = &only_forks {
                if crate::classic::stops_job(&t) && !rx!(r"(?m)^\s*(?:if|elif)\b|\|\||&&").is_match(&t) {
                    out.push(if fork_outs.contains(r) {
                        (crate::classic::FORK_GATE.to_string(), from)
                    } else {
                        (format!("a step that stops the job, in a step that runs only when `{}`", step.get("if").text().trim().chars().take(120).collect::<String>()), from)
                    });
                    continue;
                }
            }
            let step_if = step.get("if").text();
            let holds = if step_if.trim().is_empty() {
                true
            } else {
                if job_reqs.is_none() {
                    let _ = self.classic_spend(cond.len());
                    job_reqs = Some(crate::classic::job_requirements(cond));
                }
                match crate::classic::step_if_holds(step_if, job_reqs.as_ref().unwrap_or(&Default::default()), events, &fork_outs) {
                    Some(h) => h,
                    None => continue,
                }
            };
            let (n0, f0) = (out.len(), st_flags.len());
            'step: {
            // who the check vouches for: the commenter (whose comment is then trusted text)
            let commenter = rx!(r"comment\.user\.login|github\.actor\b|sender\.login|GITHUB_ACTOR|triggering_actor").is_match(&t)
                && !rx!(r"(?:issue|pull_request)\.user\.login|pr_?author|PR_AUTHOR").is_match(&t);
            // a check vouches for the commenter only when the side of it that stops the job is
            // the one of someone without write access
            let strict = crate::classic::strict_check(&t);
            if t.contains("OWNERS") || t.contains("MAINTAINERS") {
                if let Some(m) = rx!(r"\bgrep\b[^\n]*\b((?:CODE)?OWNERS|MAINTAINERS)\b").find(&t) {
                    let file = m.get(1).unwrap_or("OWNERS").to_string();
                    let lines: Vec<&str> = t.lines().collect();
                    // the grep's own test, and which side of it stops the job
                    let held = lines.iter().enumerate().filter(|(_, l)| rx!(r"\bgrep\b").is_match(l) && l.contains(file.as_str()) && crate::classic::opens_test(l)).any(|(i, l)| {
                        let (then_f, else_f) = crate::classic::fail_sides(&lines, i, &crate::classic::stops_job);
                        let neg = crate::classic::negated_test(l);
                        (neg && then_f) || (!neg && else_f)
                    });
                    // a step that only notes the answer (`IS_MAINTAINER=true` to $GITHUB_ENV) leaves
                    // stopping to a later step, read as before
                    let held = held || !crate::classic::stops_job(&t);
                    let whom = if commenter && held { crate::classic::COMMENTER } else { "the user" };
                    out.push((format!("a step that looks {whom} up in {file}"), from));
                    break 'step;
                }
            }
            if crate::classic::refuses_forks(&t) {
                out.push((crate::classic::FORK_GATE.to_string(), from));
            }
            if let Some((name, sole)) = crate::classic::author_list_output(&t) {
                let sid = step.get("id").text();
                let mut said = Vec::new();
                job.strings(&mut said);
                if !sid.is_empty() && said.iter().any(|x| x.contains(&format!("steps.{sid}.outputs.{name}"))) {
                    out.push((
                        match sole {
                            Some(login) => format!("{} `{login}` through", crate::classic::ONE_ACCOUNT),
                            None => "a step that turns away authors who are not on a list".to_string(),
                        },
                        from,
                    ));
                }
            }
            if t.contains("ermission") && rx!(r"collaborators|getCollaboratorPermissionLevel|author_association|check-user-permission").is_match(&t) && strict.is_some() && !crate::classic::fixed_lookup(&t) {
                out.push((
                    if commenter && strict == Some(true) {
                        format!("a step that stops the job on a permission lookup of {}", crate::classic::COMMENTER)
                    } else {
                        "a step that stops the job on a permission lookup".to_string()
                    },
                    from,
                ));
            }
            if let Some(flag) = crate::classic::writer_flag(&t) {
                let whom = if commenter { crate::classic::COMMENTER } else { "the user" };
                let g = format!("a step that lets the job go on only when {whom} has write access");
                // a later step of this job that requires the output
                let sid = step.get("id").text().to_lowercase();
                let want = format!("steps.{sid}.outputs.{}", flag.to_lowercase());
                if !sid.is_empty() {
                    if let Some(at) = steps[i + 1..].iter().find(|s| crate::classic::every_branch_requires(s.get("if").text(), &want)).map(start) {
                        out.push((g.clone(), at));
                    }
                }
                // a job that needs this one and requires the job's output
                if let Some(m) = job.get("outputs").as_map() {
                    for (name, v) in m.iter() {
                        if !sid.is_empty() && v.text().to_lowercase().contains(&want) {
                            st_flags.push((name.to_string(), g.clone()));
                        }
                    }
                }
            }
            let u = step.get("uses").text().to_lowercase();
            if rx!(r"check-user-permission|permission-check|actor-permission|check-permissions|slash-command-action|^github/command@|teams?-membership|org-member").is_match(&u) {
                out.push((format!("`{}`", step.get("uses").text()), from));
            }
            }
            // a check that runs only when an output or input says so (which an outsider may
            // steer) lowers a finding without clearing it
            if !holds {
                let cut: String = step_if.trim().chars().take(120).collect();
                let lax = |g: &str| format!("{}, in a step that runs only when `{cut}`", g.replace(crate::classic::COMMENTER, "the commenter"));
                for (g, _) in out[n0..].iter_mut() {
                    *g = lax(g);
                }
                for (_, g) in st_flags[f0..].iter_mut() {
                    *g = lax(g);
                }
            }
        }
        (out, st_flags)
    }

    /// Was a value read from an artifact checked against a pattern on its way (a shell variable
    /// it passed through tested with `[[ "$PR" =~ ^[0-9]+$ ]]`, cut down with `${v//[^0-9]/}`, or
    /// the file it came from tested before the read)? Then it is a number or a word. Past the
    /// work budget the answer is yes: nothing is reported.
    fn artifact_value_checked(&self, t: &Taint, cx: &Ctx) -> bool {
        for h in t.hops.iter().filter(|h| h.file == cx.file).take(8) {
            let var = h.text.strip_prefix("read from shell variable $").map(|v| v.trim().to_string());
            let file_read = h.text.starts_with("read from a file of the artifact");
            if var.is_none() && !file_read && !h.text.contains("step output") {
                continue;
            }
            let from = h.line.saturating_sub(30).max(1);
            let ls = self.classic_raw_lines(&cx.file, from, h.line);
            if !self.classic_spend(ls.iter().map(|l| (l.len() + 16).max(128)).sum()) {
                return true;
            }
            let text: Vec<&str> = ls.iter().map(|l| l.trim_start()).collect();
            let text = text.join("\n");
            if let Some(v) = &var {
                let cut = text.lines().any(|l| {
                    let l = l.strip_prefix("local ").or_else(|| l.strip_prefix("export ")).unwrap_or(l);
                    l.strip_prefix(v.as_str()).map(|r| rx!(r"^=\x22?\$\{\w+//\[\^").is_match(r) || (r.starts_with('=') && crate::classic::tr_keeps_safe(r))).unwrap_or(false)
                });
                if crate::classic::var_checked(&text, v) || cut {
                    return true;
                }
            }
            // `[[ "$(cat pr.txt)" =~ ^[0-9]+$ ]] || exit 1`, then the file read again
            // `echo "pr=$(cat pr.txt | tr -cd '[:digit:]')" >> "$GITHUB_OUTPUT"`
            if file_read || var.is_none() {
                if ls.last().map(|l| crate::classic::tr_keeps_safe(l)).unwrap_or(false) {
                    return true;
                }
            }
            if text.contains("=~") && ls.last().and_then(|l| crate::classic::read_file(l)).map(|f| crate::classic::checked_files(&text).iter().any(|(c, _)| c == f)).unwrap_or(false) {
                return true;
            }
        }
        false
    }

    /// Does `env.NAME` hold only the result of a test (`${{ contains(...) }}`, a comparison)?
    fn env_is_test(&self, name: &str, st: &Y, jc: &JobCtx) -> bool {
        let own = st.get("env").as_map().and_then(|m| m.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.text().to_string()));
        let def = own.or_else(|| jc.env_text.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()));
        let Some(def) = def else { return false };
        let exprs = expr::expressions(&def);
        !exprs.is_empty() && exprs.iter().all(|(_, b)| crate::classic::value_refs(b).is_empty())
    }

    /// GHA001 (and GHA003 for an artifact's contents): text an outsider controls pasted by
    /// `${{ }}` into code. One finding per step and rule.
    #[allow(clippy::too_many_arguments)]
    fn classic_paste(&self, code: &Y, comment: &str, what: &str, st: &Y, cx: &Ctx, lv: &Level, jc: &JobCtx, guard: &Option<String>) {
        let Some(y) = code.as_ystr() else { return };
        let s = &y.s;
        if !s.contains("${{") || !self.classic_spend(s.len()) {
            return;
        }
        let shut = crate::classic::shut_lines(s, comment);
        let name_checkout = self.classic_jobs.borrow().last().map(|j| j.name_checkout).unwrap_or(false);
        // an earlier step checked the branch out of this repository by its name: a name that
        // carries a payload is not a branch there, so the checkout failed and this step is not
        // reached (unless it runs after a failure)
        let after_name_checkout = name_checkout && !rx!(r"always\(\)|failure\(\)|cancelled\(\)").is_match(st.get("if").text()) && st.get("continue-on-error").text().is_empty();
        let (mut paste, mut art): (Vec<Taint>, Vec<Taint>) = (Vec::new(), Vec::new());
        let (mut paste_ln, mut art_ln) = (0, 0);
        let mut paste_off = 0usize;
        let (mut idx, mut last) = (0usize, 0usize);
        for (off, body) in expr::expressions(s) {
            idx += s[last..off].matches('\n').count();
            last = off;
            let ln = y.line_of(idx);
            let quiet = shut.get(idx).copied().unwrap_or(false);
            // toJSON gives a JavaScript string literal, escaped, where it stands bare in the code
            // (not inside quotes or a template, where a quote of its text ends the string)
            let bare_js = comment == "//" && {
                let start = s[..off].rfind('\n').map(|p| p + 1).unwrap_or(0);
                let before = &s[start..off];
                before.matches('\'').count() % 2 == 0 && before.matches('"').count() % 2 == 0 && before.matches('`').count() % 2 == 0
            };
            // a field of a grouped expression (`(a || b).number`) named for what holds no text
            if rx!(r"\)\s*\.\s*([A-Za-z_]\w*)\s*$").find(body).and_then(|m| m.get(1)).map(crate::classic::textless_name).unwrap_or(false) {
                continue;
            }
            for (r, json) in crate::classic::value_refs(body) {
                if json && bare_js {
                    continue;
                }
                if let Some(name) = r.strip_prefix("env.") {
                    if self.env_is_test(name, st, jc) {
                        continue;
                    }
                }
                let mut ts = guarded(self.ref_taints(&r, cx, lv, ln), guard);
                // what the job's earlier steps set from an artifact, looked up by name (charged, as a
                // job can have many)
                if let Some(name) = r.strip_prefix("env.") {
                    if self.classic_spend(64) {
                        ts.extend(self.classic_jobs.borrow().last().and_then(|j| j.art_env.get(&name.to_lowercase()).cloned()));
                    }
                }
                if let Some(rest) = r.strip_prefix("needs.") {
                    let mut parts = rest.split('.');
                    let (job, kind, out) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                    if kind == "outputs" && self.classic_spend(64) {
                        ts.extend(self.classic_needs.borrow().get(&(cx.file.clone(), job.to_lowercase(), out.to_lowercase())).into_iter().flatten().cloned());
                    }
                }
                if let Some(rest) = r.strip_prefix("steps.") {
                    let mut parts = rest.split('.');
                    let (id, kind, out) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                    if kind == "outputs" {
                        if self.classic_spend(64) {
                            let jobs = self.classic_jobs.borrow();
                            if let Some(j) = jobs.last() {
                                for key in [(id.to_lowercase(), out.to_lowercase()), (id.to_lowercase(), "*".to_string())] {
                                    ts.extend(j.art_outputs.get(&key).into_iter().flatten().cloned());
                                }
                                ts.extend(j.api_outputs.get(&(id.to_string(), out.to_string())).into_iter().flatten().cloned());
                            }
                        }
                    }
                }
                for t in ts {
                    if t.via_agent {
                        continue;
                    }
                    // picked out of the text under a name for an id, a number or a flag; or
                    // through actions/github-script, which is assumed to pass on every variable
                    // it reads
                    // (an artifact's file holds whatever its maker wrote, whatever name it passed
                    // under: only a check against a pattern on the way cuts it down)
                    let from_artifact = t.source == ARTIFACT;
                    if t.hops.iter().any(|h| h.text.starts_with("read from process.env") || (!from_artifact && crate::classic::hop_names(&h.text).map(crate::classic::textless_name).unwrap_or(false))) {
                        continue;
                    }
                    if !from_artifact && t.hops.iter().any(|h| crate::classic::hop_names(&h.text).map(crate::classic::base_name).unwrap_or(false)) {
                        continue;
                    }
                    if from_artifact && self.artifact_value_checked(&t, cx) {
                        continue;
                    }
                    if cx.run_branches_fixed && t.source.ends_with("workflow_run.head_branch") {
                        continue;
                    }
                    // a shell variable on the way was cut down by `grep -o` to a class of letters,
                    // digits, `_` and `-`
                    let narrowed = t.hops.iter().filter(|h| h.file == cx.file).take(6).any(|h| {
                        let Some(v) = h.text.strip_prefix("read from shell variable $") else { return false };
                        let v = v.trim();
                        let ls = self.classic_raw_lines(&cx.file, h.line.saturating_sub(30).max(1), h.line);
                        // past the budget the check stops: nothing is reported
                        !self.classic_spend(ls.iter().map(|l| (l.len() + 16).max(128)).sum()) || ls.iter().any(|l| crate::classic::grep_narrowed(l, v))
                    });
                    if narrowed {
                        continue;
                    }
                    if after_name_checkout && rx!(r"^github\.(?:head_ref|event\.workflow_run\.head_branch|event\.pull_request\.head\.ref)$").is_match(&t.source) {
                        continue;
                    }
                    // stored in an environment variable that holds only a test's result
                    // (`${{ contains(...) && x == '/go' }}`): true or false, not the text
                    let tested = t.hops.iter().filter(|h| h.file == cx.file).take(8).any(|h| {
                        let Some(k) = h.text.strip_prefix("stored in environment variable ") else { return false };
                        let ls = self.classic_raw_lines(&cx.file, h.line, h.line);
                        !self.classic_spend(ls.iter().map(|l| (l.len() + 16).max(128)).sum()) || ls.first().map(|l| crate::classic::env_line_is_test(l, k.trim())).unwrap_or(false)
                    });
                    if tested {
                        continue;
                    }
                    // read from the event in a script that cut it down to a class of safe
                    // characters (`.replace(/[^a-z0-9-]/g, '')`, a capture of `[\w./-]+`)
                    let cut = t.hops.first().filter(|h| h.file == cx.file && h.text.ends_with("read here from the event payload")).map(|h| {
                        let ls = self.classic_raw_lines(&cx.file, h.line.saturating_sub(8).max(1), h.line + 10);
                        let at = h.line - h.line.saturating_sub(8).max(1);
                        !self.classic_spend(ls.iter().map(|l| (l.len() + 16).max(128)).sum()) || crate::classic::js_sanitized(&ls, at)
                    });
                    if cut.unwrap_or(false) {
                        continue;
                    }
                    // (an environment variable that holds a file of an artifact holds whatever its
                    // maker wrote, whatever it is named)
                    if crate::classic::textless_name(r.rsplit('.').next().unwrap_or("")) && !r.starts_with("github.") && t.source != ARTIFACT {
                        continue;
                    }
                    let artifact = t.source == ARTIFACT;
                    if !artifact && !crate::classic::outsider_source(&t.source) {
                        continue;
                    }
                    if quiet && (json || crate::classic::single_line(&t.source)) {
                        continue;
                    }
                    let t = t.then(format!("pasted by ${{{{ }}}} into {what}"), &cx.file, ln);
                    if artifact {
                        art_ln = if art_ln == 0 { ln } else { art_ln };
                        art.push(t);
                    } else {
                        if paste_ln == 0 {
                            paste_ln = ln;
                            paste_off = off;
                        }
                        paste.push(t);
                    }
                }
            }
        }
        if !paste.is_empty() {
            let ts = merge([&paste[..]]);
            let msg = format!("Text an outsider controls is pasted by ${{{{ }}}} into {what}, where it is read as code: whoever writes it can run commands in this job.");
            // the script itself stops first for whoever is not on a list of trusted people
            let pre = &s[..paste_off];
            let (shift, extra) = if comment == "#"
                && rx!(r"sender\.login|github\.actor|GITHUB_ACTOR|triggering_actor|author_association").is_match(pre)
                && rx!(r"(?i)trusted|allow|permission|collaborator|maintainer|member").is_match(pre)
                && rx!(r"\bexit\b").is_match(pre)
                && self.classic_spend(pre.len() * 2)
                && crate::classic::turns_away_untrusted(&crate::classic::strip_comments(pre, true))
            {
                (-1, vec!["Before the paste, the script stops for whoever is not on a list of trusted people; the paste only runs for those it lets through.".to_string()])
            } else {
                (0, Vec::new())
            };
            self.classic_report("GHA001", crate::classic::TITLE_PASTE, msg, ts, cx, jc, paste_ln, crate::classic::FIX_PASTE, shift, extra);
        }
        if !art.is_empty() {
            let ts = merge([&art[..]]);
            let msg = format!("What an artifact of the triggering run holds is pasted by ${{{{ }}}} into {what}, where it is read as code.");
            self.classic_report("GHA003", crate::classic::TITLE_ARTIFACT, msg, ts, cx, jc, art_ln, crate::classic::FIX_ARTIFACT, 0, Vec::new());
        }
    }

    /// GHA004 (GHA003 for an artifact's contents): text that can hold a newline written to
    /// `$GITHUB_ENV` through a shell variable or a file, where a second line sets another
    /// variable (`BASH_ENV`, `LD_PRELOAD`) for every later step. A paste by `${{ }}` on the
    /// same line is GHA001's.
    fn classic_env(&self, run: &crate::yaml::YStr, sinks: &[shell::Sink], cx: &Ctx, jc: &JobCtx) {
        let mut lines: Option<Vec<&str>> = None;
        let (mut env, mut art): (Vec<Taint>, Vec<Taint>) = (Vec::new(), Vec::new());
        let (mut env_ln, mut art_ln) = (0, 0);
        for sink in sinks.iter().filter(|s| s.kind == "env-injection" && s.file.is_none()) {
            let ts: Vec<&Taint> = sink
                .taints
                .iter()
                .filter(|t| !t.via_agent && (t.source == ARTIFACT || (crate::classic::outsider_source(&t.source) && !crate::classic::single_line(&t.source))))
                .collect();
            if ts.is_empty() {
                continue;
            }
            if lines.is_none() {
                if !self.classic_spend(run.s.len()) || rx!(r#"<<\s*['"]?\$"#).is_match(&run.s) {
                    return; // past the budget, or a delimiter nobody can guess
                }
                lines = Some(run.s.split('\n').collect());
            }
            let idx = sink.line.saturating_sub(run.line + usize::from(run.block));
            let text = lines.as_ref().and_then(|l| l.get(idx)).copied().unwrap_or("");
            if text.contains("${{") || rx!(r"\btr\s+-d\b|\bjq\s+(?:-\w+\s+)*-c\b|--compact-output|--ascii-output|\bbase64\b|\bhead\s+-(?:n\s*)?1\b").is_match(text) {
                continue;
            }
            // the variable it sets is named for a number or a hash: what a fetch picked out under that
            // name has one line (an artifact's file is whatever its maker wrote)
            let set_name = crate::classic::env_write_name(text).unwrap_or("");
            // a file the script checked against a pattern first holds a number or a word
            let file_checked = run.s.contains("=~") && crate::classic::read_file(text).map(|f| crate::classic::checked_files(&run.s).iter().any(|(c, at)| c == f && *at < idx)).unwrap_or(false);
            for t in ts {
                if t.source == ARTIFACT && file_checked {
                    continue;
                }
                if t.source != ARTIFACT && crate::classic::textless_name(set_name) {
                    continue;
                }
                let read = t.hops.iter().rev().find_map(|h| h.text.strip_prefix("read from shell variable $"));
                // checked against a pattern, or named for what has one line (a title, a login, a
                // branch) or none (a number, a hash)
                let read = read.map(|v| v.trim());
                if read.is_some() && !self.classic_spend(run.s.len()) {
                    continue;
                }
                if read.map(|v| crate::classic::checked_var(&run.s, v) || crate::classic::flattened_var(&run.s, v) || crate::classic::enum_var(&run.s, v) || crate::classic::textless_name(v) || rx!(r"(?i)(?:^|_)(?:title|login|author|user|branch|ref|label)$").is_match(v)).unwrap_or(false) {
                    continue;
                }
                // an earlier variable on the way was checked against a pattern: what was looked
                // up with it is the repository's own record
                let mut earlier = t.hops.iter().filter_map(|h| h.text.strip_prefix("read from shell variable $")).map(|v| v.trim()).filter(|v| Some(*v) != read).take(4).peekable();
                if earlier.peek().is_some() && !self.classic_spend(run.s.len()) {
                    continue;
                }
                if earlier.any(|v| crate::classic::checked_var(&run.s, v)) {
                    continue;
                }
                let t = t.then("written to $GITHUB_ENV, where a second line sets any variable for the later steps", &cx.file, sink.line);
                if t.source == ARTIFACT {
                    // the variable it sets, for a later paste of `${{ env.NAME }}` in this job
                    if !set_name.is_empty() {
                        let v = t.then("passed through $GITHUB_ENV to the later steps of the job", &cx.file, sink.line);
                        if let Some(j) = self.classic_jobs.borrow_mut().last_mut() {
                            j.art_env.insert(set_name.to_lowercase(), v);
                        }
                    }
                    art_ln = if art_ln == 0 { sink.line } else { art_ln };
                    art.push(t);
                } else {
                    env_ln = if env_ln == 0 { sink.line } else { env_ln };
                    env.push(t);
                }
            }
        }
        if !env.is_empty() {
            let msg = "Text an outsider controls, which can hold a newline, is written to $GITHUB_ENV: a line of its own (`BASH_ENV=...`, `LD_PRELOAD=...`) sets a variable that runs code in every later step.".to_string();
            self.classic_report("GHA004", crate::classic::TITLE_ENV, msg, merge([&env[..]]), cx, jc, env_ln, crate::classic::FIX_ENV, 0, Vec::new());
        }
        if !art.is_empty() {
            let msg = "What an artifact of the triggering run holds is written to $GITHUB_ENV: a line of its own (`BASH_ENV=...`, `LD_PRELOAD=...`) sets a variable that runs code in every later step.".to_string();
            self.classic_report("GHA003", crate::classic::TITLE_ARTIFACT, msg, merge([&art[..]]), cx, jc, art_ln, crate::classic::FIX_ARTIFACT, 0, Vec::new());
        }
    }

    /// GHA002 and GHA003 by step: what the step runs out of the workspace, given what earlier
    /// steps of the job put there, then what this step puts there.
    #[allow(clippy::too_many_arguments)]
    fn classic_step(&self, st: &Y, cx: &Ctx, jc: &JobCtx, guard: &Option<String>, checkout: Option<&Taint>, artifact: Option<&Taint>, ln: usize) {
        if self.classic_jobs.borrow().is_empty() || ln == 0 {
            return;
        }
        let uses = st.get("uses").text().to_lowercase();
        let run = st.get("run").text();
        if !self.classic_spend(run.len() + 64) {
            return;
        }
        let wd = {
            let w = st.get("working-directory").text();
            if w.is_empty() { st.get("with").get("working-directory").text() } else { w }
        }
        .trim_start_matches("./")
        .trim_end_matches('/')
        .to_string();
        let sid = st.get("id").text().to_lowercase();
        let lines = if run.is_empty() { Vec::new() } else { crate::classic::command_lines(run) };
        // a checkout the agent rules count, as the GHA rules see it: a run step has to put the
        // head in the working tree, and a ref written per event has to give the head on a
        // privileged one
        let checked_out_at = if checkout.is_some() && !run.is_empty() {
            let mut env: Vec<(String, String)> = st.get("env").as_map().map(|m| m.iter().map(|(k, v)| (k.to_string(), v.text().to_string())).collect()).unwrap_or_default();
            env.extend(jc.env_text.iter().map(|(k, v)| (k.clone(), v.clone())));
            crate::classic::pr_checkout_line_env(&lines, &env)
        } else {
            None
        };
        let step_if = st.get("if").text();
        let same_repo_only = rx!(r"fork\w*\s*(?:!=\s*'?true|==\s*'?false)|full_name\s*==\s*github\.repository\b|github\.repository\s*==\s*[\w.]*head[\w.]*full_name").is_match(step_if);
        // a checkout of a repository the workflow names (a secret, a variable, a fixed `env:`)
        // is not the pull request's
        let repov = st.get("with").get("repository").text();
        let fixed_repo = !repov.trim().is_empty() && {
            let refs = crate::expr::expressions(repov).into_iter().flat_map(|(_, b)| crate::expr::refs(b)).collect::<Vec<_>>();
            !refs.is_empty() && refs.iter().all(|r| {
                r.starts_with("secrets.") || r.starts_with("vars.")
                    || r.strip_prefix("env.").map(|n| jc.env_text.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case(n)
                            && crate::expr::expressions(v).into_iter().flat_map(|(_, b)| crate::expr::refs(b)).all(|r| r.starts_with("secrets.") || r.starts_with("vars."))
                    })).unwrap_or(false)
            })
        };
        // a branch named by the event, checked out of this repository: a fork's branch is not
        // there, and what is there under that name is the repository's own
        let by_name = uses.starts_with("actions/checkout") && {
            let refv = st.get("with").get("ref").text();
            rx!(r"workflow_run\.head_branch|github\.head_ref|pull_request\.head\.ref").is_match(refv)
                && !rx!(r"sha|refs/pull|pull/|merge").is_match(refv)
                && !rx!(r"head_repository|head\.repo|outputs|inputs|needs|env\.").is_match(&repov)
        };
        if by_name && st.get("continue-on-error").text().is_empty() && step_if.trim().is_empty() {
            if let Some(j) = self.classic_jobs.borrow_mut().last_mut() {
                j.name_checkout = true;
            }
        }
        let api_head = if checkout.is_none() && uses.starts_with("actions/checkout") { self.api_head_checkout(st, cx, guard, ln) } else { None };
        let checkout = checkout.or(api_head.as_ref());
        let checkout = checkout.filter(|_| !same_repo_only && !fixed_repo && !by_name).filter(|_| {
            if !run.is_empty() {
                return checked_out_at.is_some();
            }
            let refv = st.get("with").get("ref").text();
            // the pull request of the event is there only on its own events; on issue_comment or
            // workflow_run, `github.event.pull_request.head.sha` is empty and the default branch
            // is checked out
            let pr_events = cx.triggers.iter().any(|(k, _)| matches!(k.as_str(), "pull_request_target" | "pull_request_review" | "pull_request_review_comment"));
            if !pr_events && rx!(r"^\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}\s*$").is_match(refv) {
                return false;
            }
            if !pr_events && refv.contains("pull_request.head.") {
                // the same, as one alternative among others: what the others name decides
                let rest = rx!(r"github\.event\.pull_request\.head\.(?:sha|ref)").replace_all(refv, |_| "''".to_string());
                let events: Vec<&str> = cx.triggers.iter().map(|(k, _)| k.as_str()).filter(|k| matches!(*k, "issue_comment" | "workflow_run")).collect();
                return crate::classic::ref_names_head(&rest, &events);
            }
            if !refv.contains("event_name") {
                return true;
            }
            let events: Vec<&str> = cx.triggers.iter().map(|(k, _)| k.as_str()).filter(|k| matches!(*k, "pull_request_target" | "issue_comment" | "workflow_run" | "pull_request_review" | "pull_request_review_comment")).collect();
            crate::classic::ref_names_head(refv, &events)
        });
        let ystr = st.get("run").as_ystr();
        let line_at = |i: usize| ystr.map(|y| y.line_of(i)).unwrap_or(ln);
        // a run step that itself checks the pull request out: only what comes after that counts
        let from_idx = if checkout.is_some() && !run.is_empty() { checked_out_at.map(|p| p + 1).unwrap_or(lines.len()) } else { 0 };
        // what the step runs: (command, line), for the workspace's root and for a folder
        let runs_in = |dir: Option<&str>| -> Option<(String, usize)> {
            let dir = dir.filter(|d| !(wd == *d || wd.starts_with(&format!("{d}/"))));
            // a `cd` line of its own into the folder: later lines run there
            let mut inside = false;
            for (k, (i, l)) in lines.iter().enumerate() {
                if let (Some(d), Some(to)) = (dir, crate::classic::cd_target(l)) {
                    inside = to == d || to.starts_with(&format!("{d}/"));
                }
                if k < from_idx {
                    continue;
                }
                if !self.classic_spend(l.len() + 16) {
                    return None; // past the budget: the check stops, it does not report
                }
                if let Some(cmd) = crate::classic::runs_workspace_code(l, if inside { None } else { dir }) {
                    // the script was put back from a trusted ref first
                    // (`git checkout origin/main -- tools/run.sh`)
                    let before: usize = lines[..k].iter().map(|(_, p)| p.len() + 16).sum();
                    if !self.classic_spend(before.saturating_mul(cmd.split_whitespace().filter(|w| w.contains('/')).count().max(1))) {
                        return None;
                    }
                    let restored = cmd.split_whitespace().filter(|w| w.contains('/')).any(|w| {
                        let base = w.rsplit('/').next().unwrap_or(w);
                        lines[..k].iter().any(|(_, p)| {
                            (rx!(r"\bgit\s+(?:checkout|restore)\b[^;&|]*\s--\s").is_match(p) && p.contains(w))
                                || (!base.is_empty() && rx!(r"^\s*(?:cp|install)\s").is_match(p) && p.contains(base))
                        })
                    });
                    if !restored {
                        return Some((format!("`{cmd}`"), line_at(*i)));
                    }
                }
            }
            if uses.starts_with("./") && !uses.starts_with("./../") {
                let inside = match dir {
                    None => true,
                    Some(d) => uses.trim_start_matches("./").starts_with(&format!("{d}/")),
                };
                if inside {
                    return Some((format!("the local action `{}`", st.get("uses").text()), ln));
                }
            }
            let runner = ["bahmutov/npm-install@", "cypress-io/github-action@", "pre-commit/action@", "borales/actions-yarn@"];
            if dir.is_none() && runner.iter().any(|a| uses.starts_with(a)) {
                return Some((format!("`{}`", st.get("uses").text().split('@').next().unwrap_or("")), ln));
            }
            // a Docker build of the checkout runs its Dockerfile's `RUN` lines
            if uses.starts_with("docker/build-push-action@") || uses.starts_with("docker/bake-action@") {
                let ctx = st.get("with").get("context").text().trim().trim_start_matches("./").trim_end_matches('/').to_string();
                let in_tree = match dir {
                    None => ctx.is_empty() || ctx == "." || (!ctx.contains("://") && !ctx.contains('$') && !ctx.starts_with('/') && !ctx.starts_with("..") && !ctx.starts_with("git")),
                    Some(d) => ctx == d || ctx.starts_with(&format!("{d}/")),
                };
                // with no context, build-push-action builds the repository from git, at the event's ref
                let git_ctx = ctx.is_empty() && uses.starts_with("docker/build-push-action@");
                if in_tree && !git_ctx {
                    return Some((format!("`{}` (the checkout's Dockerfile)", st.get("uses").text().split('@').next().unwrap_or("")), ln));
                }
            }
            None
        };
        let copy = self.classic_jobs.borrow().last().map(|j| 64 * (1 + j.art_dirs.len() + j.trusted_dirs.len())).unwrap_or(64);
        if !self.classic_spend(copy) {
            return;
        }
        let state = self.classic_jobs.borrow().last().map(|j| (j.tree.clone(), j.art_root.clone(), j.art_dirs.clone(), j.pwn_reported, j.art_run_reported, j.art_root_adds, j.tree_blocked, j.trusted_dirs.clone(), j.tree_ref.clone())).unwrap();
        let (tree, art_root, art_dirs, pwn_done, art_done, art_adds, tree_blocked, trusted_dirs, tree_ref) = state;
        let tree_ref = if tree.is_none() && checkout.is_some() { st.get("with").get("ref").text().to_string() } else { tree_ref };
        let tree = tree.or_else(|| checkout.map(|t| (t.clone(), None)).filter(|_| !run.is_empty()));
        if let (Some((t, dir)), false) = (&tree, pwn_done) {
            if let Some((cmd, at)) = runs_in(dir.as_deref()) {
                let mut t = t.clone();
                t.source = "code of the pull request's branch".to_string();
                let (mut shift, mut extra) = (0, Vec::new());
                if !t.events.is_empty() && t.events.is_subset(&cx.gated) {
                    shift = -1;
                    extra.push("Runs only when a trusted person comments, reviews or labels; the code it then runs is still the pull request author's, and may change after that person looked.".to_string());
                }
                let refused_on = |e: &String| e == "pull_request_target" || e == "workflow_run";
                // where the events are not known (a workflow only called), a ref that only
                // `pull_request_target` or `workflow_run` fills tells them
                let by_ref = rx!(r"github\.event\.(?:workflow_run\.head_|pull_request\.head\.)").is_match(&tree_ref) && (cx.unknown_caller || t.events.iter().all(|e| refused_on(e) || e == "workflow_call"));
                if tree_blocked && ((!t.events.is_empty() && t.events.iter().all(refused_on)) || by_ref) && tree.as_ref().map(|(tt, _)| tt.hops.first().map(|h| h.line) == t.hops.first().map(|h| h.line)).unwrap_or(false) {
                    shift -= 2;
                    extra.push("The checkout is actions/checkout v7 or later without `allow-unsafe-pr-checkout`, which turns away a fork's pull request under `pull_request_target` and `workflow_run`; a branch of this repository, pushed by someone with write access, still runs.".to_string());
                }
                let msg = format!("{cmd} runs code from the pull request's checkout (its scripts, build files or configuration) in a job that holds the base repository's token and secrets.");
                self.classic_report("GHA002", crate::classic::TITLE_PWN, msg, vec![t], cx, jc, at, crate::classic::FIX_PWN, shift, extra);
                self.classic_jobs.borrow_mut().last_mut().unwrap().pwn_reported = true;
            }
        }
        // a step that runs only when the download failed: nothing was unpacked
        let art_ids = self.classic_jobs.borrow().last().map(|j| j.art_ids.clone()).unwrap_or_default();
        let fallback = rx!(r"steps\.([\w-]+)\.(?:outcome|conclusion)\s*==\s*'failure'").find_all(&step_if).iter().any(|m| art_ids.iter().any(|a| Some(a.as_str()) == m.get(1)));
        if !art_done && !fallback {
            let mut hit: Option<(Taint, String, usize)> = None;
            let mut adds_only = false;
            if let Some(t) = &art_root {
                if let Some((cmd, at)) = runs_in(None).filter(|(c, _)| {
                    // what runs is out of a folder checked out from the repository after the
                    // artifact came
                    !trusted_dirs.iter().any(|d| c.contains(&format!("./{d}/")) || c.contains(&format!("`{d}/")) || c.contains(&format!(" {d}/")))
                }) {
                    hit = Some((t.clone(), format!("{cmd} runs code from the workspace that the artifact was unpacked over"), at));
                    adds_only = art_adds;
                }
            }
            for (d, t) in &art_dirs {
                if hit.is_some() {
                    break;
                }
                if let Some((cmd, at)) = runs_in(Some(d)) {
                    hit = Some((t.clone(), format!("{cmd} runs what the artifact unpacked into `{d}` holds"), at));
                }
            }
            if let Some((t, what, at)) = hit {
                let msg = format!("{what}: the run that made it can be a fork's pull request, and this job holds the base repository's token and secrets.");
                let (shift, extra) = if adds_only {
                    (-1, vec!["The command that unpacked it keeps files already there (`gh run download`, `unzip` without `-o`): the artifact can add files, such as a module or a configuration file the command loads, but not replace the script itself.".to_string()])
                } else {
                    (0, Vec::new())
                };
                self.classic_report("GHA003", crate::classic::TITLE_ARTIFACT, msg, vec![t], cx, jc, at, crate::classic::FIX_ARTIFACT, shift, extra);
                self.classic_jobs.borrow_mut().last_mut().unwrap().art_run_reported = true;
            }
        }
        // a file of an artifact unpacked at the root, read into $GITHUB_ENV or a step output
        // a later write of a name the job set from an artifact, from no file, replaces it
        // (only by a step that runs whenever the job does: one the event can skip leaves it)
        let events: Vec<String> = cx.triggers.iter().map(|(k, _)| k.clone()).collect();
        if self.classic_jobs.borrow().last().map(|j| !j.art_env.is_empty()).unwrap_or(false)
            && crate::classic::step_if_holds(step_if, &Default::default(), &events, &Default::default()) == Some(true)
        {
            for (_, l) in &lines {
                if l.contains("GITHUB_ENV") && !l.contains("$(") && !rx!(r"\bcat\b|<\s*['\x22]?[\w./-]").is_match(l) {
                    if let Some(name) = crate::classic::env_write_name(l) {
                        self.classic_jobs.borrow_mut().last_mut().unwrap().art_env.remove(&name.to_lowercase());
                    }
                }
            }
        }
        if let Some(t) = &art_root {
            let mut env_reported = false;
            // files the script checked against a pattern first: a number or a word (the check's
            // place among `lines`)
            let checked = if lines.iter().any(|(_, l)| l.contains("=~")) {
                crate::classic::checked_files(&lines.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n"))
            } else {
                Vec::new()
            };
            for (k, (i, l)) in lines.iter().enumerate() {
                let reads = rx!(r#"\$\(\s*(?:cat\s+|<\s*)['"]?\.?/?[\w.-]+['"]?\s*\)|\bcat\s+['"]?\.?/?[\w][\w.-]*['"]?\s*>>"#).is_match(l);
                if !reads || crate::classic::read_file(l).map(|f| checked.iter().any(|(c, at)| c == f && *at < k)).unwrap_or(false) {
                    continue;
                }
                let at = line_at(*i);
                if l.contains("GITHUB_ENV") {
                    let t = t.then("read from a file of the artifact and written to $GITHUB_ENV, where a second line sets any variable for the later steps", &cx.file, at);
                    let msg = "What an artifact of the triggering run holds is written to $GITHUB_ENV: a line of its own (`BASH_ENV=...`, `LD_PRELOAD=...`) sets a variable that runs code in every later step.".to_string();
                    // the variable it sets, for a later paste of `${{ env.NAME }}` in this job
                    if let Some(name) = crate::classic::env_write_name(l) {
                        // (the hop does not name it: what the file holds is not cut down to a number
                        // by a name like `PR_NUMBER`)
                        let v = t.then("passed through $GITHUB_ENV to the later steps of the job", &cx.file, at);
                        self.classic_jobs.borrow_mut().last_mut().unwrap().art_env.insert(name.to_lowercase(), v);
                    }
                    // one finding for the step, every name it sets
                    if !env_reported {
                        self.classic_report("GHA003", crate::classic::TITLE_ARTIFACT, msg, vec![t], cx, jc, at, crate::classic::FIX_ARTIFACT, 0, Vec::new());
                        env_reported = true;
                    }
                    continue;
                }
                if l.contains("GITHUB_OUTPUT") && !sid.is_empty() {
                    let t = t.then(format!("read from a file of the artifact into an output of step `{sid}`"), &cx.file, at);
                    // the output the line sets; its other outputs (`found=true`) hold what they say
                    let name = rx!(r#"(?:^|[\s;'"])([A-Za-z_][\w-]*)=\S*\$\("#).find(l).and_then(|m| m.get(1)).map(|n| n.to_lowercase()).unwrap_or_else(|| "*".to_string());
                    self.classic_jobs.borrow_mut().last_mut().unwrap().art_outputs.entry((sid.clone(), name)).or_default().push(t);
                }
            }
        }
        // what this step puts in the workspace
        let mut jobs = self.classic_jobs.borrow_mut();
        let state = jobs.last_mut().unwrap();
        if let Some(t) = checkout {
            let path = st.get("with").get("path").text().trim().trim_start_matches("./").trim_end_matches('/').to_string();
            // a folder named by an expression is somewhere, not the root: kept as written
            let dir = if path.is_empty() || path == "." { None } else { Some(path) };
            state.tree = Some((t.clone(), dir));
            state.tree_ref = st.get("with").get("ref").text().to_string();
            let allow = st.get("with").get("allow-unsafe-pr-checkout").text();
            let pinned = rx!(r"^actions/checkout@[0-9a-f]{40}$").is_match(&uses);
            let uses_v = if pinned {
                // the version in the comment on the line of `uses:`
                let line = match st.get("uses") { Y::Str(y) => y.line, _ => 0 };
                let raw = self.classic_raw_lines(&cx.file, line, line).join("\n");
                rx!(r"#\s*(v\d+)").find(&raw).and_then(|m| m.get(1)).map(|v| format!("actions/checkout@{v}")).unwrap_or_else(|| uses.clone())
            } else {
                uses.clone()
            };
            state.tree_blocked = crate::classic::checkout_blocks_forks(&uses_v, allow);
        } else if uses.starts_with("actions/checkout") {
            let path = st.get("with").get("path").text().trim().trim_start_matches("./").trim_end_matches('/');
            if !path.is_empty() && path != "." && !path.contains('$') {
                // the folder is emptied and filled with the repository's own files
                state.trusted_dirs.push(path.to_string());
            }
            if path.is_empty() || path == "." {
                // the repository's own files at the root: what was there before is gone
                state.tree = None;
                state.art_root = None;
            }
        }
        let artifact = artifact.cloned().or_else(|| {
            // a script that downloads the triggering run's artifacts itself, as a zip to unpack
            let script = st.get("with").get("script").text();
            (uses.starts_with("actions/github-script") && script.contains("downloadArtifact") && script.contains("workflow_run"))
                .then(|| {
                    let text = "a script downloads the artifacts of the run that triggered this workflow, which a fork's pull request can start".to_string();
                    let mut t = self.event_taint(ARTIFACT, text, cx, guard, &cx.file, ln)?;
                    t.events.retain(|e| e == "workflow_run");
                    (!t.events.is_empty()).then_some(t)
                })
                .flatten()
                .map(|t| {
                    state.art_zip = Some(t.clone());
                    t
                })
                .filter(|_| false)
        });
        // a run step that lists or fetches artifacts some other way than `gh run download` (an API
        // call, a zip it saves) unpacks nothing by itself
        let artifact = artifact.filter(|_| !uses.is_empty() || rx!(r"\bgh\s+run\s+download\b").is_match(run));
        // dawidd6/action-download-artifact with `skip_unpack: true` leaves the zip as it came
        let (artifact, kept_zip) = match artifact {
            Some(t) if uses.starts_with("dawidd6/action-download-artifact") && st.get("with").get("skip_unpack").text().trim() == "true" => (None, Some(t)),
            a => (a, None),
        };
        if let Some(t) = kept_zip {
            state.art_zip = Some(t);
        }
        if let Some(t) = artifact {
            let dir = if uses.is_empty() {
                rx!(r"\s(?:-D|--dir)[= ]+['\x22]?([\w./${}-]+)").find(run).and_then(|m| m.get(1).map(|s| s.to_string())).unwrap_or_default()
            } else {
                st.get("with").get("path").text().trim().to_string()
            };
            let dir = artifact_path(&dir);
            if !sid.is_empty() {
                state.art_ids.push(sid.clone());
            }
            if dir.is_empty() || dir == "." {
                state.art_root = Some(t);
                state.art_root_adds = uses.is_empty();
            } else if !dir.contains('$') {
                state.art_dirs.push((dir, t));
            }
        }
        if let (Some(t), true) = (state.art_zip.clone(), run.contains("unzip")) {
            if let Some(m) = rx!(r"\bunzip\b[^\n;&|]*").find(run).filter(|m| {
                // members named after the archive: only those come out
                let words: Vec<&str> = m.as_str().split_whitespace().skip(1).filter(|w| !w.starts_with('-')).collect();
                let at = words.iter().position(|w| w.trim_matches(|c| c == '"' || c == '\'').ends_with(".zip"));
                let after: Vec<&&str> = at.map(|i| words[i + 1..].iter().filter(|w| !w.starts_with('>')).collect()).unwrap_or_default();
                after.is_empty() || m.as_str().contains(" -d ")
            }) {
                let cmd = m.as_str();
                match rx!(r"\s-d\s+['\x22]?([\w./${}-]+)").find(cmd).and_then(|d| d.get(1).map(artifact_path)) {
                    Some(d) if !d.is_empty() && d != "." && !d.contains('$') => state.art_dirs.push((d, t)),
                    Some(d) if d.contains('$') => {}
                    _ => {
                        state.art_root = Some(t);
                        state.art_root_adds = !rx!(r"\s-\w*o\b").is_match(cmd);
                    }
                }
            }
        }
        // a pull request's branch name or the names of its files looked up with `gh` in a script
        // and set as an output
        if !sid.is_empty() && run.contains("GITHUB_OUTPUT") && run.contains("gh ") {
            let outs = crate::classic::gh_name_outputs(run);
            for (name, what) in outs {
                let how = match what {
                    "branch" => "`gh` reads the pull request's branch name, which its author chose (any characters a branch name may hold: `$`, `(`, `;`, quotes)",
                    _ => "`gh` reads the names of the pull request's files, which its author chose (any characters but `/`)",
                };
                let mut ts = self.fetched_taints("gh pr view 0 --json body", ln, cx, &Level::default(), guard, &cx.file);
                for t in ts.iter_mut() {
                    if let Some(h) = t.hops.first_mut() {
                        h.text = how.to_string();
                    }
                }
                let name = name.to_lowercase();
                // the pull request the event is about, not one the job looks up on a timer (often
                // its own bot's)
                for t in ts.into_iter().filter(|t| !t.events.contains("stored")) {
                    state.api_outputs.entry((sid.clone(), name.clone())).or_default().push(t.then(format!("set as step output `{name}`"), &cx.file, ln));
                }
            }
        }
        // a pull request or issue read back through the API, and a field its author wrote set as an output
        let script = st.get("with").get("script").text();
        if uses.starts_with("actions/github-script") && !sid.is_empty() && rx!(r"\b(?:pulls|issues)\.get\b").is_match(script) {
            let mut fetched: Option<Vec<Taint>> = None;
            for m in rx!(r#"core\.setOutput\(\s*['"]([\w-]+)['"]\s*,([^\n]*)"#).find_all(script) {
                let arg = m.get(2).unwrap_or("");
                if !rx!(r"\.head\.(?:ref|label)\b|\.title\b|\.body\b").is_match(arg) || rx!(r"\.length\b|\.includes\(|\.test\(|===?|!==?").is_match(arg) {
                    continue;
                }
                let ts = fetched.get_or_insert_with(|| {
                    let mut ts = self.fetched_taints("gh pr view 0 --json body", ln, cx, &Level::default(), guard, &cx.file);
                    for t in ts.iter_mut() {
                        if let Some(h) = t.hops.first_mut() {
                            h.text = "actions/github-script reads the pull request or issue back through the API: fields its author wrote".to_string();
                        }
                    }
                    ts
                });
                let name = m.get(1).unwrap_or("").to_lowercase();
                for t in ts.iter() {
                    state.api_outputs.entry((sid.clone(), name.clone())).or_default().push(t.then(format!("set as step output `{name}`"), &cx.file, ln));
                }
            }
        }
    }
}
