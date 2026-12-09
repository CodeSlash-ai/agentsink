//! What the experimental readers for other CI systems (`gitlab.rs`, `azure.rs`) share: scripts put
//! together from several YAML values, the host they give the shell reader, and how a finding is
//! graded when the settings that decide who gets in are not in the repository.

use crate::engine::{Analyzer, Ctx, Level, RunHost};
use crate::model::{merge2, sev_rank, sev_shift, Finding, Hop, Taint};
use crate::omap::OMap;
use crate::shell::{self, ScriptResult, TMap};
use crate::yaml::YStr;
use crate::{rx, scripts, specs};
use std::collections::BTreeSet;
use std::path::Path;

/// Stands for "the file this script line came from" while the shell reader runs: one script can
/// be put together from several files (a `before_script` from an included file, a template).
const HERE: &str = "\u{0}ci-script";
/// Lines of the n-th file of a script are numbered from n times this.
const FILE_STEP: usize = 10_000_000;

const TITLE_AGENT: &str = "Untrusted text reaches an AI agent that can act";
const TITLE_CODE: &str = "AI agent output is executed as code";
const TITLE_WRITE: &str = "AI agent output steers a privileged operation";
const FIX_CODE: &str = "Never execute model output. Keep it in a variable, use it as a quoted \"$VAR\" argument, and check it against a fixed allow-list first.";
const FIX_WRITE: &str = "Check the model's output against a fixed allow-list before passing it on, and give the job only the access that one operation needs.";

/// The words that differ between CI systems.
pub struct System {
    /// "experimental: GitLab CI support"
    pub tag: &'static str,
    /// The event name a merge or pull request pipeline is recorded under.
    pub request: &'static str,
    /// Which settings outside the repository decide whether an outsider gets this far.
    pub settings: &'static str,
    /// Why text that arrives with a push is rated lower.
    pub pushed: &'static str,
    pub fix_agent: &'static str,
    /// How text pasted into a script before the shell runs it is described, if the system does that.
    pub pasted: &'static str,
}

/// A predefined variable whose text someone outside the project can choose.
pub struct Source {
    pub name: &'static str,
    pub what: &'static str,
    /// Only set in merge or pull request pipelines.
    pub request_only: bool,
    /// In a merge or pull request pipeline, the request's author chose it.
    pub in_request: bool,
}

/// Which pipelines a job runs in, as far as the pipeline file shows.
#[derive(Clone, Default, Debug)]
pub struct Reach {
    /// Runs in merge or pull request pipelines.
    pub request: bool,
    /// The file says so itself (a rule or trigger that names them), not only by default.
    pub explicit: bool,
    /// Runs in branch pipelines.
    pub branch: bool,
    /// Why a request from outside does not get in, when the file shows a reason.
    pub guard: Option<String>,
}

/// What is known about the job a script runs in.
pub struct Facts {
    pub system: &'static System,
    pub reach: Reach,
    /// Credentials the pipeline file shows the job using, beyond the key for its model.
    pub credentials: Vec<String>,
    pub notes: Vec<String>,
}

impl Facts {
    pub fn privileged(&self) -> bool {
        !self.credentials.is_empty()
    }
    fn notes(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.credentials.is_empty() {
            out.push(format!("Runs with: {}.", self.credentials.join("; ")));
        }
        out.extend(self.notes.iter().cloned());
        out
    }
}

/// The taint of a source read on `line`, or None where the variable holds nothing an outsider
/// chose (a merge request's title in a job that never runs for merge requests).
pub fn source_taint(sys: &System, src: &Source, reach: &Reach, file: &str, line: usize) -> Option<Taint> {
    let by_request = reach.request && (src.request_only || src.in_request);
    let (event, guard, who) = if by_request && (reach.guard.is_none() || !reach.branch || src.request_only) {
        (sys.request, reach.guard.clone(), "whoever opens the request")
    } else if !src.request_only && (reach.branch || reach.request) {
        ("push", None, "whoever wrote the commit")
    } else {
        return None;
    };
    Some(Taint {
        source: src.name.to_string(),
        events: [event.to_string()].into_iter().collect(),
        hops: vec![Hop { text: format!("{who} chooses `{}` ({})", src.name, src.what), file: file.to_string(), line }],
        via_agent: false,
        guard,
    })
}

/// Names of variables that look like credentials, leaving out the key an agent needs for its model.
pub fn secret_like(name: &str) -> bool {
    rx!(r"(?i)TOKEN|PASSWORD|PASSWD|SECRET|PRIVATE_?KEY|DEPLOY_?KEY|SSH_?KEY|CREDENTIAL|(?:^|_)PAT(?:$|_)").is_match(name)
        && !rx!(r"(?i)ANTHROPIC|CLAUDE|OPENAI|CODEX|OPENCODE|GEMINI|GOOGLE_API|VERTEX|MISTRAL|OPENROUTER|LLM|MODEL").is_match(name)
}

/// A script put together from one or more YAML values, with the file and line of each of its lines.
#[derive(Default, Clone)]
pub struct Script {
    pub text: String,
    lines: Vec<usize>,
    files: Vec<String>,
}

impl Script {
    pub fn is_empty(&self) -> bool {
        self.text.trim().is_empty()
    }
    /// Add the lines of one YAML value found in `file`.
    pub fn push(&mut self, y: &YStr, file: &str) {
        self.push_text(&y.s, file, &|off| if y.block { y.line_of(off) } else { y.line });
    }
    pub fn push_text(&mut self, text: &str, file: &str, line_of: &dyn Fn(usize) -> usize) {
        let idx = match self.files.iter().position(|f| f == file) {
            Some(i) => i,
            None => {
                self.files.push(file.to_string());
                self.files.len() - 1
            }
        };
        for (off, l) in text.trim_end_matches('\n').split('\n').enumerate() {
            self.text.push_str(l);
            self.text.push('\n');
            self.lines.push(idx * FILE_STEP + line_of(off));
        }
    }
    /// The number the shell reader knows the script's n-th line by.
    pub fn coded(&self, off: usize) -> usize {
        self.lines.get(off).or(self.lines.last()).copied().unwrap_or(1)
    }
    /// File and line behind a coded line number.
    pub fn at(&self, coded: usize) -> (String, usize) {
        (self.files.get(coded / FILE_STEP).cloned().unwrap_or_default(), coded % FILE_STEP)
    }
    /// The same script with other text on its lines (same number of lines).
    pub fn with_text(&self, text: String) -> Script {
        Script { text, lines: self.lines.clone(), files: self.files.clone() }
    }
    fn fix(&self, t: &Taint) -> Taint {
        let mut t = t.clone();
        for h in t.hops.iter_mut().filter(|h| h.file == HERE) {
            let (file, line) = self.at(h.line);
            h.file = file;
            h.line = line;
        }
        t
    }
    pub fn fix_all(&self, ts: &[Taint]) -> Vec<Taint> {
        ts.iter().map(|t| self.fix(t)).collect()
    }
    /// A hop on the script's line `coded`, for taints that are still inside the shell reader.
    pub fn hop(t: &Taint, text: impl Into<String>, coded: usize) -> Taint {
        t.then(text, HERE, coded)
    }
    /// The whole command that starts on the coded line: its lines joined while a backslash or
    /// an open double-quoted string carries it on (a prompt written over several lines).
    pub fn command(&self, coded: usize) -> Option<String> {
        let lines: Vec<&str> = self.text.split('\n').collect();
        let start = self.lines.iter().position(|l| *l == coded)?;
        let mut out = lines.get(start)?.to_string();
        for next in lines.iter().skip(start + 1).take(80) {
            if !(out.trim_end().ends_with('\\') || shell::quote_open_after(&out, false)) {
                break;
            }
            out.push('\n');
            out.push_str(next);
        }
        Some(out)
    }
    /// First line (coded) that names the word, if any does.
    pub fn first_mention(&self, found: impl Fn(&str) -> bool) -> Option<usize> {
        self.text.split('\n').position(found).map(|off| self.coded(off))
    }
}

/// A source taint whose first hop sits on a line of a script that is still being read.
pub fn source_in_script(sys: &System, src: &Source, reach: &Reach, coded: usize) -> Option<Taint> {
    source_taint(sys, src, reach, HERE, coded)
}

/// What the shell reader asks while it reads a GitLab or Azure script.
struct CiHost<'a, 'b> {
    inner: RunHost<'a>,
    follow: bool,
    pasted: &'b dyn Fn(&str, usize) -> Vec<Taint>,
    writes: fn(&str) -> Option<(&'static str, &'static str)>,
}

impl<'a, 'b> shell::Host for CiHost<'a, 'b> {
    fn expr_taints(&mut self, text: &str, line: usize) -> Vec<Taint> {
        (self.pasted)(text, line)
    }
    fn agent_hop(&mut self, t: &Taint, cli: &str, line: usize) -> Taint {
        t.then_agent(format!("`{cli}` writes its answer under that text's influence"), HERE, line)
    }
    fn inline(&mut self, code: &str, ext: &str, line: usize, vars: &TMap, here: &[Taint]) -> Option<shell::Nested> {
        if !self.follow {
            return None;
        }
        scripts::inline(&mut self.inner, code, ext, "code written inline in this script", line, vars, here)
    }
    fn call(&mut self, text: &str, line: usize, vars: &TMap, files: &mut TMap, here: &[Taint]) -> Option<shell::Nested> {
        if !self.follow {
            return None;
        }
        scripts::follow(&mut self.inner, text, line, vars, files, here)
    }
    fn write_sink(&mut self, text: &str) -> Option<(&'static str, &'static str)> {
        (self.writes)(text)
    }
}

/// Read one script with the shell reader and report what it finds.
///
/// `env`: tainted variables the script starts with. `pasted`: taints of text the CI system pastes
/// into the script before the shell runs it (none where the system has no such thing). `files`:
/// files earlier scripts of the job left holding tainted text; updated.
pub fn run_script(
    an: &Analyzer,
    facts: &Facts,
    script: &Script,
    env: &TMap,
    files: &mut TMap,
    pasted: &dyn Fn(&str, usize) -> Vec<Taint>,
    writes: fn(&str) -> Option<(&'static str, &'static str)>,
) -> ScriptResult {
    // called script files and inline programs are read by the same code as for GitHub workflows,
    // which wants a workflow context: one with no triggers, so nothing is taken from GitHub events
    let cx = Ctx {
        file: HERE.to_string(),
        triggers: OMap::new(),
        unknown_caller: false,
        inputs: OMap::new(),
        needs: OMap::new(),
        guard: None,
        soft: None,
        gated: BTreeSet::new(),
        gated_author: BTreeSet::new(),
        action_dir: None,
        needs_label: None,
        sticky_label: None,
        run_logs: None,
        run_upstream: None,
        classic_gate: Vec::new(),
        classic_unsoft: false,
        run_branches_fixed: false,
        run_not_pr: false,
        soft_sticky: false,
        call_perms: None,
    };
    let (lv, guard) = (Level::default(), None);
    an.script_work.set(0);
    let res = {
        let inner = RunHost { an, cx: &cx, lv: &lv, guard: &guard, depth: 0, stack: Vec::new(), workdir: String::new(), script_dir: None, in_script: None, creds: Vec::new() };
        let mut host = CiHost { inner, follow: an.follow_scripts, pasted, writes };
        shell::analyze(&script.text, &|off| script.coded(off), env, &mut host, HERE, files)
    };
    // what the script leaves in files is handed to later scripts with real file names and lines
    for (name, ts) in res.files.iter() {
        files.insert(name.clone(), script.fix_all(ts));
    }
    for call in &res.agents {
        an.agent_steps.set(an.agent_steps.get() + 1);
        if !call.tools {
            continue;
        }
        let (file, line) = match &call.file {
            Some(f) => (f.clone(), call.line),
            None => script.at(call.line),
        };
        let mut notes = facts.notes();
        if call.unsafe_flags {
            notes.push("The agent is started with its permission checks switched off.".to_string());
        }
        let what = call.what.clone().unwrap_or_else(|| format!("the `{}` command", call.cli));
        let mut base = if facts.privileged() { "high" } else { "medium" };
        let own = script.command(call.line);
        // how the command is started: its own line in this script, or the script file that holds it
        let started = match &call.file {
            None => Some(own.clone().filter(|own| !rx!(r#"\$\{?\w*(?i:ARGS|FLAGS|OPTS|OPTIONS|EXTRA|PARAMS)\w*"#).is_match(own)).unwrap_or_else(|| script.text.clone())),
            Some(f) => {
                let whole = std::fs::read_to_string(an.root.join(f)).ok();
                if f.ends_with(".sh") || f.ends_with(".bash") {
                    whole.map(|t| shell::command_at(&t, |off| off + 1, call.line).unwrap_or(t))
                } else {
                    whole
                }
            }
        };
        let program = call.file.as_deref().map(|f| !f.ends_with(".sh") && !f.ends_with(".bash")).unwrap_or(false);
        if !specs::known_cli(&call.cli) && !call.unsafe_flags {
            base = sev_shift(base, -1);
            notes.push(format!("Rated one level lower because `{}` is a program of this project's own: it is started the way agents are (a model, then a prompt), but the scanner does not know what tools it has.", call.cli));
        }
        if let Some((by, why)) = started.as_deref().and_then(|text| specs::cli_limits(&call.cli, text, &an.agent_settings(), program)) {
            base = sev_shift(base, -by);
            notes.push(format!("Rated {} lower because {why}.", if by == 1 { "one level" } else { "two levels" }));
        }
        let is_pasted = call.file.is_none() && own.as_deref().map(|o| !pasted(o, call.line).is_empty()).unwrap_or(false);
        // the predefined variables are there in every job, named or not: when the agent's own
        // command names none of the tainted ones and another line of the script does, the two
        // may have nothing to do with each other
        let named = call.same_line
            || call.file.is_some()
            || is_pasted
            || own.as_deref().map(|o| env.iter().any(|(k, _)| o.contains(&format!("${k}")) || o.contains(&format!("${{{k}}}")))).unwrap_or(false);
        if !named {
            notes.push("The agent's own command does not name this text; another line of the same script does. If the agent never sees it, this is a false alarm.".to_string());
        }
        if is_pasted && !facts.system.pasted.is_empty() {
            notes.push(format!("The text is {}, so it can also end the quotes around it and run as a command of its own. Pass it through `env:` and read it as a quoted variable.", facts.system.pasted));
        }
        report(
            an,
            facts,
            "AWI001",
            base,
            TITLE_AGENT,
            format!("Attacker-controlled text reaches {what}, which can run tools in this job."),
            &script.fix_all(&call.taints),
            &file,
            line,
            facts.system.fix_agent,
            notes,
            if call.same_line {
                "high"
            } else if named {
                "medium"
            } else {
                "low"
            },
        );
    }
    for sink in &res.sinks {
        let taints: Vec<Taint> = sink.taints.iter().filter(|t| t.via_agent).map(|t| script.fix(t)).collect();
        if taints.is_empty() {
            continue;
        }
        let (file, line) = match &sink.file {
            Some(f) => (f.clone(), sink.line),
            None => script.at(sink.line),
        };
        let detail = if sink.kind == "shell-injection" && sink.file.is_none() { facts.system.pasted } else { sink.detail.as_str() };
        let msg = format!("Text an AI agent produced from attacker-controlled input is {detail}.");
        if matches!(sink.kind, "shell-injection" | "shell-exec" | "env-injection" | "js-injection") {
            let base = if facts.privileged() { "critical" } else { "high" };
            report(an, facts, "AWI002", base, TITLE_CODE, msg, &taints, &file, line, FIX_CODE, facts.notes(), "high");
        } else {
            let base = match sink.kind {
                "comment" => "low",
                "network" => "medium",
                _ if facts.privileged() => "medium",
                _ => "low",
            };
            report(an, facts, "AWI003", base, TITLE_WRITE, msg, &taints, &file, line, FIX_WRITE, facts.notes(), "high");
        }
    }
    res
}

/// Grade a finding and keep it. A path every way into which is guarded is kept as a guarded one.
#[allow(clippy::too_many_arguments)]
pub fn report(
    an: &Analyzer,
    facts: &Facts,
    rule: &'static str,
    base: &'static str,
    title: &str,
    message: String,
    taints: &[Taint],
    file: &str,
    line: usize,
    fix: &str,
    mut notes: Vec<String>,
    confidence: &'static str,
) {
    if taints.is_empty() {
        return;
    }
    let sys = facts.system;
    let open: Vec<&Taint> = taints.iter().filter(|t| t.guard.is_none()).collect();
    let cands: Vec<&Taint> = if open.is_empty() { taints.iter().collect() } else { open.clone() };
    // grade every way in and report the worst one (the first of equals)
    let mut best: Option<(&'static str, &Taint, Vec<String>)> = None;
    for t in cands {
        let (mut sev, mut why) = (base, Vec::new());
        if t.events.iter().all(|e| e == "push") {
            sev = sev_shift(sev, -2);
            why.push(sys.pushed.to_string());
        }
        // the settings that decide whether a fork's pipeline gets this job's secrets are not in
        // the repository: higher than medium only when the file itself shows a credential in a
        // job that runs for requests, with no rule in the way
        let shown = facts.privileged() && facts.reach.explicit && t.events.contains(sys.request);
        if !shown && sev_rank(sev) > sev_rank("medium") {
            sev = "medium";
            why.push("Rated medium at most: the pipeline file does not show both a credential in this job and a rule that runs it for requests, and the rest is decided by settings the scanner cannot see.".to_string());
        }
        if best.as_ref().map(|b| sev_rank(sev) > sev_rank(b.0)).unwrap_or(true) {
            best = Some((sev, t, why));
        }
    }
    let Some((sev, t, why)) = best else { return };
    notes.extend(why);
    let others: BTreeSet<&str> = taints.iter().filter(|o| o.source != t.source).map(|o| o.source.as_str()).collect();
    if !others.is_empty() {
        notes.push(format!("Also reachable from: {}", others.iter().map(|o| format!("`{o}`")).collect::<Vec<_>>().join(", ")));
    }
    notes.push(sys.settings.to_string());
    notes.push(sys.tag.to_string());
    let mut path = t.hops.clone();
    path.push(Hop { text: message.clone(), file: file.to_string(), line });
    an.keep(Finding {
        rule,
        severity: sev,
        title: title.to_string(),
        file: file.to_string(),
        line,
        message,
        path,
        fix: fix.to_string(),
        source: t.source.clone(),
        notes,
        suppressed: if open.is_empty() { t.guard.clone() } else { None },
        confidence,
        order: an.origin.get(),
        first: (0, 0),
        anchor: String::new(),
    });
}

/// A script the shell reader cannot read (PowerShell, cmd): an agent command on one of its lines,
/// with the tainted text the script mentions, is still worth a finding. `mentions` gives the
/// taints of what a piece of the script names.
pub fn text_script(an: &Analyzer, facts: &Facts, script: &Script, mentions: &dyn Fn(&str, usize) -> Vec<Taint>) {
    let all = mentions(&script.text, script.coded(0));
    for (off, text) in script.text.split('\n').enumerate() {
        if text.trim_start().starts_with('#') {
            continue;
        }
        let Some(cli) = specs::cli_in(text) else { continue };
        an.agent_steps.set(an.agent_steps.get() + 1);
        let coded = script.coded(off);
        let here = mentions(text, coded);
        let same_line = !here.is_empty();
        let fed = merge2(&here, &all);
        let (file, line) = script.at(coded);
        let mut notes = facts.notes();
        if specs::cli_unsafe(&script.text) {
            notes.push("The agent is started with its permission checks switched off.".to_string());
        }
        notes.push("This script is not a shell script the scanner reads line by line: it found the agent command and the text the script names, and assumes the two are connected.".to_string());
        report(
            an,
            facts,
            "AWI001",
            if facts.privileged() { "high" } else { "medium" },
            TITLE_AGENT,
            format!("Attacker-controlled text reaches the `{cli}` command, which can run tools in this job."),
            &script.fix_all(&fed),
            &file,
            line,
            facts.system.fix_agent,
            notes,
            if same_line { "medium" } else { "low" },
        );
    }
}

/// Read the other CI systems' pipeline files under the scanned root, or the one file given.
pub fn scan(an: &Analyzer, path: &Path, first: usize) {
    let (gitlab, azure) = if path.is_file() {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let dir = path.parent().and_then(|d| d.file_name()).and_then(|n| n.to_str()).unwrap_or("");
        if name.ends_with(".gitlab-ci.yml") || name.ends_with(".gitlab-ci.yaml") {
            (vec![path.to_path_buf()], Vec::new())
        } else if name.contains("azure-pipelines") || dir == ".azure-pipelines" {
            (Vec::new(), vec![path.to_path_buf()])
        } else {
            (Vec::new(), Vec::new())
        }
    } else {
        (crate::gitlab::files(&an.root), crate::azure::files(&an.root))
    };
    let mut at = first;
    for f in &gitlab {
        an.origin.set(at);
        crate::gitlab::scan(an, f);
        at += 1;
    }
    for f in &azure {
        an.origin.set(at);
        crate::azure::scan(an, f);
        at += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yaml::parse;

    #[test]
    fn script_lines_keep_their_file_and_line() {
        let doc = parse("a:\n  - echo one\n  - |\n    echo two\n    echo three\n").unwrap();
        let mut s = Script::default();
        for item in doc.get("a").as_seq().unwrap() {
            s.push(item.as_ystr().unwrap(), "one.yml");
        }
        s.push_text("echo four", "two.yml", &|off| off + 7);
        assert_eq!(s.text, "echo one\necho two\necho three\necho four\n");
        let at: Vec<(String, usize)> = (0..4).map(|i| s.at(s.coded(i))).collect();
        assert_eq!(at, [("one.yml".to_string(), 2), ("one.yml".to_string(), 4), ("one.yml".to_string(), 5), ("two.yml".to_string(), 7)]);
    }

    #[test]
    fn credentials_leave_out_the_model_key() {
        assert!(secret_like("GITLAB_TOKEN") && secret_like("DEPLOY_PASSWORD") && secret_like("BOT_PAT"));
        assert!(!secret_like("ANTHROPIC_API_KEY") && !secret_like("OPENAI_TOKEN") && !secret_like("PATH") && !secret_like("CI_PROJECT_PATH"));
    }
}
