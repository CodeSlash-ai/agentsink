//! Azure Pipelines, experimental: `azure-pipelines.yml`, `.azure-pipelines/*.yml` and the
//! template files of this repository they use.
//!
//! What is read: `steps:` at the top, in `jobs:` and in `stages:` (deployment jobs too), with
//! `bash:` and `script:` steps and the inline scripts of the Bash, CmdLine and AzureCLI tasks
//! going through the same shell reader as a GitHub `run:` step. `pwsh:` / `powershell:` steps,
//! and `script:` on a Windows pool, are read as text: an agent command and the outsider text the
//! script names are reported together, nothing more.
//!
//! The facts below are from Microsoft's documentation, read in December 2026.
//!
//! Predefined variables
//! (https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables):
//! `System.PullRequest.SourceBranch` is "The branch that is being reviewed in a pull request".
//! `Build.SourceVersionMessage` is "The comment of the commit or changeset for the triggering
//! repo", cut to "the first line or 200 characters", and "The `Build.SourceVersion` commit for a
//! PR build is the merge commit (not the commit on the source branch)": on a pull request build
//! the message is the server's, so the author's words get in only with a commit that is pushed
//! or merged. `Build.SourceBranch` is `refs/heads/main` for a branch and `refs/pull/1/merge` for
//! a pull request; `Build.SourceBranchName` is its last path segment. `System.PullRequest.IsFork`
//! is `True` "If the pull request is from a fork of the repository". `Build.Reason` is
//! `PullRequest`, `IndividualCI`, `Manual`, `Schedule`, ... The page lists no variable for a pull
//! request's title or description, and `Build.RequestedFor` is an identity ("The person who
//! pushed or checked in the changes"), not free text, so neither is a source here.
//!
//! Macros and environment variables
//! (https://learn.microsoft.com/en-us/azure/devops/pipelines/process/variables): "The system
//! processes variables with macro syntax before a task executes during runtime ... it replaces
//! the expression with the contents of the variable", so `$(Build.SourceVersionMessage)` in a
//! script is part of the script's text by the time the shell reads it; an unknown macro is left
//! as it is. Variables other than secrets "also get injected as environment variables ...
//! variable names become uppercase, and periods turn into underscores", so
//! `$BUILD_SOURCEVERSIONMESSAGE` is an ordinary variable. "Secret variables aren't automatically
//! exported as environment variables": a step maps them with `env:`, and `System.AccessToken`
//! likewise. A script sets a variable for later steps with the `task.setvariable` logging command.
//!
//! Pull requests and forks
//! (https://learn.microsoft.com/en-us/azure/devops/pipelines/repos/github and
//! https://learn.microsoft.com/en-us/azure/devops/pipelines/security/misc): "If no `pr` triggers
//! appear in your YAML file, pull request validations are automatically enabled for all
//! branches"; `pr: none` opts out. "By default with GitHub pipelines, secrets associated with
//! your build pipeline aren't made available to pull request builds of forks", unless "Make
//! secrets available to builds of forks" is on; "Require a team member's comment before building
//! a pull request" and "Limit building pull requests from forked GitHub repositories" restrict
//! fork builds further. All of these are settings of the pipeline, the project or the
//! organisation, not YAML. For Azure Repos
//! (https://learn.microsoft.com/en-us/azure/devops/pipelines/repos/azure-repos-git) the `pr:`
//! key does not apply: pull request builds come from a branch policy, and forks exist "only
//! within the same organization".
//!
//! Not read: templates in other repositories (`template: x.yml@repo`), `extends:` templates'
//! parameters beyond plain strings, `${{ }}` template expressions other than a plain
//! `${{ parameters.name }}`, variable groups and variables set in the web interface, output
//! variables between jobs, classic (non-YAML) pipelines.

use crate::ci::{self, Facts, Reach, Script, Source, System};
use crate::engine::Analyzer;
use crate::model::Taint;
use crate::omap::OMap;
use crate::rx;
use crate::shell::TMap;
use crate::yaml::{self, YStr, Y};
use std::path::{Path, PathBuf};

const SYSTEM: System = System {
    tag: "experimental: Azure Pipelines support",
    request: "pull_request",
    settings: "Who gets this far is decided by settings the scanner cannot see. Whether a fork's pull request is built at all, and with which secrets, is set on the pipeline (Triggers: \"Build pull requests from forks of this repository\", \"Make secrets available to builds of forks\", \"Require a team member's comment before building a pull request\") and in the project (\"Limit building pull requests from forked GitHub repositories\"); in Azure Repos a branch policy starts pull request builds. Check those.",
    pushed: "Arrives with a commit that was pushed or merged: on a pull request build this variable describes the merge commit the server makes, so an outsider's words only get in through a contribution that was accepted, or from someone who can push a branch.",
    fix_agent: "Keep outsider text away from this agent: do not run the step for pull requests from forks (`condition: eq(variables['System.PullRequest.IsFork'], 'False')`), keep secrets away from fork builds, or take away the agent's tools and tokens and treat what it writes as untrusted.",
    pasted: "pasted into the script text by a `$(...)` macro before the shell runs it",
};

const SOURCES: [Source; 4] = [
    Source { name: "System.PullRequest.SourceBranch", what: "the pull request's source branch name", request_only: true, in_request: true },
    Source { name: "Build.SourceVersionMessage", what: "the message of the commit that was built", request_only: false, in_request: false },
    Source { name: "Build.SourceBranch", what: "the ref that was built", request_only: false, in_request: false },
    Source { name: "Build.SourceBranchName", what: "the last part of the ref that was built", request_only: false, in_request: false },
];

const MAX_TEMPLATES: usize = 5;

pub fn files(root: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = ["azure-pipelines.yml", "azure-pipelines.yaml"].iter().map(|n| root.join(n)).filter(|p| p.is_file()).collect();
    let mut more: Vec<PathBuf> = std::fs::read_dir(root.join(".azure-pipelines"))
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_file() && matches!(p.extension().and_then(|e| e.to_str()), Some("yml") | Some("yaml"))).collect())
        .unwrap_or_default();
    more.sort();
    out.extend(more);
    out
}

#[derive(Clone, Copy, PartialEq)]
enum Pr {
    /// No `pr:` key: pull requests are built by default (GitHub, Bitbucket).
    Default,
    Named,
    None,
}

/// What a step inherits from the pipeline, stage and job around it.
#[derive(Clone)]
struct Scope {
    pr: Pr,
    conds: Vec<String>,
    /// `variables:` in force: name, value, file.
    vars: Vec<(String, Y, String)>,
    windows: bool,
    environment: Option<String>,
}

/// What the steps of one job leave for the steps after them.
#[derive(Default)]
struct JobState {
    files: TMap,
    /// Variables set with `task.setvariable`, lower-cased.
    set: Vec<(String, Vec<Taint>)>,
    /// A checkout step kept its git credentials (`persistCredentials: true`).
    kept_credentials: bool,
}

/// Name of the environment variable a pipeline variable is exported as.
fn env_name(var: &str) -> String {
    var.to_uppercase().replace('.', "_")
}

fn macros(text: &str) -> Vec<&str> {
    if !text.contains("$(") {
        return Vec::new();
    }
    rx!(r"\$\(([A-Za-z_][\w.-]*)\)").find_all(text).iter().filter_map(|m| m.get(1)).collect()
}

fn vars_of(y: &Y, file: &str, into: &mut Vec<(String, Y, String)>) {
    let mut add = |name: &str, value: &Y| {
        into.retain(|(have, _, _)| !have.eq_ignore_ascii_case(name));
        into.push((name.to_string(), value.clone(), file.to_string()));
    };
    match y {
        Y::Map(m) => m.iter().for_each(|(k, v)| add(k, v)),
        Y::Seq(items, _) => items.iter().filter(|i| i.get("name").is_str()).for_each(|i| add(i.get("name").text(), i.get("value"))),
        _ => {}
    }
}

/// A condition as a tree of function calls: `and(succeeded(), eq(variables['X'], 'y'))`.
#[derive(Debug)]
enum Expr {
    Call(String, Vec<Expr>),
    /// A variable reference, a literal or anything else, lower-cased with quotes taken off.
    Leaf(String),
}

fn parse_expr(b: &[u8], at: &mut usize) -> Expr {
    while *at < b.len() && b[*at].is_ascii_whitespace() {
        *at += 1;
    }
    let start = *at;
    let (mut depth, mut quote) = (0usize, 0u8);
    while *at < b.len() {
        let c = b[*at];
        if quote != 0 {
            if c == quote {
                quote = 0;
            }
        } else if c == b'\'' || c == b'"' {
            quote = c;
        } else if c == b'[' {
            depth += 1;
        } else if c == b']' {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && matches!(c, b'(' | b',' | b')') {
            break;
        }
        *at += 1;
    }
    let word = String::from_utf8_lossy(&b[start..*at]).trim().to_lowercase();
    if *at < b.len() && b[*at] == b'(' {
        *at += 1;
        let mut args = Vec::new();
        loop {
            while *at < b.len() && b[*at].is_ascii_whitespace() {
                *at += 1;
            }
            if *at >= b.len() {
                break;
            }
            if b[*at] == b')' {
                *at += 1;
                break;
            }
            if b[*at] == b',' {
                *at += 1;
                continue;
            }
            let before = *at;
            args.push(parse_expr(b, at));
            if *at == before {
                *at += 1; // never stand still on text that does not parse
            }
        }
        return Expr::Call(word, args);
    }
    Expr::Leaf(word.trim_matches(|c| c == '\'' || c == '"').to_string())
}

/// The variable a leaf names: `variables['Build.Reason']` or `variables.Build.Reason`.
fn variable(e: &Expr) -> Option<&str> {
    let Expr::Leaf(text) = e else { return None };
    let rest = text.strip_prefix("variables")?;
    if let Some(dotted) = rest.strip_prefix('.') {
        return Some(dotted);
    }
    rest.strip_prefix('[')?.strip_suffix(']').map(|v| v.trim().trim_matches(|c| c == '\'' || c == '"'))
}

/// What the conditions around a step say for certain.
#[derive(Default, Debug)]
struct Tests {
    not_pr: bool,
    is_pr: bool,
    one_branch: bool,
    own_repo: bool,
}

/// Tests that hold whenever the condition does: the condition itself, or an argument of `and`
/// (at any depth of `and`s). Inside any other function (`not`, `or`, `ne`, `eq`, `in`, `iif`,
/// `coalesce`, `xor`) a test may be turned round or optional, so nothing is taken from it.
fn sure_tests(e: &Expr, out: &mut Tests) {
    let Expr::Call(name, args) = e else { return };
    if name == "and" {
        args.iter().for_each(|a| sure_tests(a, out));
        return;
    }
    if !(name == "eq" || name == "ne") || args.len() != 2 {
        return;
    }
    let (var, value) = match (variable(&args[0]), variable(&args[1]), &args[0], &args[1]) {
        (Some(v), None, _, Expr::Leaf(l)) => (v, l.as_str()),
        (None, Some(v), Expr::Leaf(l), _) => (v, l.as_str()),
        _ => return,
    };
    let eq = name == "eq";
    match var {
        "build.reason" if value == "pullrequest" => {
            out.is_pr |= eq;
            out.not_pr |= !eq;
        }
        "system.pullrequest.isfork" => out.own_repo |= (eq && value == "false") || (!eq && value == "true"),
        // a pull request build's ref is refs/pull/N/merge, and its short name is `merge`: a fixed
        // branch leaves pull requests out only when it is neither
        "build.sourcebranch" => out.one_branch |= eq && rx!(r"^[\w./-]+$").is_match(value) && !value.starts_with("refs/pull/"),
        "build.sourcebranchname" => out.one_branch |= eq && rx!(r"^[\w.-]+$").is_match(value) && value != "merge",
        _ => {}
    }
}

/// Which builds a step runs in, from the `pr:` key and the `condition:`s around it (the
/// conditions of the stage, the job and the step all have to hold).
fn reach_of(pr: Pr, conds: &[String]) -> Reach {
    let mut t = Tests::default();
    for c in conds {
        sure_tests(&parse_expr(c.as_bytes(), &mut 0), &mut t);
    }
    let request = !t.not_pr && !t.one_branch;
    let guard = if !request {
        None
    } else if t.own_repo {
        Some("the `condition:` lets in only pull requests from this repository, not from forks".to_string())
    } else if pr == Pr::None {
        Some("`pr: none`: pull requests in GitHub or Bitbucket do not start this pipeline; in Azure Repos only a branch policy can, for people in the organisation".to_string())
    } else {
        None
    };
    Reach { request, explicit: request && (pr == Pr::Named || t.is_pr), branch: !t.is_pr, guard }
}

/// The items of a `steps:`, `jobs:` or `stages:` list, with those kept under a template
/// expression (`- ${{ if ... }}:`, `${{ else }}`, `${{ elseif ... }}`, `${{ each ... }}`) taken
/// out of it: they are read as items of the same list, whatever the expression says.
fn flat<'y>(list: &'y [Y], out: &mut Vec<&'y Y>, depth: usize) {
    for item in list {
        let inner: Vec<&'y Y> = item.as_map().map(|m| m.iter().filter(|(k, _)| k.trim_start().starts_with("${{")).map(|(_, v)| v).collect()).unwrap_or_default();
        if inner.is_empty() || depth > 6 {
            out.push(item);
            continue;
        }
        for v in inner {
            if let Some(more) = v.as_seq() {
                flat(more, out, depth + 1);
            }
        }
    }
}

/// The script of a step and whether a POSIX shell runs it.
fn script_of(step: &Y, windows: bool) -> Option<(&YStr, bool)> {
    if let Some(s) = step.get("bash").as_ystr() {
        return Some((s, true));
    }
    if let Some(s) = step.get("script").as_ystr() {
        return Some((s, !windows));
    }
    if let Some(s) = step.get("pwsh").as_ystr().or(step.get("powershell").as_ystr()) {
        return Some((s, false));
    }
    let task = step.get("task").text().to_lowercase();
    let inputs = step.get("inputs");
    if task.starts_with("bash@") && !inputs.get("targetType").text().eq_ignore_ascii_case("filePath") {
        return inputs.get("script").as_ystr().map(|s| (s, true));
    }
    if task.starts_with("cmdline@") {
        return inputs.get("script").as_ystr().map(|s| (s, !windows));
    }
    if task.starts_with("azurecli@") {
        return inputs.get("inlineScript").as_ystr().map(|s| (s, inputs.get("scriptType").text().eq_ignore_ascii_case("bash")));
    }
    if task.starts_with("powershell@") {
        return inputs.get("script").as_ystr().map(|s| (s, false));
    }
    None
}

/// Credentials a step shows it has: each step is a process with an environment of its own, so
/// a token mapped into one step is not in the others. Kept git credentials stay for the whole job.
fn credentials(step: &Y, kept: bool) -> Vec<String> {
    let steps = std::slice::from_ref(step);
    let mut said: Vec<&str> = Vec::new();
    step.strings(&mut said);
    let text = said.join("\n");
    let mut out = Vec::new();
    if text.to_lowercase().contains("system.accesstoken") || text.contains("SYSTEM_ACCESSTOKEN") {
        out.push("the job access token (`System.AccessToken`)".to_string());
    }
    if kept {
        out.push("git credentials kept after checkout (`persistCredentials: true`)".to_string());
    }
    let mut secrets: Vec<String> = macros(&text).into_iter().filter(|m| !m.eq_ignore_ascii_case("System.AccessToken") && ci::secret_like(m)).map(|m| format!("`{m}`")).collect();
    secrets.sort();
    secrets.dedup();
    if !secrets.is_empty() {
        out.push(format!("variables named like credentials ({})", secrets.join(", ")));
    }
    if steps.iter().any(|s| s.get("inputs").get("azureSubscription").is_str() || s.get("inputs").get("connectedServiceNameARM").is_str()) {
        out.push("an Azure service connection".to_string());
    }
    out
}

/// `az` commands and REST calls that change something in Azure DevOps.
fn write_sink(text: &str) -> Option<(&'static str, &'static str)> {
    if text.contains("az ") && rx!(concat!(
        r"\baz\s+repos\s+pr\s+(?:create|update|set-vote|reviewer\s+(?:add|remove)|work-item\s+(?:add|remove)|policy\s+queue)\b",
        r"|\baz\s+repos\s+(?:create|delete|update|import|ref|policy)\b",
        r"|\baz\s+pipelines\s+(?:run|create|update|delete|variable|variable-group|build\s+queue|release\s+create)\b",
        r"|\baz\s+boards\s+work-item\s+(?:create|update|delete|relation)\b",
        r"|\baz\s+devops\s+invoke\b"
    ))
    .is_match(text)
    {
        return Some(("ci-write", "passed to an `az` command that changes the project"));
    }
    if rx!(r"\b(?:curl|wget)\b").is_match(text) && rx!(r"dev\.azure\.com|visualstudio\.com|%%System\.(?:CollectionUri|TeamFoundationCollectionUri)%%|SYSTEM_COLLECTIONURI|SYSTEM_TEAMFOUNDATIONCOLLECTIONURI").is_match(text) {
        if rx!(r"/threads\b").is_match(text) {
            return Some(("comment", "posted as a pull request comment through the Azure DevOps API"));
        }
        if rx!(r"(?:-X|--request)[= ]*(?:POST|PUT|PATCH|DELETE)|\s(?:-d|--data(?:-\w+)?|--form|-F)\b").is_match(text) {
            return Some(("ci-write", "sent to the Azure DevOps API in a request that changes the project"));
        }
    }
    None
}

/// A marker that stands for a macro while the shell reader runs: `$(Name)` would read as a
/// command substitution there.
fn marked(text: &str, known: &dyn Fn(&str) -> bool) -> String {
    if !text.contains("$(") {
        return text.to_string();
    }
    rx!(r"\$\(([A-Za-z_][\w.-]*)\)").replace_all(text, |m| {
        let name = m.get(1).unwrap_or("");
        // a name with a dot is no command; one without is a macro only when the pipeline defines it
        if name.contains('.') || known(name) {
            format!("%%{name}%%")
        } else {
            m.as_str().to_string()
        }
    })
}

fn markers(text: &str) -> Vec<&str> {
    if !text.contains("%%") {
        return Vec::new();
    }
    rx!(r"%%([A-Za-z_][\w.-]*)%%").find_all(text).iter().filter_map(|m| m.get(1)).collect()
}

/// `echo "##vso[task.setvariable variable=name]value"` sets a variable for later steps, the way
/// a line written to `$GITHUB_OUTPUT` sets a step output: rewritten into that form, the shell
/// reader follows it.
fn setvariable_as_output(text: &str) -> String {
    if !text.contains("task.setvariable") {
        return text.to_string();
    }
    let lines: Vec<String> = text
        .split('\n')
        .map(|l| {
            let pat = rx!(r"##vso\[task\.setvariable\s+variable=([A-Za-z_][\w-]*)[^\]\n]*\]");
            if pat.is_match(l) && (l.contains("echo") || l.contains("printf")) {
                format!("{} >> $GITHUB_OUTPUT", pat.replace_all(l, |m| format!("{}=", m.get(1).unwrap_or(""))))
            } else {
                l.to_string()
            }
        })
        .collect();
    lines.join("\n")
}

/// Is the environment variable read in a PowerShell or cmd script?
fn reads_env(text: &str, name: &str) -> bool {
    let lower = text.to_lowercase();
    let n = name.to_lowercase();
    lower.contains(&format!("$env:{n}")) || lower.contains(&format!("${{env:{n}}}")) || lower.contains(&format!("%{n}%"))
}

struct Walk<'a> {
    an: &'a Analyzer,
}

impl<'a> Walk<'a> {
    /// A pipeline, a stage, a job, or the top of a template file.
    fn node(&self, y: &Y, path: &Path, scope: &Scope, depth: usize) {
        let rel = self.an.rel(path);
        let mut scope = scope.clone();
        let cond = y.get("condition").text();
        if !cond.is_empty() {
            scope.conds.push(cond.to_string());
        }
        vars_of(y.get("variables"), &rel, &mut scope.vars);
        if !matches!(y.get("pool"), Y::Null) {
            let mut said = Vec::new();
            y.get("pool").strings(&mut said);
            scope.windows = said.iter().any(|s| s.to_lowercase().contains("windows"));
        }
        let env = y.get("environment");
        let env = if env.is_str() { env.text() } else { env.get("name").text() };
        if !env.is_empty() {
            scope.environment = Some(env.to_string());
        }
        for key in ["stages", "jobs"] {
            let mut items = Vec::new();
            flat(y.get(key).as_seq().map(|v| v.as_slice()).unwrap_or(&[]), &mut items, 0);
            for item in items {
                if item.get("template").is_str() {
                    if let Some((doc, target)) = self.template(item, path) {
                        self.node(&doc, &target, &scope, depth + 1);
                    }
                } else {
                    self.node(item, path, &scope, depth);
                }
            }
        }
        if let Some(steps) = y.get("steps").as_seq() {
            self.job(steps, path, &scope, depth);
        }
        // deployment jobs keep their steps under a strategy and its hooks
        for kind in ["runOnce", "rolling", "canary"] {
            let strategy = y.get("strategy").get(kind);
            for hook in ["preDeploy", "deploy", "routeTraffic", "postRouteTraffic"] {
                if let Some(steps) = strategy.get(hook).get("steps").as_seq() {
                    self.job(steps, path, &scope, depth);
                }
            }
            for hook in ["success", "failure"] {
                if let Some(steps) = strategy.get("on").get(hook).get("steps").as_seq() {
                    self.job(steps, path, &scope, depth);
                }
            }
        }
        if y.get("extends").get("template").is_str() {
            if let Some((doc, target)) = self.template(y.get("extends"), path) {
                self.node(&doc, &target, &scope, depth + 1);
            }
        }
    }

    /// The template file an item points at, parsed, with the plain parameters it is given (or
    /// that the file gives as defaults) written in.
    fn template(&self, item: &Y, from: &Path) -> Option<(Y, PathBuf)> {
        let name = item.get("template").text();
        let rel = self.an.rel(from);
        if name.contains('@') || name.contains("${{") || name.contains("$(") {
            self.an.unresolved.borrow_mut().insert(format!("template `{name}` in {rel}"));
            return None;
        }
        let target = match name.strip_prefix('/') {
            Some(abs) => self.an.root.join(abs),
            None => from.parent().unwrap_or(&self.an.root).join(name),
        };
        let Ok(text) = std::fs::read_to_string(&target) else {
            self.an.unresolved.borrow_mut().insert(format!("template `{name}` in {rel}"));
            return None;
        };
        let mut params: Vec<(String, String)> = Vec::new();
        let plain = |v: &Y| (v.is_str() && !v.text().contains('\n')).then(|| v.text().to_string());
        if let Some(given) = item.get("parameters").as_map() {
            params.extend(given.iter().filter_map(|(k, v)| plain(v).map(|v| (k.clone(), v))));
        }
        if let Some(first) = yaml::parse(&text) {
            for p in first.get("parameters").as_seq().map(|v| v.as_slice()).unwrap_or(&[]) {
                let (k, d) = (p.get("name").text(), p.get("default"));
                if !k.is_empty() && !params.iter().any(|(have, _)| have == k) {
                    params.extend(plain(d).map(|v| (k.to_string(), v)));
                }
            }
        }
        let filled = rx!(r"\$\{\{\s*parameters\.([\w-]+)\s*\}\}").replace_all(&text, |m| {
            let name = m.get(1).unwrap_or("");
            params.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()).unwrap_or_else(|| m.as_str().to_string())
        });
        let doc = yaml::parse(&filled)?;
        self.an.note_script(&self.an.rel(&target));
        Some((doc, target))
    }

    /// The steps of one job: each step is a process of its own, and files and variables set with
    /// `task.setvariable` carry over to the next.
    fn job(&self, steps: &[Y], path: &Path, scope: &Scope, depth: usize) {
        let mut state = JobState::default();
        self.steps(steps, path, scope, &mut state, depth);
    }

    fn steps(&self, steps: &[Y], path: &Path, scope: &Scope, state: &mut JobState, depth: usize) {
        let mut items = Vec::new();
        flat(steps, &mut items, 0);
        for step in items {
            if step.get("template").is_str() {
                if depth < MAX_TEMPLATES {
                    if let Some((doc, target)) = self.template(step, path) {
                        if let Some(inner) = doc.get("steps").as_seq() {
                            self.steps(inner, &target, scope, state, depth + 1);
                        }
                    }
                }
                continue;
            }
            if step.get("checkout").is_str() && step.get("persistCredentials").text() == "true" {
                state.kept_credentials = true;
            }
            self.step(step, path, scope, state);
        }
    }

    fn step(&self, step: &Y, path: &Path, scope: &Scope, state: &mut JobState) {
        let Some((body, shell)) = script_of(step, scope.windows) else { return };
        let rel = self.an.rel(path);
        let mut conds = scope.conds.clone();
        if !step.get("condition").text().is_empty() {
            conds.push(step.get("condition").text().to_string());
        }
        let reach = reach_of(scope.pr, &conds);
        let mut notes = Vec::new();
        if let Some(env) = &scope.environment {
            notes.push(format!("The job deploys to the environment `{env}`. If that environment has an approval check, someone approves each run before it starts; checks are not in the pipeline file, so look at them."));
        }
        let facts = Facts { system: &SYSTEM, reach, credentials: credentials(step, state.kept_credentials), notes };
        let mut script = Script::default();
        script.push(body, &rel);
        let mut said: Vec<&str> = vec![&body.s];
        step.get("env").strings(&mut said);
        let said = said.join("\n");

        // every variable that holds tainted text in this step, by lower-cased name
        let mut known: Vec<(String, Vec<Taint>)> = Vec::new();
        for s in &SOURCES {
            let env = env_name(s.name);
            let named = |l: &str| macros(l).iter().any(|m| m.eq_ignore_ascii_case(s.name)) || l.contains(&env) || reads_env(l, &env);
            let taint = match script.first_mention(named) {
                Some(line) => ci::source_in_script(&SYSTEM, s, &facts.reach, line),
                // named only in the step's `env:` mapping
                None if macros(&said).iter().any(|m| m.eq_ignore_ascii_case(s.name)) => ci::source_taint(&SYSTEM, s, &facts.reach, &rel, body.line),
                None => None,
            };
            known.extend(taint.map(|t| (s.name.to_lowercase(), vec![t])));
        }
        for (name, value, file) in &scope.vars {
            let (text, line) = (value.text(), value.line());
            let ts: Vec<Taint> = SOURCES
                .iter()
                .filter(|s| macros(text).iter().any(|m| m.eq_ignore_ascii_case(s.name)))
                .filter_map(|s| ci::source_taint(&SYSTEM, s, &facts.reach, file, line.max(1)))
                .map(|t| t.then(format!("given to variable `{name}` in `variables:`"), file, line.max(1)))
                .collect();
            if !ts.is_empty() {
                known.push((name.to_lowercase(), ts));
            }
        }
        known.extend(state.set.iter().cloned());
        let lookup = |name: &str| -> Vec<Taint> { known.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, ts)| ts.clone()).unwrap_or_default() };

        if !shell {
            let mentions = |text: &str, line: usize| -> Vec<Taint> {
                let mut out: Vec<Taint> = Vec::new();
                for m in macros(text) {
                    out.extend(lookup(m).iter().map(|t| Script::hop(t, format!("pasted into the script by the macro `$({m})`"), line)));
                }
                for (k, ts) in &known {
                    if reads_env(text, &env_name(k)) {
                        out.extend(ts.iter().map(|t| Script::hop(t, format!("read from the environment variable `{}`", env_name(k)), line)));
                    }
                }
                out
            };
            ci::text_script(self.an, &facts, &script, &mentions);
            return;
        }

        // what the shell starts with: every variable as its upper-cased environment name, and the
        // step's own `env:` mapping
        let mut env: TMap = OMap::new();
        for (k, ts) in &known {
            env.insert(env_name(k), ts.clone());
        }
        for (k, v) in step.get("env").as_map().map(|m| m.entries.clone()).unwrap_or_default() {
            let mut ts: Vec<Taint> = Vec::new();
            for m in macros(v.text()) {
                ts.extend(lookup(m).iter().map(|t| t.then(format!("mapped to the environment variable `{k}` by `env:`"), &rel, v.line().max(1))));
            }
            if !ts.is_empty() {
                env.insert(k, ts);
            }
        }
        let defined = |name: &str| known.iter().any(|(k, _)| k.eq_ignore_ascii_case(name)) || scope.vars.iter().any(|(k, _, _)| k.eq_ignore_ascii_case(name));
        let readable = script.with_text(setvariable_as_output(&marked(&script.text, &defined)));
        let pasted = |text: &str, line: usize| -> Vec<Taint> {
            let mut out: Vec<Taint> = Vec::new();
            for m in markers(text) {
                out.extend(lookup(m).iter().map(|t| Script::hop(t, format!("pasted into the script by the macro `$({m})` before the shell runs it"), line)));
            }
            out
        };
        let res = ci::run_script(self.an, &facts, &readable, &env, &mut state.files, &pasted, write_sink);
        let step_name = step.get("name").text().to_lowercase();
        for (name, ts) in res.outputs.iter().filter(|(k, _)| k.as_str() != "*") {
            let ts: Vec<Taint> = readable
                .fix_all(ts)
                .iter()
                .map(|t| {
                    let at = t.hops.last().map(|h| (h.file.clone(), h.line)).unwrap_or((rel.clone(), body.line));
                    t.then(format!("kept in the pipeline variable `{name}` with `task.setvariable`"), &at.0, at.1)
                })
                .collect();
            state.set.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
            state.set.push((name.to_lowercase(), ts.clone()));
            if !step_name.is_empty() {
                // an output variable (`isOutput=true`) is read as `$(step.name)`
                state.set.push((format!("{step_name}.{}", name.to_lowercase()), ts));
            }
        }
    }
}

/// Read one pipeline file and the templates of this repository it uses.
pub fn scan(an: &Analyzer, path: &Path) {
    let Some(doc) = yaml::load(path) else { return };
    let Some(top) = doc.as_map() else { return };
    // a file with none of these is not a pipeline (or is a variables template)
    if !["steps", "jobs", "stages", "extends"].iter().any(|k| top.has(k)) {
        return;
    }
    an.note_script(&an.rel(path));
    let pr = match top.get("pr") {
        None => Pr::Default,
        Some(v) if v.text() == "none" => Pr::None,
        Some(_) => Pr::Named,
    };
    let scope = Scope { pr, conds: Vec::new(), vars: Vec::new(), windows: false, environment: None };
    Walk { an }.node(&doc, path, &scope, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macros_become_markers_and_commands_stay() {
        let known = |n: &str| n == "reply";
        assert_eq!(marked("echo \"$(Build.SourceVersionMessage)\" $(date) $(reply) $(pwd)", &known), "echo \"%%Build.SourceVersionMessage%%\" $(date) %%reply%% $(pwd)");
        assert_eq!(markers("a %%Build.SourceBranch%% b %%reply%%"), ["Build.SourceBranch", "reply"]);
        assert_eq!(env_name("Build.SourceVersionMessage"), "BUILD_SOURCEVERSIONMESSAGE");
    }

    #[test]
    fn setvariable_reads_like_a_step_output() {
        assert_eq!(setvariable_as_output("echo \"##vso[task.setvariable variable=reply;isOutput=true]$REPLY\"\necho done"), "echo \"reply=$REPLY\" >> $GITHUB_OUTPUT\necho done");
    }

    #[test]
    fn conditions_and_pr_key() {
        let open = reach_of(Pr::Named, &[]);
        assert!(open.request && open.explicit && open.guard.is_none());
        let default = reach_of(Pr::Default, &[]);
        assert!(default.request && !default.explicit);
        assert!(reach_of(Pr::None, &[]).guard.is_some());
        assert!(!reach_of(Pr::Named, &["ne(variables['Build.Reason'], 'PullRequest')".to_string()]).request);
        assert!(!reach_of(Pr::Named, &["and(succeeded(), eq(variables['Build.SourceBranch'], 'refs/heads/main'))".to_string()]).request);
        assert!(reach_of(Pr::Named, &["eq(variables['System.PullRequest.IsFork'], 'False')".to_string()]).guard.is_some());
        assert!(reach_of(Pr::Named, &["or(eq(variables['System.PullRequest.IsFork'], 'False'), eq(variables['run'], 'yes'))".to_string()]).guard.is_none());
        let one = |c: &str| reach_of(Pr::Named, &[c.to_string()]);
        // a test counts as the whole condition or an argument of `and`, at any depth
        assert!(one("and(succeeded(), and(always(), eq(variables['System.PullRequest.IsFork'], 'False')))").guard.is_some());
        assert!(one("eq('False', variables.System.PullRequest.IsFork)").guard.is_some());
        // wrapped in anything else it may be turned round: no guard, and nothing dropped
        for wrapped in [
            "not(eq(variables['System.PullRequest.IsFork'], 'False'))",
            "and(succeeded(), not(ne(variables['System.PullRequest.IsFork'], 'True')))",
            "ne(eq(variables['System.PullRequest.IsFork'], 'False'), true)",
            "in(eq(variables['System.PullRequest.IsFork'], 'False'), true, false)",
            "coalesce(eq(variables['System.PullRequest.IsFork'], 'False'), true)",
            "not(ne(variables['Build.Reason'], 'PullRequest'))",
            "eq(ne(variables['Build.Reason'], 'PullRequest'), false)",
            "ne(eq(variables['Build.SourceBranch'], 'refs/heads/main'), true)",
        ] {
            let r = one(wrapped);
            assert!(r.request && r.guard.is_none(), "{wrapped}");
        }
        // a pull request build's own ref is no fixed branch
        assert!(one("eq(variables['Build.SourceBranchName'], 'merge')").request);
        assert!(one("eq(variables['Build.SourceBranch'], 'refs/pull/7/merge')").request);
        assert!(!one("eq(variables['Build.SourceBranchName'], 'main')").request);
        // conditions of the stage, the job and the step all hold
        assert!(!reach_of(Pr::Named, &["succeeded()".to_string(), "ne(variables['Build.Reason'], 'PullRequest')".to_string()]).request);
    }

    #[test]
    fn items_under_template_expressions_are_read() {
        let doc = yaml::parse("steps:\n  - script: one\n  - ${{ if eq(variables['System.PullRequest.IsFork'], 'False') }}:\n    - bash: two\n    - ${{ each x in parameters.list }}:\n      - bash: three\n  - ${{ else }}:\n    - bash: four\n").unwrap();
        let mut out = Vec::new();
        flat(doc.get("steps").as_seq().unwrap(), &mut out, 0);
        let said: Vec<&str> = out.iter().map(|s| if s.get("script").is_str() { s.get("script").text() } else { s.get("bash").text() }).collect();
        assert_eq!(said, ["one", "two", "three", "four"]);
    }

    #[test]
    fn writes_to_azure_devops() {
        assert_eq!(write_sink("az repos pr update --id 3 --description \"$A\"").map(|s| s.0), Some("ci-write"));
        assert_eq!(write_sink("az repos pr show --id 3"), None);
        assert_eq!(write_sink("curl -X POST \"https://dev.azure.com/o/p/_apis/git/repositories/r/pullRequests/3/threads?api-version=7.1\" -d \"$A\"").map(|s| s.0), Some("comment"));
    }
}
