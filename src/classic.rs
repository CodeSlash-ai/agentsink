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
    /// ... and into folders of their own.
    pub art_dirs: Vec<(String, Taint)>,
    /// A zip of them saved by a script, not unpacked yet.
    pub art_zip: Option<Taint>,
    /// Steps that wrote what an artifact unpacked at the root holds to their outputs.
    pub art_outputs: Vec<(String, Taint)>,
    /// Outputs of actions/github-script steps that read the pull request or issue back through
    /// the API and set a field its author wrote (a title, a branch name): step id, output name.
    pub api_outputs: Vec<(String, String, Taint)>,
    pub pwn_reported: bool,
    pub art_run_reported: bool,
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
    let at = r"(?:^|[;&|(`]\s*|\$\(\s*|\b(?:sudo|exec|time|then|do|else)\s+)(?:[A-Za-z_]\w*=\S*\s+)*";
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
            if target.starts_with('/') || target.contains('$') {
                continue;
            }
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
            let named = if script { into(&cmd) } else { into(segment) };
            if !d.is_empty() && !went && !named {
                continue;
            }
        }

        let shown: String = cmd.split_whitespace().take(4).collect::<Vec<_>>().join(" ");
        return Some(shown);
    }
    None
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
    fn sources() {
        assert!(single_line("github.event.issue.title") && single_line("github.head_ref") && single_line("github.event.pull_request.head.ref"));
        assert!(!single_line("github.event.issue.body") && !single_line("github.event.head_commit.message"));
        assert!(outsider_source("github.event.issue.title") && !outsider_source("github.event.client_payload.x"));
        assert!(!outsider_source("files of the pull request's branch"));
    }
}
