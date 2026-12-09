//! What each AI agent action reads as its prompt, what it returns, and what guards it.
//!
//! Input and output names were read from each action's own action.yml (December 2026).
//! Actions outside this list are matched by the generic entries at the end.

use crate::rx;
use crate::yaml::YMap;

pub struct AgentSpec {
    pub name: &'static str,
    pub prefixes: &'static [&'static str],
    pub prompt_inputs: &'static [&'static str],
    /// Outputs that carry model text; "*" = all.
    pub outputs: &'static [&'static str],
    /// The action itself reads the triggering issue / PR / comment.
    pub implicit_context: bool,
    /// Long-tail entry: every `with:` value that looks like a prompt is treated as one.
    pub generic: bool,
    pub kind: Kind,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Inference,
    Gemini,
    Claude,
    ClaudeBase,
    ClaudeReview,
    Codex,
    OpenCode,
    Other,
}

fn w<'a>(with: Option<&'a YMap>, key: &str) -> &'a str {
    with.and_then(|m| m.get(key)).map(|v| v.text()).unwrap_or("")
}

/// An allow-list that lets everyone through: `*`, or an expression that fills in whoever started
/// the run (the issue's author, the actor, the sender), which approves each person by naming them.
pub fn open_list(value: &str) -> bool {
    value.contains('*') || self_named(value)
}

pub fn self_named(value: &str) -> bool {
    if !value.contains("${{") {
        return false;
    }
    // a login that a condition compares is not an entry of the list: take the comparisons out
    // and see whether a login is still left as a value
    let bare = rx!(r"[\w.\[\]]+\s*[!=]=\s*(?:'[^']*'|[\w.\[\]]+)|(?:contains|startsWith|endsWith)\([^)]*\)").replace_all(value, |_| String::new());
    rx!(r"github\.(?:triggering_)?actor\b|github\.event\.(?:issue|pull_request|comment|review|discussion|sender)(?:\.user)?\.login|workflow_run\.(?:triggering_)?actor\.login").is_match(&bare)
}

impl AgentSpec {
    /// Can the agent run commands or call write APIs?
    pub fn tools(&self, with: Option<&YMap>) -> bool {
        match self.kind {
            Kind::Inference => {
                w(with, "enable-github-mcp").to_lowercase() == "true" || !w(with, "copilot-allow-tools").trim().is_empty()
            }
            _ => true,
        }
    }

    /// Reason if the action itself refuses outsiders.
    pub fn gate(&self, with: Option<&YMap>) -> Option<String> {
        match self.kind {
            Kind::Claude if !open_list(w(with, "allowed_non_write_users")) => Some(
                "claude-code-action only runs for users with write access (allowed_non_write_users is not '*')".into(),
            ),
            // `opencode github run` asks GitHub for the actor's permission on every issue, comment
            // and review event and stops unless it is admin or write (read from its source, Dec 2026)
            Kind::OpenCode => Some("the opencode action only runs for users with write access".into()),
            Kind::Codex if !open_list(w(with, "allow-users")) => {
                Some("codex-action only runs for users with write access (allow-users is not '*')".into())
            }
            _ => None,
        }
    }

    /// Reason if its tools are locked to an allow-list.
    pub fn restricted(&self, with: Option<&YMap>) -> Option<String> {
        match self.kind {
            Kind::Claude | Kind::ClaudeBase => {
                let allowed = w(with, "allowed_tools");
                let args = format!("{} {}", w(with, "claude_args"), allowed);
                if rx!(r#"--tools[= ]+(?:""|''|["']?StructuredOutput["']?)(?:\s|$)"#).is_match(&args) {
                    return Some("it is started with no tools (`--tools`)".to_string());
                }
                let tools = match rx!(r#"--allowed-?[Tt]ools[= ]+("[^"]*"|'[^']*'|\S+)"#).find(&args) {
                    Some(m) => m.get(1).unwrap_or("").to_string(),
                    None => match rx!(r"\S+").find(allowed) {
                        Some(m) => m.as_str().to_string(),
                        None => {
                            // settings that deny the shell and the file tools outright
                            let settings = w(with, "settings");
                            if let Some(deny) = rx!(r#"(?s)"deny"\s*:\s*\[(.*?)\]"#).find(settings).and_then(|m| m.get(1)) {
                                if deny.contains("\"Bash\"") && deny.contains("\"Write\"") && deny.contains("\"Edit\"") {
                                    return Some("its settings deny the shell and the file-writing tools".to_string());
                                }
                            }
                            // no allow-list, but the tools that change files are switched off and
                            // every other call still goes through the permission check
                            let off = rx!(r#"--disallowed-?[Tt]ools[= ]+("[^"]*"|'[^']*'|\S+)"#).find(&args)?.get(1)?.to_string();
                            let bypass = rx!(r"dangerously-skip-permissions|bypassPermissions").is_match(&args);
                            let all_off = rx!(r"\bWrite\b").is_match(&off) && rx!(r"\bEdit\b").is_match(&off);
                            return (all_off && !bypass)
                                .then(|| "its file-writing tools are switched off and its other tool calls need permission".to_string());
                        }
                    },
                };
                if rx!(r"\bBash(?!\()|Bash\(\*\)|Bash\(:\*\)").is_match(&tools) {
                    return None;
                }
                let shown: String = tools.trim_matches(|c| c == '"' || c == '\'').chars().take(90).collect();
                Some(format!("its tools are limited to an allow-list ({shown})"))
            }
            Kind::Codex if w(with, "sandbox") == "read-only" || w(with, "permission-profile") == ":read-only" => {
                Some("it runs in Codex's read-only sandbox".into())
            }
            Kind::Inference if w(with, "copilot-allow-tools").trim().is_empty() => {
                Some("its only tools are the read-only GitHub tools of actions/ai-inference".into())
            }
            Kind::Other if self.name == "PR-Agent" => {
                Some("PR-Agent reviews and comments; it is not given a shell or file tools".into())
            }
            Kind::Gemini => {
                // settings JSON: "tools": {"core": [...]} or the older "coreTools": [...]
                let settings = w(with, "settings");
                let list = rx!(r#"(?s)"(?:core|coreTools)"\s*:\s*\[(.*?)\]"#).find(settings)?.get(1)?.to_string();
                if rx!(r#""run_shell_command"|"write_file"|"replace"|"edit""#).is_match(&list) {
                    return None;
                }
                let shown: String = list.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(90).collect();
                Some(format!("its tools are limited to an allow-list ({shown})"))
            }
            _ => None,
        }
    }

    pub fn prompt_keys(&self, with: Option<&YMap>) -> Vec<String> {
        let Some(m) = with else { return Vec::new() };
        if self.generic {
            const GENERIC: [&str; 8] =
                ["prompt", "system-prompt", "system_prompt", "instructions", "task", "message", "query", "input"];
            m.iter().map(|(k, _)| k.clone()).filter(|k| GENERIC.contains(&k.to_lowercase().as_str())).collect()
        } else {
            self.prompt_inputs.iter().filter(|k| m.has(k)).map(|k| k.to_string()).collect()
        }
    }
}

const fn spec(
    name: &'static str,
    prefixes: &'static [&'static str],
    prompt_inputs: &'static [&'static str],
    outputs: &'static [&'static str],
    implicit_context: bool,
    generic: bool,
    kind: Kind,
) -> AgentSpec {
    AgentSpec { name, prefixes, prompt_inputs, outputs, implicit_context, generic, kind }
}

pub static SPECS: &[AgentSpec] = &[
    spec("GitHub AI Inference", &["actions/ai-inference"], &["prompt", "system-prompt", "input"], &["response"], false, false, Kind::Inference),
    spec("Gemini CLI", &["google-github-actions/run-gemini-cli", "google-gemini/gemini-cli-action"], &["prompt", "settings"], &["summary", "error"], false, false, Kind::Gemini),
    spec("Claude Code Action", &["anthropics/claude-code-action"], &["prompt", "claude_args", "settings", "direct_prompt", "custom_instructions"], &["structured_output"], true, false, Kind::Claude),
    spec("Claude Code Base Action", &["anthropics/claude-code-base-action"], &["prompt", "claude_args", "settings", "system_prompt", "append_system_prompt"], &["structured_output"], false, false, Kind::ClaudeBase),
    spec("Claude Code Security Review", &["anthropics/claude-code-security-review"], &[], &[], true, false, Kind::ClaudeReview),
    spec("OpenAI Codex Action", &["openai/codex-action"], &["prompt", "codex-args"], &["final-message"], false, false, Kind::Codex),
    spec("OpenCode", &["anomalyco/opencode/github", "sst/opencode/github"], &["prompt"], &["*"], true, false, Kind::OpenCode),
    spec("iFlow CLI", &["iflow-ai/iflow-cli-action"], &["prompt"], &["*"], false, true, Kind::Other),
    spec("OpenHands", &["all-hands-ai/openhands", "openhands/"], &["prompt"], &["*"], false, true, Kind::Other),
    spec("PR-Agent", &["qodo-ai/pr-agent", "codium-ai/pr-agent", "the-pr-agent/pr-agent", "docker://pragent/pr-agent", "docker://codiumai/pr-agent"], &["prompt"], &["*"], true, true, Kind::Other),
    spec("Qwen Code", &["qwenlm/qwen-code-action"], &["prompt"], &["*"], false, true, Kind::Other),
    spec(
        "review agent",
        &[
            "pgup-ai/jbot-review-action", "shaftoe/pi-coding-agent-action", "menil/issue-and-pr-agent-actions", "codescene-oss/pr-refactoring-agent",
            "google-labs-code/jules-invoke", "google-labs-code/jules-action", "coderabbitai/ai-pr-reviewer", "coderabbitai/openai-pr-reviewer",
            "continuedev/continue", "warpdotdev/warp-agent-action", "opendevin/opendevin", "pullfrog/pullfrog", "max-sixty/tend/claude",
        ],
        &["prompt"],
        &["*"],
        false,
        true,
        Kind::Other,
    ),
    spec("Cursor / Amp / other agent", &["sourcegraph/amp", "warpdotdev/oz-agent-action", "block/goose-action"], &["prompt"], &["*"], false, true, Kind::Other),
];

pub fn match_action(uses: &str) -> Option<&'static AgentSpec> {
    let u = uses.to_lowercase();
    SPECS.iter().find(|s| s.prefixes.iter().any(|p| u.starts_with(p)))
}

/// Agent command-line tool started on this line, if any. `claude --version` and the like start no agent.
/// Substrings one of which every agent command line contains: a cheap test before the pattern.
const CLI_WORDS: [&str; 13] =
    ["claude", "gemini", "codex", "aider", "goose", "opencode", "copilot", "cursor-agent", "amp", "qwen", "iflow", "openhands", "llm"];

pub fn cli_in(line: &str) -> Option<String> {
    static ANY: std::sync::OnceLock<crate::rx::Rx> = std::sync::OnceLock::new();
    if !ANY.get_or_init(|| crate::rx::Rx::literals(&CLI_WORDS)).is_match(line) {
        return own_agent(line);
    }
    let found = cli_scan(line);
    let Some((name, end)) = found else { return own_agent(line) };
    let rest = &line[end..];
    if rx!(r"^\s+(--version|-v|-V|--help|-h|update|upgrade|install|doctor|login|logout|mcp|config|api|auth|models|session|serve|completion|recipe\s+validate|recipe\s+list)\b").is_match(rest) {
        return None;
    }
    // subcommands of opencode that read or move a session rather than run the agent
    if name == "opencode" && rx!(r"^\s+(export|import|stats|debug|web|acp|attach|uninstall|agent\s+(?:list|create))\b").is_match(rest) {
        return None;
    }
    Some(name.to_string())
}

/// A program of the project's own that is started the way agents are: a binary held in a
/// variable named for one (`$AGENT_BIN`, `$BOT_CMD`) or run from a path, given a model and then
/// a prompt or skills. Its name as written, or None.
fn own_agent(line: &str) -> Option<String> {
    if !line.contains("--model") || !(line.contains("--skills") || line.contains("--prompt") || line.contains('<') || line.contains(" -p ")) {
        return None;
    }
    let m = rx!(r#"(?:^|[\s;&|(])"?(\$\{?[A-Z][A-Z0-9_]*(?:BIN|CMD|AGENT|CLI)[A-Z0-9_]*\}?|\./[\w./-]+)"?\s+--model\b"#).find(line)?;
    let name = m.get(1)?;
    // a script run from a path is read as a script, and a training run is no agent
    // a binary held in a variable named for a known agent is that agent
    let upper = name.to_uppercase();
    for known in ["claude", "codex", "gemini", "copilot", "opencode", "goose", "aider"] {
        if name.starts_with('$') && upper.contains(&known.to_uppercase()) {
            return Some(known.to_string());
        }
    }
    // programs that run a model and nothing else
    if rx!(r"(?i)llama|whisper|ollama|diffusion|train|bench|infer|embed|tts|transcri").is_match(name) {
        return None;
    }
    if rx!(r"\.(?:py|sh|js|ts|mjs)$").is_match(name) || !rx!(r#"--skills\b|--prompt\b|\s-p\s|<\s*"?[\w$./{]"#).is_match(&line[m.end..]) {
        return None;
    }
    Some(name.to_string())
}

/// Is this agent one the scanner knows the tools and flags of?
pub fn known_cli(name: &str) -> bool {
    !(name.starts_with('$') || name.starts_with("./"))
}

const CLI_PACKAGES: [&str; 4] = ["@anthropic-ai/claude-code", "@google/gemini-cli", "@openai/codex", "@github/copilot"];

/// First agent tool named in command position: (name as written, where it ends).
/// Command position is the start of a line, or after `|`, `;`, `&`, `(`, a backtick, `$(`, `then`,
/// `do`, `timeout N`, `npx`, `bunx`, `pnpm dlx`, `uvx`, `sudo` or `exec`.
fn cli_scan(line: &str) -> Option<(&str, usize)> {
    let b = line.as_bytes();
    let mut best: Option<(usize, usize)> = None;
    let mut consider = |start: usize, end: usize| {
        if best.map(|(s, _)| start < s).unwrap_or(true) {
            // followed by white space or the end, and not an assignment (`claude = ...`)
            let after = &line[end..];
            let ends = after.is_empty() || after.starts_with(char::is_whitespace);
            // started by its path (`./node_modules/.bin/claude`): the command begins where the path does
            let at = if start > 0 && line.as_bytes()[start - 1] == b'/' {
                line[..start].rfind(|c: char| c.is_whitespace() || matches!(c, '|' | ';' | '&' | '(' | '`')).map(|i| i + 1).unwrap_or(0)
            } else {
                start
            };
            let path_ok = at == start || rx!(r#"^"?(?:\.{1,2}/|/|\$\{?\w+\}?/|~/)[\w./${}-]*/$"#).is_match(&line[at..start]);
            if ends && path_ok && !after.trim_start().starts_with('=') && command_position(line, at) {
                best = Some((start, end));
            }
        }
    };
    for pkg in CLI_PACKAGES {
        let mut from = 0;
        while let Some(i) = line[from..].find(pkg) {
            let start = from + i;
            let mut end = start + pkg.len();
            if b.get(end) == Some(&b'@') {
                end += line[end..].find(char::is_whitespace).unwrap_or(line.len() - end);
            }
            consider(start, end);
            from = start + 1;
        }
    }
    for word in CLI_WORDS {
        let mut from = 0;
        while let Some(i) = line[from..].find(word) {
            let start = from + i;
            consider(start, start + word.len());
            from = start + 1;
        }
    }
    best.map(|(s, e)| (&line[s..e], e))
}

/// Is the byte at `pos` inside a quoted string, going by its own line? `$( )` inside double
/// quotes is code again. A line with an odd number of double quotes is part of a longer string
/// and tells nothing.
fn in_quotes(line: &str, pos: usize) -> bool {
    let from = line[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let to = line[pos..].find('\n').map(|i| pos + i).unwrap_or(line.len());
    let b = line.as_bytes();
    let unescaped = |i: usize| i == from || b[i - 1] != b'\\';
    if (from..to).filter(|i| b[*i] == b'"' && unescaped(*i)).count() % 2 == 1 {
        return false;
    }
    // quote state, and the states left behind on entering each `$(`
    let (mut single, mut double) = (false, false);
    let mut outer: Vec<(bool, usize)> = Vec::new();
    let mut depth = 0usize;
    let mut i = from;
    while i < pos {
        let c = b[i];
        if single {
            single = c != b'\'';
        } else if c == b'\\' {
            i += 1;
        } else if c == b'"' {
            double = !double;
        } else if c == b'\'' && !double {
            single = true;
        } else if c == b'$' && b.get(i + 1) == Some(&b'(') {
            outer.push((double, depth));
            double = false;
            depth = 0;
            i += 1;
        } else if c == b'(' && !double {
            depth += 1;
        } else if c == b')' && !double {
            if depth > 0 {
                depth -= 1;
            } else if let Some((d, dep)) = outer.pop() {
                double = d;
                depth = dep;
            }
        }
        i += 1;
    }
    single || double
}

fn command_position(line: &str, at: usize) -> bool {
    let before = line[..at].trim_end_matches(|c: char| c.is_whitespace() && c != '\n');
    let spaced = before.len() < at;
    if before.is_empty() || before.ends_with('\n') {
        return true;
    }
    if before.ends_with("$(") || before.ends_with('`') {
        return true;
    }
    // `echo "| claude |"`, `printf '(codex exited)'`: punctuation inside a string starts no command
    if in_quotes(line, at) {
        return false;
    }
    if before.ends_with(|c| matches!(c, '|' | ';' | '&' | '(')) {
        return true;
    }
    // a keyword or a runner, with its own flags, then the tool
    let tail_from = before.len().saturating_sub(120);
    let tail_from = (tail_from..=before.len()).find(|i| before.is_char_boundary(*i)).unwrap_or(before.len());
    let tail = &before[tail_from..];
    spaced && rx!(r"(?:\bthen|\bdo|\btimeout\s+\S+|\bnpx(?:\s+-\S+)*|\bbunx|\bpnpm\s+dlx|\buvx|\bsudo(?:\s+-\S+)*|\bexec)$").is_match(tail)
}

/// A `gh` command on this line that prints issue or pull request text, if any.
/// A `gh` command that lists issues or pull requests with their text: what it returns was written
/// by whoever opened them, whatever started this job.
/// Is some `gh` on the line a command being run, rather than one named in a sentence
/// ("Diagnose it: run `gh run view --log-failed`")?
fn gh_runs(line: &str) -> bool {
    let b = line.as_bytes();
    let hits = line.match_indices("gh").filter(|(i, _)| {
        let word_before = *i > 0 && (b[*i - 1].is_ascii_alphanumeric() || b[*i - 1] == b'_' || b[*i - 1] >= 0x80);
        !word_before && b.get(*i + 2).map(|c| c.is_ascii_whitespace()).unwrap_or(false)
    });
    hits.map(|(i, _)| i).any(|start| {
        let before = line[..start].trim_end().trim_end_matches(|c| c == '`' || c == '\'' || c == '"').trim_end();
        let last = before.rsplit(char::is_whitespace).next().unwrap_or("");
        let worded = last.chars().last().map(|c| c.is_alphabetic() || matches!(c, ',' | '.' | ':' | ')')).unwrap_or(false);
        let command_word = ["then", "do", "else", "if", "while", "sudo", "exec", "time", "xargs", "command"].contains(&last) || last.contains('=');
        !worded || command_word
    })
}

/// The rest of one command from `start`: up to an unquoted `|`, `;`, `&` or the end of the line,
/// carrying on over a backslash at the end of a line.
fn command_rest(text: &str, start: usize) -> &str {
    let b = text.as_bytes();
    let (mut i, mut quote) = (start, 0u8);
    while i < b.len() {
        let c = b[i];
        if c == b'\\' {
            i += 2;
            continue;
        }
        if quote != 0 {
            if c == quote {
                quote = 0;
            }
        } else if c == b'"' || c == b'\'' {
            quote = c;
        } else if matches!(c, b'|' | b';' | b'&' | b'\n') {
            break;
        }
        i += 1;
    }
    let mut end = i.min(b.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[start..end]
}

pub fn gh_stored(line: &str) -> Option<&'static str> {
    if (!line.contains("gh ") && !line.contains("gh\t")) || !gh_runs(line) {
        return None;
    }
    let texty = rx!(r"\b(?:body|title|comments|reviews|commits|message)\b");
    if let Some(m) = rx!(r"\bgh\s+(issue|pr)\s+list\b").find(line) {
        let rest = command_rest(line, m.end);
        let fields = rx!(r"--json[= ]\s*(\S+)").find(rest).and_then(|j| j.get(1));
        // a list narrowed to one named author or to the bot's own items is not outsider text
        // nor is a list from some other repository, named in a variable, known to be open to outsiders
        let elsewhere = rx!(r"(?:--repo|-R)[= ]\s*\S+").find(rest).map(|m| !m.as_str().to_lowercase().contains("github")).unwrap_or(false);
        // nor are pull requests that were merged: someone with write access let them in
        let own = elsewhere || rx!(r"--author[= ]|--app[= ]|--assignee[= ]|(?:^|[\s\x22'=])author:\S|--state[= ]+merged\b|\bis:merged\b").is_match(rest);
        if fields.map(|f| texty.is_match(f)).unwrap_or(false) && !own && !rest.contains("--web") {
            return Some(if m.get(1) == Some("issue") { "gh issue list" } else { "gh pr list" });
        }
    }
    if let Some(m) = rx!(r"\bgh\s+search\s+(?:issues|prs)\b").find(line) {
        let fields = rx!(r"--json[= ]\s*(\S+)").find(command_rest(line, m.end)).and_then(|j| j.get(1));
        if fields.map(|f| texty.is_match(f)).unwrap_or(false) {
            return Some("gh search");
        }
    }
    if let Some(m) = rx!(r"\bgh\s+api\s+graphql\b").find(line) {
        let rest = command_rest(line, m.end);
        if rx!(r"\b(?:discussions|issues|pullRequests)\b").is_match(rest) && rx!(r"\b(?:body|title|bodyText)\b").is_match(rest) && !rest.contains("mutation") {
            return Some("gh api graphql");
        }
    }
    if let Some(m) = rx!(r"\bgh\s+api\b").find(line) {
        let rest = command_rest(line, m.end);
        let reads = rx!(r"/(?:issues|pulls)(?:/comments)?(?=[\s\x22'?]|$)").is_match(rest);
        let writes = rx!(r"(?:-X|--method)[= ]\s*(?i:post|patch|put|delete)|\s(?:-f|-F|--field|--raw-field|--input)\b").is_match(rest);
        let filter = rx!(r"(?:--jq|-q)[= ]\s*(\x22[^\x22]*\x22|'[^']*'|\S+)").find(rest).and_then(|j| j.get(1));
        if reads && !writes && filter.map(|f| texty.is_match(f)).unwrap_or(true) {
            return Some("gh api");
        }
    }
    None
}

pub fn gh_fetch(line: &str) -> Option<&'static str> {
    if (!line.contains("gh ") && !line.contains("gh\t")) || !gh_runs(line) {
        return None;
    }
    let texty = rx!(r"\b(?:body|title|comments|reviews|commits|message|patch|content)\b");
    if let Some(m) = rx!(r"\bgh\s+(issue|pr)\s+view\b([^|;&\n]*)").find(line) {
        let rest = m.get(2).unwrap_or("");
        let fields = rx!(r"--json[= ]\s*(\S+)").find(rest).and_then(|j| j.get(1));
        if fields.map(|f| texty.is_match(f)).unwrap_or(true) && !rest.contains("--web") {
            return Some(if m.get(1) == Some("issue") { "gh issue view" } else { "gh pr view" });
        }
    }
    if rx!(r"\bgh\s+pr\s+diff\b").is_match(line) {
        return Some("gh pr diff");
    }
    // logs of a run that executed a pull request's code hold whatever that code printed
    if rx!(r"\bgh\s+run\s+view\b[^|;&\n]*--log|\bgh\s+run\s+download\b").is_match(line) {
        return Some("gh run view --log");
    }
    if let Some(m) = rx!(r"\bgh\s+api\b([^|;&\n]*)").find(line) {
        let rest = m.get(1).unwrap_or("");
        let reads = rx!(r"/(?:issues|pulls)/[^\s/]+(?:/(?:comments|reviews|commits|files))?(?=[\s\x22']|$)|/(?:issues|pulls)/comments/").is_match(rest);
        let writes = rx!(r"(?:-X|--method)[= ]\s*(?i:post|patch|put|delete)|\s(?:-f|-F|--field|--raw-field|--input)\b").is_match(rest);
        let filter = rx!(r"(?:--jq|-q)[= ]\s*(\x22[^\x22]*\x22|'[^']*'|\S+)").find(rest).and_then(|j| j.get(1));
        if reads && !writes && filter.map(|f| texty.is_match(f)).unwrap_or(true) {
            return Some("gh api");
        }
    }
    None
}

/// Tools a Claude Code command line switches off outright (`--disallowedTools`): the shell and
/// the file-writing tools. A denial holds whatever settings the checked-out files bring along.
pub fn cli_denied(cli: &str, text: &str) -> Option<String> {
    let cli = cli.trim_matches('`');
    // opencode told to ignore the project's own configuration, with an agent that may only read
    if cli == "opencode" && text.contains("OPENCODE_DISABLE_PROJECT_CONFIG") {
        return opencode_read_only(text);
    }
    if cli != "claude" {
        return None;
    }
    // servers of its own, or checks switched off: what it can reach is not what the lists say
    if cli_unsafe(text) || rx!(r"--mcp-config\b|--permission-mode[= ]+bypassPermissions|--agents\b|--plugin-dir\b").is_match(text) {
        return None;
    }
    // `--tools` names the only built-in tools there are: a list without the shell and the
    // file-writing tools leaves the agent reading
    if let Some(m) = rx!(r#"--tools[= ]+("[^"$]*"|'[^'$]*'|[\w,]+)(?:\s|$)"#).find(text) {
        let list = m.get(1).unwrap_or("");
        if !rx!(r"\b(?:Bash|Write|Edit|MultiEdit|NotebookEdit|Task|Agent)\b|\*").is_match(list) && !rx!(r"--mcp-config\b").is_match(text) {
            let shown = list.trim_matches(|c| c == '"' || c == '\'');
            return Some(if shown.is_empty() { "it is started with no tools (`--tools`)".to_string() } else { format!("the only tools it is started with ({shown}) read files") });
        }
    }
    if !text.contains("isallowed") {
        return None;
    }
    let off: String = rx!(r#"--disallowed-?[Tt]ools[= ]+("[^"]*"|'[^']*'|\S+)"#).find_all(text).iter().filter_map(|m| m.get(1)).collect::<Vec<_>>().join(" ");
    let all_off = rx!(r"\bBash\b(?!\()").is_match(&off) && rx!(r"\bWrite\b(?!\()").is_match(&off) && rx!(r"\bEdit\b(?!\()").is_match(&off);
    all_off.then(|| "its shell and file-writing tools are switched off on the command line (`--disallowedTools`)".to_string())
}

/// An opencode agent of the workflow's own whose rules deny everything and then allow reading back.
fn opencode_read_only(text: &str) -> Option<String> {
    (rx!(r#"action:\s*['"]\*['"],\s*resource:\s*['"]\*['"],\s*effect:\s*['"]deny['"]"#).is_match(text)
        && !rx!(r#"action:\s*['"](?:\*|bash|edit|write|patch|webfetch|task)['"],[^}\n]*effect:\s*['"]allow['"]"#).is_match(text))
    .then(|| "its opencode agent is defined with every permission denied except reading files".to_string())
}

/// Does this Codex configuration define the permission profile `name` as one that only reads
/// files and has no network? (`[permissions.<name>.filesystem]`, `[permissions.<name>.network]`.)
pub fn codex_profile_read_only(toml: &str, name: &str) -> bool {
    let head = format!("[permissions.{name}.");
    if !toml.contains(&head) {
        return false;
    }
    let (mut inside, mut network_off, mut writes) = ("", false, false);
    for line in toml.lines().map(|l| l.trim()) {
        if line.starts_with('[') {
            inside = if line.starts_with(&head) { &line[head.len()..] } else { "" };
            // the profile's own table, where the parts may be written inline
            if line.starts_with(&format!("[permissions.{name}]")) {
                inside = "filesystem";
            }
            continue;
        }
        if rx!(r#"=\s*"(?!read"|deny"|none")[\w-]+""#).is_match(line) && (inside.starts_with("filesystem") || line.contains("filesystem")) {
            writes = true;
        }
        if inside.starts_with("network") && rx!(r"^enabled\s*=\s*false").is_match(line) {
            network_off = true;
        }
    }
    network_off && !writes
}

/// Shell commands that only read: the ones a scoped `Bash(...)` entry may name and still leave
/// the agent unable to act. Anything not on this list is taken to act.
fn reads_only(pat: &str) -> bool {
    rx!(concat!(
        r"^(?:ls|cat|head|tail|wc|grep|rg|strings|file|stat|jq|sort|uniq|tree|pwd|date|diff|cut|basename|dirname)(?:\s|:|\*|$)",
        r"|^git\s+(?:log|show|diff|status|blame|ls-files|ls-tree|rev-parse|describe|cat-file|merge-base|shortlog)(?:\s|:|\*|$)",
        r"|^gh\s+(?:issue|pr)\s+(?:view|list|diff|checks|status)(?:\s|:|\*|$)",
        r"|^gh\s+search\s+\w+|^gh\s+run\s+(?:view|list)(?:\s|:|\*|$)|^gh\s+release\s+(?:view|list)(?:\s|:|\*|$)|^gh\s+label\s+list(?:\s|:|\*|$)"
    ))
    .is_match(pat.trim())
}

/// Entries of a Claude Code tool allow-list that let the agent run a command of its choosing or
/// change files: a bare `Bash`, `Write` or `Edit`, a wildcard, a sub-agent, or a shell pattern
/// for anything but a command known to only read.
fn allow_list_acts(all: &str) -> bool {
    let scoped = rx!(r"\b(\w+)\(([^)]*)\)");
    let rest = scoped.replace_all(all, |_| String::new());
    if rx!(r"\b(?:Bash|Write|Edit|MultiEdit|NotebookEdit|Task|Agent)\b|\*").is_match(&rest) {
        return true;
    }
    scoped.find_all(all).iter().any(|m| {
        let (tool, pat) = (m.get(1).unwrap_or(""), m.get(2).unwrap_or("").trim());
        match tool {
            "Write" | "Edit" | "MultiEdit" | "NotebookEdit" | "Task" | "Agent" => true,
            "Bash" => !reads_only(pat),
            _ => false,
        }
    })
}

/// The tool allow-list of one Claude Code command: everything from `--allowedTools` to the next
/// flag, quoted or not.
fn allowed_tools(text: &str) -> Option<String> {
    let lists: Vec<String> = rx!(r#"--allowed-?[Tt]ools[= ]+((?:"[^"]*"|'[^']*'|[^\s-][^\s]*)(?:\s+(?!-)(?:"[^"]*"|'[^']*'|[^\s]+))*)"#)
        .find_all(text)
        .iter()
        .filter_map(|m| m.get(1).map(|s| s.to_string()))
        .collect();
    (!lists.is_empty()).then(|| lists.join(" "))
}

/// An agent command that cannot go and read issues or pull requests by itself: its permission
/// checks are on, it has no MCP servers, and its tool list holds only commands that read, none
/// of them `gh` and none of them the web.
pub fn cannot_fetch(cli: &str, text: &str) -> bool {
    if cli.trim_matches('`') != "claude" || cli_unsafe(text) {
        return false;
    }
    if rx!(r"--permission-mode\b|--mcp-config\b|--settings\b|--agents\b|--plugin-dir\b").is_match(text) {
        return false;
    }
    let Some(all) = allowed_tools(text) else { return false };
    !all.contains('$') && !all.contains("mcp__") && !allow_list_acts(&all) && !rx!(r"\bgh\b|WebFetch|WebSearch").is_match(&all)
}

/// Why an agent command, as started in `text`, cannot run commands or change files, and by how
/// many levels that lowers a finding (2: it has no such tools at all; 1: a narrower set).
/// `settings` is what the repository's own agent settings files say, when there are any.
/// `program`: the text is a Python or JavaScript program, where flags are list items and only
/// what is spelled out counts (nothing is concluded from a flag that is not there).
/// None when the command is given such tools, or when its flags come from somewhere unreadable.
pub fn cli_limits(cli: &str, text: &str, settings: &str, program: bool) -> Option<(i32, String)> {
    let cli = cli.trim_matches('`');
    if cli_unsafe(text) {
        return None;
    }
    // `["--sandbox", "read-only"]` reads like `--sandbox read-only`
    let listed;
    let text = if program {
        listed = rx!(r#"["'`]\s*,\s*["'`]"#).replace_all(text, |_| " ".to_string());
        listed.as_str()
    } else {
        text
    };
    // flags held in a variable the script does not spell out: unknown
    let whole = text.replace("\\\n", " ");
    let hidden = whole.lines().any(|l| {
        l.contains(cli) && (rx!(r"\$\{\{\s*(?:inputs|vars|matrix|env)\.\w*(?i:arg|flag|opt|tool|param|extra)").is_match(l)) || l.contains(cli) && rx!(r#"\$\{?\w*(?i:ARGS|FLAGS|OPTS|OPTIONS|EXTRA|PARAMS)\w*(?:\[@\])?\}?"#).is_match(l)
    });
    match cli {
        "claude" => {
            if let Some(why) = cli_denied(cli, text) {
                return Some((1, why));
            }
            if rx!(r"--permission-mode[= ]+(?:acceptEdits|bypassPermissions|auto|dontAsk)|--mcp-config\b|--agents\b|--plugin-dir\b").is_match(text) {
                return None;
            }
            // settings given in a file, or inline ones that grant something, may open tools up
            if let Some(m) = rx!(r#"--settings[= ]+('[^']*'|\S+)"#).find(text) {
                let v = m.get(1).unwrap_or("");
                // only settings that take away: every key has to be one known to
                let keys_ok = rx!(r#""([A-Za-z]+)"\s*:"#).find_all(v).iter().all(|k| {
                    matches!(k.get(1).unwrap_or(""), "permissions" | "deny" | "attribution" | "commit" | "pr" | "includeCoAuthoredBy" | "sandbox" | "network" | "allowedDomains" | "blockReadsOutsideWorkingDirectories" | "blockWritesOutsideWorkingDirectories")
                });
                if !v.starts_with("'{") || !keys_ok {
                    return None;
                }
            }
            if rx!(r#""(?:allow|defaultMode|permissions)""#).is_match(settings) {
                return None; // the repository's settings may grant tools
            }
            if rx!(r#"--tools[= ]+(?:""|''|["']?StructuredOutput["']?)(?:\s|$)"#).is_match(text) {
                return Some((2, "it is started with no tools (`--tools`)".to_string()));
            }
            let allowed: Vec<String> = allowed_tools(text).into_iter().collect();
            if allowed.is_empty() {
                if program || hidden || rx!(r"--tools\b").is_match(text) {
                    return None;
                }
                return Some((1, "it is started without any tool grant: non-interactive Claude Code can read files, but its shell and file-writing tools are refused".to_string()));
            }
            let all = allowed.join(" ");
            if all.contains('$') || allow_list_acts(&all) {
                return None;
            }
            let shown: String = all.trim_matches(|c| c == '"' || c == '\'').chars().take(90).collect();
            if all.contains("Bash(") {
                return Some((1, format!("its shell is limited to a fixed list of commands that read ({shown}) and it has no file-writing tools")));
            }
            Some((if all.contains("mcp__") { 1 } else { 2 }, format!("the tools it is allowed ({shown}) do not run commands or change files")))
        }
        "copilot" => {
            if hidden || rx!(r"--allow-all|--allow-tool|--yolo\b").is_match(text) {
                return None;
            }
            Some((2, "the Copilot CLI is started without `--allow-tool` or `--allow-all-tools`, so it cannot run tools".to_string()))
        }
        "codex" => {
            let widened = rx!(r"--full-auto|--yolo\b|workspace-write|danger-full-access|sandbox_mode").is_match(text) || rx!(r"(?:--sandbox|\s-s)[= ]").find_all(text).len() > 1;
            if !widened && rx!(r"(?:--sandbox|-s)[= ]+read-only|--disable\s+shell_tool").is_match(text) {
                return Some((1, "Codex is started in its read-only sandbox".to_string()));
            }
            if program || hidden || rx!(r"--full-auto|--yolo\b|workspace-write|sandbox_mode|--add-dir\b|approval_policy").is_match(text) {
                return None;
            }
            Some((1, "Codex runs commands in its read-only sandbox unless told otherwise: no writes and no network".to_string()))
        }
        "opencode" => {
            // a permission set (OPENCODE_PERMISSION, or the `permission` part of its config) that
            // denies file edits and denies the shell, or limits it to a list
            let no_edit = rx!(r#"["']?edit["']?\s*:\s*["']deny["']"#).is_match(text);
            let shell = rx!(r#"(?s)["']?bash["']?\s*:\s*(?:["']deny["']|\{([^}]*)\})"#).find(text);
            let no_shell = shell.as_ref().map(|m| match m.get(1) {
                None => true,
                Some(list) if list.is_empty() => true,
                Some(list) => {
                    // everything denied, then only commands known to read allowed back
                    rx!(r#"["']\*["']\s*:\s*["']deny["']"#).is_match(list)
                        && rx!(r#"["']([^"']+)["']\s*:\s*["'](?:allow|ask)["']"#).find_all(list).iter().all(|m| reads_only(m.get(1).unwrap_or("").trim_end_matches('*').trim()))
                }
            });
            // one permission set only: a second one (per agent) may give the shell back
            let no_shell = if rx!(r#"["']?bash["']?\s*:"#).find_all(text).len() > 1 || rx!(r#"["']\*["']\s*:\s*["']allow["']"#).is_match(text) { Some(false) } else { no_shell };
            if no_edit && no_shell == Some(true) {
                return Some((1, "opencode is started with file edits denied and its shell denied or limited to a list of commands that read".to_string()));
            }
            opencode_read_only(text).map(|why| (1, why))
        }
        _ => None,
    }
}

pub fn cli_unsafe(script: &str) -> bool {
    if !["dangerously", "yolo", "danger-full-access", "allow-all-tools"].iter().any(|w| script.contains(w)) {
        return false;
    }
    let flag = rx!(r"--dangerously-skip-permissions|--yolo\b|--dangerously-bypass-approvals-and-sandbox|danger-full-access|--allow-all-tools|--approval-mode[= ]yolo");
    // a flag named in a comment is not on the command line
    script.lines().any(|l| !l.trim_start().starts_with('#') && flag.is_match(l))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gh_commands_that_print_outsider_text() {
        let cases: &[(&str, Option<&str>)] = &[
            ("gh issue view 3", Some("gh issue view")),
            ("gh issue view \"$N\" --json title,body > issue.json", Some("gh issue view")),
            ("gh pr view $PR --json number,state", None),
            ("gh pr view $PR --web", None),
            ("gh pr diff \"$PR\" > pr.diff", Some("gh pr diff")),
            ("gh api repos/o/r/issues/3/comments", Some("gh api")),
            ("gh api repos/o/r/issues/3 --jq '.type.name'", None),
            ("gh api repos/o/r/pulls/3 --jq .body", Some("gh api")),
            ("gh api repos/o/r/issues/3/comments -f body=hello", None),
            ("gh api -X POST repos/o/r/issues/3/labels", None),
            ("gh api repos/o/r/releases/latest", None),
        ];
        for (line, want) in cases {
            assert_eq!(gh_fetch(line), *want, "{line}");
        }
    }

    #[test]
    fn cli_detection() {
        let cases: &[(&str, Option<&str>)] = &[
            ("claude -p \"hi\"", Some("claude")),
            ("RESULT=$(gemini -p \"$X\")", Some("gemini")),
            ("npx -y @openai/codex exec foo", Some("@openai/codex")),
            ("timeout 60 claude -p x", Some("claude")),
            ("npm install -g @anthropic-ai/claude-code", None),
            ("echo claude is nice", None),
            ("CLAUDE=1", None),
            ("claude --version", None),
            ("version=\"$(codex --version)\"", None),
        ];
        for (line, want) in cases {
            assert_eq!(cli_in(line).as_deref(), *want, "{line}");
        }
    }
}

/// A model called over HTTP from a shell line (`curl https://api.groq.com/...`): no tools, but
/// what comes back is the model's answer.
pub fn model_api_in(text: &str) -> bool {
    if !["curl", "wget", "http", "xh "].iter().any(|w| text.contains(w)) {
        return false;
    }
    // every address below contains one of these
    const HOSTS: [&str; 16] = [
        "api.", "googleapis", "models.github", "models.inference", "openrouter", "dashscope", "bigmodel", "/completions",
        "/v1/messages", "/v1/responses", "generateContent", "/api/generate", "/api/chat", "chat/completions", "together", "cohere",
    ];
    if !HOSTS.iter().any(|w| text.contains(w)) {
        return false;
    }
    if !rx!(r"\b(?:curl|wget|http|https|xh)\b").is_match(text) {
        return false;
    }
    const NAMED: [&str; 16] = [
        "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "models.github.ai",
        "models.inference.ai.azure.com", "openrouter.ai/api", "api.groq.com", "api.deepseek.com", "api.mistral.ai",
        "api.perplexity.ai", "api.x.ai", "api.fireworks.ai", "dashscope.aliyuncs.com", "api.cerebras.ai",
        "open.bigmodel.cn", "/v1/chat/completions",
    ];
    NAMED.iter().any(|w| text.contains(w))
        || (["api.together", "api.cohere", "/chat/completions", "/v1/messages", "/v1/responses", "/v1/completions", ":generateContent", "/api/generate", "/api/chat"]
            .iter()
            .any(|w| text.contains(w))
            && rx!(concat!(
                r"api\.together\.(?:xyz|ai)|api\.cohere\.(?:ai|com)",
                r"|/chat/completions\b|/v1/messages\b|/v1/responses\b|/v1/completions\b|:generateContent\b|/api/generate\b|/api/chat\b"
            ))
            .is_match(text))
}

