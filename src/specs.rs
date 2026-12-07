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
    Other,
}

fn w<'a>(with: Option<&'a YMap>, key: &str) -> &'a str {
    with.and_then(|m| m.get(key)).map(|v| v.text()).unwrap_or("")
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
            Kind::Claude if !w(with, "allowed_non_write_users").contains('*') => Some(
                "claude-code-action only runs for users with write access (allowed_non_write_users is not '*')".into(),
            ),
            Kind::Codex if !w(with, "allow-users").contains('*') => {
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
                let tools = match rx!(r#"--allowed-?[Tt]ools[= ]+("[^"]*"|'[^']*'|\S+)"#).find(&args) {
                    Some(m) => m.get(1).unwrap_or("").to_string(),
                    None => rx!(r"\S+").find(allowed)?.as_str().to_string(),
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
    spec("iFlow CLI", &["iflow-ai/iflow-cli-action"], &["prompt"], &["*"], false, true, Kind::Other),
    spec("OpenHands", &["all-hands-ai/openhands", "openhands/"], &["prompt"], &["*"], false, true, Kind::Other),
    spec("PR-Agent", &["qodo-ai/pr-agent", "codium-ai/pr-agent"], &["prompt"], &["*"], true, true, Kind::Other),
    spec("Qwen Code", &["qwenlm/qwen-code-action"], &["prompt"], &["*"], false, true, Kind::Other),
    spec("Cursor / Amp / other agent", &["sourcegraph/amp", "warpdotdev/oz-agent-action", "block/goose-action"], &["prompt"], &["*"], false, true, Kind::Other),
];

pub fn match_action(uses: &str) -> Option<&'static AgentSpec> {
    let u = uses.to_lowercase();
    SPECS.iter().find(|s| s.prefixes.iter().any(|p| u.starts_with(p)))
}

/// Agent command-line tool started on this line, if any. `claude --version` and the like start no agent.
pub fn cli_in(line: &str) -> Option<String> {
    let m = rx!(concat!(
        r"(?m)(?:^|[|;&(`]|\$\(|\bthen\b|\bdo\b|\btimeout\s+\S+|\bnpx(?:\s+-\S+)*|\bbunx|\bpnpm\s+dlx|\buvx|\bsudo(?:\s+-\S+)*|\bexec)\s*",
        r"((?:@anthropic-ai/claude-code|@google/gemini-cli|@openai/codex|@github/copilot)(?:@\S+)?",
        r"|(?:claude|gemini|codex|aider|goose|opencode|copilot|cursor-agent|amp|qwen|iflow|openhands|llm))(?=\s|$)(?!\s*=)"
    ))
    .find(line)?;
    let rest = &line[m.end..];
    if rx!(r"^\s+(--version|-v|-V|--help|-h|update|upgrade|install|doctor|login|logout|mcp|config)\b").is_match(rest) {
        return None;
    }
    m.get(1).map(|s| s.to_string())
}

pub fn cli_unsafe(script: &str) -> bool {
    rx!(r"--dangerously-skip-permissions|--yolo\b|--dangerously-bypass-approvals-and-sandbox|danger-full-access|--allow-all-tools|--approval-mode[= ]yolo")
        .is_match(script)
}

#[cfg(test)]
mod tests {
    use super::*;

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
