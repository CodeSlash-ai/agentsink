//! Configuration rules (AWI101 and up): how an agent step is set up, whether or not a path from
//! attacker text to it was found. They are rated medium at most, so they never fail a scan at the
//! default `--fail-on high`.

use crate::engine::{Analyzer, Ctx, JobCtx};
use crate::model::{Finding, Hop};
use crate::yaml::Y;
use crate::{expr, rx, specs};

/// One agent step of a job: where it is, what it is called, and everything written in it.
struct Site<'a> {
    line: usize,
    name: String,
    step: &'a Y,
    text: String,
}

fn step_line(st: &Y) -> usize {
    [st.get("uses").line(), st.get("run").line(), st.line()].into_iter().find(|l| *l > 0).unwrap_or(0)
}

fn sites<'a>(steps: &'a [Y]) -> Vec<Site<'a>> {
    let mut out = Vec::new();
    for st in steps {
        let uses = st.get("uses").text();
        let name = if let Some(spec) = specs::match_action(uses) {
            Some(spec.name.to_string())
        } else {
            st.get("run").text().lines().filter(|l| !l.trim_start().starts_with('#')).find_map(specs::cli_in).map(|c| format!("`{c}`"))
        };
        if let Some(name) = name {
            let mut parts = Vec::new();
            st.strings(&mut parts);
            out.push(Site { line: step_line(st), name, step: st, text: parts.join("\n") });
        }
    }
    out
}

struct Out<'a> {
    an: &'a Analyzer,
    file: &'a str,
}

impl Out<'_> {
    fn add(&self, rule: &'static str, severity: &'static str, title: &str, line: usize, message: String, fix: &str) {
        if line == 0 {
            return;
        }
        self.an.keep(Finding {
            rule,
            severity,
            title: title.to_string(),
            file: self.file.to_string(),
            line,
            message: message.clone(),
            path: vec![Hop { text: message, file: self.file.to_string(), line }],
            fix: fix.to_string(),
            source: "configuration".to_string(),
            notes: Vec::new(),
            suppressed: None,
            confidence: "high",
            order: self.an.origin.get(),
            first: (0, 0),
            anchor: String::new(),
        });
    }
}

/// An agent that handles a dependency bot's pull requests and whose job can approve or merge on
/// what it says. The bot is trusted, but the body of its pull request quotes release notes,
/// changelogs and commit lists written by the upstream projects: third-party text with a say in
/// what gets merged.
fn upstream_text(an: &Analyzer, job: &Y, wf: &Y, cx: &Ctx, found: &[Site]) {
    let mut parts = Vec::new();
    job.strings(&mut parts);
    let text = parts.join("\n");
    let has_needs = !job.get("needs").text().is_empty() || job.get("needs").as_seq().is_some();
    if !(text.contains("dependabot") || text.contains("renovate")) && !has_needs {
        return;
    }
    // the bot has to be what the job is for, and the approve or merge has to be a command, not a
    // word in a list of things the agent may not do
    let text: String = text.lines().filter(|l| !rx!(r"(?i)disallowed").is_match(l)).collect::<Vec<_>>().join("\n");
    let bot = rx!(concat!(
        r"==\s*'(?:dependabot|renovate)\[bot\]'|allowed_bots:[^\n]*(?:dependabot|renovate)|--author[= ]+['\x22]?app/(?:dependabot|renovate)[\w-]*",
        r"|startsWith\([^)]*'(?:dependabot|renovate)/|dependabot/fetch-metadata"
    ))
    .find(&text);
    let acts = rx!(concat!(
        r"\bgh\s+pr\s+review\b[^\n]*--approve|\bgh\s+pr\s+merge\b|event:\s*['\x22]?APPROVE|event=APPROVE",
        r"|pulls\.merge\b|enablePullRequestAutoMerge"
    ))
    .find(&text);
    // the approve or merge may sit in a later job that reads this one's verdict
    let mut all = Vec::new();
    wf.get("jobs").strings(&mut all);
    let whole: String = all.join("\n").lines().filter(|l| !rx!(r"(?i)disallowed").is_match(l)).collect::<Vec<_>>().join("\n");
    let later = if acts.is_none() && whole.contains("needs.") {
        rx!(r"\bgh\s+pr\s+review\b[^\n]*--approve|\bgh\s+pr\s+merge\b|event:\s*['\x22]?APPROVE|event=APPROVE|pulls\.merge\b|enablePullRequestAutoMerge").find(&whole)
    } else {
        None
    };
    let acts = acts.or(later);
    // the job that picks the bot's pull requests may be an earlier one that this job needs
    let bot = bot.or_else(|| {
        has_needs
            .then(|| rx!(r"--author[= ]+['\x22]?app/(?:dependabot|renovate)[\w-]*|==\s*'(?:dependabot|renovate)\[bot\]'").find(&whole))
            .flatten()
    });
    let (Some(bot), Some(acts)) = (bot, acts) else { return };
    let Some(site) = found.first() else { return };
    if site.line == 0 {
        return;
    }
    let message = format!(
        "{} reads the pull requests of `{}`, whose text quotes release notes and changelogs written by the upstream projects, and this job can act on its verdict (`{}`).",
        site.name,
        bot.as_str(),
        acts.as_str().split_whitespace().collect::<Vec<_>>().join(" ")
    );
    an.keep(Finding {
        rule: "AWI001",
        severity: "medium",
        title: "Untrusted text reaches an AI agent that can act".to_string(),
        file: cx.file.clone(),
        line: site.line,
        message: message.clone(),
        path: vec![
            Hop { text: "a dependency update's pull request carries release notes, changelogs and commit lists from the upstream project".to_string(), file: cx.file.clone(), line: site.line },
            Hop { text: message, file: cx.file.clone(), line: site.line },
        ],
        fix: "Let the agent comment only, and keep approving and merging to a rule that does not read free text (version range, passing checks, a list of allowed packages).".to_string(),
        source: "release notes and changelogs quoted in a dependency bot's pull request".to_string(),
        notes: vec!["It takes a hostile or compromised upstream release to use this; the bot itself is not the author of that text.".to_string()],
        suppressed: None,
        confidence: "medium",
        order: an.origin.get(),
        first: (0, 0),
        anchor: String::new(),
    });
}

/// Flags and inputs that switch an agent's permission checks off.
fn unchecked(text: &str) -> Option<String> {
    let m = rx!(concat!(
        r"--dangerously-skip-permissions|--permission-mode[= ]bypassPermissions|bypassPermissions|\bBash\(\*\)|--yolo\b",
        r"|--approval-mode[= ](?:yolo|auto_edit)|--sandbox=false|--dangerously-bypass-approvals-and-sandbox|--full-auto\b",
        r"|danger-full-access|--allow-all-tools|--no-sandbox\b|--yes-always\b|\bGOOSE_MODE[=:]\s*auto\b|\bopencode\s+run\b[^\n]*--auto\b",
        r"|\baider\b[^\n]*\s--yes\b|safety-strategy:\s*unsafe|approval_policy:\s*never|full_auto:\s*true"
    ))
    .find(text)?;
    Some(m.as_str().split_whitespace().collect::<Vec<_>>().join(" "))
}

pub fn check(an: &Analyzer, job: &Y, wf: &Y, cx: &Ctx, jc: &JobCtx) {
    let Some(steps) = job.get("steps").as_seq() else { return };
    let found = sites(steps);
    if found.is_empty() {
        return;
    }
    let out = Out { an, file: &cx.file };
    upstream_text(an, job, wf, cx, &found);
    let outsider = cx.triggers.iter().any(|(k, _)| expr::is_external(k));
    let gated = cx.guard.is_some();
    let trig = |name: &str| cx.triggers.iter().any(|(k, _)| k == name);

    for s in &found {
        let with = s.step.get("with");
        let uses = s.step.get("uses").text();
        // values only: the same words in a step's name or a comment mean nothing
        let mut settings = String::new();
        if let Some(m) = with.as_map() {
            for (k, v) in m.iter() {
                settings.push_str(&format!("{k}: {}\n", v.text()));
            }
        }
        settings.push_str(s.step.get("run").text());
        if let Some(m) = s.step.get("env").as_map() {
            for (k, v) in m.iter() {
                settings.push_str(&format!("\n{k}: {}", v.text()));
            }
        }

        if let Some(flag) = unchecked(&settings) {
            out.add(
                "AWI101",
                "medium",
                "AI agent runs with its permission checks off",
                s.line,
                format!("{} is started with `{flag}`: it will run any command or edit the agent decides on without asking.", s.name),
                "Give the agent an allow-list of the tools it needs instead of switching the checks off.",
            );
        }

        let open = ["allowed_non_write_users", "allowed_bots", "allow-users", "allow-bots"]
            .iter()
            .find(|k| with.get(k).text().contains('*'))
            .map(|k| format!("`{k}: \"*\"`"));
        let named = ["allowed_non_write_users", "allow-users"].iter().find(|k| specs::self_named(with.get(k).text())).copied();
        // on pull_request alone a fork's run has no secrets; behind a check on the job it is a narrower door
        let fork_only = cx.triggers.iter().all(|(k, _)| !expr::is_external(k) || k == "pull_request");
        let behind = gated || cx.soft.is_some() || cx.needs_label.is_some() || !job.get("environment").text().is_empty();
        if let (None, Some(k), false) = (&open, named, fork_only) {
            out.add(
                "AWI102",
                if behind { "low" } else { "medium" },
                "Allow-list names whoever started the run",
                s.line,
                format!("{} has `{k}` filled in from the event with whoever started the run, so its own check on that person passes for them.", s.name),
                "List the users that may start the agent by name, or leave the setting out.",
            );
        }
        if let Some(what) = open {
            out.add(
                "AWI102",
                "medium",
                "AI agent is open to every user",
                s.line,
                format!("{} is set to {what}, so its own check on who started the run lets everyone through.", s.name),
                "List the users or bots that may start the agent, or leave the setting out.",
            );
        }

        if !uses.is_empty() && !uses.starts_with("./") && !uses.starts_with("docker://") {
            let reference = uses.rsplit_once('@').map(|(_, r)| r).unwrap_or("");
            let pinned = reference.len() == 40 && reference.chars().all(|c| c.is_ascii_hexdigit());
            if !pinned {
                let moving = reference.is_empty() || ["main", "master", "head", "latest", "beta", "dev"].contains(&reference.to_lowercase().as_str());
                out.add(
                    "AWI103",
                    if moving { "medium" } else { "low" },
                    "AI agent action is not pinned to a commit",
                    s.line,
                    if moving {
                        format!("`{uses}` follows a branch or moving tag: whoever can push there changes what runs with this job's token and secrets.")
                    } else {
                        format!("`{uses}` is pinned to a tag, which its owner can move; a full commit SHA cannot change.")
                    },
                    "Pin the action to a full commit SHA.",
                );
            }
        }

        if s.text.contains("mcp") || s.text.contains("modelcontextprotocol") {
            let hit = rx!(r"\b(?:npx(?:\s+-\S+)*|uvx|pipx\s+run)\s+((?:@[\w.-]+/)?[\w.-]+)(@[\w.^~-]+)?")
                .find_all(&s.text)
                .into_iter()
                .find(|m| m.get(1).map(|p| p.contains("mcp") || p.contains("modelcontextprotocol")).unwrap_or(false));
            if let Some(m) = hit {
                let version = m.get(2).unwrap_or("");
                if version.is_empty() || ["@latest", "@main", "@master", "@next"].contains(&version) {
                    out.add(
                        "AWI106",
                        "medium",
                        "MCP server is fetched without a fixed version",
                        s.line,
                        format!("The agent's MCP server `{}` is downloaded at run time with no exact version: a new release runs here unreviewed, with the agent's token.", m.get(1).unwrap_or("")),
                        "Pin the package to an exact version.",
                    );
                }
            }
        }
    }

    let first = &found[0];
    let job_if = job.get("if").text();
    if rx!(r"(?:endsWith|contains)\(\s*github\.(?:actor|triggering_actor|event\.sender\.login)\s*,\s*'\[bot\]'\s*\)").is_match(job_if)
        && !rx!(r"!\s*(?:endsWith|contains)\(").is_match(job_if)
    {
        out.add(
            "AWI102",
            "medium",
            "AI agent is open to every user",
            job.get("if").line().max(first.line),
            "The job trusts any account whose name ends in `[bot]`; anyone can register an app with such a name.".to_string(),
            "Compare the actor with the exact bot names you expect.",
        );
    }

    if outsider && !gated {
        let broad = jc.implicit_perms || jc.writes.iter().any(|w| ["everything", "contents", "actions", "packages"].contains(&w.as_str()));
        let blanked = rx!(r#"(?:GITHUB_TOKEN|GH_TOKEN):\s*(?:''|""|$)"#).is_match(&first.text);
        if broad && !blanked {
            let what = if jc.implicit_perms {
                "has no `permissions:` block, so its token has the repository's default access".to_string()
            } else {
                format!("gives its token write access to {}", jc.writes.join(", "))
            };
            out.add(
                "AWI104",
                "low",
                "AI agent job has a broad token on a trigger outsiders can fire",
                first.line,
                format!("The job that runs {} {what}.", first.name),
                "Add a `permissions:` block with only what the agent needs; keep `contents` read-only where you can.",
            );
        }
        let firewall = job.get("runs-on").text().contains("firewall")
            || steps.iter().any(|st| st.get("uses").text().to_lowercase().starts_with("step-security/harden-runner") && st.get("with").get("egress-policy").text() == "block");
        if !firewall && cx.triggers.iter().any(|(k, _)| expr::is_external(k) && k != "pull_request") {
            out.add(
                "AWI105",
                "info",
                "AI agent job has no outbound network block",
                first.line,
                format!("{} runs on a trigger outsiders can fire with nothing limiting where the job can send data.", first.name),
                "Run the job behind an egress block (for example step-security/harden-runner with `egress-policy: block`).",
            );
        }
    }

    for st in steps {
        if st.get("uses").text().to_lowercase().starts_with("actions/checkout") && st.get("with").get("persist-credentials").text() != "false" {
            out.add(
                "AWI107",
                "info",
                "Checkout leaves the token on disk in an AI agent job",
                step_line(st),
                "actions/checkout keeps the job's token in `.git/config` unless `persist-credentials: false`; an agent with a shell can read it.".to_string(),
                "Set `persist-credentials: false` on the checkout.",
            );
            break;
        }
    }

    if trig("pull_request_target") && !gated {
        out.add(
            "AWI108",
            "low",
            "AI agent runs on pull_request_target",
            first.line,
            format!("{} runs on `pull_request_target`, which gives runs started by a fork's pull request the base repository's token and secrets.", first.name),
            "Use `pull_request` where the agent does not need secrets, or gate the job on the author.",
        );
    }
    if trig("workflow_run") && !gated && jc.privileged() {
        out.add(
            "AWI109",
            "low",
            "Privileged AI agent runs after another workflow",
            first.line,
            format!("{} runs on `workflow_run` with {}; what the earlier run left behind (artifacts, branch names) may come from a fork.", first.name, jc.describe()),
            "Treat everything the earlier run produced as untrusted, and check which repository it ran for.",
        );
    }

    // a push to the default branch after the agent has worked, with nobody in between
    let mut after = false;
    for st in steps {
        if step_line(st) == first.line {
            after = true;
        }
        if !after {
            continue;
        }
        let run = st.get("run").text();
        if run.contains("git push") {
            if let Some(m) = rx!(r"(?m)^[^#\n]*\bgit\s+push\b[^\n]*\b(?:HEAD:)?(?:refs/heads/)?(main|master)\b").find(run) {
                if !m.as_str().contains("--dry-run") && wf.get("on").line() > 0 {
                    let line = st.get("run").line() + run[..m.start].matches('\n').count();
                    out.add(
                        "AWI110",
                        "medium",
                        "AI agent's changes are pushed to the default branch unreviewed",
                        line.max(step_line(st)),
                        format!("After {} has worked in the checkout, the job pushes straight to `{}`.", first.name, m.get(1).unwrap_or("main")),
                        "Have the job open a pull request instead of pushing to the default branch.",
                    );
                    break;
                }
            }
        }
    }
}
