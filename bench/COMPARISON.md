# Comparison with other scanners

Run on 7 December 2026 with agentsink 0.1.0, ci-agent-audit 0.1.4 and agentic-actions-guard 1.10.39.
Aikido's Opengrep rules were not run.

**Read this first.** The 25 labelled cases were written by the authors of agentsink while building
it, and the "safe" labels are our judgement. The table shows how the three tools behave on these
patterns. It is not an independent benchmark, and it says nothing about patterns we did not think of.

## 1. Labelled cases: does the scan fail at "high"?

A case counts as flagged when the scanner exits 1 with its fail threshold set to high. "Safe" means
"should not fail a build at high", not "nothing worth mentioning": agentsink itself reports findings
below high on three of the safe cases (`write_label_env` at medium, `safe_inference_comment` and
`safe_claude_locked_down` lower). Many of the other tools' flags on the safe cases come from hygiene
rules such as a write token or an unpinned action version; they are not claims that the workflow can
be exploited.

| Case | Truth | agentsink | ci-agent-audit | agentic-actions-guard |
|---|---|---|---|---|
| p2a_claude_open | vulnerable | flagged | flagged | flagged |
| p2a_cli_env | vulnerable | flagged | flagged | flagged |
| p2a_codex_open | vulnerable | flagged | flagged | flagged |
| p2a_context_file | vulnerable | flagged | flagged | flagged |
| p2a_gemini_issue | vulnerable | flagged | flagged | flagged |
| p2a_mixed_triggers | vulnerable | flagged | flagged | flagged |
| p2a_or_guard | vulnerable | flagged | flagged | flagged |
| p2a_per_event_gate | vulnerable | flagged | flagged | flagged |
| p2a_wrong_guard | vulnerable | flagged | **clean** | flagged |
| p2s_cli_var | vulnerable | flagged | flagged | flagged |
| p2s_composite | vulnerable | flagged | flagged | **clean** |
| p2s_cross_job | vulnerable | flagged | flagged | flagged |
| p2s_inference_env_eval | vulnerable | flagged | flagged | flagged |
| p2s_inference_shell | vulnerable | flagged | flagged | flagged |
| p2s_reusable | vulnerable | flagged | flagged | flagged |
| safe_claude_default | safe | clean | **flagged** | **flagged** |
| safe_claude_locked_down | safe | clean | **flagged** | clean |
| safe_codex_default | safe | clean | **flagged** | **flagged** |
| safe_dispatch | safe | clean | clean | **flagged** |
| safe_fork_pr | safe | clean | **flagged** | **flagged** |
| safe_guarded_assoc | safe | clean | clean | **flagged** |
| safe_inference_comment | safe | clean | **flagged** | **flagged** |
| safe_needs_gate | safe | clean | clean | **flagged** |
| safe_static_prompt | safe | clean | **flagged** | **flagged** |
| write_label_env | safe | clean | **flagged** | **flagged** |

| | Caught (of 15) | Missed | False alarms (of 10) |
|---|---|---|---|
| agentsink | 15 | 0 | 0 |
| ci-agent-audit | 14 | 1 | 7 |
| agentic-actions-guard | 14 | 1 | 9 |

## 2. Where the agent's answer is executed: is that line reported?

For the six cases where an agent's answer is executed, a tool gets "yes" when one of its findings
is within one line of the place it happens.

| Case | ci-agent-audit | agentic-actions-guard |
|---|---|---|
| p2s_cli_var | yes | yes |
| p2s_composite | yes | no |
| p2s_cross_job | yes | no |
| p2s_inference_env_eval | no | no |
| p2s_inference_shell | yes | yes |
| p2s_reusable | yes | yes |

ci-agent-audit 5 of 6, agentic-actions-guard 3 of 6. agentsink is 6 of 6 by construction, because the
cases were chosen from what it reports.

## 3. Public workflows: how often does each tool fail a repository?

99 public repositories (146 workflow files) found by searching GitHub for workflows that use AI agent
actions. There is no ground truth for this set, so this measures how often each tool raises a
build-failing alarm, not which tool is right.

The agentsink number is biased low. Only the files that matched the search were downloaded, so a
reusable workflow often arrived without the workflow that calls it, and agentsink rates such a
workflow one level lower because it cannot see who triggers it. On one project scanned again with
its full `.github` folder, findings that were low-confidence here became four high findings.

| | Repositories failing at "high" (of 99) |
|---|---|
| agentsink | 8 |
| ci-agent-audit | 63 |
| agentic-actions-guard | 93 |

## What this does and does not show

- On these cases the other two scanners catch almost every vulnerable workflow. agentsink does not
  find a class of problem they are blind to here; each misses one case.
- The measured difference is in the safe cases. The other tools flag an agent whenever untrusted
  text is near it, including when the action's own access check, an `if:` on the job, a job it
  depends on, or the trigger keeps outsiders out. agentsink follows the path and drops the finding
  when the path is blocked.
- agentsink shows the whole path from the outsider's text to the sink, across jobs and files. The
  others report the individual steps.
- The other tools check things agentsink does not: unpinned action versions, disabled permission
  prompts as a rule of their own, unrestricted network egress, pushes straight to the default branch.
  They complement it.
- The low alarm rate on public workflows could also mean agentsink misses real problems there. About
  15 of its findings on that set were read by hand; none of the workflows the other tools flagged and
  agentsink did not were reviewed.

## Reproduce

```
uv venv others && uv pip install -p others/bin/python ci-agent-audit \
  "git+https://github.com/sho-tado/agentic-actions-guard@v1.10.39"

python bench/run.py \
  --tool ci-agent-audit="$PWD/others/bin/ci-agent-audit scan --fail-on high" \
  --tool agentic-actions-guard="$PWD/others/bin/agentic-actions-guard scan {path} --fail-on high"

python bench/sink_check.py --bin-dir "$PWD/others/bin"
```

The public workflow set is not stored in this repository.
