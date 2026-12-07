# Comparison with other scanners

Run on 7 December 2026 with agentsink 0.2.0 (the Rust version), ci-agent-audit 0.1.4 and agentic-actions-guard 1.10.39.
Aikido's Opengrep rules were not run.

**Read this first.** The 45 labelled cases were written or chosen by the authors of agentsink while building
it (five are minimised from real public workflows, see section 4), and the "safe" labels are our judgement. The table shows how the three tools behave on these
patterns. It is not an independent benchmark, and it says nothing about patterns we did not think of.

## 1. Labelled cases: does the scan fail at "high"?

A case counts as flagged when the scanner exits 1 with its fail threshold set to high. "Safe" means
"should not fail a build at high", not "nothing worth mentioning": agentsink itself reports findings
below high on some of the safe cases (`write_label_env` at medium, `safe_inference_comment` and
`safe_claude_locked_down` lower). Many of the other tools' flags on the safe cases come from hygiene
rules such as a write token or an unpinned action version; they are not claims that the workflow can
be exploited.

| Case | Truth | agentsink | ci-agent-audit | agentic-actions-guard |
|---|---|---|---|---|
| p2a_called_python | vulnerable | flagged | **clean** | flagged |
| p2a_called_reads_event | vulnerable | flagged | **clean** | **clean** |
| p2a_called_shell | vulnerable | flagged | **clean** | flagged |
| p2a_claude_open | vulnerable | flagged | flagged | flagged |
| p2a_cli_env | vulnerable | flagged | flagged | flagged |
| p2a_codex_open | vulnerable | flagged | flagged | flagged |
| p2a_context_file | vulnerable | flagged | flagged | flagged |
| p2a_event_file | vulnerable | flagged | flagged | flagged |
| p2a_gemini_issue | vulnerable | flagged | flagged | flagged |
| p2a_gh_fetch | vulnerable | flagged | flagged | **clean** |
| p2a_mixed_triggers | vulnerable | flagged | flagged | flagged |
| p2a_or_guard | vulnerable | flagged | flagged | flagged |
| p2a_per_event_gate | vulnerable | flagged | flagged | flagged |
| p2a_script_payload | vulnerable | flagged | flagged | **clean** |
| p2a_wrong_guard | vulnerable | flagged | **clean** | flagged |
| p2s_called_model_output | vulnerable | flagged | **clean** | flagged |
| p2s_cli_var | vulnerable | flagged | flagged | flagged |
| p2s_composite | vulnerable | flagged | flagged | **clean** |
| p2s_cross_job | vulnerable | flagged | flagged | flagged |
| p2s_inference_env_eval | vulnerable | flagged | flagged | flagged |
| p2s_inference_shell | vulnerable | flagged | flagged | flagged |
| p2s_inline_model_api | vulnerable | flagged | **clean** | flagged |
| p2s_reusable | vulnerable | flagged | flagged | flagged |
| real_script_agent_framework | vulnerable | flagged | **clean** | **clean** |
| real_script_answer_to_exec | vulnerable | flagged | **clean** | **clean** |
| real_script_answer_to_js | vulnerable | flagged | **clean** | **clean** |
| real_script_answer_to_shell | vulnerable | flagged | **clean** | **clean** |
| real_script_crew_agents | vulnerable | flagged | **clean** | **clean** |
| safe_called_gated | safe | clean | clean | **flagged** |
| safe_called_no_agent | safe | clean | clean | clean |
| safe_claude_default | safe | clean | **flagged** | **flagged** |
| safe_claude_locked_down | safe | clean | **flagged** | clean |
| safe_codex_default | safe | clean | **flagged** | **flagged** |
| safe_dispatch | safe | clean | clean | **flagged** |
| safe_event_file_gated | safe | clean | **flagged** | **flagged** |
| safe_fork_pr | safe | clean | **flagged** | **flagged** |
| safe_gh_fetch_gated | safe | clean | clean | clean |
| safe_guarded_assoc | safe | clean | clean | **flagged** |
| safe_inference_comment | safe | clean | **flagged** | **flagged** |
| safe_needs_gate | safe | clean | clean | **flagged** |
| safe_script_answer_args | safe | clean | clean | clean |
| safe_script_crew_readonly | safe | clean | clean | clean |
| safe_script_payload_gated | safe | clean | clean | clean |
| safe_static_prompt | safe | clean | **flagged** | **flagged** |
| write_label_env | safe | clean | **flagged** | **flagged** |

| | Caught (of 28) | Missed | False alarms (of 17) |
|---|---|---|---|
| agentsink | 28 | 0 | 0 |
| ci-agent-audit | 17 | 11 | 8 |
| agentic-actions-guard | 19 | 9 | 11 |

Twelve of these cases were added with the features they test: scripts that a step calls
(`*_called_*`) and text read while the job runs (`*_event_file*`, `*_script_payload*`, `*_gh_fetch*`).
Both other tools miss one of them (`p2a_called_reads_event`: the workflow file names neither an
agent nor any outsider text; a Python script reads the event file and starts the agent). The other
new cases are caught by at least one of them. The five `real_*` cases are the subject of section 4.

## 2. Where the agent's answer is executed: is that place reported?

For the seven cases where an agent's answer is executed, a tool gets "yes" when one of its findings
is at most three lines above the place it happens (the start of the step) or one line below.

| Case | ci-agent-audit | agentic-actions-guard |
|---|---|---|
| p2s_called_model_output | no | yes |
| p2s_cli_var | yes | yes |
| p2s_composite | yes | no |
| p2s_cross_job | yes | no |
| p2s_inference_env_eval | yes | yes |
| p2s_inference_shell | yes | yes |
| p2s_reusable | yes | no |

ci-agent-audit 6 of 7, agentic-actions-guard 4 of 7. agentsink is 7 of 7 by construction, because the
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
| agentsink | 11 |
| ci-agent-audit | 63 (and could not read 3) |
| agentic-actions-guard | 93 |

Only workflow files were downloaded for this set, so no called script could be followed here. The
three repositories agentsink newly fails (it was 8 before run-time sources were added) are
workflows that fetch issue or pull request text with `gh`, or read it from `context.payload`, and
hand it to an agent with tools; each new finding was read by hand.

Time for the 99 repositories, one process per repository on the same machine: agentsink 3.5 s
(the earlier Python version took 20.4 s), ci-agent-audit 20 s, agentic-actions-guard 24 s.

## 4. Real workflows the other two scanners pass

Sections 1 to 3 use cases we wrote ourselves. This section asks a harder question: are there real
public workflows with a path from an outsider to code execution or to an agent with tools that
agentsink fails at "high" and both other scanners pass?

Counting rule, fixed before searching:

- The case comes from a public repository found by GitHub code search, not from our imagination.
- Both other scanners exit 0 at `--fail-on high` on the unmodified files, and again on the minimised
  copy kept here. For three cases that was the `.github` folder; for the two agent cases, whose
  code lives outside it, the whole repository at its latest commit. All five were re-run as finally
  fetched.
- agentsink exits 1 at the default threshold on both.
- The path was read by hand in the workflow and the script, and an outsider can start it.
- Repositories are not named. Each fixture keeps the real structure and names of steps, cut down
  to the lines on the path. Rename them before this repository is made public, and re-run the
  other scanners afterwards, because names feed a keyword matcher.

| Fixture | What an outsider does | Path | agentsink | ci-agent-audit | agentic-actions-guard |
|---|---|---|---|---|---|
| `real_script_answer_to_js` | opens an issue | a Python script sends the issue body to a model; the answer becomes a step output that a later step pastes into `actions/github-script` JavaScript | critical | clean | clean |
| `real_script_answer_to_exec` | writes an issue that a maintainer labels | a Node script sends the issue body to a model and interpolates the answer into an `execSync` shell command | high | clean | clean |
| `real_script_answer_to_shell` | opens an issue containing a trigger word | a Node script asks a model for a fix; its summary is pasted into a shell step by `${{ }}`, in a job that pushes to the default branch | critical | clean | clean |
| `real_script_agent_framework` | opens an issue | a Python script fetches the issue through the API and gives it to a framework agent with shell and file tools; default token | high | clean | clean |
| `real_script_crew_agents` | opens an issue | a Python script fetches the issue and gives it to a crew of agents whose tools commit files and open pull requests; the branch to commit to is an argument the model chooses, so it can be the default branch; default token | high | clean | clean |

How they were found: GitHub code search for CI scripts that read issue, comment or pull
request text and call a model or start an agent (seven rounds of queries, 7 December 2026), then
the `.github` folder of every hit. That gave 2,895 repositories. ci-agent-audit passes 2,318 of
them, agentic-actions-guard 317, and both pass 281. agentsink fails 5 of those 281 at high, each
read by hand; one more it flagged was a false alarm of ours (a model answer written into a quoted
heredoc) and was fixed rather than counted. Across all 2,895 repositories the final build raises
high findings in about 80; seven of the script and model-call findings were read by hand and
three were false alarms of ours (a bare `xargs` used to trim text, and `python -c` fed the text
only on standard input), since fixed. The rest of those findings have not been read. The other 275 were skimmed, not audited: most run
only on push, schedule or manual dispatch, post a comment and nothing else, or check the author
themselves.

What this shows, and its limits:

- All of these have the same shape. The workflow file names no AI product, so a scanner that reads
  only workflow YAML sees an ordinary script step. The model call, or the agent, is inside the
  script. agentsink reads the script.
- agentic-actions-guard passes them because the job contains none of its AI keywords, not because
  it judged the path safe. It fails most other repositories in the harvest on keywords alone, so
  the set where both pass is small by construction.
- This is a search result, not a rate. Nothing here says how common the pattern is.
- Candidates that were looked at and not counted: a model whose verdict merges pull requests
  (reachable only from branches of the same repository), agents with their own membership check,
  and agents behind a reusable workflow in another repository that the other scanners do flag when
  given that repository.

## What this does and does not show

- On the cases we wrote, the other two scanners catch most vulnerable workflows. What each misses
  is mostly where the agent or the model call is inside a called script. Six cases are missed by
  both: one we wrote and the five real ones in section 4.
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

cargo build --release

./target/release/agentsink-bench cases \
  --tool ci-agent-audit="$PWD/others/bin/ci-agent-audit scan --fail-on high" \
  --tool agentic-actions-guard="$PWD/others/bin/agentic-actions-guard scan {path} --fail-on high"

./target/release/agentsink-bench sinks --bin-dir "$PWD/others/bin"

./target/release/agentsink-bench corpus path/to/folder-of-repositories   # same --tool options
```

The public workflow set is not stored in this repository.
