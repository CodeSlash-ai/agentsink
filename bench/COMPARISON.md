# Comparison with other scanners

Sections 1 to 5 were run on 7 December 2026 with agentsink 0.2.0 (the Rust version), ci-agent-audit 0.1.4 and agentic-actions-guard 1.10.39.
Aikido's Opengrep rules were not run.

> Sections 1 to 4 were run on 7 December 2026 against two other scanners with an earlier build. Sections 5 and 6
> were run on 8 December 2026 against thirteen, with the current build. Section 7 was run on 9 December 2026
> on 2,000 public repositories, with agentsink 0.3.0 from `main`.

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
| field_script_agent_framework | vulnerable | flagged | **clean** | **clean** |
| field_script_answer_to_exec | vulnerable | flagged | **clean** | **clean** |
| field_script_answer_to_js | vulnerable | flagged | **clean** | **clean** |
| field_script_answer_to_shell | vulnerable | flagged | **clean** | **clean** |
| field_script_crew_agents | vulnerable | flagged | **clean** | **clean** |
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
new cases are caught by at least one of them. The five `field_script_*` cases are the subject of section 4.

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
- Repositories are not named. Each fixture keeps the shape of the path, cut down to the lines on it.
  File names, job and step names, labels, trigger words and prompt wording were changed before
  this repository was made public (the directories were called `real_*` until then), and both
  other scanners were re-run on the renamed copies with the same verdicts. One rename had to be
  redone: calling a workflow "triage" made agentic-actions-guard flag it, because that word is on
  its keyword list.

| Fixture | What an outsider does | Path | agentsink | ci-agent-audit | agentic-actions-guard |
|---|---|---|---|---|---|
| `field_script_answer_to_js` | opens an issue | a Python script sends the issue body to a model; the answer becomes a step output that a later step pastes into `actions/github-script` JavaScript | critical | clean | clean |
| `field_script_answer_to_exec` | writes an issue that a maintainer labels | a Node script sends the issue body to a model and interpolates the answer into an `execSync` shell command | high | clean | clean |
| `field_script_answer_to_shell` | opens an issue containing a trigger word | a Node script asks a model for a fix; its summary is pasted into a shell step by `${{ }}`, in a job that pushes to the default branch | critical | clean | clean |
| `field_script_agent_framework` | opens an issue | a Python script fetches the issue through the API and gives it to a framework agent with shell and file tools; default token | high | clean | clean |
| `field_script_crew_agents` | opens an issue | a Python script fetches the issue and gives it to a crew of agents whose tools commit files and open pull requests; the branch to commit to is an argument the model chooses, so it can be the default branch; default token | high | clean | clean |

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

## 5. Thirteen tools, pair by pair: can a tool tell the vulnerable workflow from the fixed one?

Run on 8 December 2026. 25 kinds of path, each as a small vulnerable workflow and a fixed twin from
`tests/fixtures` (the twin differs by the one thing that makes it safe: a trust check, a quoted value, a narrower
list). Every tool was run on both. "tells apart" means it reports something at high or critical on the vulnerable
workflow and nothing that high on the twin; "flags both" means it cannot tell them apart; "misses" means it is
silent on the vulnerable one. Tools that never report high on any of these workflows are left out of the table.

The same caveat as section 1 applies, more strongly: we wrote these pairs, some minimised from real workflows,
while building the detection for them. The table shows what the tools do on these patterns. It is not an
independent benchmark.

| Kind of path | agentsink | agent-ci-trigger-audit | agentic-actions-guard | agentic-workflow-guard | ci-agent-audit | gh-prompt-scan | grackle |
|---|---|---|---|---|---|---|---|
| Issue or comment text in an agent prompt (`p2a_claude_open` / `safe_guarded_assoc`) | **tells apart** | **tells apart** | flags both | flags both | **tells apart** | misses | misses |
| Event text passed to an agent command line (`p2a_cli_env` / `safe_static_prompt`) | **tells apart** | **tells apart** | flags both | flags both | flags both | misses | **tells apart** |
| Model answer pasted into a shell step (`p2s_inference_shell` / `safe_inference_comment`) | **tells apart** | misses | flags both | flags both | flags both | **tells apart** | misses |
| Agent in a script the step calls (shell, Python) (`p2a_called_shell` / `safe_called_gated`) | **tells apart** | misses | flags both | flags both | misses | misses | misses |
| Script reads the event file itself (`p2a_script_payload` / `safe_script_payload_gated`) | **tells apart** | flags both | misses | misses | **tells apart** | misses | misses |
| Event file handed to the agent (`p2a_event_file` / `safe_event_file_gated`) | **tells apart** | flags both | flags both | misses | flags both | misses | **tells apart** |
| Issue text fetched with gh inside the job (`p2a_gh_fetch` / `safe_gh_fetch_gated`) | **tells apart** | flags both | misses | misses | **tells apart** | misses | misses |
| Pull request files checked out, then read by an agent (`field_pr_checkout_agent` / `safe_pr_checkout_agent_gated`) | **tells apart** | misses | flags both | flags both | flags both | misses | misses |
| Files from a fork run, picked up by a privileged run (`p2a_artifact_from_fork_run` / `safe_artifact_same_repo`) | **tells apart** | flags both | flags both | flags both | flags both | misses | misses |
| Stored issues read on a schedule (`p2a_scheduled_sweep` / `safe_scheduled_numbers_only`) | **tells apart** | flags both | flags both | flags both | flags both | misses | misses |
| Stored pull requests, everyone except a bot (`p2a_scheduled_not_bot` / `safe_scheduled_bot_prs`) | **tells apart** | flags both | flags both | flags both | flags both | misses | misses |
| Agent told to fetch the issue itself (`p2a_told_to_fetch` / `safe_told_to_fetch_gated`) | **tells apart** | flags both | flags both | flags both | flags both | misses | misses |
| Model answer run by a program the step calls (`field_script_answer_to_exec` / `safe_script_answer_args`) | **tells apart** | misses | misses | misses | misses | misses | misses |
| Model answer through a rendering helper into a command (`p2s_answer_rendered_to_exec` / `safe_answer_to_temp_file`) | **tells apart** | misses | misses | misses | misses | misses | misses |
| Model answer (HTTP call) into inline JavaScript (`field_http_model_answer_to_js` / `safe_http_model_answer_env`) | **tells apart** | misses | flags both | flags both | misses | misses | misses |
| Model answer into a program written inline in the step (`p2s_inline_program` / `safe_inline_program_args`) | **tells apart** | misses | flags both | flags both | misses | misses | flags both |
| Model answer loosely filtered, then pasted (`p2s_loose_word_filter` / `safe_fixed_word_filter`) | **tells apart** | misses | flags both | flags both | misses | flags both | misses |
| Model verdict approves or merges (`p2w_verdict_approves` / `safe_verdict_approves_gated`) | **tells apart** | misses | flags both | flags both | **tells apart** | misses | misses |
| Agent framework (crew of agents) in a called script (`field_script_crew_agents` / `safe_script_crew_readonly`) | **tells apart** | misses | misses | misses | misses | misses | misses |
| Compiled agentic workflow (gh-aw) open to everyone (`p2a_ghaw_open_to_all` / `safe_ghaw_role_checked`) | **tells apart** | misses | misses | flags both | misses | misses | misses |
| Allow-list filled in with whoever started the run (`p2a_allowlist_names_author` / `safe_allowlist_fixed_names`) | **tells apart** | flags both | flags both | flags both | flags both | misses | misses |
| Label still on the pull request after new commits (`p2a_label_sticky` / `safe_label_on_labelling`) | **tells apart** | flags both | flags both | flags both | flags both | flags both | misses |
| Issue read back through the API, then given to an agent (`p2a_api_read_to_agent` / `safe_api_read_to_agent_gated`) | **tells apart** | flags both | flags both | flags both | **tells apart** | misses | misses |
| Scheduled agent told to go through open pull requests (`p2a_scheduled_told_to_list` / `safe_scheduled_told_bot_only`) | **tells apart** | flags both | flags both | flags both | flags both | misses | misses |
| Agent mention posted under a privileged token (`p2a_mention_relay` / `safe_mention_relay_same_repo`) | **tells apart** | flags both | flags both | flags both | flags both | misses | misses |
| **told apart** | **25** | **2** | **0** | **0** | **5** | **1** | **2** |
| flags both | 0 | 12 | 19 | 19 | 12 | 2 | 1 |

Also run: poutine, semgrep-rules, sisakulint, zizmor. They are general workflow linters: on these pairs they either report nothing at high or report the same
thing on both workflows, so none of them tells a pair apart.

17 of the 25 kinds are told apart by agentsink and by no other tool:

- Agent in a script the step calls (shell, Python)
- Pull request files checked out, then read by an agent
- Files from a fork run, picked up by a privileged run
- Stored issues read on a schedule
- Stored pull requests, everyone except a bot
- Agent told to fetch the issue itself
- Model answer run by a program the step calls
- Model answer through a rendering helper into a command
- Model answer (HTTP call) into inline JavaScript
- Model answer into a program written inline in the step
- Model answer loosely filtered, then pasted
- Agent framework (crew of agents) in a called script
- Compiled agentic workflow (gh-aw) open to everyone
- Allow-list filled in with whoever started the run
- Label still on the pull request after new commits
- Scheduled agent told to go through open pull requests
- Agent mention posted under a privileged token

Several of these are the same idea in different places (a model answer run by a called program, by an inline
program, through a rendering helper). Counted as ideas rather than rows, the ones no other tool separates are:
agents and model calls inside called or inline programs; a pull request's checked-out files; files from a fork's
run; stored issues and pull requests read on a timer (by a step, or by the agent because its prompt says so);
an agent told to fetch the item itself; a filter that looks like a sanitiser and is not; compiled gh-aw
workflows; an allow-list that names whoever asks; a label that outlives what it approved; an agent mention posted
under a privileged token.

## 6. A larger public corpus

10,129 public repositories: those with at least 100 stars that have workflow files, plus repositories whose
workflows mention an AI agent or a model key. Each was downloaded as a partial copy (workflow files and the scripts
next to them) and scanned by agentsink and the thirteen other tools. Nothing was run, no project is named here, and
nobody was contacted.

| Tool | Repositories with any finding | Findings |
|---|---|---|
| zizmor | 9,937 | 633,184 |
| sisakulint | 9,676 | 458,529 |
| octoscan | 7,753 | 368,735 |
| semgrep-rules | 8,861 | 292,637 |
| poutine | 8,432 | 131,822 |
| agentic-actions-guard | 5,225 | 52,326 |
| actionlint | 4,401 | 50,794 |
| agentic-workflow-guard | 5,617 | 32,965 |
| agent-ci-trigger-audit | 1,953 | 25,219 |
| ci-agent-audit | 1,512 | 4,858 |
| gh-prompt-scan | 1,820 | 3,597 |
| aikido-opengrep | 411 | 750 |
| grackle | 74 | 84 |

agentsink on the same repositories: 69 paths at high or critical, 513 at medium, and 2,205 more that it traced
and judged blocked by a trust check (kept, shown with `--show-guarded`).

**What the AI-specific tools flag at high where agentsink reports no path.** On a first cut of 7,259 repositories
there were about 24,700 such rows. We sampled 163 of them, one per repository, across the rules with the most
rows, from a development split of four fifths of the repositories. One reviewer agent read each workflow; a second
then tried to refute every claimed miss.

| Outcome | Rows |
|---|---|
| Real path that agentsink missed (survived the second reviewer) | 16 |
| Claimed miss, refuted | 2 |
| The other tool was wrong (keyword match, trusted trigger, gated job, no agent at all) | 122 |
| True but generic workflow hygiene, no model involved | 18 |
| Could not be decided from the download | 5 |

The misses fell into a few shapes: text read back through the API in `actions/github-script`, a scheduled agent
sent to read open pull requests by its prompt, an agent wrapper action agentsink did not know, text carried through
files a script writes, and agents started through a project's own binary. After the work those misses led to, the
current build reports a path in all 16: 5 at high or critical, 9 at medium, and 2 at low or below, which is where their reviewer put them (a model with no tools whose answer is posted as a comment). The nine that an earlier build still missed were fixed against these same rows, so this says the causes are handled, not how many such paths a new repository hides.

**How often agentsink was right, before the fixes that review led to.** Every high or critical path on that first
cut, and 32 medium ones, were read the same way (first reviewer told to refute; second reviewer told to refute
what the first accepted).

| Set | Read | Real | False alarm | Unsure or disputed |
|---|---|---|---|---|
| High and critical | 77 | 36 | 39 | 2 |
| Medium (sample) | 32 | 23 | 7 | 2 |

Half of the high findings on popular repositories were false alarms. Most of the causes are fixed in the current
build, checked against these verdicts: every path called real is still reported (three of them one level lower),
and 30 of the 46 false alarms are gone or rated lower. The fixed causes were agents started with no tools, trust
checks behind a job or step output or in the calling workflow, and agent names inside strings. Sixteen remain:
permissions taken from the wrong job for a finding inside a script, checks done inside called scripts, approval
environments, and values that are provably numbers or hashes.

**After a second round of fixes.** Those sixteen, and the nine misses above, were then worked on directly, and a
separate validator agent tried about 200 small workflows against each new rule; nine of the fourteen rules could
hide a real path as first written and were narrowed. On the full corpus the build now reports 69 paths at high or
critical. Every one has been read by a reviewer agent at some point: 62 real, 3 false alarm, 4 unsure. That figure
is fitted, because most of those verdicts are the ones the scanner was tuned on. The fair figure is the review of
what the second round changed, read fresh by four reviewer agents before any of their verdicts were acted on:

| Changed findings (48 read) | Real, level right | Real, rated too high | Real, rated too low | False alarm | Unsure |
|---|---|---|---|---|---|
| New at high or critical (13) | 10 | 1 | 0 | 2 | 0 |
| New at medium (29) | 14 | 5 | 3 | 6 | 1 |
| Raised, lowered or no longer reported (6) | 1 | 0 | 4 | 0 | 1 |

So about three in four new high findings were right as rated, and about half of the new medium ones. Of the
sixteen earlier false alarms, fourteen are now below high and two are not (an agent allowed to run any `gh issue`
command, which is not a read-only tool list). Still wrong after this round: a model answer checked against a fixed
list before it is used, a file that is only used as a filter, a permission lookup whose result is written into
the prompt and gates nothing, and a model answer that crosses jobs as an artifact, which is not followed.

**After a third round (version 0.3.0).** The "still wrong" list above was worked on: a value compared with a
fixed list is no longer followed where the comparison held, a permission lookup counts only when it can stop
something, files are followed through artifacts between jobs, a Python or JavaScript program is read for the one
subcommand a job calls, and the pattern file of `grep -f` passes no text. The filter-only file inside a Python
program is not fixed. A validator agent ran about 390 small workflows against these rules, `--baseline`,
`--suggest` and the GitLab and Azure readers over four passes; every rule but two could hide a real path as first
written, all were narrowed, and its last pass found nothing left to change except gaps now listed in the README.

On the corpus this round changes 22 findings and leaves 70 at high or critical. One reviewer agent read the 28
changes of the first version before any verdict was acted on. Of two findings raised from medium to high, both
were right. Of two brand-new high findings, neither held: both came from treating an artifact's whole download
folder as carrying the uploaded text, which was then fixed. Of seven findings that disappeared, five were right
to go (the model's answer was checked against fixed labels) and two were not (a pull request head checked out by
hand was no longer seen); those two are reported again. Of three new medium findings, two were right and one is a
false alarm behind a check the scanner does not parse. The remaining changes were low, informational or guarded
and judged right, except one allow-list holding `gh api` that still gets a discount it should not.

Speed on the same corpus: the slowest scans of a full pass, re-timed on their own, take under one second with
default threads. The checks added in this round cost 8 to 25 percent more CPU on the heaviest repositories.

The directions added after this review (section 5's last rows, plus AWI004, AWI005 and AWI111) were each read by
a separate validator agent against real hits. All eleven said to keep them with changes, and several said the first
version rated too high or matched too loosely; the stricter versions are what is in the build, and their hits
have not been reviewed again.

The reviewers are language-model agents reading static files. Their verdicts are a second opinion, not ground
truth, and no finding was confirmed by running anything.


## 7. Thirteen tools on 2,000 public repositories, and what the others find that agentsink does not (9 December 2026)

**Setup.** agentsink 0.3.0 as it is on `main` (AI-agent rules only; the classic rules in section 8 are not
yet in it). The thirteen other scanners at the versions installed on 7 December 2026 (zizmor 1.33.1, poutine
1.1.6, sisakulint 0.4.5, octoscan 0.1.7, actionlint 1.7.12, semgrep's GitHub Actions rules run with opengrep
2.1.0, Aikido's rules, ci-agent-audit 0.1.4, agentic-actions-guard 1.10.39, agentic-workflow-guard 1.0.0,
gh-prompt-scan 0.1.5, agent-ci-trigger-audit 0.1.0, grackle 0.1.8). Each ran offline, with no tokens, on
the same 2,000 public repositories, drawn with a fixed seed from the larger corpus of section 6: 1,000 with
an AI-agent workflow and 1,000 without.

### How much each tool reports

| Tool | Findings | At high or above | Repositories failing at high (of 2,000) |
|---|---|---|---|
| agentsink | 4,925 | — | 31 |
| sisakulint | 108,412 | 107,287 | 1,930 |
| zizmor | 144,994 | 74,782 | 1,907 |
| agentic-workflow-guard | 9,501 | 5,274 | 1,287 |
| agentic-actions-guard | 15,705 | 5,861 | 1,219 |
| semgrep rules | 65,673 | 6,313 | 825 |
| ci-agent-audit | 2,345 | 855 | 402 |
| poutine | 31,247 | 4,392 | 354 |
| gh-prompt-scan | 1,365 | 181 | 107 |
| actionlint | 10,265 | 85 | 53 |
| grackle | 52 | 52 | 45 |
| agent-ci-trigger-audit, octoscan, Aikido rules | 9,937 / 83,657 / 340 | none rated high | 0 |

Most of the other tools' findings are hygiene: actions not pinned to a commit, checkouts that keep
credentials, missing `permissions:` blocks, runner labels. Those are worth fixing, but they are not
something an outsider can use, and agentsink does not report them except as configuration notes
(AWI101–AWI111) for jobs that run an agent.

### Do the others catch real problems that agentsink misses?

483,493 of the other tools' findings sit on a workflow file about which agentsink says nothing at all. We
grouped the rules that describe a path an attacker could use (injection, untrusted checkout, cache and
artifact poisoning, environment injection, dangerous triggers, self-hosted runners on pull requests,
vulnerable components, and the AI-agent rules) into 16 classes, drew 10 findings from each (one per
repository), and had each read in the workflow by a reviewer who decided: can someone without write
access reach it and run code, steal a secret or write to the repository?

| Class (rules) | Reportable | Real, low impact | Hygiene only | Wrong |
|---|---|---|---|---|
| Expression injection (zizmor `template-injection`, high only) | 0 | 0 | 10 | 0 |
| Expression injection (octoscan) | 0 | 0 | 1 | 9 |
| Expression injection (semgrep `run-shell-injection`) | 0 | 5 | 2 | 3 |
| Expression injection (poutine) | 0 | 0 | 8 | 2 |
| Code injection through step or job outputs (sisakulint) | 0 | 0 | 4 | 6 |
| Code injection through dispatch or call inputs (sisakulint) | 0 | 0 | 6 | 4 |
| Untrusted checkout then execution (poutine `untrusted_checkout_exec`) | **2** | 0 | 1 | 7 |
| Dangerous checkout (octoscan) | 0 | 0 | 2 | 8 |
| Untrusted checkout (sisakulint) | 0 | 0 | 8 | 2 |
| Cache poisoning (zizmor, sisakulint) | 0 | 0 | 10 | 0 |
| `GITHUB_ENV` / output injection (zizmor, sisakulint) | 0 | 2 | 3 | 5 |
| Dangerous triggers (zizmor, sisakulint) | 0 | 1 | 9 | 0 |
| Self-hosted runner on pull requests (poutine, sisakulint) | 0 | 0 | 3 | 7 |
| Outsider text to an AI agent with secrets (two AI scanners) | 0 | 1 | 2 | 7 |
| AI answer to a shell, or AI changes pushed (two AI scanners) | **1** | 1 | 0 | 8 |
| Vulnerable or unverified components (poutine, semgrep) | 0 | 0 | 3 | 7 |
| **Total (160)** | **3** | **10** | **72** | **75** |

What this says:

- **Three real misses, all one shape.** All three are "pwn requests": a job with secrets or a write
  token checks out a fork's code (through `pull_request_target`, or a `workflow_run` started by a pull
  request) and then installs or runs it. The third was flagged by an AI scanner, but the problem
  in it is the checkout, not the agent. agentsink 0.3.0 has no rule for this; section 8 adds one.
- **The injection rules did not find a single reportable case in 60 draws.** They fire on any `${{ }}`
  that is not a literal: inputs of manually started workflows, branch and tag names on push, values
  computed by the workflow itself, cache keys and action inputs that never reach a shell. An
  outsider-controlled title or body reaching a shell does exist in public workflows, but it is rare
  among these findings, so a maintainer reading the reports has to look through many to find it.
- **Hygiene is most of it.** 72 of 160 were correct observations with no outsider path, and 75 were
  wrong about what the workflow does.

**Limits.** The sample covers only findings on files where agentsink was silent, so it measures what
agentsink misses, not how precise the other tools are overall. Ten draws per class is small: a class
with no reportable case in ten may still have some. The reviewers were AI agents briefed by us, and
the classes and the definition of "reportable" are ours. agentsink's own findings are not free of noise either.
We review them the same way before reporting anything: of 308 repositories where agentsink reported a
medium-severity path, a first reviewer judged 73 (24%) reportable, and 54 (18%) still were after a
second, sceptical review.

## 8. Classic rules (in progress)

To cover the misses above, agentsink is gaining a second family of rules, GHA001–GHA004, for flaws that do
not involve an AI agent: outsider text pasted into a shell or script, untrusted checkouts followed by
execution, artifact and cache poisoning in privileged `workflow_run` jobs, and outsider values written to
`GITHUB_ENV`. They use the same tracing and the same gates as the agent rules, so a check on the author
or a protected environment lowers them in the same way. This section will be replaced by measured
results, against the current releases of the other tools, when the rules are released.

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
- The low alarm rate on public workflows could also mean agentsink misses real problems there. Section 6
  measures that on a sample: about one in ten of the sampled rows that other tools flagged and agentsink
  did not was a real path.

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
