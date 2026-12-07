# agentsink

Finds the path an outsider's text takes through an AI agent in your GitHub Actions workflows, and
where the agent's answer ends up.

Many repositories now run an AI agent in CI: it triages issues, reviews pull requests, writes
summaries. The agent reads text that anyone on the internet can write, and the workflow then trusts
what the agent says. agentsink reads your workflow files and reports every path of the form:

```
issue / PR / comment text  ->  AI agent  ->  shell, script, `gh`, git or another action
```

It only reads files: the workflow and action YAML, and the scripts they call. It never runs a
workflow, calls a model or touches the network. It is one small binary, written in Rust.

## Install and run

```
cargo install --locked --path .
agentsink scan path/to/repo
```

It builds with Rust 1.75 or newer. Without installing: `cargo run --release -- scan path/to/repo`.

Example output:

```
CRITICAL  AWI002  AI agent output is executed as code
  .github/workflows/ai-review.yml:21
    1. .github/workflows/main.yml:9        an outsider writes `github.event.issue.body`
    2. .github/workflows/main.yml:9        passed to input `text` of reusable workflow .github/workflows/ai-review.yml
    3. .github/workflows/ai-review.yml:17  placed in the `prompt` input of GitHub AI Inference
    4. .github/workflows/ai-review.yml:15  GitHub AI Inference writes its answer under that text's influence
    5. .github/workflows/ai-review.yml:21  ... pasted into the JavaScript of actions/github-script by ${{ }}.
  note: The job runs with: token with write access to issues; secrets (inherited secrets).
  fix: Never execute model output. Pass it through `env:` and use it as a quoted "$VAR" argument ...
```

Options:

| Option | Meaning |
|---|---|
| `--format text\|json\|sarif\|github` | Report format. `sarif` carries the full path as a code flow; `github` prints PR annotations. |
| `--output FILE` | Write the report to a file. |
| `--fail-on LEVEL` | Exit 1 when a finding is at least this severe. Default `high`; `never` always exits 0. |
| `--min-severity LEVEL` | Hide findings below this level. Default `low`. |
| `--show-guarded` | Also show paths that a trust check already blocks. |
| `--no-follow-scripts` | Read only the YAML, not the script files that steps call. |
| `--threads N` | Threads to analyse workflow files on. Default: one per CPU available to the process, at most 16. `AGENTSINK_THREADS` sets the same. |
| `--script-budget KB` | Most shell script followed for one workflow file, counting a script each time it is called. Default: 4096. `0` removes the limit. When a workflow reaches it, agentsink says so in the report and, from there on, reads only the scripts the workflow calls directly, not the scripts those call. `AGENTSINK_SCRIPT_BUDGET` sets the same. |

Exit codes: 0 nothing at the fail level, 1 a finding at the fail level, 2 the scan itself failed.

## Run it in Docker, without installing anything

Build the image once from a checkout of this repository:

```
docker build -t agentsink .
```

Scan a repository. The container gets no network, a read-only filesystem, no Linux capabilities, a
non-root user, and your repository mounted read-only:

```
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD":/repo:ro agentsink
```

That is the same as `agentsink scan /repo`. Any option can follow the image name:

```
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD":/repo:ro agentsink scan /repo --show-guarded --fail-on medium
```

To keep a SARIF report, mount a folder the container may write to (it runs as user 10001):

```
mkdir -p out && chmod 777 out
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD":/repo:ro -v "$PWD/out":/out agentsink scan /repo --format sarif --output /out/agentsink.sarif
```

The exit code of `docker run` is the scanner's exit code.

## Workflows that live in another repository

Many organisations keep shared workflows and actions in one repository and call them with
`uses: owner/repo/.github/workflows/x.yml@main`. agentsink does not download anything, so point it at
a local checkout and it follows the call:

```
agentsink scan path/to/app --repo-map my-org/shared-workflows=path/to/shared-workflows
```

A repository's references to itself are followed automatically; the name is read from `.git/config`,
or pass `--repo owner/name`. In Docker, mount the other checkout too and use its path inside the
container (`-v "$HOME/src/shared":/shared:ro ... --repo-map my-org/shared-workflows=/shared`).

## As a GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: CodeSlash-ai/agentsink@main
    with:
      fail-on: high
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: agentsink.sarif
```

## Rules

| Rule | What it means |
|---|---|
| AWI001 | Outsider text reaches the prompt of an agent that has tools in the job. |
| AWI002 | The answer of an agent that read outsider text is executed: pasted into a `run:` script or `actions/github-script`, passed to `eval` / `bash -c`, or written to `$GITHUB_ENV`. |
| AWI003 | The answer of an agent that read outsider text is passed to something that writes: `gh`, git, a network request, or an action such as create-pull-request. Comment-only uses are rated low. |

## What it follows

- `${{ }}` expressions, `env:` at workflow, job and step level, step outputs, job outputs across `needs`.
- Shell variables, `$GITHUB_OUTPUT`, `$GITHUB_ENV`, and files a step writes that a later prompt names.
- Text read while the job runs: the event file (`jq -r .issue.body "$GITHUB_EVENT_PATH"`),
  `context.payload.issue.body` and the like in `actions/github-script` on its way to an output, and
  what `gh issue view`, `gh pr view`, `gh pr diff` and `gh api .../issues/N` print.
- Issues and pull requests a job lists while it runs (`gh issue list --json title,body`, `gh search
  issues`, `gh api .../issues`): anyone can open one, so a job on a timer that hands them to an agent
  is reported like one started by the issue itself.
- A pull request's own files. After `gh pr checkout`, or `actions/checkout` with the pull request's
  ref, on a trigger that carries secrets, an agent working in that folder reads files the pull
  request's author wrote (code, `AGENTS.md`, `CLAUDE.md`, prompt files) as if they were instructions.
- Scripts a step calls (`./scripts/triage.sh "$TITLE"`, `python3 .github/scripts/review.py`,
  `node scripts/ask.mjs`, `python -m tools.review`). Shell scripts are read like a `run:` block, with
  the arguments and environment they are given. Python and JavaScript are summarised: does the file,
  or a local module it imports, start an agent or call a model, and which environment variables,
  arguments, standard input or event data does it read. The finding points into the script.
- What a called program does with a model's answer: writes it to a step output (followed onward), or
  interpolates it into a shell command (`execSync`, `os.system`, `subprocess` with a shell).
- Agent frameworks that are handed tools (agno, CrewAI, AutoGen, smolagents, LangGraph and similar),
  and models called over HTTP from a `run:` step or a script, including providers such as Groq,
  DeepSeek, Mistral, OpenRouter and GitHub Models.
- Reusable workflows and composite actions inside the repository, including their inputs and outputs.
- Agent actions: GitHub AI Inference, Gemini CLI, Claude Code Action, Claude Code Base Action,
  Claude Code Security Review, OpenAI Codex Action, plus a short list of others by name.
- Agent command-line tools started from `run:` (`claude`, `gemini`, `codex`, `aider`, `goose`, ...).

## What lowers or removes a finding

- An `if:` that lets only trusted users through on every branch (`author_association` in OWNER /
  MEMBER / COLLABORATOR, a named actor or a fixed list of user names, not-a-fork checks).
  `trusted || anything-else` does not count.
- The agent action's own access check (Claude Code Action and Codex Action refuse users without write
  access unless `allowed_non_write_users` / `allow-users` is `*`).
- Triggers an outsider cannot fire (`workflow_dispatch`, `schedule`, `push`).
- `pull_request`-only paths drop one level: runs from forks get a read-only token and no secrets.
- Label-only triggers and home-made authorisation jobs drop one level and say why.
- A trust check on a job also covers the jobs that `needs:` it (unless they use `always()`), and a
  branch such as `github.event_name == 'issues' && ...` is only held against that event.
- A check on the issue or pull request author does not count when a commenter wrote the text.
- A check on the commenter does not clear a pull request's files, which its author wrote: the
  finding drops one level and says so. A check on the pull request's author clears it.
- A same-repository check on `workflow_run` (`workflow_run.head_repository.full_name ==
  github.repository`) counts as a not-a-fork check.
- A condition on an output of another job that checks who is asking (an allow-list, a permission
  lookup) is treated like a home-made authorisation job.
- An agent whose tools are limited to an allow-list, or that runs read-only, drops one level.
- A job whose only secret is the model API key and whose token is read-only is rated medium, not high.

## Limits

- GitHub Actions only.
- Reusable workflows and actions in other repositories are not fetched. They are listed as "not followed"
  unless you give a local checkout with `--repo-map`.
- Called scripts are found by their path on the command line. A script reached another way (an npm
  script, a Makefile target, a path built at run time, a JavaScript action's `dist/index.js`) is not read.
- Python and JavaScript are summarised, not traced: when a program starts an agent and also reads a
  tainted input, the scanner assumes the two are connected and marks the finding medium confidence.
  A model called from code written inline in a `run:` block is not seen.
- A called shell script is given every tainted variable of the calling step, exported or not.
- Shell reading is line-based. It does not understand functions or loops over data.
- Issues listed from another repository (`--repo "$OTHER"`) are not assumed to be open to outsiders.
- A check done inside a called script (a permission lookup, a fork test) is not seen.
- In `actions/github-script`, `context.payload` is followed line by line into `core.setOutput` and
  `return` only; text the script fetches through the API is not.
- A file written in one job and downloaded as an artifact in another is not followed.
- Actions outside the list above are not recognised as agents.
- It cannot see what tools an agent's own settings allow, so AWI001 says the agent is exposed, not that it is exploitable.
- A clean report does not mean a workflow is safe.

## How it compares

See [bench/COMPARISON.md](bench/COMPARISON.md) for a run against ci-agent-audit and agentic-actions-guard,
with its caveats.

## Development

```
cargo build --release
cargo test --test fixtures             # the labelled cases
cargo test --lib                       # unit tests
./target/release/agentsink-bench cases # fixture table; add other scanners with --tool
```

The source is in `src/`: `yaml.rs` (loading with line numbers), `expr.rs` (`${{ }}` and `if:`),
`specs.rs` (known agents), `shell.rs` (script reading), `scripts.rs` (called scripts), `engine.rs`
(the walk over workflows, jobs and steps), `report.rs` (output formats).

Each directory under `tests/fixtures/` is a small repository; `expected.json` says which rules must
fire and whether the scan must fail.

## Licence

MIT. See [LICENSE](LICENSE).
