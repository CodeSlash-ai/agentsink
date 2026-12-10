# agentsink

Finds the path an outsider's text takes through an AI agent in your GitHub Actions workflows, and
where the agent's answer ends up.

Many repositories now run an AI agent in CI: it triages issues, reviews pull requests, writes
summaries. The agent reads text that anyone on the internet can write, and the workflow then trusts
what the agent says. agentsink reads your workflow files and reports every path of the form:

```
issue / PR / comment text  ->  AI agent  ->  shell, script, `gh`, git or another action
```

It also reports the classic flaws of a workflow that have no agent in them (the GHA rules below):
an outsider's text pasted into a script by `${{ }}`, a pull request's code run in a job that holds
secrets, a fork's artifacts trusted after `workflow_run`, and an outsider's text written to
`$GITHUB_ENV`.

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
| `--baseline FILE` | A report written earlier with `--format json`. Findings that are in it are not shown and do not count towards the exit code. See [On pull requests](#on-pull-requests). |
| `--suggest` | With the text and JSON formats: under a finding whose remedy can be written down for certain, the lines to change. See [Suggested changes](#suggested-changes). |
| `--show-guarded` | Also show paths that a trust check already blocks. |
| `--no-follow-scripts` | Read only the YAML, not the script files that steps call. |
| `--threads N` | Threads to analyse workflow files on. Default: one per CPU available to the process, at most 16. `AGENTSINK_THREADS` sets the same. |
| `--script-budget KB` | Most shell script followed for one workflow file, counting a script each time it is called. Default: 4096. `0` removes the limit. When a workflow reaches it, agentsink says so in the report and, from there on, reads only the scripts the workflow calls directly, not the scripts those call. `AGENTSINK_SCRIPT_BUDGET` sets the same. |

Exit codes: 0 nothing at the fail level, 1 a finding at the fail level, 2 the scan itself failed.

## Suggested changes

Every finding has a `fix:` line. With `--suggest`, four common remedies also come as the lines to
change: a file and line, then the lines to take out there (`-`) and the lines to put in (`+`).

```
  suggest: let only owners, members and collaborators of the repository start the job `triage`
    .github/workflows/triage.yml:8
      +     if: contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.issue.author_association)
```

- AWI001 on a job that nothing guards: an `if:` on `author_association`, written for the events the
  workflow runs on (triggers an outsider cannot fire keep running) and joined to an `if:` the job
  already has with `&&`. On a comment or review, when the agent also reads the issue or pull
  request under it (the prompt names it, the job fetches it, or the agent action reads the thread
  itself), the condition asks for both the commenter and that item's author.
- AWI002 where the text is pasted by `${{ }}` into a `run:` script or into `actions/github-script`:
  the expression moves to `env:` and the script reads `"$NAME"` or `process.env.NAME`.
- AWI107: `persist-credentials: false` on the checkout, unless a later step of the job pushes
  (`git push`, or an action that commits or opens a pull request) and so needs the token.
- AWI103: the `uses:` line with the place for a commit SHA left open. agentsink does not use the
  network, so it does not look the SHA up.

A suggestion is only made when it can be written by rule and is known to be right; any other
finding keeps its `fix:` line alone. The `if:` is passed through the same code that decides whether
a job is guarded, so agentsink does not suggest a check it would not accept itself. An expression is
moved only where the quoting around it is understood: not inside a here-document, backquotes or a
folded block (`run: >`), not on a command that reads its arguments as a program (`eval`, `bash -c`,
`jq`, `env`, `timeout`, `xargs`, arithmetic, a pipe into a shell), not where it is the command itself, not in a PowerShell
step, and not where the text was pasted as JavaScript code rather than into a string. A script that
writes `$GITHUB_ENV`, or JavaScript that starts programs or evaluates text, gets no suggestion: the
variable could go the same way. The `if:` is only suggested for text that the author of the event
wrote, not for text a job collects on a timer, logs of other runs or artifacts.
Moving text to `env:` stops it being run as part of the script; it is still text an outsider
shaped, so the rest of the `fix:` line applies.

In JSON (`--format json --suggest`) the finding carries a `suggestion` object: `kind`, `summary`,
`file`, and `edits`, each with a `line`, the lines to `remove` from there and the lines to `insert`
in their place (with nothing to remove, before that line). For AWI103 `edits` is empty and
`example` holds the line to complete by hand.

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
  - uses: CodeSlash-ai/agentsink@v0.3.0   # or the full commit SHA of that tag
    with:
      fail-on: high
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: agentsink.sarif
```

## On pull requests

A repository that already has findings would fail every pull request. With `--baseline`, a scan
fails only on what the pull request adds: scan the base branch to a JSON report, then scan the pull
request against it.

```yaml
name: agentsink
on:
  pull_request:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: base
          persist-credentials: false
      - uses: actions/checkout@v4
        with:
          path: head
          persist-credentials: false
      - name: Install agentsink
        run: cargo install --locked --git https://github.com/CodeSlash-ai/agentsink --tag v0.3.0 --bin agentsink
      - name: Scan the base branch
        run: agentsink scan base --format json --output base.json --fail-on never
      - name: Scan the pull request
        run: agentsink scan head --baseline base.json --format github
```

Both scans read the whole repository, never only the changed files: an edit to a script changes
paths through workflows that did not change. With a baseline the scan still runs in full; findings
that are in the baseline are left out of the report and of the exit code, and one line says how many.

A finding is the same finding when its rule, file, source and what the text reaches are the same,
and so are the job the sink is in, the text of the sink's line (runs of digits apart) and what that
job runs with (its token's write access and its secrets). Line numbers are not part of that, so a
line added above does not make everything new; the same paste in a new job, another command on the
line, or a job that gained permissions or secrets does. A finding
that is more severe than it was in the baseline counts as new, and so does a second copy of a known
one and one whose trust check is gone. In a JSON report this identity is the `fingerprint` of each
finding; in SARIF it is the `partialFingerprints` entry. Write the baseline with the same
`--min-severity` and `--show-guarded` as the scan that reads it. A baseline that cannot be read, or
that another version wrote with fingerprints of a different kind, ends the scan with exit code 2.

The workflow runs on `pull_request`, where a pull request from a fork gets a read-only token and no
secrets. That is why the results are annotations (`--format github`) and not a comment: the job
cannot write one, and it should not be given a token that can.

To send the new findings to code scanning as well, give the job `security-events: write` next to
`contents: read` and replace the last step with:

```yaml
      - name: Scan the pull request
        run: |
          agentsink scan head --baseline base.json --format sarif --output agentsink.sarif --fail-on never
          agentsink scan head --baseline base.json --format github
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agentsink.sarif
```

The action above takes the same file as its `baseline` input.

## Rules

| Rule | What it means |
|---|---|
| AWI001 | Outsider text reaches the prompt of an agent that has tools in the job. |
| AWI002 | The answer of an agent that read outsider text is executed: pasted into a `run:` script or `actions/github-script`, passed to `eval` / `bash -c`, or written to `$GITHUB_ENV`. |
| AWI003 | The answer of an agent that read outsider text is passed to something that writes: `gh`, git, a network request, or an action such as create-pull-request. Comment-only uses are rated low. |
| AWI004 | A workflow posts an agent mention (`@claude ...`) as a comment under a personal or app token, for an item outsiders can open. The comment starts the agent's own workflow as a trusted user. |
| AWI005 | A compiled GitHub Agentic Workflow (gh-aw) that anyone can start, graded by the writes its agent may ask for. |
| GHA001 | Expression injection: text an outsider controls (an issue's, pull request's, comment's or discussion's title or body, a branch name, a wiki page name, the triggering run's branch or commit message, an issue or pull request read back through the API, and inputs, outputs and `env:` values made from them) is pasted by `${{ }}` into a `run:` script, the JavaScript of `actions/github-script`, or the script input of a few actions that run one. High when the job holds a secret, a write token, `id-token: write`, or no `permissions:` block; medium with a read-only token and nothing else; low on `pull_request` alone. |
| GHA002 | A pull request's code is run in a privileged job ("pwn request"): on `pull_request_target`, `issue_comment` or `workflow_run`, after a checkout of the pull request's head, a step installs (`npm ci` without `--ignore-scripts`, `pip install .`, `poetry install`, ...), builds or tests it (`make`, `cargo`, `gradle`, `mvn`, `go test`, `docker build`, `pytest`, `pre-commit`, ...), runs one of its scripts, uses a local action (`uses: ./...`), or runs in it a tool that loads code from the folder it runs in (`python3 -c`, `python3 -` and `python3 -m`, which put that folder first on `sys.path`; `npx`, `bunx`, `pnpm dlx`, which read `.npmrc`, `bunfig.toml` and `node_modules/.bin` there; `eslint`, `prettier`, `jest`, `vitest`, which load a JavaScript configuration file found there). High with a secret or a write token, medium otherwise. |
| GHA003 | Artifact poisoning: a `workflow_run` job takes the artifacts of a run that a fork's pull request can start, and runs what they hold, unpacks them over the workspace and then runs code from it, or reads them into code by `${{ }}` or into `$GITHUB_ENV`. |
| GHA004 | Text an outsider controls that can hold a newline (a body, a comment, a commit message) is written to `$GITHUB_ENV` through a variable: a line of its own sets `BASH_ENV`, `LD_PRELOAD` or the like for every later step (the runner refuses `NODE_OPTIONS`). |
| AWI101–AWI111 | Configuration notes, medium at most, so they never fail a scan at the default threshold: permission checks switched off (101), an agent open to every user (102), an unpinned agent action (103), a broad token on an outsider trigger (104), no egress block (105), an unpinned MCP server (106), a checkout that keeps credentials (107), `pull_request_target` (108), a privileged `workflow_run` (109), a push to the default branch after an agent (110), an agent workflow in another repository that the scan cannot read (111). |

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
  On `workflow_run`, a checkout of a pull request's head counts too when it is worked out at run
  time: a `repository:` named for a head's repository or a fork (`head_repo`), a `ref:` named for
  a head's commit (`HEAD_SHA`), or `allow-unsafe-pr-checkout` switched on. Only the name is read.
  A `ref:` named for a branch with no such repository is a branch of this repository, and another
  repository expression (`vars.X`, `github.repository_owner`, the event's own repository) is not
  taken as a fork's.
- Scripts a step calls (`./scripts/triage.sh "$TITLE"`, `python3 .github/scripts/review.py`,
  `node scripts/ask.mjs`, `python -m tools.review`). Shell scripts are read like a `run:` block, with
  the arguments and environment they are given. Python and JavaScript are summarised: does the file,
  or a local module it imports, start an agent or call a model, and which environment variables,
  arguments, standard input or event data does it read. The finding points into the script.
- What a called program does with a model's answer: writes it to a step output (followed onward), or
  interpolates it into a shell command (`execSync`, `os.system`, `subprocess` with a shell).
- A program that starts no agent but reads an agent's answer (an environment variable, its
  arguments, standard input) and approves or merges a pull request or pushes commits: the answer
  decides what it does (AWI003). High when the step, its job or its workflow hands the program a
  credential of its own that it reads, a secret other than `GITHUB_TOKEN` and model keys (a name
  marked as a personal access token, `..._PAT`, counts whatever else it says) or a token a step
  minted; one in `GH_TOKEN` or `GITHUB_TOKEN` counts unread, since `gh` reads it itself. Comments
  and messages are left out: a command in a string counts only where it is run (handed to a call
  named for running one, such as `subprocess.run`, `os.system`, `execSync` or a helper `run_cmd`
  whose body runs it; split into arguments; given to zx or `bash -c`; held in a command variable
  or a table of commands that is run), not in `print("git push failed")`. A `.merge(` counts on a
  pull request object (`pr`, or a variable set from `get_pull(`), not on a data table. An approval counts only as a review's event
  (`event="APPROVE"`, `gh pr review --approve`, or an event the program does not fix), the merge
  endpoint only when sent with PUT, and a GraphQL merge only in a string that says `mutation`.
- Agent frameworks that are handed tools (agno, CrewAI, AutoGen, smolagents, LangGraph and similar),
  and models called over HTTP from a `run:` step or a script, including providers such as Groq,
  DeepSeek, Mistral, OpenRouter and GitHub Models.
- Reusable workflows and composite actions inside the repository, including their inputs and outputs.
- Agent actions: GitHub AI Inference, Gemini CLI, Claude Code Action, Claude Code Base Action,
  Claude Code Security Review, OpenAI Codex Action, plus a short list of others by name.
- Agent command-line tools started from `run:` (`claude`, `gemini`, `codex`, `aider`, `goose`, ...).
- Compiled GitHub Agentic Workflows (`gh aw compile` output, `*.lock.yml`). The agent sits behind a
  firewall wrapper and generated jobs, so agentsink reads what the compiler writes in fixed places:
  the triggers, whether activation checks the actor's role, the engine, the allowed tools, the safe
  outputs and the agent job's permissions. A workflow anyone can start is reported, graded by what
  its agent can ask for; a role-checked one is kept as a guarded path.
- An issue or pull request read back through the API in `actions/github-script` (`issues.get`,
  `pulls.get`, `listComments`) and passed on through `core.setOutput` or the return value.
- A scheduled agent whose prompt sends it through the open issues or pull requests (`gh pr list`,
  `gh issue list`, `gh search`): nobody starts the job, but the agent reads what anyone wrote.
- Files left by the run that triggered a `workflow_run` workflow, when a fork's pull request can
  start that run; `repository_dispatch` payloads; an agent that is given only the number or URL of
  the issue, pull request or comment.
- Programs written inline in a step (heredocs, `python -c`, `node -e`) that call a model or run
  its answer.
- A model verdict that reaches an approve or merge command.
- Commit messages read with `git log`, as a low-trust source (two levels down): outside
  contributors wrote some of them.
- An agent that handles a dependency bot's pull requests in a job that can approve or merge: the
  pull request quotes release notes written upstream. The bot may be picked in an earlier job.
- Text gathered into a file by a group of commands (`{ ...; } >> prompt.md`), by a `jq` program
  that runs over several lines, or by `actions/github-script` (`fs.writeFileSync`), and files a
  converter makes from those (`--input a.json --output b.json`). A prompt file that names such a
  file sends the agent to it.
- A prompt assembled as one string over several lines (`prompt="...` to the closing quote).
- A script that branches on its first argument (`case "$1" in prepare) ... run) ...`) is read one
  subcommand at a time, with the files one call leaves for the next.
- Logs of earlier workflow runs (`gh run view --log`). On a timer, they count as outsider text when
  the workflow they come from can be started by an issue or a pull request, not when it only runs on
  a timer or by hand; when the job does not say which workflow, the finding is one level lower.
- An agent started with a GitHub MCP server (`@modelcontextprotocol/server-github`,
  `github-mcp-server`): it can read the issue itself.
- A program that starts a command with an agent's permission mode (`danger-full-access`,
  `bypassPermissions`) without naming a known agent, and a project's own binary started the way
  agents are (`"$AGENT_BIN" --model ... < prompt`), one level lower because its tools are unknown.
- A helper that lists discussions, issues or pull requests through the GraphQL API and prints them.

For the GHA rules:

- The same sources as the agent rules, with what is only an agent's (a pull request's files it
  reads, an item it is pointed at) left out, and `repository_dispatch` payloads left out (sending
  one takes a token with write access). Commit messages of a push count, two levels lower.
- Only a value that is the text counts: `${{ contains(github.event.comment.body, '/ok') }}`, a
  comparison, the condition of `a && b || c`, and an `env:` variable set to such a test yield
  `true` or `false`, not the text; so does an `env:` variable set that way and carried on
  through a shell variable and a step output.
- A one-line value (a title, a branch name) on a comment line or in a here-document whose
  delimiter is quoted cannot get out, and is not reported there; a body or a commit message can.
- `actions/github-script` that reads the pull request or issue back (`pulls.get`, `issues.get`)
  and sets a field its author wrote (`head.ref`, `title`, `body`) as an output.
- A value that went through an output, input or variable named for an id, a number, a hash, a
  URL or a flag (`pr_number`, `head_sha`, `submission_id`, `is_draft`) is taken as picked out of
  the text, not the text, and is not reported; so is one named for what the base repository
  holds (`base_ref`, `head_repo`). In `actions/github-script`, `${{ toJSON(x) }}` is an escaped
  string and is not reported; in a shell script it is.
- Text that reached the paste through a script's own processing (the `result` of an
  `actions/github-script` step, or three or more variables and files of a shell script) is one
  level lower, with a note: the scanner does not see what that processing kept of it.
- A checkout of a branch by name (`ref: ${{ github.event.workflow_run.head_branch }}`) from the
  repository itself is the repository's own branch of that name, not a fork's code; nor is a
  checkout of a repository named by a secret, a variable or a fixed `env:` value. A folder that a
  later checkout fills with the repository's files is not the artifact's.
- For GHA003 and GHA004 a value written to `$GITHUB_ENV` is not reported when the script checks
  it against an anchored pattern first (`[[ "$n" =~ ^[0-9]+$ ]]`), sets it through a command that
  leaves one line (`tr -d '\n'`, `head -1`, `jq -c`, a function named `oneline`), or, for text
  read through the API, names it for a number or a hash (`PR_NUMBER=`), or a title, login or branch.
  Nor when it is set by a `jq` filter that reads only fields with a fixed set of values (`.state`,
  `.merged`, a number), or when a variable earlier on its way was checked against such a pattern
  (the number a lookup was made with). `jq --ascii-output` leaves one line too, and so does a
  `jq` pick of one field that holds a line (`.head.ref`, `.title`, `.user.login`).
- A value cut down on its way by `grep -o` to a class of letters, digits, `_` and `-`
  (`'@[a-zA-Z0-9_-]\+'`) or to a choice of fixed words (`'board=(alpha|beta|both)'`), and a field named for a number of a grouped expression
  (`(github.event.pull_request || github.event.issue).number`), are not reported.
- In `actions/github-script`, text read from the event and cut down in the same statement by
  `.replace(/[^a-z0-9-]/g, '')` (a class of letters, digits, `_`, `-`, `.` and `/`; where it
  keeps white space, a replace of the white space follows) or by a match whose every capture is a
  run of such a class (`/^\/go ([\w./-]+)/`) is not reported.
- A paste of the pull request's branch name after a checkout of that branch by name from the
  repository itself is not reported: a name that carries a payload is no branch there, so the
  checkout fails and the step is not reached (unless it runs on `failure()` or `always()`).
- An artifact that `dawidd6/action-download-artifact` keeps zipped (`skip_unpack: true`) is
  unpacked only by a later `unzip`, and only the members it names.
- For GHA002 a `docker/build-push-action` or `docker/bake-action` whose context is the checkout
  runs the checkout's code (the Dockerfile's `RUN` lines); with no context, build-push-action
  builds from git at the event's own commit and is not counted.
- For GHA002, the checkouts the agent rules already recognise (the head's ref or SHA, `refs/pull/`,
  `gh pr checkout`, the triggering run's head on `workflow_run`), narrowed: a `run:` step has to
  put the head in the working tree (`gh pr checkout`, or `git checkout`, `switch` or `reset
  --hard` of the pull request's ref or of `FETCH_HEAD` after fetching it); fetching it, `git show`
  or `git diff` of it, or checking out single paths from it (`git checkout FETCH_HEAD -- docs/`)
  is not running it; nor is fetching the pull request's branch by its name (`headRefName`,
  `github.head_ref`) from `origin` and checking that name out, since a fork's branch is not
  there. A `ref:` written per event (`event_name == 'pull_request' && head.sha ||
  base.sha`) counts only if it gives the head on a privileged event, and
  `github.event.pull_request.head.sha` counts only on the pull request events that carry it (on
  `issue_comment` it is empty and the default branch is checked out; as one alternative among
  others, the others decide). A command pointed at a folder
  out of the workspace (`--directory "$RUNNER_TEMP/trusted"`, a script under `../`) does not run
  the checkout, nor does a script put back from a trusted ref just before (`git checkout
  origin/main -- tools/run.sh`); a checkout step whose `if:` leaves out forks
  (`is_fork != 'true'`) is not the outsider's. A checkout into a folder of its
  own (`path:`) counts only for commands that go there (`cd`, a `cd` line earlier in the script,
  `working-directory:`, a script of that folder; for the tools that load from the folder they run
  in, naming the folder as an argument is not enough); a later checkout of the repository at the root ends it. One finding per job, at
  the first step that runs the code. A job behind a step that stops it for a pull request from a
  fork (the head repository tested against this one, then `exit 1` on the fork's side of the test,
  in an earlier step or in a job it needs), or whose `if:` keeps forks out
  (`!github.event.pull_request.head.repo.fork`, `head.repo.full_name == github.repository`, an
  output named for a fork that has to be `'false'`), or that comes after a step that runs only for a
  fork's pull request (`if: steps.pr.outputs.is_fork == 'true'`) and stops the job, is not
  reported. A test whose failing side is the repository's own branches, or that runs after the
  code, does not count, and nor does one that fails a fork only together with another term
  (`if (isFork && !pr.maintainer_can_modify)`). A checkout into a folder named by an expression (`path: ${{ env.DIR }}`)
  is a folder of its own, not the root.
- On `issue_comment`, a checkout of an output set from the pull request's head looked up through
  the API (`pulls.get` then `core.setOutput('sha', pr.head.sha)`, or `gh pr view --json
  headRefOid`, directly or through one variable) is a checkout of the pull request's code. Only
  the head's commit counts (or its branch name together with the head's repository): a branch name
  alone is a branch of this repository, and of a line that sets several outputs only the part for
  the named output is read.
- For GHA003, artifacts fetched by `actions/download-artifact` with the triggering run's id,
  `dawidd6/action-download-artifact`, `gh run download`, and a zip saved by `actions/github-script`
  then unpacked with `unzip`. A step that only runs when the download failed
  (`steps.<id>.outcome == 'failure'`) has nothing unpacked. Files of an artifact are followed through the shell into
  `$GITHUB_ENV`, step outputs and `${{ }}`.
- actions/checkout v7 and later turn away a fork's pull request under `pull_request_target` and
  `workflow_run` unless `allow-unsafe-pr-checkout` is set (per the action's own documentation); after such a checkout (a version tag, or a commit hash with
  the version in the comment after it) GHA002 is two levels lower: a branch of the repository
  itself still runs. In a workflow only called, a ref that only those two events fill
  (`github.event.workflow_run.head_sha`) counts as one of them.
- An artifact unpacked at the root by a command that keeps files already there (`gh run
  download`, `unzip` without `-o`) can only add files, and a finding for code run after it is one
  level lower; `unzip` of named members unpacks only those.
- A `workflow_run` whose `branches:` are all plain names fixes the triggering run's branch name to
  one of them, so it is not pasted text an outsider writes (the code of that branch still is: a
  fork may name its branch `main`, so the filter does not lower a GHA002 finding, and neither does
  `conclusion == 'success'`, which the fork's own run decides). A job
  whose `if:` admits only runs that were not for a pull request (`workflow_run.event ==
  'release'`, `workflow_run.head_sha == github.sha`) is not reported for the triggering run.
- On `workflow_run`, the workflows it follows (`workflows:`) are looked up in the repository: when
  none of them runs for pull requests, the triggering run's branch, commit message and artifacts
  are not an outsider's and nothing is reported; when one cannot be found, the finding is one
  level lower and says so.
- A paste or `$GITHUB_ENV` write of the comment's own text is not reported when the job first
  checks the person who commented (a permission lookup, `MAINTAINERS`) and the side of that check
  that stops the job is the one without write access (`!= "admin"` then `exit 1`): the comment is
  theirs. A check that lets readers through (`== "none"` then `exit 1`, or a failing side joined
  with another term: `!isWriter && !dryRun`) lowers the finding one level instead, and a check in
  a later step than the paste does nothing. The same holds for author lists and trusted lists. A
  term that names the event is not counted as joined, whatever event it names.
- An output named for a flag (`skip_tests`) is not text.
- A called workflow with no `permissions:` block gets the token its caller's job allows; a
  caller that sets one rates the called job by it.
- A label that asks for a mechanical action (`rebase`, `update-branch`, `backport`) does not lower
  a paste of the branch's name in a job with a personal token: whoever adds it is not asked to
  read the name.
- Past their work budget for a file, the GHA rules stop and report nothing more for it (with a
  note): a check cut short is not taken as failed.

## Other CI systems (experimental)

When the scanned folder holds a `.gitlab-ci.yml`, an `azure-pipelines.yml` or a `.azure-pipelines/`
folder, those files are read as well, next to any GitHub workflows. Every finding from them carries
the note `experimental: GitLab CI support` or `experimental: Azure Pipelines support`. The rules
are the same three: outsider text reaching an agent (AWI001), a model's answer executed (AWI002),
a model's answer passed to something that writes (AWI003).

What is read:

- **GitLab CI.** Jobs in `.gitlab-ci.yml` and in files it includes with `include: local`
  (`*` in the file name too), through `extends:`, `default:` and `!reference`. `before_script` and
  `script` are read as one shell script, `after_script` as another, by the same shell reader as a
  GitHub `run:` step, and script files a job calls are followed. Outsider text is the predefined
  variables a merge request or a commit fills in: `CI_MERGE_REQUEST_TITLE`,
  `CI_MERGE_REQUEST_DESCRIPTION`, `CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`, `CI_COMMIT_MESSAGE`,
  `CI_COMMIT_TITLE`, `CI_COMMIT_DESCRIPTION`, `CI_COMMIT_AUTHOR`, `CI_COMMIT_REF_NAME`,
  `CI_COMMIT_BRANCH`, `CI_COMMIT_TAG`, `CI_COMMIT_TAG_MESSAGE`, also when `variables:` passes one
  on under another name. Writes are `glab` commands, `git`, and API calls with the job token.
- **Azure Pipelines.** `steps:` at the top of the file, in `jobs:` and in `stages:`, deployment
  jobs included, and step, job and stage templates kept in the same repository (plain string
  parameters are filled in). `bash:` and `script:` steps and the inline scripts of the Bash,
  CmdLine and AzureCLI tasks go through the shell reader. Outsider text is
  `System.PullRequest.SourceBranch`, and, as text that arrives with a commit,
  `Build.SourceVersionMessage`, `Build.SourceBranch` and `Build.SourceBranchName`. A macro such as
  `$(Build.SourceVersionMessage)` is pasted into the script before the shell runs it, and is
  followed as that; the upper-cased form `$BUILD_SOURCEVERSIONMESSAGE` and anything mapped with
  `env:` is followed as a variable. A model's answer kept with `task.setvariable` is followed into
  the later steps of the job, where pasting it with `$(name)` is AWI002. Writes are `az repos`,
  `az pipelines`, `az boards`, `git`, and calls to the Azure DevOps API. `pwsh:` and `powershell:`
  steps, and `script:` on a Windows pool, are not read line by line: an agent command in one,
  together with the outsider text the script names, is reported with low or medium confidence.

How findings are rated:

- Whether a fork's pipeline runs here at all, and with which secrets, is decided by project
  settings that are not in the repository. So a finding is rated **medium at most**, unless the
  file itself shows a credential in the job, or for Azure in the step (the job token, a variable
  named like a token or password, `System.AccessToken`, kept git credentials), and a rule that
  runs the job for merge or pull requests, with nothing in the way. Each finding names the
  settings to check.
- Merge request variables in a job that never runs in merge request pipelines hold nothing, so
  they are not reported. The rules read for this are `rules:if`, `only:` / `except:`,
  `workflow: rules`, and for Azure the `pr:` key and `condition:`.
- A job that only lets in merge requests from the same project
  (`$CI_MERGE_REQUEST_SOURCE_PROJECT_PATH == $CI_MERGE_REQUEST_PROJECT_PATH`), a job started by
  hand (`when: manual`), a step that skips pull requests from forks
  (`eq(variables['System.PullRequest.IsFork'], 'False')`) and a pipeline with `pr: none` are kept
  as guarded paths (`--show-guarded`).
- Text that arrives with a commit, outside a merge request pipeline, is two levels lower, as a
  push is for GitHub. In Azure that covers `Build.SourceVersionMessage` everywhere: on a pull
  request build it is the message of the merge commit the server makes.

What is not there yet:

- No reviewed set of real pipelines stands behind these two readers, unlike the GitHub one. The
  cases under `tests/fixtures/gl_*` and `az_*` were written from the documentation.
- Project, group and pipeline settings are not visible: protected variables and branches, who may
  run a fork's pipeline in the parent project, whether fork builds get secrets, approval checks on
  environments, variables kept in the web interface or in variable groups.
- Nothing from another project is read: `include: project`, `remote`, `template` and `component`
  in GitLab, `template: file@repository` and `extends:` across repositories in Azure. They are
  listed as "not followed".
- Text fetched while the job runs (`glab mr view`, an API call for the merge request's notes) is
  not a source yet, and neither is what a trigger token or webhook sends (`TRIGGER_PAYLOAD`).
- The predefined variables exist in every job. An agent whose own command names none of them, in
  a script where another line does (`git push origin "HEAD:$CI_COMMIT_REF_NAME"`), is still
  reported, with low confidence and a note.
- `CI_COMMIT_MESSAGE` is taken as the author's text in every merge request pipeline. What it
  holds in a merged results pipeline, which runs on a commit GitLab makes, was not confirmed.
- Between jobs nothing is followed: no artifacts, dotenv reports or output variables.
- `glab` and `az` write commands inside a called script file are not recognised (`git`, `curl`
  and `eval` are). The configuration rules (AWI1xx) do not look at these files.
- A job started by hand (`when: manual`) is treated as guarded, on the ground that a project
  member decides when it runs. The text it then reads is still the merge request author's, so
  look at these with `--show-guarded` when members start such jobs without reading the request.
- Conditions are read narrowly. In GitLab, a test on `CI_COMMIT_BRANCH` or `CI_COMMIT_TAG` keeps
  a job off merge request pipelines only when it needs the variable to be set, with no `||`. In
  Azure, a test in `condition:` counts only as the whole condition or an argument of `and(...)`;
  steps under `${{ if }}` are read whatever the expression says.
- PowerShell is not traced. `rules:changes`, `rules:exists`, rules behind `!reference`, and
  template expressions other than `${{ parameters.name }}` are not evaluated.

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
  github.repository`, or `== github.event.workflow_run.repository.full_name`) counts as a
  not-a-fork check, and so does `workflow_run.event` being `push`, `schedule` or `workflow_dispatch`.
  A check on the branch name alone (`startsWith(workflow_run.head_branch, 'bot/')`) does not: a fork
  can name its branch the same way.
- An agent action's own check on who started the run counts only where the action makes it:
  claude-code-action checks on issue, pull request, comment and review events and, on
  `workflow_run`, also whoever started the earlier run, but not on `repository_dispatch`; opencode
  checks on issue, pull request, comment and review events only. On `workflow_run` that check
  vouches for what the earlier run itself carries: its event fields, its artifacts, logs the
  action is told to read, and a checkout of its own head (`github.event.workflow_run.head_*`,
  directly or through an `env:` variable set to it). Text a step fetches (comments, logs downloaded
  with `gh run view`) and a pull request found another way (a number in an artifact, `gh pr view`,
  a lookup job's output) stay open.
- A condition on an output of another job that checks who is asking (an allow-list, a permission
  lookup) is treated like a home-made authorisation job.
- An agent whose tools are limited to an allow-list, or that runs read-only, drops one level.
- An agent command started without any tool grant (`claude -p` with no `--allowedTools` and no
  permission mode, the Copilot CLI without `--allow-tool`, Codex in its read-only sandbox,
  `--tools ""`) drops one or two levels, and the note says why.
- A step that only runs when an earlier permission-lookup or approval step said so, a check in the
  job that calls a reusable workflow, and a merged pull request are treated like home-made
  authorisation: at most one level down, never below medium.
- A label counts only when the job runs on the labelling itself. A job that tests for the label's
  presence and also runs when the author pushes commits or edits the text gets no reduction.
- Text that arrives with a push, and counters, costs and run states among an agent's outputs.
- A job whose only secret is the model API key and whose token is read-only is rated medium, not high.
- A job that insists a needed job succeeded (`always() && needs.check.result == 'success'`) inherits
  that job's check. Inside an `||` it does not.
- A check two jobs back: a job that needs a job that went past a home-made authorisation check.
- An approval environment: `environment:` named for it (`external-contributor`, `manual-approval`).
  One level down with a note, because the environment's protection rules are not in the
  repository. An environment named after what the job does (`pr-review`) is not one, and one given
  by an expression counts only when every value it can take is named for approval.
- A step that works out whether the pull request comes from this repository, when the agent step
  only runs on its output.
- A label the job refuses (`!contains(labels, 'skip')`) is not a label it waits for.
- Agents that cannot act, one level down each: Claude Code with `Bash`, `Write` and `Edit` in
  `--disallowedTools` (over an outsider's checkout only with `--bare` or `--setting-sources`, or
  when the job deletes `.claude` first, since the checkout's own settings could grant them back), or with a shell limited to
  commands that read (`Bash(gh issue view:*)`); opencode with edits denied and the shell denied or
  limited (`OPENCODE_PERMISSION`); Codex Action with a `permission-profile` that a TOML file in the
  repository defines as read-only with no network; `--sandbox read-only` passed as list items from
  a Python or JavaScript program.
- A `gh` command elsewhere in the step does not make an agent "told to fetch" when its tool
  allow-list has no `gh`.
- A value the script has checked: compared for equality with literals it wrote itself (a `case`
  branch, an `if`, a loop over an array of literals that sets a flag, a guard that exits) or
  matched against an anchored pattern of letters, digits, `.`, `_` and `-`. It is not followed in
  the part of the script that only runs when the check held. A prefix or glob match is not a check.
- A step whose `if:` needs an environment variable to equal a value the workflow fixes to another.
- The pattern file of `grep -f`: it decides which lines come through and passes none of its own.

The GHA rules go through the same checks: a trusted-users `if:` keeps the finding as a guarded
path, a label, a home-made authorisation job or an approval environment lowers it one level, and
`pull_request` alone two. They also lower a finding one level, with a note, for a job that has an
`environment:` of any name (its reviewers are set outside the repository), needs a job named for a
check (`gate`, `approve`, `check-permissions`, `authorize`) or one that is behind such a check,
has an `if:` that lets only one named account start it (`github.actor == 'some-bot[bot]'`), has a
step that writes `NAME=false` to its outputs and exits for authors who are not allowed (when an
`if:` reads that output; one more level when it lets a single named account through), has a step
that sets an output to `true` only on the side of a permission test that has write access, which a
later `if:` requires, has a step that stops the job on a permission lookup or looks the user up in `CODEOWNERS` or
`MAINTAINERS`, uses a command action that checks the commenter's permission or team membership, or sits in a reusable
workflow whose caller needs a label. A job that needs a job waiting for a label is behind that
label too; a workflow that follows (`workflow_run`) only workflows named for a gate is behind that
gate; a `run:` script that, before the paste, stops for an actor who is not on a list of trusted
people (the side of the test that stops is the one of someone not on the list) lowers the paste one
level. For GHA002 a check on the commenter (`/ok-to-test` by a member) lowers it
one level rather than clearing it: the code that runs is still the pull request author's.

A check in a step counts only for what runs after that step, and a step that stops the job counts
as a check only when it stops on the side of the test that is the outsider's. For the GHA rules a
step with `continue-on-error`, or with an `if:` that may skip it on the event (one that tests another
event, a fixed account or another field of the event that the job's own `if:` does not already
require, or a fork-named output that forks fail), checks nothing. A check whose step runs only when an
output of the workflow's steps or jobs or one of its inputs says so (which an outsider may steer)
lowers the finding one level with a note and never clears it. A needed job with
`continue-on-error` checks nothing either, whatever its name, and nor do a stop inside a comment (`echo fork # exit 1`) or a
here-document (`cat > guard.sh <<'EOS'`), a
permission lookup of a fixed account (`collaborators/someone/permission`), or an output of a
checking job that one branch of the `if:` does without (`needs.check.outputs.ok == 'true' ||
startsWith(github.event.comment.body, '/force')`).

A permission lookup lowers a finding only when it can stop something: its step can fail on the
answer, a later `if:` or a job output reads what it found, or it picks the agent's tools. A step
that copies the author's association into an output or the prompt and names no role is not a check.

## Limits

- GitHub Actions is the system the scanner was built and checked against. GitLab CI and Azure
  Pipelines are read experimentally, with the gaps listed under "Other CI systems" above: no
  reviewed set of real pipelines behind them, no view of project settings, nothing read from
  other projects or remote templates.
- Reusable workflows and actions in other repositories are not fetched. They are listed as "not followed"
  unless you give a local checkout with `--repo-map`.
- Called scripts are found by their path on the command line. A script reached another way (an npm
  script, a Makefile target, a path built at run time, a JavaScript action's `dist/index.js`) is not read.
- Python and JavaScript are summarised, not traced: when a program starts an agent and also reads a
  tainted input, the scanner assumes the two are connected and marks the finding medium confidence.
  Likewise a program that reads an agent's answer and somewhere approves, merges or pushes is
  assumed to let the answer decide that, also when it only uses the answer for a comment.
- A called shell script is given every tainted variable of the calling step, exported or not.
- Shell reading is line-based. It does not understand functions or loops over data.
- Issues listed from another repository (`--repo "$OTHER"`) are not assumed to be open to outsiders.
- A check done inside a called script (a permission lookup, a fork test) is not seen.
- In `actions/github-script`, `context.payload` and API reads are followed into `core.setOutput`,
  `return` and files written with a fixed path, not further.
- A workflow that drives megabytes of shell reaches the script budget (`--script-budget`): from
  there on only the scripts the workflow calls directly are read. The report says when this happens.
- Agents started through a wrapper the scanner does not know are seen only by the two signs above
  (an agent's permission mode, or a binary given a model and a prompt). Others are missed.
- A Python or JavaScript program is split by subcommand only in the plainest forms (an `if`/`elif`
  chain or a `switch` on the command word). Commands registered by decorators or looked up by
  name leave the file whole, and a finding in it can then carry the permissions of the wrong job.
- Files are followed through `upload-artifact` and `download-artifact` between jobs of one
  workflow when the paths are written out. A path held in a shell variable of a called script is
  not matched.
- A model's answer given to `jq`, `sed`, `awk` or `sqlite3` as their program is not reported
  (given to `watch`, `timeout`, `env`, `ssh`, `su -c` or a database client's `-c`, it is).
- A value checked to be a number or a commit hash is not followed into text, but is still
  followed into commands that write, since whoever wrote it picks which number. The check is not
  seen when the variable is also set inside a function, and the reader gives up on a script
  whose blocks or quotes it cannot pair up.
- `--baseline` tells findings apart by rule, file, source, job, the text of the sink's line and
  what the job runs with. A change that keeps all of those (only the agent's tool list on
  another line, say) is not seen as new.
- Whether a file's text reaches what a Python or JavaScript program writes is not worked out: a
  program given a tainted file and an output path is assumed to pass the text on, also when it
  only uses the file to decide what to drop.
- A gh-aw finding rates what the agent may ask for. It does not weigh that system's own output
  sanitising and threat-detection pass.
- A file written in one job and downloaded as an artifact in another is not followed.
- Actions outside the list above are not recognised as agents.
- It reads the tool flags on the command line and Claude Code's settings files, not every way an agent can be configured, so AWI001 says the agent is exposed, not that it is exploitable.
- The GHA rules read the workflow, not the repository's settings: whether the token's default is
  write, which secrets fork runs get, environment protection rules. A job with no `permissions:`
  block is rated as if its token could write, with a note.
- GHA001 does not follow a value through a called script file or a Python or JavaScript program
  into code; only `${{ }}` pastes in the workflow and action files are read. A check of the
  value inside the script (a regular expression, a number test) before the paste is not seen.
  Names are taken at their word: an output called `pr_number` that holds a title is missed, and one
  called `branch` that holds a checked number is reported. Some lowerings are blunt: text that
  passed three or more shell variables or files, a script that mentions a trusted list and exits
  before the paste, and a `workflow_run` of a workflow named for a gate are each one level lower
  whether or not the processing, list or gate holds. A step that writes `$GITHUB_OUTPUT` through a
  here-document taints every output of the step, so a base branch or a number written beside a
  title is reported.
- `github.event.workflow_run.pull_requests[*]` is empty for a fork's pull request, so a checkout
  of its head is not counted; a checkout of `workflow_run.head_branch` by name is the base
  repository's branch of that name, not counted either (its `head_sha` is).
- GHA002 knows install, build and test commands, and the tools that load code from the folder
  they run in, by name; `python3 -I` and `-P` are taken as keeping the folder off `sys.path`; a project's own tool that loads code
  from the checkout under another name is missed, and a command is not known to stop short of
  running code (`make -n`). It does not look into the checked-out files, so it cannot tell that a
  project has no install scripts. The checks that lower it are read by name and shape: an
  environment with no reviewers, or a job named `gate` that checks nothing, still lowers it.
- GHA003 does not follow files an `actions/github-script` step reads out of an unpacked artifact
  (`fs.readFileSync`), and treats an artifact as the outsider's whenever a fork's pull request can
  start the run that made it.
- A clean report does not mean a workflow is safe.

## How it compares

See [bench/COMPARISON.md](bench/COMPARISON.md) for runs against thirteen other open-source scanners,
with their caveats. The latest (section 7, 2,000 public repositories) found that most of what the other
tools report is hygiene, such as unpinned actions, and that the real problems they catch and agentsink did not
were all one shape, untrusted checkouts followed by execution, which the GHA rules (section 8) were written
to cover. Those runs predate the GHA rules, which have not yet been compared with other scanners; nothing
here claims agentsink finds more or fewer flaws of that kind than other tools.

The labelled cases can be run against any scanner: [bench/suite/](bench/suite/README.md) lists them,
says what each one shows, and has a small runner that prints how often a tool flags a vulnerable
workflow and leaves its fixed twin alone.

## Development

```
cargo build --release
cargo test --test fixtures             # the labelled cases
cargo test --lib                       # unit tests
./target/release/agentsink-bench cases # fixture table; add other scanners with --tool
python3 -I bench/suite/gen_cases.py     # after adding a fixture: rebuild bench/suite/cases.json
```

The source is in `src/`: `yaml.rs` (loading with line numbers), `expr.rs` (`${{ }}` and `if:`),
`specs.rs` (known agents), `shell.rs` (script reading), `scripts.rs` (called scripts), `engine.rs`
(the walk over workflows, jobs and steps), `classic.rs` (the GHA rules), `pins.rs` (values a script has checked), `subcmd.rs`
(programs with subcommands), `report.rs` (output formats), `baseline.rs` (`--baseline`),
`suggest.rs` (`--suggest`), and for the other CI systems `gitlab.rs`, `azure.rs` and what they
share in `ci.rs`.

Each directory under `tests/fixtures/` is a small repository; `expected.json` says which rules must
fire and whether the scan must fail.

## Licence

MIT. See [LICENSE](LICENSE).
