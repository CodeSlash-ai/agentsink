# The case suite

A set of small repositories, each holding one GitHub Actions workflow (and the scripts it calls)
in which text an outsider can write does, or does not, reach an AI agent or a step that trusts the
agent's answer. Any scanner that takes a folder and says "this fails" or "this passes" can be scored
on it.

The cases are the test fixtures of agentsink, in [`tests/fixtures/`](../../tests/fixtures). They are
not copied here. This folder holds:

| File | What it is |
|---|---|
| `cases.json` | One entry per case: name, path, label, expected rules, one line on what the case shows, and its pair. |
| `gen_cases.py` | Rebuilds `cases.json` from `tests/fixtures/expected.json`; `--check` fails when the two are out of step. |
| `run.py` | Runs a command on every case and prints the score. |
| `results/` | One result file per tool that was run. |

Both scripts need Python 3 and nothing else.

## What this is and is not

- **We wrote the cases, and the labels are our judgement.** "Safe" means "should not fail a build at
  the high threshold", not "nothing worth mentioning". Someone else could reasonably label some of
  them differently.
- **agentsink was built against these cases.** Every one of them is a test it has to pass, so its
  own score here is perfect by construction and says nothing about workflows we did not think of.
  A tool built by the people who wrote a benchmark does well on it.
- **The pairs are the part worth looking at.** Many cases come in twos: a workflow with the problem
  and a twin that differs by the one thing that removes it (a trust check, a quoted value, a
  narrower tool list). A tool that flags every workflow with an agent in it scores full marks on the
  vulnerable cases, and so does a tool that follows the path. Only the second one flags the
  vulnerable workflow and leaves its twin alone. That is the "tells apart" number.
- **No case names a project.** Some cases are modelled on workflows we read in public repositories.
  They are reworded and cut down, with names, prompts and file names changed. The agent actions and
  command-line tools that appear in them are there because workflows use them, not because they are
  at fault.
- **It is not a measure of real-world accuracy.** A case is a few dozen lines. Real workflows are
  longer and messier, and a tool can do well here and badly there, or the other way round.
- Results for other scanners are in [`../COMPARISON.md`](../COMPARISON.md), with their caveats.
  That document was written before this runner existed and uses an earlier, smaller set of cases
  and pairs.

## The cases

Each entry of `cases.json`:

```json
{
  "name": "p2a_needs_skipped_also_runs",
  "path": "tests/fixtures/p2a_needs_skipped_also_runs",
  "label": "vulnerable",
  "rules": ["AWI001"],
  "what": "The agent's job runs when the checking job succeeded or was skipped, and it is skipped exactly when an outsider comments.",
  "pair": "safe_needs_success_of_checked_job"
}
```

| Label | Meaning | Taken from `expected.json` |
|---|---|---|
| `vulnerable` | A scan at the high threshold should fail. | `"vulnerable": true` |
| `reportable` | There is a path worth reporting, but below high: a home-made check stands in the way, the agent cannot act, or the answer only decides a harmless write. | not vulnerable, and a path rule (`AWI0xx`) is expected |
| `safe` | No path from outsider text through an agent is expected. | not vulnerable, no `AWI0xx` rule |

`rules` are agentsink's own rule numbers (see the main [README](../../README.md#rules)); another
tool can ignore them. A case's name is not its label: a few `safe_...` cases are `reportable`, and
several `p2a_...` cases are too. `pair` is the name of the case's twin, or `null`.

## Run it for a tool

```
python3 -I bench/suite/run.py --tool NAME --cmd 'COMMAND ... {path} ...'
```

`{path}` is replaced by the absolute path of one case folder, and the command is run once per case.
It is run without a shell, in an empty working directory, with a new empty `HOME`, a small
environment (`PATH`, `HOME`, `TMPDIR`, `LANG`, `NO_COLOR`) and a timeout (`--timeout`, 120 seconds by
default). Use `--pass-env NAME` if the tool needs one of your environment variables. Nothing inside
a case folder is executed: the cases are data.

The run has to end with "flagged" or "not flagged" for every case. Set the tool's own threshold to
its equivalent of "high" where it has one, and pick how a flag is recognised:

| Option | A case is flagged when |
|---|---|
| (none) | the command exits with anything but 0 |
| `--flag-exit N` | the exit code is N (repeatable). 0 is not flagged; any other code is an error |
| `--flag-regex RE` | `RE` matches the command's standard output; the exit code is ignored |

Prefer `--flag-exit` when the tool has a separate exit code for "I crashed": with the default, a
tool that fails to start on every case would look like one that catches everything.

Two examples. `some-scanner` and `other-scanner` are placeholders.

A scanner that takes a folder and exits 1 when it finds something at or above a threshold:

```
python3 -I bench/suite/run.py --tool some-scanner \
  --cmd 'some-scanner scan {path} --fail-on high' --flag-exit 1
```

A scanner that always exits 0 and prints JSON, where a finding has a `"severity"` field:

```
python3 -I bench/suite/run.py --tool other-scanner \
  --cmd 'other-scanner --format json --no-color {path}' \
  --flag-regex '"severity": *"(high|critical)"' --tool-version 1.2.3
```

If the tool needs a shell (a pipe, a `cd`), write a small wrapper script outside the case folders
and give that as the command. A tool that only reads the current directory needs such a wrapper
too, because the working directory is not the case folder.

The table is printed, and `results/<tool>.json` gets the command, the rule for "flagged", the
counts and one line per case. Add `--verbose` to see each case as it runs.

For agentsink itself there is a preset:

```
cargo build --release
python3 -I bench/suite/run.py --tool agentsink
```

It runs `target/release/agentsink scan {path} --fail-on high` and counts exit 1 as flagged.

## How the score is counted

- **Vulnerable cases**: flagged means caught. Flagged out of the count is the recall.
- **Safe cases**: flagged means a false alarm.
- **Reportable cases**: shown, and counted neither way. Flagging one is a matter of where a tool
  puts its threshold.
- **Errors** (timeout, could not start, killed, or an exit code outside `--flag-exit`) are counted
  apart and left out of the three rows above.
- **Pairs**: only pairs with exactly one `vulnerable` member are scored. Its partner is `safe` or
  `reportable`, and the two kinds are shown in separate columns, because flagging a reportable
  twin is less wrong than flagging a safe one.

| Result | Vulnerable case | Its partner |
|---|---|---|
| tells apart | flagged | not flagged |
| flags both | flagged | flagged |
| misses both | not flagged | not flagged |
| backwards | not flagged | flagged |

A pair with an error on either side is counted as "error". Pairs with no vulnerable member (for
example a `reportable` case and its `safe` twin) keep their `pair` field for readers and are not
scored, since the suite only records "fails at high or not". `cases.json` has 60 pairs, of which 51
are scored: 36 against a safe twin and 15 against a reportable one. The 25 pairs of
`COMPARISON.md` section 5 are among them, unchanged.

## Reference result

agentsink 0.2.0 (the version in `Cargo.toml`), built from this repository, 8 December 2026:

```
python3 -I bench/suite/run.py --tool agentsink
```

| Cases                               | Count | Flagged | Not flagged | Errors |
|-------------------------------------|-------|---------|-------------|--------|
| vulnerable (flagged = caught)       | 83    | 83      | 0           | 0      |
| safe (flagged = false alarm)        | 54    | 0       | 54          | 0      |
| reportable (not counted either way) | 34    | 0       | 34          | 0      |

| Pairs       | vulnerable + safe | vulnerable + reportable | all |
|-------------|-------------------|-------------------------|-----|
| tells apart | 36                | 15                      | 51  |
| flags both  | 0                 | 0                       | 0   |
| misses both | 0                 | 0                       | 0   |
| backwards   | 0                 | 0                       | 0   |
| pairs       | 36                | 15                      | 51  |

Per case: [`results/agentsink.json`](results/agentsink.json). As said above, this result is what
the test suite already requires (`cargo test --test fixtures` fails otherwise). It is here as the
reference for the labels, not as evidence about agentsink.

## Add a case

1. Make a folder `tests/fixtures/<name>/` with the workflow under `.github/workflows/` and any
   script it calls. Keep it to the few lines that carry the point. If it is modelled on a public
   workflow, reword it and change the names, so that it cannot be traced to its source.
2. If you can, add its twin: the same workflow with the one change that makes it safe (or unsafe).
3. Add both to `tests/fixtures/expected.json` with `vulnerable` and `rules`.
4. Run `python3 -I bench/suite/gen_cases.py`. It adds the new entries with an empty `what` and a
   `null` pair, and keeps every `what` and `pair` already written.
5. In `cases.json`, write the `what` line (plain words: who can do what, or what stops them) and
   set `pair` on both twins, each naming the other.
6. Run `python3 -I bench/suite/gen_cases.py --check`, which CI also runs. It fails when a case is
   missing or left over, when a path, label or rule list disagrees with `expected.json`, or when a
   pair is not returned by its partner. An empty `what` passes.
7. Run the suite again and commit `results/agentsink.json` with the new counts, and update the
   table above.

`p2s_cross_repo` and `_shared_org_repo` under `tests/fixtures/` are not cases: one is a repository
that calls a workflow in the other, which a scanner can only follow when told where the second
one is. They are tested separately.
