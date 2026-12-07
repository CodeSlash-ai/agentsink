"""Taint propagation over GitHub Actions workflows.

Sources are fields of the triggering event an outsider writes (issue body, PR title, ...).
Taint moves through `env:`, step outputs, job outputs, reusable-workflow inputs and outputs,
and composite-action inputs and outputs. When it enters an AI agent it comes out the other
side as "agent output steered by the attacker", and that is what the sinks look for.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import expr, shell, specs
from .model import Finding, Hop, Taint, merge, sev_rank, sev_shift
from .yamlload import LStr, line, load, text

MAX_DEPTH = 5

FIX = {
    "AWI001": "Keep outsiders away from this agent: gate the job on `author_association` being OWNER, MEMBER or "
    "COLLABORATOR, or remove the agent's tools, secrets and write permissions and treat what it returns as untrusted.",
    "code": "Never execute model output. Pass it through `env:` and use it as a quoted \"$VAR\" argument, and check it "
    "against a fixed allow-list first.",
    "write": "Check the model's output against a fixed allow-list (for example the repository's known labels) before "
    "passing it on, and give the job only the one permission that operation needs.",
}

# Third-party actions whose inputs change the repository.
SINK_ACTIONS = {
    "peter-evans/create-or-update-comment": "comment",
    "marocchino/sticky-pull-request-comment": "comment",
    "thollander/actions-comment-pull-request": "comment",
    "actions-ecosystem/action-create-comment": "comment",
    "peter-evans/create-pull-request": "github-write",
    "peter-evans/create-issue-from-file": "github-write",
    "actions-ecosystem/action-add-labels": "github-write",
    "softprops/action-gh-release": "github-write",
    "stefanzweifel/git-auto-commit-action": "git-write",
    "ad-m/github-push-action": "git-write",
    "ncipollo/release-action": "github-write",
}

_MODEL_SECRET_RE = re.compile(r"ANTHROPIC|CLAUDE|OPENAI|CODEX|GEMINI|GOOGLE_API|VERTEX|MISTRAL|OPENROUTER|LLM|MODEL", re.I)
_SECRET_RE = re.compile(r"secrets\.([A-Za-z_]\w*)")
_JS_WRITE_RE = re.compile(r"github\.(rest|graphql|request)|octokit|exec\.(exec|getExecOutput)")
_JS_COMMENT_RE = re.compile(r"createComment|createReview|updateComment")
_SET_OUTPUT_RE = re.compile(r"core\.setOutput\(\s*['\"]([\w-]+)['\"]")


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


@dataclass
class JobCtx:
    job_id: str
    writes: list[str]
    implicit_perms: bool
    secrets: set[str]

    @property
    def other_secrets(self) -> set[str]:
        """Secrets beyond the key the agent needs to reach its model."""
        return {x for x in self.secrets if not _MODEL_SECRET_RE.search(x)}

    @property
    def privileged(self) -> bool:
        return bool(self.writes or self.implicit_perms or self.other_secrets)

    def describe(self) -> str:
        bits = []
        if self.writes:
            bits.append("token with write access to " + ", ".join(sorted(self.writes)))
        elif self.implicit_perms:
            bits.append("no `permissions:` block, so the token has the repository's default (often write) access")
        if self.secrets:
            bits.append("secrets " + ", ".join(sorted(self.secrets)))
        return "; ".join(bits)


@dataclass
class Scope:
    file: str
    triggers: dict[str, dict]
    unknown_caller: bool = False
    env: dict[str, list[Taint]] = field(default_factory=dict)
    steps: dict[str, dict[str, list[Taint]]] = field(default_factory=dict)
    needs: dict[str, dict[str, list[Taint]]] = field(default_factory=dict)
    inputs: dict[str, list[Taint]] = field(default_factory=dict)
    files: dict[str, list[Taint]] = field(default_factory=dict)  # workspace files holding tainted text
    guard: str | None = None
    soft: str | None = None  # custom authorisation check on the job that cannot be evaluated
    gated: frozenset[str] = frozenset()  # events on which the job's `if:` keeps outsiders out
    job_gates: dict[str, frozenset[str]] = field(default_factory=dict)

    def child(self, **changes) -> "Scope":
        base = dict(file=self.file, triggers=self.triggers, unknown_caller=self.unknown_caller, env=dict(self.env),
                    steps={}, needs={}, inputs={}, files=self.files, guard=self.guard, soft=self.soft, gated=self.gated,
                    job_gates=self.job_gates)
        base.update(changes)
        return Scope(**base)


@dataclass
class Call:
    inputs: dict[str, list[Taint]]
    triggers: dict[str, dict]
    guard: str | None
    privileged_secrets: set[str]
    gated: frozenset[str] = frozenset()


class Analyzer:
    def __init__(self, root: Path, repos: dict[str, Path] | None = None, name: str | None = None):
        self.root = root.resolve()
        # owner/repo -> local checkout, so `uses: owner/repo/path@ref` can be followed offline
        self.repos = {k.lower(): Path(v).resolve() for k, v in (repos or {}).items()}
        name = name or self._origin_name(self.root)
        if name:
            self.repos.setdefault(name.lower(), self.root)
        self.findings: dict[str, Finding] = {}
        self.unresolved: set[str] = set()
        self.files_scanned: list[str] = []
        self.agent_steps = 0

    @staticmethod
    def _origin_name(root: Path) -> str | None:
        """owner/repo of the checkout, read from .git/config, so references to itself resolve."""
        try:
            cfg = (root / ".git" / "config").read_text(errors="replace")
        except OSError:
            return None
        m = re.search(r'\[remote "origin"\][^\[]*?url\s*=\s*\S*?[:/]([\w.-]+/[\w.-]+?)(?:\.git)?\s*$', cfg, re.M | re.S)
        return m.group(1) if m else None

    # ------------------------------------------------------------------ entry

    def workflow_files(self) -> list[Path]:
        d = self.root / ".github" / "workflows"
        return sorted(p for p in d.glob("*") if p.suffix in (".yml", ".yaml")) if d.is_dir() else []

    def run(self, files: list[Path] | None = None) -> list[Finding]:
        files = files or self.workflow_files()
        called = set()
        loaded = {}
        for f in files:
            wf = load(f)
            if not isinstance(wf, dict) or not isinstance(wf.get("jobs"), dict):
                continue
            loaded[f] = wf
            for job in wf["jobs"].values():
                target = self._local(text(job.get("uses")) if isinstance(job, dict) else "")
                if target:
                    called.add(target)
        for f, wf in loaded.items():
            triggers = self._triggers(wf)
            only_called = set(triggers) <= {"workflow_call"} and bool(triggers)
            if only_called and f.resolve() in called:
                continue  # analysed through its callers, with their triggers and inputs
            self.workflow(f, wf, call=None, depth=0)
        return sorted(self.findings.values(), key=lambda x: (-sev_rank(x.severity), x.file, x.line))

    # ---------------------------------------------------------------- helpers

    def rel(self, path: Path) -> str:
        path = path.resolve()
        try:
            return str(path.relative_to(self.root))
        except ValueError:
            pass
        for name, base in self.repos.items():
            try:
                return f"{name}:{path.relative_to(base)}"
            except ValueError:
                continue
        return str(path)

    _REMOTE_RE = re.compile(r"^([\w.-]+/[\w.-]+)/(.+?)(?:@.*)?$")

    def _local(self, uses: str) -> Path | None:
        """Local path of a `uses:` target: `./path`, or `owner/repo/path@ref` when that repo is known."""
        if uses.startswith("./"):
            return (self.root / uses.split("@")[0]).resolve()
        m = self._REMOTE_RE.match(uses)
        if m and m.group(1).lower() in self.repos:
            return (self.repos[m.group(1).lower()] / m.group(2)).resolve()
        return None

    @staticmethod
    def _triggers(wf: dict) -> dict[str, dict]:
        on = wf.get("on")
        if isinstance(on, str):
            return {on: {}}
        if isinstance(on, list):
            return {text(e): {} for e in on}
        if isinstance(on, dict):
            return {k: (v if isinstance(v, dict) else {}) for k, v in on.items()}
        return {}

    @staticmethod
    def _perms(job: dict, wf: dict) -> tuple[list[str], bool]:
        p = job.get("permissions", wf.get("permissions", "__none__"))
        if p == "__none__":
            return [], True
        if isinstance(p, str):
            return (["everything"], False) if p == "write-all" else ([], False)
        if isinstance(p, dict):
            return [k for k, v in p.items() if text(v) == "write"], False
        return [], False

    def ref_taints(self, ref: str, sc: Scope, ln: int) -> list[Taint]:
        parts = ref.split(".")
        head = parts[0]
        if head == "env" and len(parts) >= 2:
            return next((v for k, v in sc.env.items() if k.lower() == parts[1]), [])
        if head == "steps" and len(parts) >= 2:
            outs = sc.steps.get(parts[1], {})
            if len(parts) >= 4 and parts[2] == "outputs":
                return merge(outs.get(parts[3]), outs.get("*"))
            if len(parts) == 3 and parts[2] == "outputs" or len(parts) == 2:
                return merge(*outs.values())
            return []
        if head in ("needs", "jobs") and len(parts) >= 2:
            outs = sc.needs.get(parts[1], {})
            if len(parts) >= 4 and parts[2] == "outputs":
                return merge(outs.get(parts[3]), outs.get("*"))
            if len(parts) <= 3 and (len(parts) == 2 or parts[2] == "outputs"):
                return merge(*outs.values())
            return []
        if head == "inputs" and len(parts) >= 2:
            return sc.inputs.get(parts[1], [])
        if ref.startswith("github.event.inputs.") and len(parts) >= 4:
            return sc.inputs.get(parts[3], [])
        events = expr.source_events(ref)
        if events is None:
            return []
        live = set(events) if sc.unknown_caller else events & set(sc.triggers)
        if not live:
            return []
        hop = (Hop(f"an outsider writes `{ref}`", sc.file, ln),)
        open_live = live - sc.gated
        if open_live:
            return [Taint(ref, frozenset(open_live), hop, guard=sc.guard)]
        return [Taint(ref, frozenset(live), hop, guard=sc.guard or "the job's `if:` keeps outsiders out on " + ", ".join(sorted(live)))]

    def value_taints(self, value, sc: Scope, guard: str | None = None, bare: bool = False) -> list[Taint]:
        """Taints of every expression inside a YAML scalar, with correct line numbers."""
        s = text(value)
        if not s:
            return []
        out = []
        bodies = [(0, s)] if bare and "${{" not in s else expr.expressions(s)
        for off, body in bodies:
            ln = value.line_of(s[:off].count("\n")) if isinstance(value, LStr) else 0
            for ref in expr.refs(body):
                out.append(self.ref_taints(ref, sc, ln))
        return self._guarded(merge(*out), guard)

    def line_taints(self, s: str, ln: int, sc: Scope, guard: str | None) -> list[Taint]:
        out = [self.ref_taints(ref, sc, ln) for _, body in expr.expressions(s) for ref in expr.refs(body)]
        return self._guarded(merge(*out), guard)

    @staticmethod
    def _mentions(prompt: str, fname: str) -> bool:
        base = fname.rsplit("/", 1)[-1]
        if len(base) < 4 or "$" in base or "." not in base:
            return False
        return bool(re.search(rf"(?<![\w-]){re.escape(base)}(?![\w-])", prompt))

    @staticmethod
    def _guarded(ts: list[Taint], guard: str | None) -> list[Taint]:
        return [t if t.guard or not guard else replace(t, guard=guard) for t in ts]

    # --------------------------------------------------------------- findings

    def _grade(self, base: str, t: Taint, sc: Scope, notes: list[str]) -> str:
        sev = base
        if t.events and t.events <= expr.FORK_LIMITED:
            sev = sev_shift(sev, -1)
            notes.append("Only reachable through pull_request-type events, where runs from forks get a read-only "
                         "token and no secrets; it takes someone who can push a branch, or a repository that "
                         "passes secrets to fork runs.")
        label_only = t.events and all(
            set(map(text, sc.triggers.get(e, {}).get("types") or ["*"])) <= {"labeled", "unlabeled"} for e in t.events
        )
        if label_only:
            sev = sev_shift(sev, -1)
            notes.append("Runs only after someone with triage rights adds a label; the text it then reads is still "
                         "the outsider's.")
        return sev

    def report(self, rule: str, base: str, title: str, message: str, taints: list[Taint], sc: Scope, file: str,
               ln: int, fix: str, notes: list[str] | None = None, confidence: str = "high") -> None:
        if not taints:
            return
        open_ = [t for t in taints if not t.guard]
        graded = []
        for cand in open_ or taints:  # grade every way in and report the worst one
            cand_notes: list[str] = []
            graded.append((self._grade(base, cand, sc, cand_notes), cand, cand_notes))
        sev, t, grade_notes = max(graded, key=lambda g: sev_rank(g[0]))
        notes = list(notes or []) + grade_notes
        others = sorted({o.source for o in taints if o.source != t.source})
        if others:
            notes.append("Also reachable from: " + ", ".join(f"`{o}`" for o in others))
        if sc.soft:
            sev = sev_shift(sev, -1)
            confidence = "medium"
            notes.append(f"The job only runs when `{sc.soft}` allows it. That looks like a home-made authorisation "
                         "check; the scanner cannot tell who it lets through, so read it before trusting this result.")
        if sc.unknown_caller:
            sev = sev_shift(sev, -1)
            confidence = "low"
            notes.append("This workflow is only started by `workflow_call` and no caller is in this repository, so "
                         "whether an outsider can reach it depends on the caller.")
        f = Finding(rule, sev, title, file, ln, message, t.hops + (Hop(message, file, ln),), fix, t.source, notes,
                    suppressed=None if open_ else t.guard, confidence=confidence)
        cur = self.findings.get(f.fingerprint)
        better = cur is None or (cur.suppressed and not f.suppressed) or (
            bool(cur.suppressed) == bool(f.suppressed) and sev_rank(f.severity) > sev_rank(cur.severity))
        if better:
            self.findings[f.fingerprint] = f

    def report_sink(self, kind: str, detail: str, taints: list[Taint], sc: Scope, jc: JobCtx, ln: int) -> None:
        taints = [t for t in taints if t.via_agent]
        if not taints:
            return
        priv = jc.describe()
        if kind in ("shell-injection", "shell-exec", "env-injection", "js-injection"):
            base = "critical" if jc.privileged else "high"
            msg = f"Text an AI agent produced from attacker-controlled input is {detail}."
            notes = [f"The job runs with: {priv}."] if priv else []
            self.report("AWI002", base, "AI agent output is executed as code", msg, taints, sc, sc.file, ln,
                        FIX["code"], notes)
        else:
            base = {"comment": "low", "network": "medium"}.get(kind, "medium" if jc.privileged else "low")
            msg = f"Text an AI agent produced from attacker-controlled input is {detail}."
            notes = [f"The job runs with: {priv}."] if priv else []
            self.report("AWI003", base, "AI agent output steers a privileged operation", msg, taints, sc, sc.file,
                        ln, FIX["write"], notes)

    # ---------------------------------------------------------------- workflow

    def workflow(self, path: Path, wf: dict, call: Call | None, depth: int) -> dict[str, list[Taint]]:
        file = self.rel(path)
        if file not in self.files_scanned:
            self.files_scanned.append(file)
        triggers = call.triggers if call else self._triggers(wf)
        unknown = call is None and bool(triggers) and set(triggers) <= {"workflow_call"}
        sc = Scope(file=file, triggers=triggers, unknown_caller=unknown, guard=call.guard if call else None,
                   gated=call.gated if call else frozenset())
        if call:
            sc.inputs = call.inputs
        self._env(wf.get("env"), sc, sc.env, None)

        jobs = {k: v for k, v in wf["jobs"].items() if isinstance(v, dict)}
        done: set[str] = set()
        while len(done) < len(jobs):
            ready = [j for j in jobs if j not in done and all(n in done or n not in jobs for n in self._needs(jobs[j]))]
            for jid in ready or [j for j in jobs if j not in done][:1]:
                self.job(jid, jobs[jid], wf, sc, call, depth)
                done.add(jid)

        outputs: dict[str, list[Taint]] = {}
        wc = triggers.get("workflow_call") if not call else self._triggers(wf).get("workflow_call")
        for name, o in ((wc or {}).get("outputs") or {}).items():
            ts = self.value_taints(o.get("value") if isinstance(o, dict) else o, sc)
            if ts:
                outputs[name.lower()] = ts
        return outputs

    @staticmethod
    def _needs(job: dict) -> list[str]:
        n = job.get("needs")
        return [text(n)] if isinstance(n, str) else [text(x) for x in n] if isinstance(n, list) else []

    def _env(self, env, sc: Scope, into: dict, guard: str | None) -> None:
        if not isinstance(env, dict):
            return
        for k, v in env.items():
            ts = self.value_taints(v, sc, guard)
            if ts:
                into[k] = [t.then(f"stored in environment variable {k}", sc.file, line(v)) for t in ts]
            else:
                into.pop(k, None)

    def job(self, jid: str, job: dict, wf: dict, wsc: Scope, call: Call | None, depth: int) -> None:
        writes, implicit = self._perms(job, wf)
        secrets = {m for s in _strings(job) for m in _SECRET_RE.findall(s)} - {"GITHUB_TOKEN"}
        if call:
            secrets |= call.privileged_secrets
        jc = JobCtx(jid, writes, implicit, secrets)
        cond = text(job.get("if"))
        gated = set(wsc.gated) | expr.gated_events(cond, wsc.triggers)
        if not re.search(r"always\(\)|cancelled\(\)|failure\(\)", cond):
            for n in self._needs(job):  # a skipped job skips the jobs that need it
                gated |= wsc.job_gates.get(n.lower(), frozenset())
        wsc.job_gates[jid.lower()] = frozenset(gated)
        external = set(wsc.triggers) & expr.EXTERNAL_EVENTS
        guard = wsc.guard
        if not guard and external and external <= gated:
            guard = expr.trust_gate(cond, wsc.triggers) or "a job this one needs only runs for trusted users"
        sc = wsc.child(guard=guard, needs=wsc.needs, inputs=wsc.inputs, files={}, gated=frozenset(gated),
                       soft=wsc.soft or expr.soft_gate(cond))
        self._env(job.get("env"), sc, sc.env, guard)

        uses = text(job.get("uses"))
        if uses:
            target = self._local(uses)
            callee = load(target) if target and target.is_file() else None
            if not isinstance(callee, dict) or not isinstance(callee.get("jobs"), dict) or depth >= MAX_DEPTH:
                self.unresolved.add(uses)
                return
            inputs = {}
            for k, v in (job.get("with") or {}).items():
                ts = self.value_taints(v, sc)
                if ts:
                    inputs[k.lower()] = [t.then(f"passed to input `{k}` of reusable workflow {self.rel(target)}",
                                                sc.file, line(v)) for t in ts]
            inherit = {"(inherited secrets)"} if text(job.get("secrets")) == "inherit" else set()
            outs = self.workflow(target, callee, Call(inputs, sc.triggers, guard, secrets | inherit, sc.gated), depth + 1)
            if outs:
                wsc.needs[jid.lower()] = outs
            return

        self.steps(job.get("steps"), sc, jc, depth)
        outs = {}
        for name, v in (job.get("outputs") or {}).items() if isinstance(job.get("outputs"), dict) else ():
            ts = self.value_taints(v, sc)
            if ts:
                outs[name.lower()] = [t.then(f"exported as job output `{name}`", sc.file, line(v)) for t in ts]
        if outs:
            wsc.needs[jid.lower()] = outs

    # ------------------------------------------------------------------- steps

    def steps(self, steps, sc: Scope, jc: JobCtx, depth: int) -> None:
        if not isinstance(steps, list):
            return
        for st in steps:
            if isinstance(st, dict):
                self.step(st, sc, jc, depth)

    def step(self, st: dict, sc: Scope, jc: JobCtx, depth: int) -> None:
        guard = sc.guard or expr.trust_gate(text(st.get("if")), sc.triggers)
        sid = text(st.get("id")).lower()
        env = dict(sc.env)
        step_env: dict[str, list[Taint]] = {}
        self._env(st.get("env"), sc, step_env, guard)
        env.update(step_env)
        for k in (st.get("env") or {}) if isinstance(st.get("env"), dict) else ():
            if k not in step_env:
                env.pop(k, None)
        env = {k: self._guarded(v, guard) for k, v in env.items()}
        w = st.get("with") if isinstance(st.get("with"), dict) else {}
        uses = text(st.get("uses"))
        ln = line(st.get("uses")) or line(st.get("run")) or getattr(st, "line", 0)

        if uses:
            spec = specs.match(uses)
            if spec:
                self._agent_action(spec, st, w, sid, step_env, sc, jc, guard, ln)
            elif self._local(uses):
                self._composite(uses, st, w, sid, env, sc, jc, guard, depth)
            elif uses.lower().startswith("actions/github-script"):
                self._github_script(w, sid, env, sc, jc, guard)
            else:
                kind = next((k for a, k in SINK_ACTIONS.items() if uses.lower().startswith(a)), None)
                if kind:
                    for k, v in w.items():
                        ts = self.value_taints(v, sc, guard)
                        self.report_sink(kind, f"passed to input `{k}` of {uses.split('@')[0]}", ts, sc, jc, line(v) or ln)
            return

        run = st.get("run")
        if isinstance(run, str):
            self._run(run, sid, env, sc, jc, guard)

    def _agent_action(self, spec, st, w, sid, step_env, sc: Scope, jc: JobCtx, guard, ln: int) -> None:
        self.agent_steps += 1
        gate = guard or spec.gate(w)
        fed: list[list[Taint]] = []
        for k in specs.prompt_keys(spec, w):
            ts = self.value_taints(w[k], sc, gate)
            fed.append([t.then(f"placed in the `{k}` input of {spec.name}", sc.file, line(w[k]) or ln) for t in ts])
        for k in [*specs.prompt_keys(spec, w), *(x for x in ("prompt-file", "prompt_file") if x in w)]:
            for fname, ts in sc.files.items():
                if self._mentions(text(w[k]), fname):
                    fed.append([t.then(f"{spec.name} is pointed at that file by its `{k}` input", sc.file,
                                       line(w[k]) or ln) for t in self._guarded(ts, gate)])
        tools = spec.tools(w)
        if tools:
            for k, ts in step_env.items():
                fed.append([t.then(f"exposed to {spec.name} as environment variable {k}", sc.file, ln)
                            for t in self._guarded(ts, gate)])
        if spec.implicit_context:
            live = (set(sc.triggers) & expr.EXTERNAL_EVENTS) or (expr.EXTERNAL_EVENTS if sc.unknown_caller else set())
            gated_out = live and not (live - sc.gated)
            live = (live - sc.gated) or live
            if live:
                fed.append([Taint("issue, pull request or comment text read by the action", frozenset(live),
                                  (Hop(f"{spec.name} reads the triggering issue, pull request or comment itself",
                                       sc.file, ln),),
                                  guard=sc.guard or gate or ("the job's `if:` keeps outsiders out" if gated_out else None))])
        taints = merge(*fed)
        if not taints:
            return
        if tools:
            notes = [f"The job runs with: {jc.describe()}."] if jc.describe() else []
            base = "high" if jc.privileged else "medium"
            locked = spec.restricted(w)
            if locked:
                base = sev_shift(base, -1)
                notes.append(f"Rated one level lower because {locked}. Check that each allowed tool is safe when "
                             "the agent passes it hostile arguments.")
            self.report("AWI001", base, "Untrusted text reaches an AI agent that can act",
                        f"Attacker-controlled text reaches {spec.name}, which can run tools in this job.",
                        taints, sc, sc.file, ln, FIX["AWI001"], notes)
        if sid:
            derived = [t.then(f"{spec.name} writes its answer under that text's influence", sc.file, ln, via_agent=True)
                       for t in taints]
            sc.steps[sid] = {o.lower(): derived for o in spec.outputs}

    def _run(self, run, sid: str, env, sc: Scope, jc: JobCtx, guard) -> None:
        res = shell.analyze(
            str(run),
            run.line_of if isinstance(run, LStr) else (lambda off: 0),
            env,
            lambda s, ln: self.line_taints(s, ln, sc, guard),
            lambda t, cli, ln: t.then(f"`{cli}` writes its answer under that text's influence", sc.file, ln, via_agent=True),
            sc.file,
            sc.files,
        )
        sc.files.update(res.files)
        for call in res.agents:
            self.agent_steps += 1
            notes = [f"The job runs with: {jc.describe()}."] if jc.describe() else []
            if call.unsafe:
                notes.append("The agent is started with its permission checks switched off.")
            self.report("AWI001", "high" if jc.privileged else "medium", "Untrusted text reaches an AI agent that can act",
                        f"Attacker-controlled text reaches the `{call.cli}` command, which can run tools in this job.",
                        call.taints, sc, sc.file, call.line, FIX["AWI001"], notes,
                        confidence="high" if call.same_line else "medium")
        for sink in res.sinks:
            self.report_sink(sink.kind, sink.detail, sink.taints, sc, jc, sink.line)
        if sid and res.outputs:
            sc.steps[sid] = {k.lower(): [t.then(f"written to step output `{k}`", sc.file, t.hops[-1].line) for t in v]
                            for k, v in res.outputs.items()}
        for k, v in res.env_writes.items():
            if k != "*":
                sc.env[k] = v

    def _github_script(self, w, sid: str, env, sc: Scope, jc: JobCtx, guard) -> None:
        script = w.get("script")
        s = text(script)
        if not s:
            return
        direct = self.value_taints(script, sc, guard)
        self.report_sink("js-injection", "pasted into the JavaScript of actions/github-script by ${{ }}", direct, sc, jc,
                         direct[0].hops[-1].line if direct else 0)
        used = merge(*[ts for k, ts in env.items() if re.search(rf"process\.env\.{re.escape(k)}\b|process\.env\[['\"]{re.escape(k)}['\"]\]", s)])
        used = [t.then("read from process.env in actions/github-script", sc.file, line(script)) for t in used]
        if used and _JS_WRITE_RE.search(s):
            kind = "comment" if _JS_COMMENT_RE.search(s) and not re.search(r"addLabels|merge|update\(|createRelease|dispatch", s) else "github-write"
            self.report_sink(kind, "passed to a GitHub API call in actions/github-script", used, sc, jc, line(script))
        if sid:
            flowing = merge(direct, used)
            names = _SET_OUTPUT_RE.findall(s)
            if flowing and (names or "return" in s):
                sc.steps[sid] = {n.lower(): flowing for n in names} | ({"result": flowing} if "return" in s else {})

    def _composite(self, uses: str, st, w, sid: str, env, sc: Scope, jc: JobCtx, guard, depth: int) -> None:
        base = self._local(uses)
        action_file = next((base / n for n in ("action.yml", "action.yaml") if (base / n).is_file()), None) if base else None
        action = load(action_file) if action_file else None
        runs = action.get("runs") if isinstance(action, dict) else None
        if not isinstance(runs, dict) or text(runs.get("using")) != "composite" or depth >= MAX_DEPTH:
            if not action_file:
                self.unresolved.add(uses)
            return
        afile = self.rel(action_file)
        if afile not in self.files_scanned:
            self.files_scanned.append(afile)
        inputs = {}
        for k, v in w.items():
            ts = self.value_taints(v, sc, guard)
            if ts:
                inputs[k.lower()] = [t.then(f"passed to input `{k}` of composite action {afile}", sc.file, line(v)) for t in ts]
        inner = sc.child(file=afile, env=env, inputs=inputs, guard=guard)
        self.steps(runs.get("steps"), inner, jc, depth + 1)
        outs = {}
        for name, o in (action.get("outputs") or {}).items() if isinstance(action.get("outputs"), dict) else ():
            ts = self.value_taints(o.get("value") if isinstance(o, dict) else None, inner)
            if ts:
                outs[name.lower()] = [t.then(f"returned as output `{name}` of {afile}", afile, line(o)) for t in ts]
        if sid and outs:
            sc.steps[sid] = outs
