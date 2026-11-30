# Writing a stratigate policy

A policy is a **firewall between an LLM and the tools it can reach**. It says
what may be called, in what order, and on what evidence.

[`policy.example.yaml`](examples/policy.example.yaml) is the annotated reference — every
section, commented. This guide is the part comments cannot carry: *how to
think* about a policy, which construct to reach for, and the mistakes that look
right until they reach production.

---

## 1. The mental model

Three ideas, and almost everything follows from them.

**Classification is the outer wall.** Every upstream tool is `gated` (default),
`logged`, `open`, or `blocked`. Only **gated** tools go through the session
loop. `open` and `logged` bypass it entirely — they carry no execution id and
cannot advance a pattern. `blocked` can never run at all.

**Patterns are the shape of allowed work.** A pattern is an ordered list of
steps; each step names tools callable in any order within it. Steps advance
**forward only**. This is what stops a model from improvising its way to the
dangerous call.

**`requires` is the evidence rule.** A step or tool can demand that something
was *actually observed* earlier — not asserted by the model, but present in a
recorded result. This is the difference between "the model said the service was
degraded" and "the gate saw a result saying so."

> The recurring theme: **the gate trusts recorded results, never the model's
> narration.** Every construct below is a way of expressing that.

## 2. Start from the dangerous call

Do not begin by listing tools. Begin with the call you are afraid of, and work
backwards:

1. **What is the worst call here?** `ops__delete_volume`, `ops__deploy`.
2. **What must be true before it is safe?** Someone looked. Something was
   approved. The target was inspected, not guessed.
3. **Which recorded result proves that?** That is your `requires` clause.
4. **What should never happen at all?** That is `blocked` — not a pattern you
   simply never write.

A policy built this way is usually short. A policy built by enumerating tools
is usually long and full of holes.

## 3. Choosing a construct

| You want to say | Use |
| --- | --- |
| "This tool must never run" | `classification.blocked` |
| "This tool is harmless, don't make it part of the loop" | `classification.open` |
| "Do these in order" | a pattern with steps |
| "Look before you touch" | `requires` on the later step |
| "Only act on something you actually inspected" | `requires` with `arg_to_match_return` |
| "At most N times, ever" | `rules.<tool>.max_calls_per_session` |
| "Don't let it spin" | `loop_guard` |
| "An external service must pass this tool's result first" | `rules.<tool>.http_check` (see below) |
| "Someone must approve these exact calls before they run" | an approval block: `approved_by` (see below) |
| "The same set of tools, named once" | `tags` |
| "For each X found, run this sub-pattern, then carry on" | a step with `loop:` |
| "Plan, then do the planned work, then review — and again" | `superflows` |
| "Set the session up first; everything after depends on it" | `bootstrap` |
| "Finish the work before the session ends" | `finalize` |

## 4. `requires` — the heart of it

Three shapes. All three now have short spellings; the long form always works.

**Existence** — "this was called successfully."

```yaml
requires:
  - ops__get_status
```

**Value** — "and its result said something specific."

```yaml
requires:
  - tool: ops__get_status
    return:
      path: health          # dot-path; a "*" segment fans out over lists/dicts
      equals: degraded      # or `contains:`, or neither (= the path merely exists)
```

**Argument match** — the strongest, and the most underused:

```yaml
requires:
  - tool: ops__get_status
    return:
      path: service                  # where to look in the earlier result
    arg_to_match_return: service     # this call's argument that must match it
```

This says: *the `service` argument of the call being gated must equal a value
an earlier `ops__get_status` returned at `service`.* The model may only act on
entities it has really seen. It cannot invent a service name and restart it.

`return:` is about the earlier call's result; `arg_to_match_return` names an
argument of the call being gated now. The two names may differ
(`return: {path: "services.*.name"}` with `arg_to_match_return: service`).
What the model *sent* to the earlier call does not count, only what came back.

A clause with `arg_to_match_return` checks that one thing. It may not also set
`equals`, `contains` or a `min_count` above one; write a second clause for a
second requirement.

### A verdict from outside: `http_check`

When the evidence has to come from another service, define the check once
under `http_checks`, and name it where it applies:

```yaml
outbound:
  allowlist: ["https://checks.internal/*"]
http_checks:
  migration-ok:
    url: "https://checks.internal/validate"
    send: {args: [name]}          # with the tool's name and result
    expect: {path: verdict, equals: pass}
rules:
  db__run_migration:
    http_check: {check: migration-ok, gates: [db__commit]}
```

TMSPL does not make the request. When `db__run_migration` succeeds, it builds
the request and hands it to the host, which makes it and gives the reply back;
TMSPL judges the reply against `expect`, which every check must state. Until
then, and whenever the verdict is not a pass, every tool in `gates` is refused.

A check can be named in two places:

- **On a tool rule**, as above: every successful call of the tool is checked,
  in any pattern, and the tools in `gates` wait for the verdict.
  `http_check: migration-ok` alone names the check and gates nothing.
- **On a pattern step**: only calls made in that step are checked, and every
  later step of that pattern waits for the verdict.

```yaml
outbound:
  allowlist: ["https://checks.internal/*"]
http_checks:
  migration-ok:
    url: "https://checks.internal/validate"
    expect: {path: verdict, equals: pass}
patterns:
  - name: migrate
    steps:
      - {name: change, tools: [db__run_migration], http_check: migration-ok}
      - {name: land, tools: [db__commit]}
```

- The body holds only what the model may see: redactions apply to it.
- Each checked call needs its own passing verdict. A pass on one call does
  not cover another, so a failed check is not cleared by running the tool
  again in the same scope.
- A request that failed, or whose fate the host cannot say, is not a pass.
- The address must match `outbound.allowlist`, or the check always fails.
- On a rule, `scope` (default `execution`) is where the verdicts are looked
  for, as for any other requirement.

### Someone must approve it: approval blocks

To hold part of a pattern until someone has approved it, define the approval
once under `approvals` and wrap the steps it covers:

```yaml
approvals:
  change-approval:
    max_actions: 4          # the most calls one declaration may hold
    expires: 3600           # seconds; the host reports a lapsed request as denied
patterns:
  - name: remediate
    steps:
      - {name: look, tools: [ops__get_status, ops__read_logs]}
      - approved_by: change-approval
        steps:
          - {name: drain, tools: [ops__drain_node]}
          - {name: fix, tools: [ops__restart_service, ops__scale_service], max_calls: 3}
      - {name: reopen, tools: [ops__update_incident], min_calls: 0}
```

The steps inside the block are **bundled**:

1. The model does the steps before the block as usual.
2. It then declares every call it means to make inside the block, with the
   arguments (`declare_actions`). TMSPL freezes that list.
3. TMSPL hands the host an approval request showing those exact calls, the
   intent, and the results so far. TMSPL asks nobody itself and keeps no
   clock: the host reaches the approver and reports the decision.
4. Until the decision is in, no call is let through in that execution.
5. Once approved, the model triggers the declared calls. The frozen arguments
   are used whatever it passes, and a call it did not declare is refused.
6. Steps after the block are ordinary again.

- One step can be put under an approval with `approval: <name>` on the step.
  Consecutive steps naming the same approval are one block.
- A denial is final for that execution: the model recounts and starts again.
- Approvals exist only in named patterns. A plan the model submits cannot put
  a step under one, so keep tools that need approval out of
  `adhoc_plans.allowed_tools`.

**`scope`** decides where the evidence may come from: `execution` (default)
searches the current execution only; `session` searches the whole session — the
right choice for an approval granted earlier that should still count.

## 5. Tags — name a set once

```yaml
tags:
  reads:   [ops__get_*, ops__list_*]
  writes:  [ops__restart, ops__scale]
  harmless: [ops__ping]

classification:
  open: ["tag:harmless"]     # NOT "tag:reads" — see the anti-patterns below;
                             # reads are sequenced in the pattern, so they
                             # must stay gated
rules:
  "tag:writes":
    mutating: true
patterns:
  - name: p
    steps:
      - tools: ["tag:reads"]
      - tools: ["tag:writes"]
        requires: ["tag:reads"]
```

`tag:<name>` works **anywhere a tool pattern can be written** — classification
lists, `adhoc_plans.allowed_tools`, `rules` keys, step
tool lists, and `requires`. Steps and requires also accept the older sibling
field `tags: [reads]`; both mean the same thing.

Used as a `rules` key, the rule is applied to every tool in the tag. Two rules
landing on the *identical* key is refused rather than merged — there is no
unambiguous way to combine two `max_calls_per_session` values. Overlapping
fnmatch keys are fine: every matching rule applies.

## 6. Nested loops and superflows — work bigger than one pattern

A pattern is one PLAN -> ACT -> RECOUNT iteration. Two constructs shape work
that spans many iterations; both reuse the same verbs, so the model learns
nothing new.

**A nested loop** is a step that runs child *iterations* instead of tools. The
parent waits on that step while each child runs a whole PLAN -> ACT -> RECOUNT
of one of the loop's patterns; recounting a child with `decision: close` hands
control back to the parent. `min_calls` / `max_calls` on a loop step count
iterations: `max_calls` caps every iteration *started*, `min_calls` needs
iterations whose pattern was *satisfied* (set `loop.count: any` to count every
one).

```yaml
patterns:
  - name: investigate
    steps:
      - {name: orient, tools: [kb__summary]}
      - name: chase-leads
        loop: {patterns: [chase-lead]}
        min_calls: 1
        max_calls: 5
      - name: report
        tools: [kb__write_report]
        requires:
          - {tool: kb__verify, scope: subtree}   # proven inside a child
  - name: chase-lead
    steps:
      - {name: fetch, tools: [kb__fetch]}
      - {name: verify, tools: [kb__verify]}
```

**A superflow** links patterns into a graph of stages the session must follow.
Open the session with `superflow: <name>` and only the patterns the current
stage allows may run. A stage is complete once enough satisfied iterations
counted (`iterations.min`, or a number read from evidence with `min_from`) and
every `complete_when` clause holds; then the patterns of a `next` stage unlock.
Returning to the first stage starts a new cycle.

`complete_when` is the stage's condition. Each clause names the calls to look
for and what their results must show, written as a `requires` clause is, and
**all** of them must hold:

```yaml
patterns:
  - {name: build, steps: [{tools: [ci__run_tests, ci__lint]}]}
  - {name: release, steps: [{tools: [ci__publish]}]}
superflows:
  - name: ship
    strict: true              # the default: `release` waits for `build`
    stages:
      - name: build
        patterns: [build]
        complete_when:
          - {tool: ci__run_tests, return: {path: status, equals: passed}}
          - {tool: ci__lint, return: {path: errors, equals: 0}}
        next: [release]
      - {name: release, patterns: [release]}
```

A superflow is **strict** unless it says `strict: false`. Strict means a
`next` stage opens only when the current stage is complete. Not strict means
a `next` stage may be started at any time: completion is still worked out and
shown to the model, but it holds nothing back. Either way, only the stages in
`next` are open.

```yaml
patterns:
  - {name: strategy, steps: [{tools: [kb__commit_plan]}]}
  - {name: work, steps: [{tools: [kb__fetch]}]}
  - {name: debrief, steps: [{tools: [kb__write_report]}]}
superflows:
  - name: campaign
    max_cycles: 10
    stages:
      - name: plan
        patterns: [strategy]
        iterations: {min: 1, max: 1}
        next: [do]
      - name: do
        patterns: [work]
        iterations: {min: 1, max: 20}
        min_from: {tools: [kb__commit_plan], path: items, measure: length}
        next: [review]
      - name: review
        patterns: [debrief]
        iterations: {min: 1, max: 1}
        rollup: true          # this summary is the cycle's line in every recap
        next: [plan]
```

A stage runs only its named patterns unless it opts into **ad-hoc plans**
(`submit_plan`) as well. An ad-hoc iteration counts toward the stage exactly
like a named one. `guidance` is shown to the model wherever the stage is
offered (`allowed_next[].adhoc`). `allowed_tools` / `max_steps` narrow the
policy-wide `adhoc_plans` for this stage, and `adhoc_plans.enabled: false`
still turns plans off everywhere.

```yaml
patterns:
  - {name: strategy, steps: [{tools: [kb__commit_plan]}]}
  - {name: work, steps: [{tools: [kb__fetch]}]}
superflows:
  - name: plan-then-work
    stages:
      - name: plan
        patterns: [strategy]           # A: named patterns only
        iterations: {min: 1, max: 1}
        next: [do]
      - name: do
        patterns: [work]               # B: a named pattern...
        adhoc:                         # ...or a plan the model builds
          allow: true
          guidance: plan one item from the committed list; end by verifying it
          allowed_tools: [kb__fetch, kb__verify]
          max_steps: 4
        next: [plan]                   # then A again: a new cycle
```

Ad-hoc plans still cannot run as iterations of a loop step. Only the policy
author defines nesting.

**A superflow is opt-in by default.** After `open_session` (and
`get_policy`), the model binds the session to a superflow with
`declare_superflow(gate_session_id, superflow, reason)`, or passes
`superflow=` to `open_session` directly. It can do this once, before the first
flow, and the choice is then fixed (`SUPERFLOW_LOCKED`). If it declares nothing,
the session is free: any pattern or plan may run in any order. To take that
choice away, use `sessions`:

```yaml
patterns:
  - {name: strategy, steps: [{tools: [kb__commit_plan]}]}
superflows:
  - name: campaign
    stages: [{name: plan, patterns: [strategy]}]
sessions:
  default_superflow: campaign   # a session that declares none follows this one
  require_superflow: true       # with no default: undeclared flows are refused
```

Both settings take effect at the session's first `execute_pattern` /
`submit_plan`, not at `open_session`, so the model can read the policy and
declare first. `default_superflow` binds an undeclared session to the default
(the response marks it `defaulted`). The binding only sticks if that first flow
is admitted. `require_superflow` refuses the flow with `SUPERFLOW_REQUIRED`
until the model calls `declare_superflow`, so it only matters when no default
is set.

**Bootstrap — set the session up before any work.** Some calls fix the
parameters of everything that follows: the scope of an investigation, the
tenant, a budget. Put them in `bootstrap`. The gate runs it once per session,
right after `open_session`:

- `open_session` opens the bootstrap itself and returns its `execution_id`.
  The model calls the bootstrap tools with it, in step order. There is no
  `execute_pattern` to plan it and no `recount` to review it.
- Nothing else may start until every bootstrap step has its `min_calls`.
  `declare_superflow`, `execute_pattern` and `submit_plan` are all refused with
  `BOOTSTRAP_INCOMPLETE`.
- The bootstrap closes itself at the first of those calls that is admitted (a
  `bootstrap_complete` transition, linkable like `stage_enter`). Steps with
  `min_calls: 0` stay callable until then.
- Bootstrap tools are callable **only** in the bootstrap. Calling one in a flow
  is refused (`BOOTSTRAP_ONLY`), calling one after the bootstrap closed is
  refused (`BOOTSTRAP_CLOSED`), and a plan or a pattern step listing one is
  rejected at submit or at load.
- The bootstrap is not a flow: it counts toward no stage, iteration total or
  `max_executions_per_session`.

Its results are evidence for the whole session, so read them with
`scope: session`:

```yaml
classification: {default: gated}
bootstrap:
  description: fix the investigation's scope before any work
  steps:
    - {name: scope, tools: [kb__set_scope]}
    - {name: budget, tools: [kb__set_budget], min_calls: 0}
patterns:
  - {name: work, steps: [{tools: [kb__fetch]}]}
rules:
  kb__fetch:
    requires: [{tool: kb__set_scope, scope: session}]
    inject_args:
      scope_id: {tools: [kb__set_scope], path: scope_id, scope: session}
```

**Finalize — finish the work before the session ends.** The closing bracket
to `bootstrap`: calls that wrap up what the session did, such as a handoff
note, a report, or committing a result. Put them in `finalize`. It runs once
per session, after the last flow:

- The model calls `finalize_session` once its last flow is recounted (refused
  with `ACTIVE_EXECUTION_EXISTS` while one is running, looping or suspended).
  It returns the finalize's `execution_id`, and the model calls the finalize
  tools with it, in step order. Like the bootstrap there is no plan and no
  `recount`. A recount that decides `close` points the model at
  `finalize_session` instead of `close_session`.
- From then on no flow may start: `execute_pattern`, `submit_plan` and
  `declare_superflow` are refused with `SESSION_FINALIZING`.
- `close_session` is refused with `FINALIZE_REQUIRED` until `finalize_session`
  has run, and with `FINALIZE_INCOMPLETE` until every finalize step has its
  `min_calls`. It then completes the finalize (a `finalize_complete`
  transition, linkable like `bootstrap_complete`).
- Finalize tools are callable **only** in the finalize (`FINALIZE_ONLY`
  elsewhere), and a plan or a pattern step listing one is rejected. A tool
  cannot be in both `bootstrap` and `finalize`.
- `close_session(force=true)` still closes the session. It records the
  finalize as `skipped` (never opened) or `abandoned` (opened but unmet);
  `get_session` and the `close_session` result show which. A session nobody
  closes stays `not_started` (or `open`), which is also visible there.

A finalize reads the whole session, so its rules can demand what the session
was supposed to produce, and inject what the bootstrap set:

```yaml
classification: {default: gated}
bootstrap:
  steps: [{name: scope, tools: [kb__set_scope]}]
finalize:
  description: hand the investigation off before the session ends
  steps:
    - {name: handoff, tools: [kb__write_handoff]}
    - {name: notify, tools: [kb__notify_owner], min_calls: 0}
patterns:
  - {name: work, steps: [{tools: [kb__fetch]}]}
rules:
  kb__write_handoff:
    requires: [{tool: kb__fetch, scope: session}]
    inject_args:
      scope_id: {tools: [kb__set_scope], path: scope_id, scope: session}
```

Four evidence scopes come with them, usable anywhere `scope:` is:
`ancestors` (this execution and the ones it is nested in), `subtree` (this
execution and every iteration under it), `stage` (the current stage visit) and
`cycle` (the current cycle). Prefer `stage` / `cycle` over `session` in a
long-running flow: they keep "the plan" meaning *this* cycle's plan, and they
keep each check from scanning days of history.

## 7. Refusals are your UX

When the gate says no, that refusal is the only explanation the model ever
gets — it cannot read this file. Every refusal carries a code, a message, and a
**recovery** describing the way forward (see [`refusals.py`](src/tmspl/refusals.py) for
the full catalogue of codes).

Write policies with that in mind: a `note:` on a `requires` clause is shown in
the refusal, and one sentence of intent there saves a model several wasted
attempts.

```yaml
requires:
  - tool: ops__get_status
    return:
      path: health
      equals: degraded
    note: only restart something that is actually unhealthy
```

## 8. Anti-patterns

**Gating a tool that is classified `open`.** Open tools bypass the loop
entirely, so a pattern step listing one can never be satisfied. `lint_policy`
refuses this at load — but the instinct behind it is the real bug: if it
matters enough to sequence, it is not `open`.

**Relying on step order alone for safety.** Order says *when*; `requires` says
*on what evidence*. A model can satisfy a step with a throwaway call and move
on. If the earlier step exists to establish a fact, gate on that fact.

**Forgetting `arg_to_match_return`.** `requires: [ops__get_status]` proves
*something* was inspected. Only `arg_to_match_return` proves that *the thing
being acted on* was.

**Writing a pattern the model cannot complete.** Steps whose `min_calls` exceed
what the rules allow, or a pattern whose total minimum exceeds
`loop_guard.max_calls_per_execution`, can never finish. Lint catches both; the
fix is usually that the budget, not the pattern, was wrong.

**Reaching for `blocked` when you mean "not yet".** Blocked is absolute and
carries no path forward. If the call is legitimate under the right conditions,
gate it on those conditions instead.

**Leaving the default `gated` while listing everything as `open`.** If nearly
every tool is open, the gate is decorative. Start closed and open deliberately.

**A superflow stage that can run out of room.** `iterations.max` caps every
iteration *started*, but only satisfied ones count toward `min`. A stage with
`min: 3, max: 3` is stuck after one failed iteration. Leave headroom between
the two.

## 9. Before you ship

- **Validate.** `POST /admin/policy/validate` (or the console editor) runs the
  same fail-closed lint the gate runs at boot. Warnings are worth reading, not
  just errors.
- **Dry-run it.** The console Playground spins an ephemeral sandbox with mock
  upstreams — fire the calls you are worried about and read the ledger.
- **Check what a refusal says.** Trigger the refusal you expect the model to
  hit most and read it as the model would. If it does not say what to do next,
  add a `note:`.
- **Mind the version.** `version:` is the **DSL schema** the file is written
  against, not a revision number for your policy — stratigate versions policy
  content by fingerprint automatically. The current schema is 1.

## Where to look next

| For | See |
| --- | --- |
| Every section, annotated | [`policy.example.yaml`](examples/policy.example.yaml) |
| A broad feature tour | [`policy.sampler.yaml`](examples/policy.sampler.yaml) |
| Refusal codes and recovery | [`refusals.py`](src/tmspl/refusals.py) |
| Running the gate | [`README.md`](README.md) |
