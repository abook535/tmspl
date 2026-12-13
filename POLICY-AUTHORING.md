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

**A rule is for a gated tool.** Nothing under `rules:` is applied to an
`open` or a `logged` tool: not `redact_result`, not `hide_params`, not a
limit, not `requires`. A policy that writes a rule on such a tool does not
load, because it would read as hiding or checking something it does not.
If you want a field hidden or an argument withheld, the tool has to be
`gated`. A wildcard rule (`ops__*`) that also takes in an open or logged
tool loads, with the lint warning `RULE_COVERS_UNGATED_TOOL` naming the
tool the rule will not reach.

**Patterns are the shape of allowed work.** A pattern is an ordered list of
steps; each step names tools callable in any order within it. Steps advance
**forward only**. This is what stops a model from improvising its way to the
dangerous call.

**`requires` is the evidence rule.** A step or tool can demand that something
was *actually observed* earlier — not asserted by the model, but present in a
recorded result. This is the difference between "the model said the service was
degraded" and "the gate saw a result saying so." Two terms are used
throughout: the **required call** is the earlier call whose result is the
evidence, and the **gated call** is the one asking for permission now.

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
| "Only act on something you actually inspected" | `requires` with `arg_binding` |
| "Two facts about the same thing: it was seen, and it was degraded" | one `requires` clause with `arg_binding` and `result_checks` |
| "One item of the list that came back is this one, and it is safe" | `one_entry_of` on that clause |
| "This service, inside this cluster, is degraded" (a list inside each item) | `within_that_entry` under `one_entry_of` |
| "The record filed under this name says so" (records keyed by name only) | a placeholder in the path: `"{service}.health"` |
| "The list holds this item" / "the text mentions this" | `has_item` / `has_text` on a `result_checks` line |
| "The field is there and empty" / "there is no such field" | `equals: null` / `exists: false` |
| "Coverage is at least 80" / "the error rate is below 0.05" | `at_least` / `below` (and `at_most`, `above`) |
| "The state is one of these" / "anything but failed" | `one_of: [...]` / `not_equals` |
| "The name starts with `staging-`" | `like: "staging-*"` |
| "The text holds a ticket number" | `matches_regex` |
| "An approved ticket, or a signed change record: either will do" | `any_of` in `requires` (see "One of several") |
| "No test run may have failed" / "not after a freeze was declared" | `disqualifying_call` (see "It must not have happened") |
| "The same result says it is degraded, or has an alert open" | `any_of` between `result_checks` lines |
| "Between one and ten replicas" / "dev, or anything starting `staging-`" | `all_of` / `any_of` inside a condition of `args` |
| "A note on a ticket should not force a re-read of the service" | `mutation_groups` |
| "Look again after every change" | `since: last_mutation` on the clause |
| "This reading may be taken again later in the pattern" | `{tool: ..., stays_callable: true}` on its entry in the step |
| "Only in dev or staging" / "never more than ten replicas" | `args` on the tool's rule (see "What the call may be given") |
| "This argument has to be sent" / "this one must not be" | `required: true` / `exists: false` in `args` |
| "At most N times, ever" | `rules.<tool>.max_calls_per_session` |
| "Don't let it spin" | `loop_guard` |
| "An external service must pass this tool's result first" | `rules.<tool>.http_check` (see below) |
| "Someone must approve these exact calls before they run" | an approval block: `approved_by` (see below) |
| "This tool always needs approval, wherever it is called" | `approval` on its rule (see below) |
| "The same set of tools, named once" | a tag, written `tag:<name>` where a tool name goes |
| "For each X found, run this sub-pattern, then carry on" | a step with `loop:` |
| "Plan, then do the planned work, then review — and again" | `superflows` |
| "Set the session up first; everything after depends on it" | `bootstrap` |
| "Finish the work before the session ends" | `finalize` |

## 4. `requires` — the heart of it

A `requires` clause always involves **two calls**, and every key in it says
which one it is about:

- the **required call** is the *earlier* call whose recorded result is the
  evidence (`required_call`);
- the **gated call** is the call *asking for permission now*. On a rule it is
  the rule's own tool; on a step it is whichever of the step's tools is being
  called.

There are three things a clause can ask. Each is shown with what the earlier
calls returned and which gated calls then pass, because a clause is hard to
read without the data in front of you.

### It was called

```yaml
requires:
  - ops__get_status
```

"`ops__get_status` was called successfully." Nothing is asked of its result.
`min_count` asks for more than one call:

```yaml
requires:
  - {required_call: ops__get_status, min_count: 2}
```

### Its result said something: `result_checks`

```yaml
requires:
  - required_call: ops__get_status
    result_checks:
      - {required_call_result_path: health, equals: degraded}
```

Read aloud: "an earlier `ops__get_status` whose result's `health` equals
`degraded`." `required_call_result_path` is a dot-path into the required
call's result. A line makes one comparison, or none, which asks only that the
path is present. The comparisons are `equals` (exactly), `soft_equals`,
`not_equals`, `one_of`, the numeric ones (`at_least`, `at_most`, `above`,
`below`), `like`, `matches_regex`, `has_item`, `has_text` and `exists`; see
"Numbers, lists of allowed values, and patterns" below.

`ops__get_status(service="billing")` returned
```json
{"name": "billing", "health": "healthy"}
```

| Gated call | Outcome |
| --- | --- |
| `ops__restart_service(service="billing")` | refused: no result has `health` equal to `degraded` |

After `ops__get_status(service="search")` returns `{"name": "search", "health":
"degraded"}`, the restart is allowed — **for any service**, because this
clause says nothing about which one. That is what the next section is for.

### The gated call acts on something that was seen: `arg_binding`

The strongest shape, and the most underused:

```yaml
requires:
  - required_call: ops__get_status
    arg_binding:
      - {required_call_result_path: name, gated_call_arg: service}
```

Read aloud: "an earlier `ops__get_status` whose result's `name` is the gated
call's `service` argument." The model must **send** a value the result held;
the gate copies nothing. It cannot invent a service name and restart it. What
the model *sent* to the earlier call does not count, only what came back.

With the same two results as above:

| Gated call | Outcome |
| --- | --- |
| `ops__restart_service(service="billing")` | allowed: a result's `name` is `billing` |
| `ops__restart_service(service="checkout")` | refused: no result's `name` is `checkout` |

### One result, several facts

Put the two together and you get what you almost always mean: *this* service
was seen, and *it* was degraded.

```yaml
rules:
  ops__restart_service:                  # the gated call
    requires:
      - required_call: ops__get_status   # the earlier call; the evidence
        arg_binding:
          - {required_call_result_path: name, gated_call_arg: service}
        result_checks:
          - {required_call_result_path: health, equals: degraded}
```

**Every line of both sections must hold on the same result.**

`ops__get_status(service="billing")` returned
```json
{"name": "billing", "health": "healthy"}
```
`ops__get_status(service="search")` returned
```json
{"name": "search", "health": "degraded"}
```

| Gated call | First result | Second result | Outcome |
| --- | --- | --- | --- |
| `restart_service(service="search")` | name no | name yes, health yes | allowed |
| `restart_service(service="billing")` | name yes, health no | name no | refused |
| `restart_service(service="checkout")` | name no | name no | refused |

A section takes one line or a list of lines. Several binding lines tie several
arguments to one result ("the same result names this volume *and* this
namespace"). `min_count` counts the results on which every line holds.

**Two clauses are two independent facts.** Each clause looks for its own
result. This is the mistake to watch for:

```yaml
# DOES NOT LOAD
requires:
  - required_call: ops__get_status
    arg_binding:
      - {required_call_result_path: name, gated_call_arg: service}
  - required_call: ops__get_status
    result_checks:
      - {required_call_result_path: health, equals: degraded}
```

It reads as the same rule, and it is not: the first clause is met by the
`billing` result and the second by the `search` result, so `billing` would be
restarted on `search`'s reading. The policy is refused at load, and the message
says what to do: put the lines in one clause.

Sometimes two results *are* what you mean. Say so, and it loads:

```yaml
rules:
  ops__page_oncall:
    requires:
      - required_call: ops__get_status   # the service paged about was looked at
        arg_binding:
          - {required_call_result_path: name, gated_call_arg: service}
      - required_call: ops__get_status   # and some service, anywhere, is critical
        result_checks:
          - {required_call_result_path: health, equals: critical}
        any_result: true
```

`any_result: true` says: this fact may come from a different result than the
other clause on the same call. A reviewer can then see which was meant.

| Two clauses on the same required call | |
| --- | --- |
| one of them binds an argument | does not load, unless one is marked `any_result: true` |
| both only check values | loads; lint warns, with the same advice |
| one is the bare form, "it was called" | loads; it says nothing about a result |

A `*` segment in a path fans out over the items of a list ("some item has
this"). It is allowed only in a clause with **one** line: with more than one,
each line could pick a different item, so the policy does not load. To say
"one item has all of these", use `one_entry_of`, below.

### A result that lists many things: `one_entry_of`

"The same result" is not enough when one result holds many records. Name the
collection, and every line must hold on the same **entry** of it. The lines'
paths are then written as they read *inside* an entry.

```yaml
rules:
  ops__delete_volume:
    requires:
      - required_call: ops__list_volumes
        one_entry_of: volumes
        arg_binding:
          - {required_call_result_path: id,        gated_call_arg: volume_id}
          - {required_call_result_path: namespace, gated_call_arg: namespace}
        result_checks:
          - {required_call_result_path: attached_to, equals: none}
```

`ops__list_volumes()` returned
```json
{
  "volumes": [
    {"id": "vol-1", "namespace": "staging", "attached_to": "none"},
    {"id": "vol-2", "namespace": "prod",    "attached_to": "db-0"},
    {"id": "vol-3", "namespace": "prod",    "attached_to": "none"}
  ]
}
```

| Gated call | `vol-1` | `vol-2` | `vol-3` | Outcome |
| --- | --- | --- | --- | --- |
| `delete_volume(volume_id="vol-1", namespace="staging")` | all yes | id no | id no | allowed |
| `delete_volume(volume_id="vol-2", namespace="prod")` | id no | bindings yes, attached | id no | refused |
| `delete_volume(volume_id="vol-1", namespace="prod")` | id yes, namespace no | id no | id no | refused |

Which form for which shape of result:

| The required call returns | Write |
| --- | --- |
| one record: `{"name": ..., "health": ...}` | nothing extra |
| a named list of records: `{"volumes": [{...}, {...}]}` | `one_entry_of: volumes` |
| a named dictionary of records that each carry their name: `{"volumes": {"a": {"id": ...}}}` | `one_entry_of: volumes`, exactly as for a list; the keys are ignored |
| the result itself is the list or dictionary: `[{...}, {...}]` | `one_entry_of_result: true` |
| a dictionary whose records are named **only** by their key: `{"billing": {"health": ...}}` | a placeholder in the path: `"{service}.health"` (next section) |
| a collection inside each entry of a collection | `within_that_entry`, nested the way the data is (below) |

Nothing is guessed from the paths. If you leave `one_entry_of` out, a path
that runs into a list finds nothing, the call is refused, and the refusal
names the key the policy is missing. `min_count` still counts results: two
entries of one result are not two results.

### A collection inside each entry: `within_that_entry`

When the data is nested, nest the clause the same way. Each level names its
collection and has its own lines, read inside that level's entry.

`ops__list_clusters()` returned:

```json
{"clusters": [
  {"name": "east", "services": [
    {"name": "billing", "health": "healthy"},
    {"name": "search",  "health": "degraded"}]},
  {"name": "west", "services": [
    {"name": "search",  "health": "healthy"}]}
]}
```

```yaml
rules:
  ops__restart_service:
    requires:
      - required_call: ops__list_clusters
        one_entry_of: clusters
        arg_binding:
          - {required_call_result_path: name, gated_call_arg: cluster}
        within_that_entry:
          one_entry_of: services
          arg_binding:
            - {required_call_result_path: name, gated_call_arg: service}
          result_checks:
            - {required_call_result_path: health, equals: degraded}
```

Read aloud: "one entry of `clusters` whose `name` is this call's `cluster`;
and within that entry, one entry of `services` whose `name` is this call's
`service` and whose `health` is `degraded`."

| Gated call | Cluster matched | Service entry in it | Outcome |
| --- | --- | --- | --- |
| `restart_service(cluster="east", service="search")` | east | search, degraded | allowed |
| `restart_service(cluster="west", service="search")` | west | search, healthy | refused |
| `restart_service(cluster="east", service="billing")` | east | billing, healthy | refused |
| `restart_service(cluster="north", service="search")` | none | | refused |

The second row is what nesting is for: `search` is degraded somewhere, but
not in the cluster named.

- Nothing is new inside it: `one_entry_of`, `arg_binding` and `result_checks`
  mean what they mean on the clause. Paths stay short and local: `name` under
  `clusters` is the cluster's, `name` under `services` is the service's.
- The inner lines are judged only inside an entry the lines above matched.
- **Three levels of collection in all** (the clause's own and two
  `within_that_entry`); a fourth does not load. Past three, the better answer
  is a tool that returns less.
- The level above must name a collection (`one_entry_of` or
  `one_entry_of_result`), each inner level names its own with `one_entry_of`,
  and the innermost has at least one line. A level in between may have none
  ("in some cluster, a service of this name is degraded").
- `required_call`, `min_count`, `scope`, `since` and `note` are said once, on
  the clause. `min_count` counts results, not entries.
- No `*` anywhere in such a clause.
- Dictionaries keyed by name alone need none of this: a path may carry more
  than one placeholder, `"{cluster}.services.{service}.health"`. The two may
  be mixed: a placeholder path can sit in a line at any level.

### When the name is the key

```json
{
  "billing": {"health": "healthy"},
  "search":  {"health": "degraded"}
}
```

There is no name field for `arg_binding` to point at: the name *is* the key.
An argument of the gated call fills that key in:

```yaml
rules:
  ops__restart_service:
    requires:
      - required_call: ops__list_services
        result_checks:
          - {required_call_result_path: "{service}.health", equals: degraded}
```

`{service}` stands for the value of the gated call's `service` argument. Read
aloud: "at the key named by this call's `service`, `health` is `degraded`."

| Gated call | Path becomes | Outcome |
| --- | --- | --- |
| `restart_service(service="search")` | `search.health` | allowed; it is `degraded` |
| `restart_service(service="billing")` | `billing.health` | refused; it is `healthy` |
| `restart_service(service="payments")` | `payments.health` | refused; nothing there |

One level down, `{"services": {"billing": {...}}}`, the path is
`"services.{service}.health"`.

This is the one place a clause is written as a template, so its rules are
strict:

- **If the records carry their name in a field, use `one_entry_of` and
  `arg_binding`. Use a placeholder only when the name exists nowhere but the
  key.**
- The argument is used as **one literal key**. `service="a.b"` or
  `service="*"` looks for a key spelled exactly that; it is never read as a
  path. Only text and numbers fill a key.
- A placeholder is a **whole segment**: `"{service}.health"`, never
  `"svc-{service}.health"`. Any other brace in a path does not load.
- It is allowed in the path of a `result_checks` line and nowhere else, and it
  needs a gated call, so not in a superflow's `complete_when`.
- It counts as binding an argument: the rule about two clauses on the same
  call applies to it.

### A key the dotted form cannot spell

A dotted path cannot name a key that itself contains a dot:

```json
{"db.internal": {"health": "degraded"}, "api.v2": {"health": "healthy"}}
```

`db.internal.health` is read as three levels and finds nothing. For this, a
path may be written in full, as a list of steps. **The position of a step in
the list is its depth:** the first step is the top level of the result, the
second is one level down.

```yaml
requires:
  - required_call: ops__list_hosts
    result_checks:
      - required_call_result_path:
          - literal_key: db.internal      # top level of the result
          - literal_key: health           # one level down
        equals: degraded
```

| Step | Follows |
| --- | --- |
| `literal_key: <name>` | the key spelled exactly that |
| `key_from_gated_call_arg: <argument>` | the key equal to that argument of the gated call (what `{argument}` is in the dotted form) |

Write the dotted form always, and the list only when a key contains a dot, a
brace or a `*`. The two mean the same; a list that could have been dotted is
kept, and shown, dotted.

### Inside a list, inside text: `has_item` and `has_text`

```yaml
requires:
  - required_call: ops__get_change
    result_checks:
      - {required_call_result_path: labels, has_item: reviewed}
  - required_call: ops__get_build
    result_checks:
      - {required_call_result_path: log_tail, has_text: "0 errors"}
```

| Key | Holds when |
| --- | --- |
| `has_item: x` | the value is a **list** and one item is exactly `x`, by the rule `equals` uses |
| `has_text: x` | the value is **text** and `x` appears in it, case and spaces counting |

Nothing is converted, so a value of the other kind does not pass:

| Line | Result | Holds | Why |
| --- | --- | --- | --- |
| `labels`, `has_item: reviewed` | `{"labels": ["draft", "reviewed"]}` | yes | an item is exactly that |
| `labels`, `has_item: reviewed` | `{"labels": ["unreviewed"]}` | no | no item is exactly that |
| `labels`, `has_item: reviewed` | `{"labels": "reviewed"}` | no | text is not a list |
| `ports`, `has_item: "80"` | `{"ports": [80]}` | no | a number is not text |
| `flags`, `has_item: 1` | `{"flags": [true]}` | no | `true` is not `1` |
| `status`, `has_text: reviewed` | `{"status": "unreviewed"}` | **yes** | it is a substring test; for a whole value write `equals` |
| `labels`, `has_text: prod` | `{"labels": ["prod"]}` | no | a list is not text |

`has_item` is for a list of plain values. For a list of *records*, use
`one_entry_of`. To ask that a key is present, write the path to it. (The older
`contains`, which did all three at once, does not load.)

### Numbers, lists of allowed values, and patterns

```yaml
requires:
  - required_call: ci__coverage
    result_checks:
      - {required_call_result_path: percent, at_least: 80}
  - required_call: ops__get_status
    result_checks:
      - {required_call_result_path: state, one_of: [ready, degraded]}
  - required_call: ops__get_target
    result_checks:
      - {required_call_result_path: namespace, like: "staging-*"}
```

| Written | Holds when |
| --- | --- |
| `at_least: 80` / `at_most: 10` | the value is a **number**, and not below / not above the bound (the bound itself passes) |
| `above: 10` / `below: 0.05` | the value is a number strictly beyond the bound (the bound itself does not pass) |
| `one_of: [a, b]` | the value is exactly one of those listed, by the rule `equals` uses |
| `not_equals: x` | something is there, and it is not exactly `x`. `not_equals: null` is "there, and not null" |
| `like: "staging-*"` | the value is **text** and the **whole** of it matches; `*` stands for any text, none included, and is the only wildcard; case counts |
| `matches_regex: "..."` | the value is text and the regular expression is found in it |

As everywhere, **nothing is converted**: `at_most: 10` does not pass on the text
`"7"`, a boolean is not a number, and `like` does not read a number as text.
Nothing at the path fails every one of them.

`gte`, `lte`, `gt` and `lt` are accepted as other spellings of `at_least`,
`at_most`, `above` and `below`. A policy is stored, shown and described in the
plain words, so write those: the one letter between `gt` and `gte` is easy to
misread.

A line makes one comparison, so a range is two lines:

```yaml
requires:
  - required_call: ops__get_status
    result_checks:
      - {required_call_result_path: replicas, at_least: 2}
      - {required_call_result_path: replicas, at_most: 10}
```

**`like` or `matches_regex`?** Use `like` when `*` is enough. It matches the
whole value, so it cannot be passed by a value that merely contains the
pattern, and it reads at a glance.

`matches_regex` means exactly what a regular expression means (Python's `re`),
and the language adds nothing to it:

| Written | `dev-api` | `prod-dev-api` | Why |
| --- | --- | --- | --- |
| `matches_regex: "dev-[a-z]+"` | passes | **passes** | with no anchors the pattern is looked for anywhere in the value |
| `matches_regex: "^dev-[a-z]+$"` | passes | fails | `^` and `$` hold it to the whole value |
| `matches_regex: "(?i)^DEV-[a-z]+$"` | passes | fails | a flag is written in the pattern |

- **Anchor a pattern that restricts something.** Without `^` and `$` it passes
  any value that contains a match.
- `$` also matches just before a line break at the very end of the value;
  `\Z` does not.
- A pattern that does not compile does not load.
- Text longer than 4096 characters does not pass a `matches_regex`, whatever
  the pattern. A regular expression can be made slow by a value written to do
  so (`(a+)+$` is the usual example), and the cap bounds that cost without
  removing it: keep patterns simple, and avoid a repetition inside a
  repetition.

### Null, and nothing there

A key that came back with the value `null` is **there**: the upstream sent it.
"Nothing is there" is a different fact, and each can be asked for.

```yaml
requires:
  - required_call: ops__get_volume
    result_checks:
      - {required_call_result_path: attached_to, equals: null}   # there, and null
      - {required_call_result_path: lock, exists: false}         # not there at all
```

| A line with | `{"attached_to": null}` | `{}` | `{"attached_to": "db-0"}` |
| --- | --- | --- | --- |
| the path alone (or `exists: true`) | holds | does not | holds |
| `equals: null` | holds | does not | does not |
| `exists: false` | does not | holds | does not |

`exists` is a comparison like the others, so a line has it or `equals`, not
both. Use `exists: false` with care: it holds whenever nothing is at the path,
*whatever the reason*, so a misspelled path passes it. Pair it with a line
that proves the record is the right one.

### Evidence that goes out of date: `since`

A clause asks whether a matching result was recorded. Left at that, one
reading would let a model restart a service again and again. `since` says how
recent the evidence must be:

```yaml
rules:
  ops__restart_service:
    mutating: true
    requires:
      - required_call: ops__get_status
        result_checks:
          - {required_call_result_path: health, equals: degraded}
        since: last_mutation     # look again after every change
```

| `since:` | A result counts when |
| --- | --- |
| `last_mutation` | it was recorded **after the most recent change that matters to it** |
| `ever` | it was recorded at all; one reading is enough |

A *change* is a call of a tool whose rule says `mutating: true`, anywhere in
the session, whatever the clause's `scope` is: the world is shared between
executions.

```
ops__get_status(service=api)      -> {health: degraded}
ops__restart_service(service=api) -> allowed
ops__restart_service(service=api) -> refused: the reading is older than the restart
ops__get_status(service=api)      -> {health: degraded}     (allowed again: not a repeat)
ops__restart_service(service=api) -> allowed
```

**You must say which.** A clause that checks a value, on a tool that changes
things, does not load until it states `since:`. Neither behaviour is assumed:
a forgotten line would either let a model act twice on one reading, or turn a
look-then-act pattern into one that can never make its second call.

| Clause | Must state `since:`? |
| --- | --- |
| on a mutating tool's rule, with `result_checks` | yes |
| on a step, with `result_checks`, where a tool of the step is mutating | yes |
| with only `arg_binding` ("this is a thing I looked at") | no |
| on a tool that is not mutating; the bare form; in `complete_when` | no |

**Which changes matter to which readings: `mutation_groups`.** A note on a
ticket does not change a service's health. Say once what observes and what
changes each concern:

```yaml
mutation_groups:
  service:
    observed_by: [ops__get_status]
    mutated_by:  [ops__restart_service, ops__scale_service]
  ticket:
    observed_by: [ops__get_ticket]
    mutated_by:  [ops__update_incident, ops__close_ticket]
rules:
  ops__restart_service: {mutating: true}
  ops__scale_service: {mutating: true}
  ops__update_incident: {mutating: true}
  ops__close_ticket:
    mutating: true
    requires:
      - required_call: ops__get_ticket
        result_checks:
          - {required_call_result_path: state, equals: approved}
        since: last_mutation
```

| Step | Group | Last change in that group | Outcome |
| --- | --- | --- | --- |
| 1. `get_status(api)` → degraded | service, observed | | |
| 2. `get_ticket(42)` → approved | ticket, observed | | |
| 3. `update_incident(42)` | ticket, changed | | |
| 4. `restart_service(api)` | service | none yet | allowed, on the reading of step 1 |
| 5. `close_ticket(42)` | ticket | step 3 | refused until the ticket is read again |

What is not grouped stays safe: a mutating tool in no group outdates every
reading, a reading tool in no group is outdated by every change, and with no
`mutation_groups` at all everything is one group. An incomplete declaration
can cost an extra read; it can never let an old reading through.

**Which endings of a change count: `evidence_outdated_after`.** Set on the
rule of the tool that makes the change:

```yaml
rules:
  ops__restart_service:
    mutating: true                                           # the default
  ops__scale_service:
    mutating: true
    evidence_outdated_after: [succeeded, unknown, failed]    # adds up: be cautious
  ops__add_label:
    mutating: true
    evidence_outdated_after: [succeeded]                     # safe to repeat
```

| The changing call ended | Outdates readings by default? | Why |
| --- | --- | --- |
| succeeded | yes | a new state is confirmed |
| unknown (the host cannot say) | yes | nobody can say it did not happen |
| failed | no | the previous state stands until a new one is confirmed |
| not run, or refused | never | nothing reached the upstream |

The same endings clear the repeat guard for the readings they outdate, so the
model that is told to look again is allowed to.

### A reading the model can take again: `stays_callable`

Steps only move forward. A reading taken in an earlier step cannot be taken
again, so under `since: last_mutation` a second change could never be allowed.
Where a step lists a tool, the entry may say the tool stays callable after the
step has passed:

```yaml
approvals:
  change: {}
patterns:
  - name: fix
    steps:
      - name: look
        tools:
          - {tool: ops__get_status, stays_callable: true}
      - name: act
        tools: [ops__restart_service]
        approval: change
        max_calls: 3
rules:
  ops__restart_service:
    mutating: true
    requires:
      - required_call: ops__get_status
        arg_binding:
          - {required_call_result_path: name, gated_call_arg: service}
        result_checks:
          - {required_call_result_path: health, equals: degraded}
        since: last_mutation
```

| # | The model calls | Where the pattern is | Outcome |
| --- | --- | --- | --- |
| 1 | `get_status(api)` → degraded | `look` | allowed |
| 2 | `get_status(web)` → degraded | `look` | allowed |
| 3 | declares `restart(api)`, `restart(web)`; approved | moves to `act` | accepted |
| 4 | `restart(api)` | `act` | allowed |
| 5 | `restart(web)` | `act` | refused: the reading of `web` is older than the restart of `api` |
| 6 | `get_status(web)` → degraded | stays in `act` | allowed: its entry in `look` says `stays_callable` |
| 7 | `restart(web)` | `act` | allowed |

Without the key, call 6 is refused and `web` is never restarted, although it
was approved. Lint flags that shape (`FRESH_EVIDENCE_OUT_OF_REACH`).

A call let through this way, after its step has passed:

| | |
| --- | --- |
| moves the pattern forward or back | no |
| counts toward a step's `min_calls` or `max_calls` | no |
| needs declaring under a step's or a block's approval | no |
| is remembered as evidence | yes; that is its purpose |
| is subject to its own rule, the `requires` of the step that lists it, and the loop and repeat limits | yes |

- **Stays callable, not always callable:** not before its step is reached, and
  only until the end of that execution.
- An entry of `tools:` is a plain name or `{tool: <name>, stays_callable:
  true}`; the two may be mixed in one list.
- A tool whose rule says `mutating: true` cannot be kept: that is what makes
  these calls harmless to a step that was approved. The approval request lists
  them, so the approver knows what can run without approval.
- It is used only where the pattern would otherwise stop the call. A later
  step that lists the tool takes the call as usual.
- **It is not allowed on a rule.** A rule tightens; it never loosens: nothing a
  rule says lets through a call the pattern would stop. What loosens a pattern
  is written in the pattern, where a reviewer reading that pattern sees it.

### Exact, unless you say otherwise

Every comparison is exact by default:

| written | compares | `Node-7` vs `node-7` | `7` vs `"7"` | `true` vs `"true"` |
|---|---|---|---|---|
| `equals:` (or `hard_equals:`, the same thing) | exactly: case, spaces and type all count | different | different | different |
| `soft_equals:` | ignoring case, surrounding spaces and type | same | same | same |
| a line of `arg_binding` | exactly | different | different | different |
| a line of `arg_binding` with `soft: true` | ignoring case, spaces and type | same | same | same |

Exact is the default because the gate must not decide two names are one
thing when the tool behind them might not agree: evidence about `api-server`
must not let through a delete of `API-Server`. Use the soft forms only where
you know the upstream does not tell such values apart, or where it returns a
number and the model will pass text. `equals` and `soft_equals` also work in
an `http_check`'s `expect`, and `soft_match: true` works beside `match_arg` in
`inject_args`.

### One of several: `any_of` and `all_of`

Every entry of `requires` must hold. Where either of two things will do, put
them in an `any_of`:

```yaml
requires:
  - any_of:
      - required_call: tickets__get
        result_checks: [{required_call_result_path: status, equals: approved}]
      - required_call: changes__get
        result_checks: [{required_call_result_path: state, equals: signed}]
    note: needs an approved ticket or a signed change record
```

| what was recorded | the gated call |
|---|---|
| nothing | refused; the refusal lists both alternatives and why each does not hold |
| `tickets__get` returned `status: open` | refused |
| `tickets__get` returned `status: approved` | let through |
| `changes__get` returned `state: signed` | let through |

A group stands in the place of a clause and has a `note` and nothing else:
the call, the scope, `since` and the lines are written on each entry, and
each entry is judged over its own scope. An alternative that needs two
things is an `all_of`:

```yaml
requires:
  - any_of:
      - all_of:
          - required_call: tickets__get
            result_checks: [{required_call_result_path: status, equals: approved}]
          - required_call: ci__run_tests
            result_checks: [{required_call_result_path: status, equals: passed}]
      - required_call: changes__get
        result_checks: [{required_call_result_path: state, equals: signed}]
```

A group has at least two entries, and groups nest three deep at most. If you
are reaching for the fourth level, the condition is too tangled for anyone to
check: split the tool's uses into two patterns.

The rule about two clauses on one required call (see "One result, several
facts") is asked of every way through the groups. A clause outside an
`any_of` holds together with whichever alternative is taken, so it is
compared with each of them; two alternatives are never compared with each
other.

The same two words work one level down, between the lines of
`result_checks`. There the alternatives are about ONE result (or one entry
of it), the same one every other line of the clause is judged on:

```yaml
requires:
  - required_call: ops__get_status
    result_checks:
      - {required_call_result_path: region, equals: us}
      - any_of:
          - {required_call_result_path: health, equals: degraded}
          - {required_call_result_path: alerts, at_least: 1}
```

| `ops__get_status` returned | the gated call |
|---|---|
| `region: us, health: degraded, alerts: 0` | let through |
| `region: us, health: ok, alerts: 2` | let through |
| `region: us, health: ok, alerts: 0` | refused |
| `region: eu, health: degraded` | refused: the first line still has to hold |
| one result `us` and `ok`, another `eu` and `degraded` | refused: no one result has both lines |

Which level to write it at: an `any_of` of CLAUSES is met by different
calls, or different results ("a ticket or a change record"). An `any_of` of
LINES is two ways one result can qualify. A group of lines has no `*` in
its paths; name the collection with `one_entry_of` and the group is judged
on one entry.

### It must not have happened: `disqualifying_call`

`required_call` says a result must be there. `disqualifying_call` says one
must NOT be: the clause holds while no result in its scope meets its lines.

```yaml
requires:
  - disqualifying_call: ci__run_tests
    result_checks: [{disqualifying_call_result_path: status, equals: failed}]
    note: no test run may have failed
```

| test runs recorded, in order | the gated call |
|---|---|
| none | let through: nothing disqualifies it |
| `passed` | let through |
| `failed` | refused |
| `failed`, then `passed` | refused: a later pass does not erase the failure |

Read the name the right way round. `ci__run_tests` is not forbidden; it may
be called as often as the pattern allows. It is the GATED call that a failed
run disqualifies. With no lines, any successful call of the tool
disqualifies (`- {disqualifying_call: ops__declare_freeze}`).

Two things follow from "nothing recorded lets it through":

- It says nothing about the tests having been run. For "the tests ran, and
  none failed", write both clauses: a `required_call` for the pass and a
  `disqualifying_call` for the failure.
- How long a disqualifying result counts is the clause's scope. In the
  default scope it counts until the execution ends, and a new execution
  starts clean. At `scope: session` it closes the call for the rest of the
  session and nothing the model does reopens it; lint points this out
  (`DISQUALIFYING_FOR_THE_SESSION`). To let the model put things right, add
  `since: last_mutation`: then only results recorded since the last change
  count, so fixing and re-running clears it.

The refusal says which of these applies, so the model is not left retrying a
call that stays closed.

A `disqualifying_call` clause takes `result_checks` (with `one_entry_of`
and `within_that_entry` if the result is a collection), `scope`, `since` and
`note`. It takes no `arg_binding`, no placeholder in a path and no
`min_count`: "no such result for THIS argument" is not written yet. It can
be an entry of a group.

### What the call may be given: `args`

`requires` asks what happened **before** the call. `args` asks about the call
**itself**: what its own arguments are. It looks at nothing earlier, so no
other call can satisfy it; the arguments are allowed or they are not.

```yaml
rules:
  ops__scale_service:
    args:
      namespace: {one_of: [dev, staging], required: true}
      replicas:  {at_most: 10, note: more than ten needs a change request}
      reason:    {required: true}
```

Each key is an argument of the tool. Each value is **one comparison**, the
same ones a line of `result_checks` makes (`equals`, `one_of`, `at_most`,
`like`, `matches_regex` and the rest), and optionally:

- `required: true`: the argument has to be sent.
- `note`: a sentence shown to the model when the call is refused. Say why.

| The call | Outcome | Why |
| --- | --- | --- |
| `scale(namespace="dev", replicas=4, reason="load")` | allowed | |
| `scale(namespace="dev", reason="load")` | allowed | `replicas` was not sent, and is not required |
| `scale(namespace="dev", replicas=50, reason="load")` | refused | sent, and over 10 |
| `scale(namespace="dev", replicas="4", reason="load")` | refused | text is not a number; nothing is converted |
| `scale(replicas=4, reason="load")` | refused | `namespace` is required |
| `scale(namespace="prod", replicas=4, reason="load")` | refused | not one of the two |
| `scale(namespace="dev", replicas=4)` | refused | `reason` is required |

The refusal (`ARG_CONDITION_UNMET`) names the argument, the condition, what
was sent and the note, and lists every condition the call broke, not only the
first.

**A condition is made when the argument is sent.** A call that leaves the
argument out is refused only under `required: true`; otherwise the tool is
left to deal with what it was not given. That has one consequence you must
plan for:

> **Mark a condition required when it restricts where or what a call acts
> on.** Without `required: true`, `namespace: {one_of: [dev, staging]}` is
> passed by a call that sends no `namespace` at all, and the tool falls back
> to a default of its own, which may be `prod`.

Things to know:

- **It holds wherever the tool is called:** in every pattern and in a plan the
  model writes. When several rules match a tool (a name and a wildcard), every
  one applies.
- **It is judged before `requires`.** A call with a refused argument is told
  so at once, and not sent to make an earlier call that would not help.
- **A range is two conditions, and an argument takes one.** Write the tighter
  need, or put the bound that matters on the rule: `replicas: {at_most: 10}`.
- **Inside an argument:** a key may be a dot-path, `target.namespace`. It
  names one value: `*` is not written here. If the call holds a list on the
  way to it, the call is refused, never passed unchecked.
- **`exists: false`** says the argument must **not** be sent:
  `force: {exists: false}`.
- **A call declared for approval** is judged when it is declared. A
  declaration that breaks a condition is refused then, before anyone is asked
  to approve it.
- **A value is judged as the tool will receive it.** A stand-in token is
  judged as the value it stands for, and an argument filled in by
  `inject_args` as the value injected; the refusal never repeats either.
- **An argument in `hide_params` cannot have a condition.** What the model
  sends for it is discarded, so there would be nothing to check; the policy
  does not load.
- **The model is told before it tries.** A host that has the tool's schema
  shows the conditions in it (`Gate.shown_schema`; the Stratigate gateway
  does): `one_of` as `enum`, `equals` as `const`, the numeric bounds as
  `minimum` / `maximum` (and the exclusive forms), `required: true` under
  `required`, and anything else, with the `note`, as a sentence in the
  argument's description marked `[policy]`. Where the tool's own schema is
  already tighter, the tighter of the two is kept. This is advice to the
  model; the check when the call is made is what enforces it.
- **Two warnings need the tool's own schema**, so they come from the host
  that has it (the gateway puts them in its admin log as
  `policy.arg_condition_warning`): `ARG_NOT_IN_SCHEMA`, a condition on an
  argument the tool does not have, which is usually a misspelling; and
  `ARG_CONDITION_SKIPPABLE`, a condition on an argument that neither the
  tool nor the policy requires, which is skipped when it is left out.
- **Anchor a regex.** `query: {matches_regex: "SELECT .*"}` passes
  `DROP TABLE x; -- SELECT 1`, because a regular expression is looked for
  anywhere in the value. Write `"^SELECT .*$"`, or use `like: "SELECT *"`,
  which matches the whole value. Lint warns about an unanchored regex on an
  argument (`REGEX_NOT_ANCHORED`).

#### More than one comparison: `all_of` and `any_of`

An argument's condition makes one comparison. For two that must both hold,
or either of two, write a group in its place:

```yaml
rules:
  ops__scale:
    args:
      replicas: {all_of: [{at_least: 1}, {at_most: 10}], required: true, note: one to ten}
      namespace: {any_of: [{like: "staging-*"}, {equals: dev}]}
```

| the call sends | outcome |
|---|---|
| `replicas: 5` | let through |
| `replicas: 0` or `replicas: 11` | refused: "`replicas` (at least 1 and at most 10), and given" |
| no `replicas` | refused: it is required |
| `replicas: 5, namespace: staging-eu` | let through |
| `replicas: 5, namespace: prod` | refused |

`required` and `note` are said once, of the argument, beside the group.
`exists` is not written inside a group. Groups nest three deep at most.

In the schema the model is shown, an `all_of` of plain comparisons appears
as each of them (a range as `minimum` and `maximum`), and an `any_of` of
`equals` and `one_of` as the list of values (`enum`). Any other group is
said in words in the argument's description. Beside a step's condition, a
range and a list of values are worked out as before; a group that holds a
pattern, or alternatives that are ranges, is reported as one that cannot be
compared.

#### In one step only: `args` on a step

A rule's `args` holds wherever the tool is called. A step can ask for more,
for calls made in that step. It is keyed by tool, since a step lists several:

```yaml
patterns:
  - name: quick_fix
    steps:
      - name: fix
        tools: [ops__scale_service, ops__restart_service]
        args:
          ops__scale_service: {replicas: {at_most: 4}}
```

**Both must hold. A step can narrow a rule and never widen it.** With a rule
that says `replicas: {at_most: 10}`:

| The step says | What passes in that step | What you are told |
| --- | --- | --- |
| `at_most: 4` (narrower) | up to 4 | nothing: this is the ordinary use |
| `at_most: 50` (larger) | up to 10; the 50 never takes effect | a warning |
| `at_least: 5` (offset) | 5 to 10 | a warning |
| `at_least: 20` (no overlap) | nothing | the policy does not load |

The warning says what can actually pass: "rule 'ops__scale_service' asks for
`replicas` at most 10 wherever ops__scale_service is called, and 'quick_fix'
step 'fix' asks for `replicas` at least 5. Both must hold, so in that step
only `replicas` at least 5 and at most 10 can pass. A step cannot widen a
rule: to allow more, change the rule." You meet it in three places: lint
(`STEP_ARGS_BESIDE_RULE`), the result of putting the policy in force
(`warnings`), and the step as the model is shown it (`args_warnings`). A call
the step would have allowed and the rule refused is told that too.

What passes can be worked out for numbers, `equals` and `one_of`. For `like`,
`matches_regex` and the text comparisons it cannot, and the warning says only
that both conditions apply.

To let one pattern do more than the rule allows, **raise the rule** to the
widest value any pattern needs and narrow the other patterns with their own
step `args`. Remember that a plan the model writes has no steps of yours, so
it gets the rule alone.

A plan's steps and a loop step state no `args`.

### A verdict from outside: `http_check`

When the evidence has to come from another service, define the check once
under `http_checks`, and name it where it applies:

```yaml
outbound:
  allowlist: ["https://checks.internal"]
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
  allowlist: ["https://checks.internal"]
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
- An `outbound.allowlist` entry is a host, with an optional path under it:
  `https://checks.internal` allows anything on that host, and
  `https://checks.internal/hooks/` only what is under `/hooks/`. There are no
  wildcards: a policy with `*`, `?`, `[ ]` or a placeholder in an entry does
  not load. Scheme, host and port must be the entry's exactly, so each host is
  listed by name. An address with a user name (`@`) or a `..` step is refused.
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

**An approval does not waive a requirement.** A declaration is checked against
the pattern; each call's `requires` is checked when the call is made. So a
call can be declared, and approved, that the gate would refuse. The
declaration is not refused for that, because a requirement can be unmet now
and met by the time the call is made. The approval request carries
`warnings`, and the model gets the same under `requirement_warnings` with
`what_to_do`:

| Declared | Recorded so far | The approver is told |
| --- | --- | --- |
| `restart(web)` | only `api` was read | call 1 **would be refused if made now**: which requirement, and why; it runs only if a qualifying reading is taken before it |
| `restart(api)`, `restart(web)` under `since: last_mutation` | both read, both degraded | call 2 meets its requirements now and **will stop** once call 1 has run; the model must read `web` again in between |
| `drain(api)`, `restart(api)` where restart requires a drain | no drain yet | call 2 would be refused now, and **may come to be met by call 1**, listed before it |
| `restart(api)` | `api` read and degraded | nothing: `warnings` is empty |

A warning uses a refusal's wording: the requirement, what the call sent, and
never a recorded value the policy hides.

- One step can be put under an approval with `approval: <name>` on the step.
  Consecutive steps naming the same approval are one block.
- A denial is final for that execution: the model recounts and starts again.

### A tool that always needs approval: `approval` on a rule

A block protects a place in one pattern. To protect a TOOL wherever it is
called — in any pattern, in a plan the model writes, through a wildcard —
name the approval on its rule:

```yaml
approvals:
  security-approval: {}
  change-approval: {}
rules:
  ops__drain_node:
    approval: security-approval
    or_approved_under: [change-approval]    # optional
```

- In a step under no approval, the model declares that step's calls of the
  tool (`declare_actions`, each call with its arguments) and they run once
  approved. The step's other tools are called directly. A step is declared
  for **once**: a further call that needs approval there is refused, and the
  model recounts and starts again.
- Inside an `approved_by` block the rule's approval is collected with the
  block's, when the block is declared. If the block is under the same
  approval, or under one listed in `or_approved_under`, nothing more is
  asked. Otherwise **both** are required, and nothing in the block runs
  until every one is approved. One denial closes the declaration and
  withdraws the other requests.
- Only declared calls count: a block that could call the tool, in a
  declaration that does not, does not ask for the rule's approval.
- The block's `max_actions` limits the whole declaration; a rule approval's
  limits the calls that brought it in.

### Plans the model writes

A plan cannot name an approval. A tool whose rule names one is still held in
a plan, exactly as above. The model may also wrap consecutive steps as
`{"approve_together": [step, ...]}`: every call in them is then declared and
approved as one, before the first of them. `plan_schema` tells the model
which tools need approval, and when grouping helps (every argument is known
up front) and when it does not (a later call needs a value an earlier one
returns). Plans are off unless the policy sets `adhoc_plans: {enabled: true}`.

### Who may decide: `approval_mode`

```yaml
approval_mode: hitl     # the default; or hotl
```

The host reports each decision as made by a person (`human`) or by something
else it lets review, such as another model (`reviewer`).

| | reviewer approves | reviewer denies | person approves / denies |
|---|---|---|---|
| `hitl` (person in the loop) | not taken; still waiting | not taken; still waiting | final |
| `hotl` (person on the loop) | approved | goes to a person; still waiting | final |

A request that lapses is denied.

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
lists, `adhoc_plans.allowed_tools`, `rules` keys, step tool lists, and a
clause's `required_call`. It is the only way to refer to a tag: the prefix is
what tells a tag from a tool of the same name. (A separate `tags: [reads]` key
on a step or a clause is refused, with a message that says to write this.)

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
          - {required_call: kb__verify, scope: subtree}   # proven inside a child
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
          - required_call: ci__run_tests
            result_checks: {required_call_result_path: status, equals: passed}
          - required_call: ci__lint
            result_checks: {required_call_result_path: errors, equals: 0}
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
    requires: [{required_call: kb__set_scope, scope: session}]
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
    requires: [{required_call: kb__fetch, scope: session}]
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
  - required_call: ops__get_status
    result_checks:
      - {required_call_result_path: health, equals: degraded}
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

**Forgetting `arg_binding`.** `requires: [ops__get_status]` proves
*something* was inspected. Only a line of `arg_binding` proves that *the thing
being acted on* was.

**Two clauses where you meant one result.** "This service was inspected" and
"an inspection found it degraded", written as two clauses on the same call,
are two facts that two different results can meet. Where one of them binds an
argument the policy does not load; put every line in one clause (§4, "One
result, several facts").

**Using `*` to mean "one item has all of these".** `items.*.id` and
`items.*.state` in two lines can be met by two different items, so a clause
with more than one line does not load with a `*` in it. Name the list with
`one_entry_of` and write each path as it reads inside one item.

**Choosing `since: ever` to make the error go away.** A clause that checks a
value on a mutating tool must say `since:`. If the tool changes what the
reading described (a restart changes health), `ever` lets one reading
justify every later call; write `last_mutation`. Keep `ever` for evidence
meant to last, such as an approval.

**Asking for a fresh reading the model cannot take.** With
`since: last_mutation`, a step that can make its change twice needs a second
reading in between. If the reading belongs to an earlier step, mark its entry
there `stays_callable: true`; otherwise the second change can never run. Lint
names this (`FRESH_EVIDENCE_OUT_OF_REACH`).

**Loosening on a rule.** A rule only tightens. `stays_callable` on a rule does
not load; what lets a call through is written in the pattern.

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

**Trusting a rule on a tool that decides what it does from its arguments.**
A policy judges a call by the tool's *name*. Some tools are one name over many
actions: `run_sql(query)`, `shell(command)`, `http_request(method, url)`,
`kubectl(args)`, or an upstream's own dispatcher, `call_tool(name, arguments)`.
A rule on `ops__delete_database` does nothing if the model can reach the same
operation through `ops__call_tool` or `ops__run_sql`. TMSPL cannot see inside
the arguments unless you tell it what to look for, and nothing in a tool's
listing says it is this kind of tool: you have to know your upstreams.

For each such tool, choose one:

- Class it `blocked`, and expose narrow tools instead. This is the only
  choice that is always safe.
- Put it under an `approval`, so a person sees the exact arguments first.
- Constrain what it may be given, with `requires` and `arg_binding`, so its
  argument has to be a value an earlier, narrower call returned.
- Say what its arguments may be, with `args` on its rule:
  `query: {like: "SELECT *", required: true}`. This is the direct way, and
  the better one where the allowed values can be written down. Mark it
  `required`, and remember that a pattern over text is only as good as the
  pattern: `like: "SELECT *"` does not stop `SELECT ... ; DROP ...` if the
  tool runs several statements.

Do not class it `open` or `logged`, and do not leave it at the default
`gated` with no rule: gating says *when* it may be called, not *what with*.

## 9. Before you ship

- **Validate.** `POST /admin/policy/validate` (or the console editor) runs the
  same fail-closed lint the gate runs at boot. Warnings are worth reading, not
  just errors.
- **Dry-run it.** The console Playground spins an ephemeral sandbox with mock
  upstreams — fire the calls you are worried about and read the ledger.
- **Check what a refusal says.** Trigger the refusal you expect the model to
  hit most and read it as the model would. If it does not say what to do next,
  add a `note:`.
- **A linkage runs outside every rule.** A `linkages:` entry that calls a
  tool (`call: {mcp: ...}`) is the gate's own call, not the model's. Nothing
  in the policy is applied to it: not the tool's classification, not its
  rule, not a pattern or an approval. It runs each time its trigger does,
  and its `map` can hand it text the model wrote (`args.goal`). That is why
  such a call must carry `outside_the_gate: true`, and why one that names a
  `blocked` tool does not load. Before shipping one, ask what the tool does
  with any text at all in those arguments, as often as the model cares to
  call the trigger. The linter warns when the tool has a rule
  (`LINKAGE_SKIPS_RULE`) and when the call takes the model's input
  (`LINKAGE_TAKES_MODEL_INPUT`).
- **Decide what a failing tool may say.** An error's text is the upstream's
  own words, and upstreams often repeat what they were sent. The gate cuts
  the exact values a call hid out of it (an injected argument reads
  `[hidden]`; a value the model knows by a stand-in reads as the stand-in)
  and shows the rest, so the model can still tell a typo from an outage. It
  cannot find a value the upstream repeats cut short or encoded, or one
  under four characters. For a tool whose errors you do not trust, set
  `hide_errors: true` on its rule: the model is told only that it failed.
  Separately, when a rule hides anything about a tool, the model is shown
  the tool's data only, never the extra text or images it sends beside it.
- **Know who can read what you hide.** `hide_params`, `inject_args` and
  `redact_result` decide what the *model* sees. The call record the host
  keeps still holds the real values, because injected arguments and
  `requires` are resolved from it. Whoever can read that record (the
  database, the host's admin interface) can read them.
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
