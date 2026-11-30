"""The TMSPL policy grammar: every model a policy document is made of.

DSL SCHEMA VERSION
------------------
`version:` is the DSL schema a policy is written against — NOT a revision
number for the policy itself (stratigate versions policy CONTENT by
fingerprint, automatically; see version_id). TMSPL has not been deployed,
so the grammar is schema 1 and there are no migrations yet; a schema newer than
the engine is refused outright. See migrate / SCHEMA_VERSION.

DSL shape
---------
  version: 1
  description: free text served by get_policy
  classification:
    default: gated            # gated | logged | open
    open:    ["toy__ping"]    # fnmatch patterns over canonical tool names
    logged:  []
    blocked: ["toy__delete_*"]
    hide_blocked: false       # false (default) = advertise, refuse + ledger
  patterns:
    - name: diagnose-then-fix
      description: Investigate before remediation.
      steps:
        - name: triage
          tools: [toy__get_status, toy__list_alerts]   # any order within step
          min_calls: 1          # calls needed before the next step unlocks
          max_calls: 4          # total calls allowed in this step
        - name: remediate
          tools: [toy__restart_service]
          max_calls: 1
          requires:             # gate on REMEMBERED results of this execution
            - tools: [toy__get_status]
              return:             # what an earlier result must hold
                path: health      # dot-path ("*" fans out over lists/dicts)
                equals: degraded  # or contains: <value>, or neither (= exists)
            - tools: [toy__get_status]
              return:
                path: service     # the restart call's `service` argument
              arg_to_match_return: service   # must equal a service returned here
  rules:                        # global, apply in every pattern AND ad-hoc plan
    toy__restart_service:
      max_calls_per_session: 2
      mutating: true            # success resets identical-call repeat counters
      requires:
        - tools: [toy__get_status]
          return:
            path: health
            equals: degraded
  loop_guard:
    max_calls_per_execution: 30 # successful-call budget per execution
    max_repeat_identical: 1     # identical (tool, args) repeats allowed
  adhoc_plans:
    enabled: true
    allowed_tools: ["toy__*"]   # null => any non-blocked gated tool
    max_steps: 12
  linkages:                     # fire a SUBSEQUENT call off a control transition
    - name: mirror-open
      trigger: open_session     # one of LINKABLE_CONTROL_TOOLS
      call: { mcp: "audit__record_session" }   # or http: {method, url, ...}
      map:                      # linked_arg <- args.<path> | result.<path> | const:<v>
        external_id: result.gate_session_id          # KEY SWAP: gate_session_id -> external_id
        goal:        args.goal
      when: ok                  # ok (default) | always
      on_error: warn            # warn (best-effort, default) | fail
  max_executions_per_session: null

Canonical tool names are "{prefix}__{tool}" (double underscore). Tool name
entries everywhere in the policy may be fnmatch patterns.
"""


from __future__ import annotations

import hashlib
from fnmatch import fnmatchcase
from typing import Any, ClassVar, Literal

from pydantic import (BaseModel, Field, PrivateAttr, ValidationError,
                      field_validator, model_serializer, model_validator)





class PolicyError(ValueError):
    """Raised for unloadable policy files and rejected ad-hoc plans."""


# Where a prerequisite / vault lookup searches for evidence (dev-note 0006).
#   execution  this execution only
#   ancestors  this execution plus the executions it is nested in (loops)
#   subtree    this execution plus every loop iteration nested under it
#   stage      every execution of the current superflow stage visit
#   cycle      every execution of the current superflow cycle
#   session    every execution of the session
# stage/cycle outside a superflow session fall back to session; ancestors /
# subtree in an un-nested execution reduce to execution.
EvidenceScope = Literal["execution", "ancestors", "subtree", "stage", "cycle",
                        "session"]

_SCOPE_PHRASES = {
    "ancestors": "in this execution or the executions it is nested in",
    "subtree": "in this execution or any loop iteration nested under it",
    "stage": "anywhere in the current superflow stage",
    "cycle": "anywhere in the current superflow cycle",
    "session": "anywhere in this session",
}


def scope_phrase(scope: str) -> str:
    """How a refusal says where evidence was searched ("within this
    execution", "anywhere in this session", ...)."""
    return _SCOPE_PHRASES.get(scope, "within this execution")


class _OmitNewDefaults(BaseModel):
    """Leave fields added AFTER a model shipped out of its dumps while they
    hold their default (dev-note 0006 §2). `fingerprint` hashes the model dump
    and `pattern_json` snapshots it, so a new field that always serialized
    would mint a new version id for every unchanged policy on upgrade, and
    write rows an older engine (extra=forbid) can no longer rehydrate."""

    _omit_when_default: ClassVar[tuple[str, ...]] = ()

    @model_serializer(mode="wrap")
    def _omit_defaults(self, handler):
        data = handler(self)
        if isinstance(data, dict):
            fields = type(self).model_fields
            for name in self._omit_when_default:
                if name in data and getattr(self, name) == fields[name].get_default(
                        call_default_factory=True):
                    del data[name]
        return data


# DSL SCHEMA VERSION (ROADMAP D2). `version:` in a policy file is the schema
# the author wrote against — NOT the content-version id a session pins to
# (that is the fingerprint, see version_id below; the two are different axes).
#
# A policy declaring an older schema is MIGRATED FORWARD in memory at load
# (see migrate) so it keeps working under a newer engine; the file on disk is
# never rewritten. Bump SCHEMA_VERSION and append a SchemaMigration whenever a
# construct is renamed or removed.
SCHEMA_VERSION = 1

# SUPPORT WINDOW (dev-notes/0001-dsl-compatibility-contract.md). Customers
# author policies we do not control, so an engine upgrade must never force a
# rewrite. We accept the current schema plus the two before it; older than that
# may be dropped, but only with a route forward (see SCHEMA_SUNSET).
SUPPORTED_SCHEMA_DEPTH = 3


def oldest_supported(schema_version: int = SCHEMA_VERSION,
                     depth: int = SUPPORTED_SCHEMA_DEPTH) -> int:
    """The oldest schema an engine at `schema_version` still accepts. Taking
    args (rather than reading the constants) keeps the window rule testable at
    hypothetical versions — the behaviour that matters is what happens at
    schema 4, not what happens today."""
    return max(1, schema_version - depth + 1)


OLDEST_SCHEMA_VERSION = oldest_supported()

# When a schema finally falls out of the window, record the last release that
# accepted it, so the end-of-life error can hand the customer a two-hop upgrade
# path (old policy -> that release -> current) instead of a dead end. Empty
# until we actually drop one; filling it in is a release-checklist step.
SCHEMA_SUNSET: dict[int, str] = {}


class ReturnCondition(BaseModel):
    """What an earlier call must have RETURNED: the `return:` block of a
    requires clause. `path` is a dot-path into the result (a "*" segment fans
    out over list items / dict values). With `equals` or `contains` the value
    there must equal or contain the given one; with neither, the path need
    only be present."""

    model_config = {"extra": "forbid"}

    path: str
    equals: Any = None
    contains: Any = None

    @model_validator(mode="after")
    def _one(self) -> "ReturnCondition":
        if self.equals is not None and self.contains is not None:
            raise ValueError("use either 'equals' or 'contains', not both")
        return self


_RETURN_KEYS = ("path", "equals", "contains")

_WHERE_RETURN_KEYS_GO = """\
in a requires clause, 'path', 'equals' and 'contains' go under 'return:'.
To require that an argument of this call matches a returned value, put
'arg_to_match_return: <argument name>' beside 'return:'. Example:

  - tool: ops__inspect
    return:
      path: service
    arg_to_match_return: service"""

_ONE_REQUIREMENT_PER_CLAUSE = """\
this requires clause sets 'arg_to_match_return' together with {found}.
A clause with 'arg_to_match_return' checks exactly one thing: that the named
argument of this call equals a value an earlier call returned at
'return.path'. It cannot carry a second requirement, because that second
requirement would not be checked.

Write two clauses, one for each requirement. For example, "the service must
be one that was inspected, and an inspect must have found it degraded":

  - tool: ops__inspect
    return:
      path: service
    arg_to_match_return: service
  - tool: ops__inspect
    return:
      path: health
      equals: degraded"""


class RequireClause(BaseModel):
    """A prerequisite evaluated against the recorded calls of one execution.

    Three shapes, by which fields are set:

      tools only (+ min_count)   — at least min_count prior successful calls
                                   of one of `tools` this execution.
      + return                   — some prior successful result of `tools`
                                   has the dot-path `return.path` equal to
                                   `return.equals`, containing
                                   `return.contains`, or merely present.
                                   "Prove it before you touch it."
      + arg_to_match_return      — the argument of that name, in the call
                                   being gated, must equal a value an earlier
                                   call of `tools` RETURNED at `return.path`.
                                   The model may only act on entities it has
                                   actually inspected, not ones it invented.
                                   Such a clause carries no other condition:
                                   no `equals`, `contains` or `min_count`
                                   above one.

    `return` describes the EARLIER call's result; `arg_to_match_return` names
    an argument of the call being gated NOW.

    `scope` controls which calls are searched: "execution" (default) checks
    only the current execution; "session" checks every execution of the
    session — e.g. require an approval granted in an earlier execution before
    a fix in a later one. Nested loops add "ancestors" / "subtree", superflows
    add "stage" / "cycle" (see EvidenceScope).

    SHORTHAND (D3). Two shapes have terser spellings; the verbose form always
    still works and means exactly the same thing:

      - ops__get_status                just the tool name — "it must have been
                                       called successfully"
      - tool: ops__get_status          singular, for the usual one-tool clause
        return:
          path: health
          equals: degraded
    """

    # The block is written `return:`; `return` is a Python keyword, so the
    # field is `returns`. A policy is written back out under the same spelling.
    model_config = {"extra": "forbid", "serialize_by_alias": True}

    tools: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)   # references into Policy.tags
    min_count: int = Field(default=1, ge=1)
    returns: ReturnCondition | None = Field(default=None, alias="return")
    arg_to_match_return: str | None = None
    scope: EvidenceScope = "execution"
    note: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _shorthand(cls, data: Any) -> Any:
        """Normalise the D3 shorthands into the canonical fields BEFORE
        validation, so only one shape exists from here on — nothing downstream
        (evaluator, describe, diagram, fingerprint) learns a second spelling."""
        if isinstance(data, str):
            return {"tools": [data]}
        if not isinstance(data, dict):
            return data
        data = dict(data)

        if "tool" in data:
            if "tools" in data:
                raise ValueError(
                    "use either 'tool' (one) or 'tools' (several), not both")
            data["tools"] = [data.pop("tool")]

        if any(key in data for key in _RETURN_KEYS):
            raise ValueError(_WHERE_RETURN_KEYS_GO)
        return data

    @model_validator(mode="after")
    def _shape(self) -> "RequireClause":
        if not self.tools and not self.tags:
            raise ValueError("a requires clause needs at least one tool "
                             "(via 'tools', 'tool', or 'tags')")
        if self.arg_to_match_return is not None:
            if self.returns is None:
                raise ValueError(
                    "'arg_to_match_return' also needs 'return:' with a 'path', "
                    "to say where in the earlier result the value is")
            found = [f"'return.{key}'" for key in ("equals", "contains")
                     if getattr(self.returns, key) is not None]
            if self.min_count > 1:
                found.append(f"'min_count: {self.min_count}'")
            if found:
                raise ValueError(_ONE_REQUIREMENT_PER_CLAUSE.format(
                    found=" and ".join(found)))
        return self

    # What the clause asks of an earlier result, read in one place.
    @property
    def path(self) -> str | None:
        return None if self.returns is None else self.returns.path

    @property
    def equals(self) -> Any:
        return None if self.returns is None else self.returns.equals

    @property
    def contains(self) -> Any:
        return None if self.returns is None else self.returns.contains

    def describe(self) -> str:
        if self.arg_to_match_return is not None:
            base = (f"this call's argument {self.arg_to_match_return!r} to equal a value "
                    f"observed at {self.path!r} in a prior successful result "
                    f"of {' or '.join(self.tools)}")
        else:
            who = " or ".join(self.tools)
            base = (f"{self.min_count} prior successful calls of {who}"
                    if self.min_count > 1
                    else f"a prior successful call of {who}")
            if self.path is not None and self.equals is not None:
                base += f" whose result has {self.path} == {self.equals!r}"
            elif self.path is not None and self.contains is not None:
                base += f" whose result at {self.path} contains {self.contains!r}"
            elif self.path is not None:
                base += f" whose result contains the path {self.path!r}"
        if self.scope != "execution":
            base += f" ({scope_phrase(self.scope)})"
        if self.note:
            base += f" ({self.note})"
        return base


class LoopDef(BaseModel):
    """A nested PLAN -> ACT -> RECOUNT loop declared on a pattern step
    (dev-note 0006). While the parent execution sits on the step, each
    iteration is a CHILD execution of one of `patterns`, started with
    execute_pattern and ended with recount — the same verbs as the top-level
    loop. The step's min_calls / max_calls count child iterations.

    `count` decides which iterations count toward those bounds: `satisfied`
    (default) only those whose pattern was satisfied at recount, `any` every
    recounted iteration."""

    model_config = {"extra": "forbid"}

    patterns: list[str] = Field(min_length=1)
    count: Literal["satisfied", "any"] = "satisfied"


class StepDef(_OmitNewDefaults):
    """One step of a pattern: a set of tools callable in any order — or, with
    `loop`, a nested loop of child pattern iterations (see LoopDef).

    Tools may be listed explicitly in `tools` and/or by reference to a
    policy-level tag in `tags` (each tag names a reusable set of tool
    patterns; see Policy.tags). At load time the referenced tags are expanded
    INTO `tools`, so everything downstream sees a single resolved tool list.
    """

    model_config = {"extra": "forbid"}
    _omit_when_default: ClassVar[tuple[str, ...]] = ("loop", "http_check",
                                                     "approval")

    name: str | None = None
    tools: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)   # references into Policy.tags
    min_calls: int = Field(default=1, ge=0)
    max_calls: int | None = Field(default=None, ge=1)
    requires: list[RequireClause] = Field(default_factory=list)
    loop: LoopDef | None = None
    # An outside HTTP check, by the name it has under the policy's
    # `http_checks`, that every successful call made IN THIS STEP owes. Every
    # later step of the pattern then waits for the verdicts to pass.
    http_check: str | None = None
    # The approval (by the name it has under the policy's `approvals`) this
    # step's calls must be declared and approved under. Consecutive steps
    # naming the same approval are ONE block, declared and approved together.
    approval: str | None = None

    @model_validator(mode="after")
    def _shape(self) -> "StepDef":
        if self.loop is not None and self.approval is not None:
            raise ValueError("an approval covers declared tool calls; a loop "
                             "step makes none")
        if self.loop is not None and self.http_check is not None:
            raise ValueError("an http_check checks the result of a tool call; "
                             "a loop step makes none")
        if self.loop is not None:
            if self.tools or self.tags:
                raise ValueError("a loop step runs child patterns, not tools; "
                                 "drop 'tools'/'tags' or drop 'loop'")
            if any(c.arg_to_match_return is not None for c in self.requires):
                raise ValueError("a loop step's requires are checked when an "
                                 "iteration starts, which has no call arguments "
                                 "to match — drop 'arg_to_match_return'")
        elif not self.tools and not self.tags:
            raise ValueError("a step needs at least one tool (via 'tools' or "
                             "'tags'), or a 'loop'")
        if self.max_calls is not None and self.max_calls < self.min_calls:
            raise ValueError(
                f"max_calls ({self.max_calls}) is below min_calls ({self.min_calls})"
            )
        return self

    def label(self, index: int) -> str:
        return self.name or f"step{index + 1}"

    def matches(self, tool: str) -> bool:
        return any(fnmatchcase(tool, pat) for pat in self.tools)

    def render(self, index: int) -> dict:
        out: dict[str, Any] = {
            "step": index + 1,
            "name": self.label(index),
            "tools": self.tools,
            "min_calls": self.min_calls,
        }
        if self.loop is not None:
            out["loop"] = {"patterns": self.loop.patterns,
                           "count": self.loop.count,
                           "note": "min_calls/max_calls count child iterations"}
        if self.tags:
            out["tags"] = self.tags
        if self.max_calls is not None:
            out["max_calls"] = self.max_calls
        if self.requires:
            out["requires"] = [c.describe() for c in self.requires]
        if self.http_check is not None:
            out["http_check"] = self.http_check
        if self.approval is not None:
            out["approval"] = self.approval
            out["note"] = ("declare the calls for this step with "
                           "declare_actions; they run once approved")
        return out


class PatternDef(BaseModel):
    """A named, ordered tool-call pattern the LLM may execute."""

    model_config = {"extra": "forbid"}

    name: str
    description: str = ""
    steps: list[StepDef] = Field(min_length=1)

    @model_validator(mode="before")
    @classmethod
    def _blocks(cls, data: Any) -> Any:
        """An approval block is written as one entry holding its own steps:

            - approved_by: change-approval
              steps: [ {...}, {...} ]

        It is flattened here into those steps, each marked with the
        approval, so everything downstream sees one flat list of steps."""
        if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
            return data
        flat: list[Any] = []
        for entry in data["steps"]:
            if not (isinstance(entry, dict) and "approved_by" in entry):
                flat.append(entry)
                continue
            extra = sorted(set(entry) - {"approved_by", "steps"})
            inner = entry.get("steps")
            if extra or not isinstance(inner, list) or not inner:
                raise ValueError(
                    "an approval block is `approved_by: <name>` and a "
                    "non-empty `steps` list, and nothing else"
                    + (f"; got also {extra}" if extra else ""))
            for step in inner:
                if not isinstance(step, dict) or "approved_by" in step:
                    raise ValueError("an approval block holds steps; blocks "
                                     "do not nest")
                if "approval" in step:
                    raise ValueError("a step inside an approval block takes "
                                     "the block's approval; drop its own")
                flat.append({**step, "approval": entry["approved_by"]})
        return {**data, "steps": flat}

    def block_at(self, index: int) -> tuple[str, int, int] | None:
        """The approval block step `index` is in: (approval, first, last),
        the run of consecutive steps naming the same approval. None when the
        step is not under one."""
        name = self.steps[index].approval
        if name is None:
            return None
        first = last = index
        while first > 0 and self.steps[first - 1].approval == name:
            first -= 1
        while last + 1 < len(self.steps) and self.steps[last + 1].approval == name:
            last += 1
        return name, first, last

    def render(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "steps": [s.render(i) for i, s in enumerate(self.steps)],
        }


class InjectArg(BaseModel):
    """How to resolve one hidden argument from the session's VAULT — the
    remembered (server-side) results of earlier calls.

    The argument never appears in the tool's advertised schema; the LLM calls
    the tool without it and the gate injects the real value before forwarding
    upstream. Combined with redact_result on the producing tool, the LLM
    never possesses the value at all, so it cannot fake the call with data
    obtained elsewhere.
    """

    model_config = {"extra": "forbid"}

    tools: list[str] = Field(min_length=1)  # producing tools (fnmatch)
    path: str                                # dot-path to the value in their results
    # Disambiguation when several producing calls exist: this call's
    # `match_arg` argument must equal the value at `match_path` in the
    # producing result. Omit both to just take select=latest/earliest.
    match_arg: str | None = None
    match_path: str | None = None
    scope: EvidenceScope = "session"
    select: Literal["latest", "earliest"] = "latest"
    required: bool = True   # no resolvable value => refuse (vs. omit the arg)
    note: str | None = None

    @model_validator(mode="after")
    def _match_pair(self) -> "InjectArg":
        if (self.match_arg is None) != (self.match_path is None):
            raise ValueError("match_arg and match_path must be set together")
        return self


class RedactRule(BaseModel):
    """One redaction of a tool result. With no `alias` the value at `path` is
    STRIPPED from everything the LLM sees. With `alias` set, the value is
    instead REPLACED by a stable stand-in token (e.g. "approval-3f9a2b1c"):
    the LLM gets a handle it can pass to later calls, stratigate maps the token
    back to the real value before forwarding upstream, and the real value never
    appears in any LLM-facing view. The token is per-session and deterministic
    (same real value -> same token)."""

    model_config = {"extra": "forbid"}

    path: str
    alias: str | None = None


class OutboundConfig(BaseModel):
    """The gate's outbound-call surface (C1): which endpoints stratigate may
    ever call out to. Empty allowlist = NO outbound calls (fail closed)."""

    model_config = {"extra": "forbid"}

    allowlist: list[str] = Field(default_factory=list)   # fnmatch URL patterns

    def allows(self, url: str) -> bool:
        return any(fnmatchcase(url, pat) for pat in self.allowlist)


class Expect(BaseModel):
    """What an HTTP check's reply must hold to count as a pass. Read like a
    requires clause: the path must exist, or equal a value, or contain one."""

    model_config = {"extra": "forbid"}

    path: str
    equals: Any = None
    contains: Any = None

    @model_validator(mode="after")
    def _one(self) -> "Expect":
        if self.equals is not None and self.contains is not None:
            raise ValueError("use either 'equals' or 'contains', not both")
        return self


class CheckSend(BaseModel):
    """What is put in the body of an HTTP check. Always what the MODEL may
    see: the policy's redactions apply, so a checker is never sent a value
    the policy hides."""

    model_config = {"extra": "forbid"}

    tool: bool = True                    # the tool's name
    args: list[str] | bool = False       # False none, True all, or the named ones
    result: bool = True                  # the tool's result
    session_goal: bool = False


class HttpCheck(BaseModel):
    """An outside HTTP check of a tool's result, defined once under the
    policy's `http_checks` and referred to by name from a tool rule or a
    pattern step (`http_check: <name>`).

    TMSPL does not make the request. When a checked call SUCCEEDS, TMSPL
    builds the request, records that a verdict is awaited, and hands the
    request to the host (on the finished call's `.due`). The host makes it
    and gives the reply back (gate.report_check); TMSPL judges the reply
    against `expect` and records the verdict as evidence named
    "validate:<tool>". The checked call itself has already run: a check
    gates what follows it."""

    model_config = {"extra": "forbid"}

    url: str
    method: Literal["POST", "PUT", "PATCH"] = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    timeout: float = Field(default=10.0, gt=0)
    send: CheckSend = Field(default_factory=CheckSend)
    expect: Expect


class CheckUse(BaseModel):
    """A tool rule's `http_check`: which defined check every successful call
    of the tool owes, and what its verdict gates.

      http_check: scale-validator              just the name, or
      http_check: {check: scale-validator, gates: [ops__update_incident]}

    Every tool in `gates` requires the verdict: it is refused while one is
    awaited, and when one did not pass. Each call of the checked tool needs
    its OWN passing verdict; a pass on one does not cover another."""

    model_config = {"extra": "forbid"}

    check: str
    gates: list[str] = Field(default_factory=list)
    scope: EvidenceScope = "execution"

    @model_validator(mode="before")
    @classmethod
    def _by_name(cls, data: Any) -> Any:
        return {"check": data} if isinstance(data, str) else data


class ToolRule(BaseModel):
    """Global per-tool constraints, enforced in every pattern and ad-hoc plan."""

    model_config = {"extra": "forbid"}

    max_calls_per_execution: int | None = Field(default=None, ge=0)
    max_calls_per_session: int | None = Field(default=None, ge=0)
    requires: list[RequireClause] = Field(default_factory=list)
    # Mutating tools change the world: a successful mutating call resets the
    # identical-call repeat counters, so re-observing state after a change is
    # a legitimate recheck rather than a doom loop.
    mutating: bool = False
    # Repeatable tools are POLL-style reads whose result legitimately changes
    # over time (e.g. an approval/status check): identical repeats are NOT
    # refused by the loop guard (which would echo a STALE result). Still bounded
    # by max_calls_per_* and the per-execution loop budget. Differs from
    # `mutating`: a poll changes nothing, so it must not reset OTHER tools'
    # repeat counters — it only exempts itself from the identical-repeat refusal.
    repeatable: bool = False
    # Redactions of this tool's results, applied EVERYWHERE the LLM can see
    # them (returned result, recount ledger, get_ledger previews, repeat-call
    # echoes). Each entry is either a bare dot-path string (strip the value) or
    # {path, alias} (replace the value with a stable stand-in token mapped
    # server-side; see RedactRule). The full result stays in session storage
    # for prerequisite evaluation, vault injection, and operator provenance.
    redact_result: list[RedactRule] = Field(default_factory=list)

    @field_validator("redact_result", mode="before")
    @classmethod
    def _coerce_redact(cls, v: Any) -> Any:
        # Allow bare path strings as shorthand for {path: <str>} (strip).
        if isinstance(v, list):
            return [{"path": x} if isinstance(x, str) else x for x in v]
        return v
    # Input-schema properties hidden from the advertised/described schema.
    # LLM-supplied values for hidden params are discarded, never forwarded.
    hide_params: list[str] = Field(default_factory=list)
    # Hidden args resolved server-side from the vault (keys are arg names;
    # they are implicitly hidden — no need to repeat them in hide_params).
    inject_args: dict[str, InjectArg] = Field(default_factory=dict)
    # An outside HTTP check every successful call of this tool owes, by the
    # name it has under the policy's `http_checks` (see CheckUse).
    http_check: CheckUse | None = None


class ToolInstructions(BaseModel):
    """Policy-authored text wrapped around one tool's advertised description
    (top-level `instructions:`, keyed like `rules`): `pre` is prepended, `post`
    appended. Applies on the advertised path and to describe_tool on the lazy
    path, whatever the tool's classification."""

    model_config = {"extra": "forbid"}

    pre: str | None = None
    post: str | None = None

    @field_validator("pre", "post")
    @classmethod
    def _strip(cls, v: str | None) -> str | None:
        v = (v or "").strip()
        return v or None

    @model_validator(mode="after")
    def _not_empty(self) -> "ToolInstructions":
        if self.pre is None and self.post is None:
            raise ValueError("instructions entry needs `pre`, `post`, or both")
        return self


class LoopGuard(BaseModel):
    """Anti-doom-loop limits, enforced on every execution."""

    model_config = {"extra": "forbid"}

    # Total successful gated calls allowed in one execution.
    max_calls_per_execution: int = Field(default=30, ge=1)
    # An identical (tool, args) call may be made at most this many times per
    # execution; repeats are refused with the prior result echoed back.
    max_repeat_identical: int = Field(default=1, ge=1)


class AdhocPlans(_OmitNewDefaults):
    """Constraints on patterns the LLM builds on the fly via submit_plan."""

    model_config = {"extra": "forbid"}
    # Added after the model shipped: left out of dumps while unset, so that a
    # policy which does not use it keeps the version id it always had.
    _omit_when_default: ClassVar[tuple[str, ...]] = ("max_calls_per_step",)

    enabled: bool = True
    allowed_tools: list[str] | None = None
    max_steps: int = Field(default=12, ge=1)
    # The most calls one plan step may allow. A plan step that asks for more
    # is refused; one that states no maximum gets this one. None = no cap
    # beyond the rules on the tools and the execution's call budget.
    max_calls_per_step: int | None = Field(default=None, ge=1)


class WaitConfig(BaseModel):
    """The native `wait` tool: block server-side for up to `max_seconds` so the
    LLM can PARK briefly on an out-of-band approval instead of busy-polling or
    ending its turn. Disabled by default — `wait` is refused unless opted in."""

    model_config = {"extra": "forbid"}

    enabled: bool = False
    # Ceiling per wait call. Set comfortably BELOW the MCP client's request
    # timeout so the call returns a clean result rather than a transport error
    # (stratigate cannot know the client's timeout; this is the safe bound).
    max_seconds: float = Field(default=50.0, gt=0)
    # Duration used when the caller requests none (defaults to max_seconds).
    default_seconds: float | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def _bounds(self) -> "WaitConfig":
        if self.default_seconds is not None and self.default_seconds > self.max_seconds:
            raise ValueError("default_seconds may not exceed max_seconds")
        return self

    def resolve(self, requested: float | None) -> float:
        """Clamp a requested duration into [0, max_seconds]; None -> default."""
        target = (self.default_seconds or self.max_seconds
                  if requested is None else requested)
        return max(0.0, min(float(target), self.max_seconds))


class Approval(BaseModel):
    """An approval, defined once under the policy's `approvals` and named
    where it applies in a pattern: on one step (`approval: <name>`) or on a
    block of steps (`- approved_by: <name>` with its own `steps`).

    The steps it covers are BUNDLED. Before any tool in them may run, the
    model declares the exact calls it means to make there, with their
    arguments (declare_actions). TMSPL freezes that list and hands the host
    an approval request showing it. The host gets the decision and gives it
    back (gate.report_approval). Once approved, the model may only TRIGGER
    the declared calls: the frozen arguments are used, whatever it passes,
    and a call it did not declare is refused. Steps outside are ordinary.

    TMSPL does not ask anybody anything, and keeps no clock: reaching the
    approver, and letting an unanswered request lapse (`expires`), are the
    host's business."""

    model_config = {"extra": "forbid"}

    # The most calls one declaration may hold.
    max_actions: int = Field(default=8, ge=1)
    # Seconds the request is good for. Handed to the host with the request;
    # the host reports a lapsed one as denied.
    expires: float | None = Field(default=None, gt=0)
    # For the approver: what this approval is for.
    description: str = ""


# Control-plane ("strategy") tools a linkage may hook — the engine STATE
# TRANSITIONS, i.e. the analog of samplemcp's super-session calls that mirror
# every transition to gnopticon. Read tools (get_policy / get_session /
# get_ledger) are deliberately NOT linkable: a linkage is for side-effecting a
# transition, not for surfacing a read.
LINKABLE_CONTROL_TOOLS = (
    "open_session",
    "declare_superflow",
    "execute_pattern",
    "submit_plan",
    "recount",
    "resume_execution",
    "declare_actions",
    "close_session",
    # Engine transitions that happen INSIDE those calls (dev-note 0006): a
    # loop opening / ending, a superflow entering a stage, a cycle closing.
    # Their args and result are the transition event itself
    # ({event, gate_session_id, execution_id?, stage?, cycle?, ...}).
    "loop_enter",
    "loop_exit",
    "stage_enter",
    "cycle_complete",
    # The session's bootstrap closing (its first flow started, or its
    # superflow was declared); args/result are the event, as above.
    "bootstrap_complete",
    # The session's finalize opening (finalize_session) and completing (at
    # close_session); the completion's args/result are the event, as above.
    "finalize_session",
    "finalize_complete",
)


class HttpCall(BaseModel):
    """An outbound HTTP request fired as a linkage's subsequent call.

    The transformed values (see Linkage.map) become the JSON body (send: json,
    default) or the query string (send: query). `url` may contain {placeholder}
    fields, filled from the same transformed values before the request."""

    model_config = {"extra": "forbid"}

    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "POST"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    send: Literal["json", "query"] = "json"
    timeout: float = Field(default=10.0, gt=0)


class LinkedCall(BaseModel):
    """The subsequent call a linkage makes — EXACTLY ONE of `mcp` or `http`.

      mcp:  a canonical "{prefix}__{tool}" name on a configured upstream MCP
            server. Called DIRECTLY (not through the gate — it is stratigate's
            own side-effect, not the LLM's tool call).
      http: an outbound HTTP request (see HttpCall)."""

    model_config = {"extra": "forbid"}

    mcp: str | None = None
    http: HttpCall | None = None

    @model_validator(mode="after")
    def _exactly_one(self) -> "LinkedCall":
        if (self.mcp is None) == (self.http is None):
            raise ValueError("a linkage `call` must set exactly one of "
                             "`mcp` or `http`")
        return self

    def describe(self) -> str:
        if self.mcp is not None:
            return f"mcp:{self.mcp}"
        assert self.http is not None
        return f"http:{self.http.method} {self.http.url}"


class Linkage(BaseModel):
    """Fire a SUBSEQUENT call whenever a stratigate control-plane tool runs.

    When the LLM calls the control tool named `trigger` (one of
    LINKABLE_CONTROL_TOOLS), stratigate also makes `call` — an MCP tool on a
    configured upstream, or an HTTP request. `map` is the KEY TRANSFORM: each
    entry is `linked_arg: <source>`, where <source> is one of

        args.<dot.path>     a value from the arguments the LLM sent to `on`
        result.<dot.path>   a value from the dict the control call returned
        const:<text>        a literal (JSON-parsed when possible, else string)
        args  /  result     the whole args / result dict

    so the keys the control call used are SWAPPED for the keys the linked call
    expects (e.g. result.gate_session_id -> external_id). This is the declarative
    generalization of samplemcp's hard-coded "mirror every super-session
    transition to gnopticon": open_super_session ->
    open_super_session_remote(external_id=super_id, goal=goal, ...),
    start_sub_sequence -> register_sub_sequence(super_external_id=super_id,
    flow_name=flow, ...), close_super -> close_super_session_remote(...). Each
    of those is one Linkage here: `trigger` is the transition, `call` is the
    mirror target, `map` is the super_id->external_id / flow->flow_name
    remapping.

    The key is `trigger`, not `on`: PyYAML reads a bare `on:` key as the
    boolean true (YAML 1.1).

    `when`     ok (default) fires only when the control call SUCCEEDED; always
               fires even when it raised (the linked call then gets result=null
               and only the args namespace to map from).
    `on_error` warn (default) is best-effort — a failed linked call is logged
               and ledgered, but the control call still returns; fail surfaces
               the error to the caller. NOTE: the control transition has
               already been recorded and is NOT rolled back when a linkage
               fails — `fail` reports, it does not undo."""

    model_config = {"extra": "forbid"}

    name: str
    trigger: str
    call: LinkedCall
    map: dict[str, str] = Field(default_factory=dict)
    when: Literal["ok", "always"] = "ok"
    on_error: Literal["warn", "fail"] = "warn"
    note: str | None = None

    @field_validator("trigger")
    @classmethod
    def _known_trigger(cls, v: str) -> str:
        if v not in LINKABLE_CONTROL_TOOLS:
            raise ValueError(
                "linkage `trigger` must name a control-plane tool, one of "
                f"{list(LINKABLE_CONTROL_TOOLS)}; got {v!r}")
        return v


ToolClass = Literal["gated", "logged", "open", "blocked"]


class Classification(BaseModel):
    """How each upstream tool is fronted (see PLAN.md §3.2)."""

    model_config = {"extra": "forbid"}

    default: Literal["gated", "logged", "open"] = "gated"
    open: list[str] = Field(default_factory=list)
    logged: list[str] = Field(default_factory=list)
    blocked: list[str] = Field(default_factory=list)
    # By default blocked tools stay ADVERTISED and are refused (and ledgered)
    # at call time — attempted calls are useful provenance. Set true to hide
    # them from tool listings entirely.
    hide_blocked: bool = False

    def classify(self, tool: str) -> ToolClass:
        for cls, patterns in (
            ("blocked", self.blocked),
            ("open", self.open),
            ("logged", self.logged),
        ):
            if any(fnmatchcase(tool, pat) for pat in patterns):
                return cls  # type: ignore[return-value]
        return self.default


# A tag reference usable ANYWHERE a tool pattern may be written (D3). Tools are
# canonically "{prefix}__{tool}" and never contain a colon, so the prefix
# cannot collide with a real name.
TAG_REF = "tag:"


def _expand_tag_sigils(patterns: list[str], tag_map: dict[str, list[str]],
                       where: str) -> list[str]:
    """Resolve `tag:<name>` entries in a tool-pattern list, in place of the
    tag, preserving order and de-duplicating. Entries that are not tag
    references pass through untouched."""
    out: list[str] = []

    def add(tool: str) -> None:
        if tool not in out:
            out.append(tool)

    for entry in patterns:
        if not entry.startswith(TAG_REF):
            add(entry)
            continue
        name = entry[len(TAG_REF):]
        if name not in tag_map:
            known = sorted(tag_map) or ["(none defined)"]
            raise ValueError(
                f"{where} references undefined tag {name!r}; defined tags: {known}")
        for tool in tag_map[name]:
            add(tool)
    return out


def _expand_tag_refs(tools: list[str], tags: list[str],
                     tag_map: dict[str, list[str]], where: str) -> list[str]:
    """Resolve tag references into one tool-pattern list: explicit `tools`
    first (which may themselves contain `tag:` sigils), then each tag named in
    the sibling `tags` field, de-duplicated and order-preserved. Raises
    ValueError naming `where` if a tag is undefined."""
    resolved = _expand_tag_sigils(tools, tag_map, where)
    for tag in tags:
        if tag not in tag_map:
            known = sorted(tag_map) or ["(none defined)"]
            raise ValueError(
                f"{where} references undefined tag {tag!r}; defined tags: {known}")
        for tool in tag_map[tag]:
            if tool not in resolved:
                resolved.append(tool)
    return resolved


class StageIterations(BaseModel):
    """How many counted iterations a superflow stage needs (`min`) and allows
    (`max`, None = unbounded) before the flow moves on."""

    model_config = {"extra": "forbid"}

    min: int = Field(default=1, ge=0)
    max: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _bounds(self) -> "StageIterations":
        if self.max is not None and self.max < self.min:
            raise ValueError(f"iterations.max ({self.max}) is below "
                             f"iterations.min ({self.min})")
        return self


class CountFrom(BaseModel):
    """Read a stage's iteration target from recorded evidence instead of
    fixing it in the policy — e.g. "as many work iterations as the plan
    listed items". The value at `path` in a result of `tools` is measured as
    a list `length` or taken as an integer `value`, then clamped to the
    stage's [iterations.min, iterations.max]. No evidence => iterations.min."""

    model_config = {"extra": "forbid"}

    tools: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    path: str
    measure: Literal["length", "value"] = "length"
    scope: Literal["stage", "cycle", "session"] = "cycle"
    select: Literal["latest", "earliest"] = "latest"

    @model_validator(mode="after")
    def _shape(self) -> "CountFrom":
        if not self.tools and not self.tags:
            raise ValueError("min_from needs at least one tool (via 'tools' "
                             "or 'tags')")
        return self


class StageAdhoc(BaseModel):
    """Whether a superflow stage also runs ad-hoc plans (submit_plan), and on
    what terms. Off by default: a stage runs only its named patterns. The
    policy-wide `adhoc_plans` still applies — `enabled: false` there wins, and
    `allowed_tools` / `max_steps` here can only narrow it, never widen it.
    `guidance` is prose for the agent, shown wherever the stage is offered."""

    model_config = {"extra": "forbid"}

    allow: bool = False
    guidance: str = ""
    allowed_tools: list[str] | None = None
    max_steps: int | None = Field(default=None, ge=1)

    def render(self) -> dict:
        return {"guidance": self.guidance,
                **({"allowed_tools": self.allowed_tools}
                   if self.allowed_tools is not None else {}),
                **({"max_steps": self.max_steps}
                   if self.max_steps is not None else {})}


class StageDef(_OmitNewDefaults):
    """One stage of a superflow: a set of patterns the agent may run, each
    run being one PLAN -> ACT -> RECOUNT iteration — plus ad-hoc plans when
    `adhoc.allow` is set. The stage is COMPLETE once enough iterations count
    (iterations.min, or min_from) AND every complete_when clause holds; only
    then may the flow move to a stage in `next`. An empty `next` makes the
    stage terminal (close the session). (A superflow marked
    `strict: false` reports completion and does not hold the move back.)

    `complete_when` is the stage's CONDITION: each clause names the calls to
    look for and what their results must show, exactly as a `requires`
    clause does, and ALL of them must hold. They are read over the calls of
    this stage visit (or, with `scope: cycle` / `session`, wider)."""

    model_config = {"extra": "forbid"}
    _omit_when_default: ClassVar[tuple[str, ...]] = ("adhoc",)

    name: str
    description: str = ""
    patterns: list[str] = Field(min_length=1)
    iterations: StageIterations = Field(default_factory=StageIterations)
    count: Literal["satisfied", "any"] = "satisfied"
    min_from: CountFrom | None = None
    complete_when: list[RequireClause] = Field(default_factory=list)
    next: list[str] = Field(default_factory=list)
    # The recount summary of this stage's last iteration becomes the cycle's
    # summary in session recaps (one line per cycle, however long the run).
    rollup: bool = False
    adhoc: StageAdhoc = Field(default_factory=StageAdhoc)

    def runs(self, pattern_name: str, adhoc: bool) -> bool:
        """Whether an iteration of this kind may run in this stage."""
        return self.adhoc.allow if adhoc else pattern_name in self.patterns

    @model_validator(mode="after")
    def _shape(self) -> "StageDef":
        if any(c.arg_to_match_return is not None for c in self.complete_when):
            raise ValueError(f"stage {self.name!r} complete_when clauses are "
                             "checked between iterations, which have no call "
                             "arguments to match — drop 'arg_to_match_return'")
        return self


class SuperflowDef(BaseModel):
    """A session-level graph of stages linking patterns, A -> B -> C -> A
    (dev-note 0006). A session opened with `superflow=<name>` may only run
    patterns the graph allows at its current position; returning to `start`
    begins a new cycle."""

    model_config = {"extra": "forbid"}

    name: str
    description: str = ""
    start: str | None = None            # default: the first stage
    stages: list[StageDef] = Field(min_length=1)
    max_cycles: int | None = Field(default=None, ge=1)
    # Strict (the default): a stage in `next` may be entered only once the
    # current stage is COMPLETE (its iterations counted and every
    # complete_when clause holding). Not strict: a `next` stage may be
    # entered at any time; completion is still worked out and reported, but
    # it holds nothing back. Either way only the stages in `next` are open.
    strict: bool = True

    def stage(self, name: str) -> StageDef | None:
        for s in self.stages:
            if s.name == name:
                return s
        return None

    @property
    def start_stage(self) -> str:
        return self.start or self.stages[0].name

    def render(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "start": self.start_stage,
            "max_cycles": self.max_cycles,
            "strict": self.strict,
            "stages": [
                {"name": s.name,
                 "description": s.description,
                 "patterns": s.patterns,
                 "iterations": {"min": s.iterations.min,
                                "max": s.iterations.max},
                 "count": s.count,
                 **({"min_from": s.min_from.model_dump()} if s.min_from else {}),
                 **({"complete_when": [c.describe() for c in s.complete_when]}
                    if s.complete_when else {}),
                 "next": s.next,
                 **({"rollup": True} if s.rollup else {}),
                 **({"adhoc": s.adhoc.render()} if s.adhoc.allow else {})}
                for s in self.stages
            ],
        }


BOOTSTRAP_PATTERN = "bootstrap"
FINALIZE_PATTERN = "finalize"


class BootstrapDef(BaseModel):
    """Calls that set a session up before any work: run once per session,
    right after open_session, and before any superflow or flow may start.
    The gate opens the bootstrap itself (open_session returns its
    execution_id) and closes it when the first flow starts — there is no
    PLAN (execute_pattern) and no REFLECT (recount). Its tools are callable
    ONLY there; its results are session evidence for everything after
    (`scope: session` in requires / inject_args / min_from)."""

    model_config = {"extra": "forbid"}
    # Which session phase this is: the pattern name it runs under, and the
    # word every message uses for it.
    phase: ClassVar[str] = BOOTSTRAP_PATTERN

    description: str = ""
    steps: list[StepDef] = Field(min_length=1)

    @model_validator(mode="after")
    def _no_loops(self) -> "BootstrapDef":
        if any(s.loop is not None for s in self.steps):
            raise ValueError(f"{self.phase} steps call tools; a loop step "
                             "belongs in a pattern")
        if any(s.approval is not None for s in self.steps):
            raise ValueError(f"a {self.phase} step cannot be under an "
                             "approval; approvals belong in a pattern")
        return self

    def as_pattern(self) -> "PatternDef":
        return PatternDef(name=self.phase,
                          description=self.description or f"session {self.phase}",
                          steps=self.steps)

    def tools(self) -> list[str]:
        return [t for s in self.steps for t in s.tools]

    def claims(self, tool: str) -> bool:
        """Whether `tool` is one of this phase's (phase-only) tools."""
        return any(fnmatchcase(tool, pat) for pat in self.tools())


class FinalizeDef(BootstrapDef):
    """Calls that finish a session's work: the closing bracket to `bootstrap`.
    The agent opens it with finalize_session once its last flow is recounted;
    from then on no flow may start, and close_session is refused until its
    steps are met — close_session then completes it. Like the bootstrap it has
    no PLAN and no REFLECT, its tools are callable ONLY there, and it reads
    everything the session did as session evidence. close_session(force=true)
    still closes a session without it, recorded as never finalized."""

    phase: ClassVar[str] = FINALIZE_PATTERN


class SessionsConfig(BaseModel):
    """How sessions bind to superflows. By default a superflow is opt-in: the
    agent names one at open_session or runs a free session. `default_superflow`
    binds every session that names none; `require_superflow` refuses a session
    that ends up with none (it is redundant once a default is set)."""

    model_config = {"extra": "forbid"}

    require_superflow: bool = False
    default_superflow: str | None = None


class Policy(_OmitNewDefaults):
    model_config = {"extra": "forbid"}
    _omit_when_default: ClassVar[tuple[str, ...]] = ("superflows",
                                                     "max_loop_depth",
                                                     "sessions", "bootstrap",
                                                     "finalize", "instructions")

    # The DSL schema this resolved policy speaks. Raw files declaring an older
    # schema are migrated up before validation, so a Policy in hand is always
    # current-schema; a policy built directly in code is current by definition.
    # An ABSENT `version:` in a file means the oldest schema (see migrate).
    version: int = SCHEMA_VERSION
    description: str = ""
    # Reusable named sets of tool patterns. Steps and requires-clauses may
    # reference a tag instead of repeating the tool list; references are
    # expanded into `tools` at load time (see _finalize).
    tags: dict[str, list[str]] = Field(default_factory=dict)
    classification: Classification = Field(default_factory=Classification)
    patterns: list[PatternDef] = Field(default_factory=list)
    rules: dict[str, ToolRule] = Field(default_factory=dict)
    loop_guard: LoopGuard = Field(default_factory=LoopGuard)
    adhoc_plans: AdhocPlans = Field(default_factory=AdhocPlans)
    # Approvals, by name. A pattern step or block refers to one (see Approval).
    approvals: dict[str, Approval] = Field(default_factory=dict)
    wait: WaitConfig = Field(default_factory=WaitConfig)
    # Outside HTTP checks, by name. A tool rule or a pattern step refers to
    # one with `http_check: <name>` (see HttpCheck).
    http_checks: dict[str, HttpCheck] = Field(default_factory=dict)
    # The only addresses a linkage or an http_check may name.
    outbound: OutboundConfig = Field(default_factory=OutboundConfig)
    # Subsequent calls fired off control-plane transitions (see Linkage).
    linkages: list[Linkage] = Field(default_factory=list)
    max_executions_per_session: int | None = Field(default=None, ge=1)
    # Session-level graphs of stages linking patterns (dev-note 0006).
    superflows: list[SuperflowDef] = Field(default_factory=list)
    # How deep loop steps may nest (a top-level execution is depth 0).
    max_loop_depth: int = Field(default=3, ge=1)
    # Whether sessions must follow a superflow, and which one by default.
    sessions: SessionsConfig = Field(default_factory=SessionsConfig)
    # Calls that set each session up before any superflow or flow.
    bootstrap: BootstrapDef | None = None
    # Calls that finish each session's work, between its last flow and close.
    finalize: FinalizeDef | None = None
    # Text wrapped around advertised tool descriptions, keyed like `rules`
    # (fnmatch or `tag:`). Compiled into _instruction_index at load.
    instructions: dict[str, ToolInstructions] = Field(default_factory=dict)

    # Built by _finalize: exact tool names in O(1), glob keys scanned in
    # policy order. _instruction_memo caches each tool's resolved (pre, post).
    _instruction_index: tuple[dict[str, tuple[int, ToolInstructions]],
                              list[tuple[int, str, ToolInstructions]]] = \
        PrivateAttr(default=({}, []))
    _instruction_memo: dict[str, tuple[list[str], list[str]]] = \
        PrivateAttr(default_factory=dict)

    def session_phases(self) -> list[BootstrapDef]:
        """The bootstrap and finalize this policy defines, in session order."""
        return [d for d in (self.bootstrap, self.finalize) if d is not None]

    def phase_claiming(self, tool: str) -> str | None:
        """'bootstrap' / 'finalize' when `tool` is that phase's own tool."""
        return next((d.phase for d in self.session_phases() if d.claims(tool)),
                    None)

    @model_validator(mode="after")
    def _finalize(self) -> "Policy":
        """Resolve the merged policy in a FIXED logical order, independent of
        the order the source files were loaded/merged in:

          1. tags       — validate the complete, merged tag table;
          2. tool lists — expand `tag:` sigils in classification and
                          ad-hoc plan limits (D3: tags work everywhere a tool
                          pattern does);
          3. rule keys  — expand `tag:` sigils used as `rules` dict keys;
          4. rules      — expand tag references in global rules;
          5. patterns   — enforce unique names and expand step/requires tag refs;
                          loop steps must name defined patterns;
          5b. checks    — every `http_check` must name a defined check; one
                          on a rule puts a requirement on its verdict onto
                          the tools it gates, one on a step onto every later
                          step of its pattern;
          6. linkages   — enforce unique names;
          7. superflows — enforce unique names, resolve stage / pattern refs,
                          and the `sessions` default / requirement;
          8. instructions — expand `tag:` keys and compile the lookup the
                          advertised surface reads (instructions_for).

        Because every reference is resolved against the already-merged whole, a
        tag (or rule) may be DEFINED in a different file than the step that USES
        it, and the files may be loaded in any order.
        """
        self._resolve_tags()
        self._resolve_tool_lists()
        self._resolve_rule_keys()
        self._resolve_rules()
        self._resolve_patterns()
        self._resolve_checks()
        self._resolve_linkages()
        self._resolve_superflows()
        self._resolve_instructions()
        return self

    # -- phase 1: tags ------------------------------------------------------- #
    def _resolve_tags(self) -> None:
        """Validate the merged tag table that phases 2 and 3 resolve against."""
        for tag, members in self.tags.items():
            if not members:
                raise ValueError(f"tag {tag!r} defines no tools")

    # -- phase 2: plain tool lists (D3) --------------------------------------- #
    def _resolve_tool_lists(self) -> None:
        """Expand `tag:` sigils everywhere a bare list of tool patterns is
        accepted. Before D3 tags worked only in pattern steps, requires
        clauses, and ad-hoc plans — so the same idea had to be spelled two
        different ways depending on which section you were in."""
        cls = self.classification
        for field in ("open", "logged", "blocked"):
            setattr(cls, field, _expand_tag_sigils(
                getattr(cls, field), self.tags, f"classification.{field}"))
        if self.adhoc_plans.allowed_tools is not None:
            self.adhoc_plans.allowed_tools = _expand_tag_sigils(
                self.adhoc_plans.allowed_tools, self.tags,
                "adhoc_plans.allowed_tools")

    # -- phase 3: rule keys (D3) ---------------------------------------------- #
    def _resolve_rule_keys(self) -> None:
        """A `rules` key may be `tag:<name>`, applying one rule to every tool
        in the tag. Each expansion gets its OWN copy — `_resolve_rules` mutates
        clause tool lists in place, and shared instances would be resolved
        repeatedly through aliases of the same object.

        A collision is refused rather than merged: two rules for one tool have
        no unambiguous combination (whose `max_calls_per_session` wins?), and
        silently picking one would be a security-relevant guess. Note that
        OVERLAP is still fine — `rules_for` matches every key by fnmatch and
        the engine applies them all; this only rejects two definitions landing
        on the identical key."""
        if not any(key.startswith(TAG_REF) for key in self.rules):
            return
        resolved: dict[str, ToolRule] = {}
        origin: dict[str, str] = {}
        for key, rule in self.rules.items():
            if not key.startswith(TAG_REF):
                targets, source = [key], key
            else:
                targets = _expand_tag_sigils([key], self.tags, "rules key")
                source = key
            for target in targets:
                if target in resolved:
                    raise ValueError(
                        f"rules key {source!r} defines a rule for {target!r}, "
                        f"which {origin[target]!r} already defines — two rules "
                        "for one tool cannot be combined unambiguously; merge "
                        "them into a single entry")
                resolved[target] = (rule if source == target
                                    else rule.model_copy(deep=True))
                origin[target] = source
        self.rules = resolved

    # -- phase 8: tool instructions ------------------------------------------ #
    def _resolve_instructions(self) -> None:
        """Expand `tag:` keys (a collision with another key is refused, as
        for `rules`) and compile the advertised-description lookup."""
        resolved: dict[str, ToolInstructions] = {}
        origin: dict[str, str] = {}
        for key, entry in self.instructions.items():
            targets = (_expand_tag_sigils([key], self.tags, "instructions key")
                       if key.startswith(TAG_REF) else [key])
            for target in targets:
                if target in resolved:
                    raise ValueError(
                        f"instructions key {key!r} defines instructions for "
                        f"{target!r}, which {origin[target]!r} already defines "
                        "— merge them into a single entry")
                resolved[target] = entry
                origin[target] = key
        self.instructions = resolved
        exact: dict[str, tuple[int, ToolInstructions]] = {}
        globs: list[tuple[int, str, ToolInstructions]] = []
        for order, (key, entry) in enumerate(resolved.items()):
            if any(ch in key for ch in "*?["):
                globs.append((order, key, entry))
            else:
                exact[key] = (order, entry)
        self._instruction_index = (exact, globs)
        self._instruction_memo = {}

    def instructions_for(self, tool: str) -> tuple[list[str], list[str]]:
        """(pre texts, post texts) for this canonical tool name, from every
        matching `instructions` key in policy order."""
        memo = self._instruction_memo.get(tool)
        if memo is not None:
            return memo
        exact, globs = self._instruction_index
        hits = [(order, entry) for order, key, entry in globs
                if fnmatchcase(tool, key)]
        if tool in exact:
            hits.append(exact[tool])
        hits.sort(key=lambda h: h[0])
        memo = ([e.pre for _, e in hits if e.pre],
                [e.post for _, e in hits if e.post])
        self._instruction_memo[tool] = memo
        return memo

    def describe_tool(self, tool: str, description: str | None) -> str | None:
        """`description` wrapped in this tool's pre/post instructions;
        untouched when none match."""
        pre, post = self.instructions_for(tool)
        if not pre and not post:
            return description
        return "\n\n".join([*pre, *([description] if description else []),
                             *post])

    # -- phase 4: global rules ----------------------------------------------- #
    def _resolve_rules(self) -> None:
        """Expand tag references in global rules."""
        for key, rule in self.rules.items():
            for c in rule.requires:
                c.tools = _expand_tag_refs(c.tools, c.tags, self.tags,
                                           f"rule {key!r} requires")

    # -- phase 5: patterns --------------------------------------------------- #
    def _resolve_patterns(self) -> None:
        """Enforce unique pattern names and expand step / requires tag refs."""
        names = [p.name for p in self.patterns]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(f"duplicate pattern names: {sorted(dupes)}")
        known = set(names)
        for p in self.patterns:
            for i, step in enumerate(p.steps):
                where = f"pattern {p.name!r} step {step.label(i)!r}"
                step.tools = _expand_tag_refs(step.tools, step.tags,
                                              self.tags, where)
                for c in step.requires:
                    c.tools = _expand_tag_refs(c.tools, c.tags, self.tags,
                                               f"{where} requires")
                if step.approval is not None \
                        and step.approval not in self.approvals:
                    raise ValueError(
                        f"{where} names approval {step.approval!r}, which is "
                        "not defined under approvals (defined: "
                        f"{sorted(self.approvals)})")
                if step.loop is not None:
                    unknown = [n for n in step.loop.patterns if n not in known]
                    if unknown:
                        raise ValueError(
                            f"{where} loops over undefined pattern(s) "
                            f"{unknown}; defined patterns: {sorted(known)}")
        for phase in self.session_phases():
            for i, step in enumerate(phase.steps):
                where = f"{phase.phase} step {step.label(i)!r}"
                step.tools = _expand_tag_refs(step.tools, step.tags, self.tags,
                                              where)
                for c in step.requires:
                    c.tools = _expand_tag_refs(c.tools, c.tags, self.tags,
                                               f"{where} requires")

    # -- phase 5b: http checks ------------------------------------------------ #
    def _resolve_checks(self) -> None:
        """Resolve every `http_check` reference, and put a requirement on the
        check's verdict where it gates. The verdict is recorded as evidence
        named "validate:<tool>", so the gating is done by the ordinary
        requirements."""
        def defined(name: str, where: str) -> HttpCheck:
            if name not in self.http_checks:
                raise ValueError(
                    f"{where} names http_check {name!r}, which is not defined "
                    f"under http_checks (defined: {sorted(self.http_checks)})")
            return self.http_checks[name]

        def waits(tools: list[str], name: str, scope: str) -> RequireClause:
            check = self.http_checks[name]
            return RequireClause.model_validate({
                "tools": [f"validate:{t}" for t in tools],
                "return": check.expect.model_dump(), "scope": scope,
                "note": f"the result of {' or '.join(tools)} must pass the "
                        f"{name!r} check first"})

        for key, rule in list(self.rules.items()):
            use = rule.http_check
            if use is None:
                continue
            defined(use.check, f"rule {key!r}")
            use.gates = _expand_tag_sigils(use.gates, self.tags,
                                           f"rule {key!r} http_check.gates")
            for target in use.gates:
                self.rules.setdefault(target, ToolRule()).requires.append(
                    waits([key], use.check, use.scope))
        for owner in [*self.patterns, *self.session_phases()]:
            name = getattr(owner, "name", None) or owner.phase
            for i, step in enumerate(owner.steps):
                if step.http_check is None:
                    continue
                defined(step.http_check, f"{name!r} step {step.label(i)!r}")
                for later in owner.steps[i + 1:]:
                    later.requires.append(
                        waits(step.tools, step.http_check, "execution"))

    # -- phase 6: linkages --------------------------------------------------- #
    def _resolve_linkages(self) -> None:
        """Enforce unique linkage names across the merged whole."""
        names = [l.name for l in self.linkages]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(f"duplicate linkage names: {sorted(dupes)}")

    # -- phase 7: superflows (dev-note 0006) ---------------------------------- #
    def _resolve_superflows(self) -> None:
        """Enforce unique superflow and stage names, and resolve every stage,
        `next`, `start` and pattern reference against the merged whole."""
        names = [f.name for f in self.superflows]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(f"duplicate superflow names: {sorted(dupes)}")
        patterns = {p.name for p in self.patterns}
        for flow in self.superflows:
            where = f"superflow {flow.name!r}"
            stages = [s.name for s in flow.stages]
            dupes = {n for n in stages if stages.count(n) > 1}
            if dupes:
                raise ValueError(f"{where} has duplicate stage names: "
                                 f"{sorted(dupes)}")
            if flow.start is not None and flow.start not in stages:
                raise ValueError(f"{where} start {flow.start!r} is not one of "
                                 f"its stages {stages}")
            for s in flow.stages:
                at = f"{where} stage {s.name!r}"
                unknown = [n for n in s.patterns if n not in patterns]
                if unknown:
                    raise ValueError(f"{at} names undefined pattern(s) "
                                     f"{unknown}; defined patterns: "
                                     f"{sorted(patterns)}")
                bad_next = [n for n in s.next if n not in stages]
                if bad_next:
                    raise ValueError(f"{at} `next` names unknown stage(s) "
                                     f"{bad_next}; stages: {stages}")
                for c in s.complete_when:
                    c.tools = _expand_tag_refs(c.tools, c.tags, self.tags,
                                               f"{at} complete_when")
                if s.min_from is not None:
                    s.min_from.tools = _expand_tag_refs(
                        s.min_from.tools, s.min_from.tags, self.tags,
                        f"{at} min_from")
                if s.adhoc.allowed_tools is not None:
                    s.adhoc.allowed_tools = _expand_tag_sigils(
                        s.adhoc.allowed_tools, self.tags,
                        f"{at} adhoc.allowed_tools")
        default = self.sessions.default_superflow
        if default is not None and default not in names:
            raise ValueError(f"sessions.default_superflow {default!r} is not a "
                             f"defined superflow; superflows: {names}")
        if self.sessions.require_superflow and not names:
            raise ValueError("sessions.require_superflow is set but the policy "
                             "defines no superflows, so no session could open")

    def superflow(self, name: str) -> SuperflowDef | None:
        for flow in self.superflows:
            if flow.name == name:
                return flow
        return None

    def linkages_for(self, on_tool: str) -> list[Linkage]:
        """Linkages triggered by control-plane tool `on_tool`."""
        return [l for l in self.linkages if l.trigger == on_tool]

    def pattern(self, name: str) -> PatternDef | None:
        for p in self.patterns:
            if p.name == name:
                return p
        return None

    def rules_for(self, tool: str) -> list[tuple[str, ToolRule]]:
        """Rules whose (fnmatch) key matches this canonical tool name."""
        return [(k, r) for k, r in self.rules.items() if fnmatchcase(tool, k)]

    def validate_plan(self, steps: list[dict], name: str = "adhoc") -> PatternDef:
        """A plan a model submitted -> an executable pattern. Raises
        PolicyError, listing EVERY problem found, when the plan cannot be
        accepted under this policy. See check_plan for what is checked."""
        pattern, errors, _warnings = self.check_plan(steps, name)
        if errors:
            raise PolicyError("; ".join(errors))
        assert pattern is not None
        return pattern

    def check_plan(self, steps: Any, name: str = "adhoc"
                   ) -> tuple["PatternDef | None", list[str], list[str]]:
        """Everything that decides whether a submitted plan is acceptable, in
        ONE place: (pattern or None, errors, warnings).

        A plan is a list of steps. A step may say only `tools` (each a tool
        by its exact name) or `tags`, a `name`, `min_calls` and `max_calls`.
        It may not say `requires` or `loop`, even empty: what must be true
        before a tool runs is the policy's to state, as rules on the tool.

        Then the plan is held to the checks every pattern gets
        (pattern_problems). Every problem is collected, not only the first.
        """
        from .names import is_tool_name
        cfg = self.adhoc_plans
        if not cfg.enabled:
            return None, [
                "ad-hoc plans are disabled by policy; choose one of the named "
                f"patterns instead: {[p.name for p in self.patterns]}"], []
        if not isinstance(steps, list) or not steps:
            return None, ["a plan needs at least one step"], []
        if len(steps) > cfg.max_steps:
            return None, [f"plan has {len(steps)} steps; policy allows at "
                          f"most {cfg.max_steps}"], []

        shape = ('Each step is {"tools": [..], "name"?, "min_calls"?, '
                 '"max_calls"?}')
        errors: list[str] = []
        parsed: list[StepDef | None] = []
        for i, raw in enumerate(steps):
            where = f"step {i + 1}"
            found: list[str] = []
            if not isinstance(raw, dict):
                errors.append(f"{where} schema invalid: a step is a mapping. "
                              + shape)
                parsed.append(None)
                continue
            if "requires" in raw:
                found.append(
                    f"{where} states its own `requires`; a plan may not. "
                    "Requirements come from the policy's rules on each tool, "
                    "and those apply to a plan as they are")
            if "loop" in raw:
                found.append(
                    f"{where} declares a loop; nested loops exist only in "
                    "named patterns. Choose a pattern with a loop step, or "
                    "plan the work as tool steps")
            extra = sorted(set(raw) - {"name", "tools", "tags", "min_calls",
                                       "max_calls", "requires", "loop"})
            if extra:
                found.append(f"{where} schema invalid: unknown key(s) "
                             f"{extra}. " + shape)
            for key in ("tools", "tags"):
                value = raw.get(key, [])
                if not isinstance(value, list) or not all(
                        isinstance(v, str) for v in value):
                    found.append(f"{where} schema invalid: `{key}` is a list "
                                 "of names")
            for key in ("min_calls", "max_calls"):
                value = raw.get(key)
                if value is not None and (isinstance(value, bool)
                                          or not isinstance(value, int)):
                    found.append(f"{where} schema invalid: `{key}` is a whole "
                                 f"number, not {type(value).__name__}")
            if raw.get("name") is not None and not isinstance(raw["name"], str):
                found.append(f"{where} schema invalid: `name` is text")
            if found:
                errors.extend(found)
                parsed.append(None)
                continue
            try:
                step = StepDef.model_validate(
                    {k: v for k, v in raw.items() if v is not None})
            except ValidationError as exc:
                errors.append(f"{where} schema invalid: "
                              + "; ".join(e["msg"] for e in exc.errors())
                              + ". " + shape)
                parsed.append(None)
                continue
            try:
                step.tools = _expand_tag_refs(step.tools, step.tags,
                                              self.tags, where)
            except ValueError as exc:
                errors.append(str(exc))
                parsed.append(None)
                continue
            cap = cfg.max_calls_per_step
            if cap is not None:
                if step.max_calls is not None and step.max_calls > cap:
                    errors.append(
                        f"{where} asks for max_calls={step.max_calls}; "
                        f"this policy allows a plan step at most {cap}")
                if step.min_calls > cap:
                    errors.append(
                        f"{where} asks for min_calls={step.min_calls}; "
                        f"this policy allows a plan step at most {cap} calls")
                if step.max_calls is None:
                    step.max_calls = cap
            for tool in step.tools:
                # A plan names its tools exactly. A wildcard written by a
                # model could match more than the policy's own allow-list
                # does, and is matched again, more widely, at call time.
                if any(ch in tool for ch in "*?["):
                    errors.append(
                        f"{where} uses {tool!r}; a plan names each tool "
                        "exactly, without wildcards")
                    continue
                if not is_tool_name(tool):
                    errors.append(f"{where} uses {tool!r}, which is not a "
                                  "tool name (\"<prefix>__<tool-name>\")")
                    continue
                phase = self.phase_claiming(tool)
                if phase is not None:
                    errors.append(
                        f"{where} uses {tool!r}, a {phase} tool — "
                        f"callable only during the session's {phase}, never in "
                        "a plan")
                if cfg.allowed_tools is not None and not any(
                        fnmatchcase(tool, allowed) for allowed in cfg.allowed_tools):
                    errors.append(
                        f"{where} uses {tool!r}, which is outside the "
                        f"tools this policy allows in ad-hoc plans: "
                        f"{cfg.allowed_tools}")
            parsed.append(step)

        usable = [p for p in parsed if p is not None]
        whole = len(usable) == len(parsed)
        # The checks every pattern gets. When some steps could not be read,
        # the rest are still checked step by step, so that a blocked tool in
        # step 3 is reported alongside the bad shape of step 1; the checks on
        # the plan as a whole wait until every step is readable.
        warnings: list[str] = []
        if not usable:
            return None, errors, warnings      # no step could be read at all
        pattern = PatternDef(name=name, description="ad-hoc plan", steps=usable)
        numbering = [i for i, p in enumerate(parsed) if p is not None]
        for severity, code, message in pattern_problems(
                self, pattern, plan=True, whole=whole, numbering=numbering):
            (errors if severity == "error" else warnings).append(
                f"[{code}] {message}")
        return (pattern if whole and not errors else None), errors, warnings

    @staticmethod
    def check_stage_plan(plan: PatternDef, stage: StageDef) -> None:
        """Hold an already-validated ad-hoc plan to a superflow stage's
        narrower `adhoc` terms. Raises PolicyError with a coaching message."""
        cfg = stage.adhoc
        if cfg.max_steps is not None and len(plan.steps) > cfg.max_steps:
            raise PolicyError(
                f"plan has {len(plan.steps)} steps; stage {stage.name!r} "
                f"allows at most {cfg.max_steps}")
        if cfg.allowed_tools is None:
            return
        for i, step in enumerate(plan.steps):
            for tool_pat in step.tools:
                if not any(fnmatchcase(tool_pat, allowed)
                           for allowed in cfg.allowed_tools):
                    raise PolicyError(
                        f"step {i + 1} uses {tool_pat!r}, which is outside the "
                        f"tools stage {stage.name!r} allows in ad-hoc plans: "
                        f"{cfg.allowed_tools}")





def pattern_problems(pol: "Policy", p: "PatternDef", phase: str | None = None,
                     plan: bool = False, whole: bool = True,
                     numbering: list[int] | None = None
                     ) -> list[tuple[str, str, str]]:
    """Can ONE pattern be completed under this policy? Returns
    (severity, code, message) for each problem.

    The same function checks a policy author's named patterns when a policy
    loads, the bootstrap and finalize phases, and a plan a model submits
    (`plan=True`), so none is held to a different standard.

    Errors: a step listing a blocked tool (never runs) or a non-gated one
    (cannot advance the pattern); a step, or several steps between them,
    needing more calls than the global rules allow their tools; a pattern
    whose minimum work is more than the execution's call budget.

    `whole=False` skips the checks on the pattern as a whole (some of its
    steps could not be read). `numbering` gives each step's original
    position, for the messages."""
    out: list[tuple[str, str, str]] = []
    budget = pol.loop_guard.max_calls_per_execution

    def is_concrete(tool: str) -> bool:
        return not any(ch in tool for ch in "*?[")

    def exec_cap(tool: str) -> int | None:
        """Tightest per-execution ceiling on `tool` across global rules, or
        None if unbounded (a per-session cap also bounds a single execution)."""
        caps = [cap for _k, rule in pol.rules_for(tool)
                for cap in (rule.max_calls_per_execution, rule.max_calls_per_session)
                if cap is not None]
        return min(caps) if caps else None

    subject = "the plan" if plan else f"pattern {p.name!r}"
    total_min = 0
    capped_steps: list[tuple[str, StepDef]] = []
    for i, step in enumerate(p.steps):
        n = (numbering[i] if numbering else i) + 1
        where = (f"plan step {n} ({step.label(n - 1)!r})" if plan else
                 f"{phase} step {step.label(i)!r}" if phase else
                 f"pattern {p.name!r} step {step.label(i)!r}")
        if step.loop is not None:
            # Iterations run as CHILD executions with their own budget;
            # they cost the parent nothing.
            continue
        total_min += step.min_calls

        for tool in step.tools:
            cls = pol.classification.classify(tool)
            if cls == "blocked":
                out.append((
                    "error", "blocked-in-pattern",
                    f"{where} lists {tool!r}, which is classified 'blocked' "
                    "and can never run"))
            elif cls != "gated":
                out.append((
                    "error", "ungated-in-pattern",
                    f"{where} lists {tool!r}, which is classified {cls!r}; "
                    "only gated tools advance a pattern (open/logged tools "
                    "bypass the gate and carry no execution_id)"))

        # A step is provably unsatisfiable only when EVERY way to meet it is
        # capped: all listed tools concrete AND each has a finite ceiling.
        if step.min_calls >= 1 and step.tools \
                and all(is_concrete(t) for t in step.tools):
            caps = [exec_cap(t) for t in step.tools]
            if all(c is not None for c in caps):
                ceiling = sum(caps)  # type: ignore[arg-type]
                if ceiling < step.min_calls:
                    out.append((
                        "error", "min-calls-exceeds-rule",
                        f"{where} needs min_calls={step.min_calls} but global "
                        f"rules cap its tool(s) at {ceiling} call(s) per "
                        "execution — the step can never be satisfied"))
                else:
                    capped_steps.append((where, step))

    if whole:
        # Steps that each fit their own cap can still need more BETWEEN them
        # than the tools they share are allowed.
        if len(capped_steps) > 1:
            shared = sorted({t for _w, st in capped_steps for t in st.tools})
            room = sum(exec_cap(t) for t in shared)  # type: ignore[misc]
            need = sum(st.min_calls for _w, st in capped_steps)
            if need > room:
                out.append((
                    "error", "min-calls-exceeds-rule",
                    f"{subject}: its steps between them need {need} calls of "
                    f"{shared}, but global rules allow those tools {room} "
                    "call(s) per execution in all — it can never be completed"))
        if total_min > budget:
            out.append((
                "error", "pattern-exceeds-budget",
                f"{subject} needs at least {total_min} calls but "
                f"loop_guard.max_calls_per_execution is {budget} — it can never "
                "complete in one execution"))
    return out


def fingerprint(pol: Policy) -> str:
    """Content identity of a RESOLVED policy (ROADMAP D1 / §17): sha256 over
    the canonical model dump — after policy.d/ + includes merging, schema
    migration, and tag expansion. Two loads of the same content agree
    regardless of which files it came from. The author `version:` plays no
    distinguishing part (humans forget to bump it): migration normalizes it to
    SCHEMA_VERSION first, so two policies differing only in declared schema
    fingerprint identically.

    D2 corollary: an engine that adds a migration mints a NEW fingerprint for
    a policy it now rewrites (the resolved content really did change), so a
    gate upgrade can ledger one policy_reload. In-flight sessions are
    unaffected — they keep the version id they were opened with, never a
    re-derived fingerprint."""
    return hashlib.sha256(pol.model_dump_json().encode()).hexdigest()


def version_id(pol: Policy) -> str:
    """The short, ledger/UI-friendly form of the fingerprint."""
    return "pv-" + fingerprint(pol)[:16]


