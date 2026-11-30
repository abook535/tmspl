"""stratigate's session/execution engine — the stateful gate.

Model
-----
session    one goal-directed conversation with the gateway. Holds the
           accumulated record (executions, recounts, ledger) that lets an
           LLM re-orient instead of spiraling when context runs out.
execution  one run of a tool-call pattern (named, from the policy, or an
           ad-hoc plan validated against it). All gated upstream calls carry
           an execution_id and a reason; the engine checks each call against
           the pattern's step graph, per-step budgets, prerequisite clauses
           over REMEMBERED results, and global per-tool rules — and records
           call + response in the ledger before the response returns.
recount    the explicit end of an execution: the LLM reports what happened
           and decides continue (pick/build another pattern) or close.

Everything is kept in the process, on the engine's own objects. A host may
give a memory (see tmspl.memory) that is handed a document each time a record
changes; the engine never reads from it, and a new engine always starts empty.

An engine is a plain object its host creates and holds. It is given a policy,
somewhere to keep what sessions remember, the list of real tools, and
optionally a clock and an id source.
"""

from __future__ import annotations

import copy
import functools
import hashlib
import inspect
import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Callable

from .linkage import ARG_NAMES, DueCall, build_arguments, fill_url
from .lint import lint_plan
from .model import (CountFrom, InjectArg, PatternDef,
                    Policy, PolicyError, RedactRule, RequireClause, StageDef,
                    SuperflowDef, scope_phrase, version_id)
from .names import split_tool_name
from .refusals import recovery_for
from .results import AdapterError, HostError, Refuse, Refused
from .memory import DOC_VERSION, Saves, trace

# Arg names injected into every gated tool's schema and stripped before the
# call is forwarded upstream. NOTE: if an upstream tool has its own arg with
# one of these names, the gate will swallow it — rename upstream or reclassify.
EXEC_ARG = "execution_id"
REASON_ARG = "reason"
_IN_ARGS = object()     # "read the session reference out of the arguments"


def _no_wildcards(name: str) -> None:
    if any(ch in name for ch in "*?["):
        raise HostError(
            f"{name!r} cannot be registered as a tool: the characters * ? [ "
            "are how a policy writes a pattern, so a tool with one in its "
            "name could never be named exactly")


def _literal_tool_names(pol: Policy) -> set[str]:
    """Every tool name a policy spells out exactly (no wildcard), wherever it
    refers to a tool: classification lists, rule keys, step tools, tags,
    requirements, injected arguments, result-check gates, the tools
    plans may use, linkage targets, and the bootstrap and finalize phases."""
    groups: list = [pol.classification.open, pol.classification.logged,
                    pol.classification.blocked, list(pol.rules)]
    groups.extend(pol.tags.values())

    def from_clauses(clauses) -> None:
        for clause in clauses or ():
            groups.append(getattr(clause, "tools", None) or [])

    def from_steps(steps) -> None:
        for step in steps:
            groups.append(step.tools)
            from_clauses(step.requires)

    for pattern in pol.patterns:
        from_steps(pattern.steps)
    for phase in (pol.bootstrap, pol.finalize):
        if phase is not None:
            from_steps(phase.steps)
    for rule in pol.rules.values():
        from_clauses(rule.requires)
        for spec in rule.inject_args.values():
            groups.append(spec.tools)
        if rule.http_check is not None:
            groups.append(rule.http_check.gates)
    groups.append(pol.adhoc_plans.allowed_tools or [])
    for link in pol.linkages:
        target = getattr(link.call, "mcp", None)
        if target:
            groups.append([target])
    names: set[str] = set()
    for group in groups:
        for name in group or ():
            if isinstance(name, str) and ":" not in name \
                    and not any(ch in name for ch in "*?["):
                names.add(name)
    return names


def system_id(prefix: str) -> str:
    """The default id source: random."""
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def collect_path(obj: Any, path: str) -> list[Any]:
    """Resolve a dot-path ("a.b.0.c") through dicts/lists, collecting every
    match. A "*" segment fans out across list items / dict values."""
    matches: list[Any] = []

    def walk(current: Any, segments: list[str]) -> None:
        if not segments:
            matches.append(current)
            return
        head, rest = segments[0], segments[1:]
        if head == "*":
            if isinstance(current, list):
                for item in current:
                    walk(item, rest)
            elif isinstance(current, dict):
                for item in current.values():
                    walk(item, rest)
            return
        if isinstance(current, dict) and head in current:
            walk(current[head], rest)
        elif isinstance(current, list):
            try:
                walk(current[int(head)], rest)
            except (ValueError, IndexError):
                pass

    walk(obj, path.split("."))
    return matches


def _values_equal(a: Any, b: Any) -> bool:
    if a == b:
        return True
    # Lenient scalar comparison so "2" matches 2 and "true" matches True.
    if isinstance(a, (str, int, float, bool)) and isinstance(b, (str, int, float, bool)):
        return str(a).strip().lower() == str(b).strip().lower()
    return False


def _value_contains(value: Any, needle: Any) -> bool:
    try:
        return needle in value
    except TypeError:
        return False


def _locations(obj: Any, path: str) -> list[tuple[Any, Any]]:
    """Every place a dot-path points at inside obj, as (container, key) pairs,
    in document order. The ONE walker behind hiding, aliasing and alias
    lookup, so the three can never disagree about what a path means.

    A "*" segment fans out across list items / dict values; as the LAST
    segment it addresses every item. A bare key applied to a list of dicts
    is applied to every element (the common "list of records" shape)."""
    found: list[tuple[Any, Any]] = []

    def walk(current: Any, segments: list[str]) -> None:
        head, rest = segments[0], segments[1:]

        def at(key: Any) -> None:
            if rest:
                walk(current[key], rest)
            else:
                found.append((current, key))

        if head == "*":
            keys = (range(len(current)) if isinstance(current, list)
                    else list(current) if isinstance(current, dict) else [])
            for key in keys:
                at(key)
        elif isinstance(current, dict):
            if head in current:
                at(head)
        elif isinstance(current, list):
            try:
                index = int(head)
            except ValueError:
                for item in current:      # auto fan-out over record lists
                    walk(item, segments)
                return
            if 0 <= index < len(current):
                at(index)

    # An empty segment is a key that is the empty string, as it always was.
    walk(obj, path.split("."))
    # The same place can be reached twice (a path that fans out over a value
    # that appears in two positions). Report each place once.
    seen: set[tuple[int, Any]] = set()
    unique = []
    for container, key in found:
        mark = (id(container), key if isinstance(key, (int, str)) else repr(key))
        if mark not in seen:
            seen.add(mark)
            unique.append((container, key))
    return unique


def strip_paths(obj: Any, paths: list[str]) -> Any:
    """Return a deep copy of obj with the given dot-paths removed (see
    _locations for the path grammar)."""
    out = copy.deepcopy(obj)
    for path in paths:
        # Last first, so removing one list item does not shift the others.
        for container, key in reversed(_locations(out, path)):
            del container[key]
    return out


def _replace_path(obj: Any, path: str, fn) -> None:
    """In place, replace the value(s) at a dot-path via fn(value)."""
    for container, key in _locations(obj, path):
        container[key] = fn(container[key])


def call_fingerprint(tool: str, args: dict) -> str:
    """Stable identity of a (tool, forwarded-args) pair, for repeat detection."""
    canonical = json.dumps({"tool": tool, "args": args}, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()[:16]


def _own(value: Any) -> Any:
    """The engine's OWN copy of data crossing its boundary. What a host hands
    in, and what it is handed back, never share an object with the record:
    changing one afterwards must not change the evidence."""
    return copy.deepcopy(value)


def _snapshot(value: Any) -> Any:
    """A plain-data copy of a value as it was when recorded."""
    if value is None:
        return None
    return json.loads(json.dumps(value, default=str))


def _dump(value: Any) -> str | None:
    return None if value is None else json.dumps(value, default=str)


def digest(value: Any, limit: int = 240) -> str:
    """Compact, human-scannable digest of a value for recounts and refusals."""
    try:
        text = json.dumps(value, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return text if len(text) <= limit else text[: limit - 12] + f"...({len(text)}B)"


def _transition(method):
    """One change to a session. One runs at a time on an engine."""
    @functools.wraps(method)
    def run(self, *args, **kwargs):
        with self._tx_lock:
            return method(self, *args, **kwargs)
    return run


class _Ask(str):
    """An argument of a suggested call that the caller still has to supply.
    The text is a short note on what goes there."""
    choices: list | None = None


def ask(note: str = "...", one_of: Any = None) -> _Ask:
    a = _Ask(note)
    a.choices = list(one_of) if one_of is not None else None
    return a


def next_call(call: str, **params: Any) -> dict:
    """A session call the caller could make next, AS DATA, in TMSPL's own
    names (the methods of Gate):

        {"call": "recount",
         "args":  {"execution_id": "exec-1", "decision": "close"},
         "needs": {"summary": "what happened", "reason": "why"}}

    `args` are the arguments already known. `needs` are the ones the caller
    must supply, each with a note; `choices`, when present, lists the values
    one of them may take. A host that wants this as text, in its own names
    for the calls, uses tmspl.wording.

    Every `call` is a method of Gate, to be called with `args` and `needs`
    as keyword arguments, except two that are for the HOST to carry out in
    its own way: "read_policy" (get the policy version in force,
    `gate.policy_version`, and show the model the policy) and "tool" (a tool
    call; see next_tool)."""
    out: dict[str, Any] = {
        "call": call,
        "args": {k: v for k, v in params.items() if not isinstance(v, _Ask)},
        "needs": {k: str(v) for k, v in params.items() if isinstance(v, _Ask)},
    }
    choices = {k: v.choices for k, v in params.items()
               if isinstance(v, _Ask) and v.choices is not None}
    if choices:
        out["choices"] = choices
    return out


def next_tool(tools: Any, execution_id: str) -> dict:
    """A TOOL call the caller could make next: one of `tools`, inside the
    execution given."""
    return {"call": "tool", "tools": list(tools),
            "context": {"execution_id": execution_id},
            "needs": {"arguments": "the tool's own arguments",
                      "reason": "why"}}


def refuse(code: str, message: str, **extra: Any) -> Refused:
    """Build a structured, self-documenting refusal (samplemcp style).

    D3: every catalogued code carries a `recovery` — the general way forward
    for that refusal — so a caller is never told only that it may not proceed.
    A call site's own `hint=` is the specific advice only it can give ("step 3
    needs 2 more calls of X"); the two compose rather than compete, and an
    explicit recovery= at the call site wins."""
    facts: dict[str, Any] = {k: v for k, v in extra.items() if v is not None}
    facts.setdefault("recovery", recovery_for(code))
    if facts["recovery"] is None:
        del facts["recovery"]
    return Refused(Refuse(code, message, facts))


# --------------------------------------------------------------------------- #
# Runtime state                                                                #
def _linkable(trigger: str | None = None):
    """A session call a policy's linkages may hang on. After the call (and,
    for a linkage marked `when: always`, after a refusal too) the engine
    works out which outside calls are now due, and records each as owed IN
    THE SAME GROUP as the session change itself. So a call that is due is
    never lost between the change being stored and the host being told."""
    def wrap(method):
        signature = inspect.signature(method)

        @functools.wraps(method)
        def run(self, *args, **kwargs):
            if self._link_depth:                 # only the outermost call fires
                return method(self, *args, **kwargs)
            self._due_now = []
            self._link_depth = 1
            added_before = set(self._links)
            try:
                try:
                    bound = dict(signature.bind(self, *args, **kwargs).arguments)
                except TypeError:
                    bound = {}
                name = trigger or ("submit_plan" if bound.get("plan_steps")
                                   is not None else "execute_pattern")
                call_args = {shown: bound[own]
                             for own, shown in ARG_NAMES[name].items()
                             if bound.get(own) is not None}
                try:
                    out = method(self, *args, **kwargs)
                except Refused:
                    self._due_now += self._fire(name, call_args, None, False)
                    raise
                self._due_now += self._fire(name, call_args, out, True)
                for event in (out.get("transitions") or []
                              if isinstance(out, dict) else []):
                    if isinstance(event, dict) and event.get("event"):
                        self._due_now += self._fire(event["event"], event,
                                                    event, True)
                return out
            except Refused:
                raise
            except BaseException:
                # The whole change is being undone; so is what it owed.
                for link_id in set(self._links) - added_before:
                    del self._links[link_id]
                self._due_now = []
                raise
            finally:
                self._link_depth = 0
        return run
    return wrap


# --------------------------------------------------------------------------- #

@dataclass
class RecordedCall:
    tool: str
    step_index: int
    args: dict
    reason: str
    ok: bool
    # allowed | blocked (refused by the gate) | not_run (admitted, and the
    # host says the tool never ran) | unknown (the host cannot say)
    verdict: str = "allowed"
    # The order memory recorded this call in. Decided once, stored, and the
    # same before and after a rebuild; "latest" is always by this, never by
    # a clock.
    seq: int = 0
    # gated = a tool call; validation = the verdict of an http_check. A
    # verdict is evidence for requirements, and counts toward no budget,
    # step or repeat limit.
    kind: str = "gated"
    result: Any = None
    error: str | None = None
    ts: float = field(default_factory=time.time)
    duration_ms: float | None = None
    fingerprint: str = ""



# How a host may say an admitted call ended.
OUTCOMES = ("succeeded", "failed", "not_run", "unknown")


@dataclass
class Admission:
    """One call the engine has let through and not yet seen the end of. The
    ENGINE owns these: a call can be settled once, by the engine that admitted
    it, and by nothing else."""
    id: str
    tool: str
    step: int
    fingerprint: str
    execution_id: str


@dataclass
class Passthrough:
    """An open or logged call the engine has let through. It is taken at
    admission: what is recorded later is this snapshot, not whatever the
    host's handle says by then."""
    id: str
    tool: str
    classification: str
    args: dict
    execution_id: str | None
    reason: str | None


@dataclass
class ExecutionState:
    id: str
    session_id: str
    pattern: PatternDef
    adhoc: bool
    intent: str
    # active | recounted | suspended | looping (waiting on its nested loop)
    status: str = "active"
    current_step: int = 0
    calls: list[RecordedCall] = field(default_factory=list)
    summary: str | None = None
    decision: str | None = None
    resume_note: str | None = None   # what a suspended execution is waiting on
    # (tool, args) fingerprint -> successful repeat count, for the loop guard.
    fingerprints: dict[str, int] = field(default_factory=dict)
    # Calls admitted and not yet finished.
    # A LIMIT counts every admitted call (decision D8): those still running
    # here, plus every finished one in `calls` whether it succeeded or failed.
    # A REQUIREMENT (min_calls, requires) still counts only successes.
    running: list[Admission] = field(default_factory=list)
    # Nested loops (dev-note 0006): a child iteration knows its parent and
    # the parent's loop step; a parent holds its children (rebuilt on
    # rehydrate, never persisted as such).
    parent_id: str | None = None
    parent_step: int | None = None
    depth: int = 0
    children: list["ExecutionState"] = field(default_factory=list)
    # Superflow position this execution ran at (inherited by its children).
    stage: str | None = None
    cycle: int | None = None
    stage_seq: int | None = None
    # Whether this iteration counted toward its stage / parent loop at recount.
    counted: bool = False
    # The session's bootstrap (policy `bootstrap`): opened by open_session,
    # closed by the first flow — never planned, recounted, or counted.
    bootstrap: bool = False
    # The session's finalize (policy `finalize`): opened by finalize_session,
    # closed by close_session — likewise never planned, recounted, or counted.
    finalize: bool = False
    # For the record handed to memory.
    open_reason: str | None = None
    created_ts: float | None = None
    ended_ts: float | None = None
    end_reason: str | None = None

    @property
    def session_phase(self) -> str | None:
        """'bootstrap' / 'finalize' for those executions; None for a flow."""
        return ("bootstrap" if self.bootstrap else
                "finalize" if self.finalize else None)

    def successful_calls(self) -> list[RecordedCall]:
        return [c for c in self.calls if c.ok]

    def gated_call_count(self) -> int:
        """Successful LLM work only — the loop-budget denominator."""
        return sum(1 for c in self.calls if c.ok and c.kind == "gated")

    def blocked_calls(self) -> list[RecordedCall]:
        return [c for c in self.calls if c.verdict == "blocked"]

    def _admitted(self) -> list[RecordedCall]:
        # "unknown" = the host could not say whether the tool ran. It may
        # have, so it is charged against limits exactly like a finished call.
        return [c for c in self.calls
                if c.kind == "gated" and c.verdict in ("allowed", "unknown")]

    def admitted_count(self) -> int:
        """Every gated call let through, finished or not. What budgets cap."""
        return len(self._admitted()) + len(self.running)

    def step_admitted(self, index: int) -> int:
        return (sum(1 for c in self._admitted() if c.step_index == index)
                + sum(1 for a in self.running if a.step == index))

    def tool_admitted(self, tool: str) -> int:
        return (sum(1 for c in self._admitted() if c.tool == tool)
                + sum(1 for a in self.running if a.tool == tool))

    def running_identical(self, fingerprint: str) -> int:
        return sum(1 for a in self.running if a.fingerprint == fingerprint)

    def step_call_count(self, index: int) -> int:
        """Progress on step `index`: successful gated calls, or — on a loop
        step — COUNTED child iterations, so min_calls / pattern_satisfied /
        admission read a loop step exactly like a tool step."""
        if self.pattern.steps[index].loop is not None:
            return sum(1 for ch in self.children
                       if ch.parent_step == index and ch.counted)
        return sum(1 for c in self.calls
                   if c.ok and c.kind == "gated" and c.step_index == index)

    def loop_started(self, index: int) -> int:
        """Child iterations ever started on loop step `index`. max_calls caps
        THESE (every attempt), while min_calls needs COUNTED ones — so an
        iteration that never satisfies its pattern cannot loop forever."""
        return sum(1 for ch in self.children if ch.parent_step == index)

    def live_children(self) -> list["ExecutionState"]:
        """Child iterations still open: running, parked, or looping."""
        return [ch for ch in self.children
                if ch.status in ("active", "suspended", "looping")]

    def tool_call_count(self, tool: str) -> int:
        return sum(1 for c in self.calls
                   if c.ok and c.kind == "gated" and c.tool == tool)

    def pattern_satisfied(self) -> bool:
        return all(
            self.step_call_count(i) >= s.min_calls
            for i, s in enumerate(self.pattern.steps)
        )

    def first_unmet_step(self) -> int | None:
        for i, s in enumerate(self.pattern.steps):
            if self.step_call_count(i) < s.min_calls:
                return i
        return None

    def prior_result(self, fingerprint: str) -> Any:
        for call in reversed(self.calls):
            if call.fingerprint == fingerprint and call.ok:
                return call.result
        return None

    def clause_satisfied(self, clause: RequireClause,
                         current_args: dict | None = None) -> tuple[bool, str | None]:
        """Evaluate one prerequisite against this execution's remembered
        results (execution scope). Returns (satisfied, failure_detail)."""
        return evaluate_clause(self.calls, clause, current_args, "execution")


# How a failed clause names where it looked ("... recorded this <word>").
_SCOPE_WORDS = {"ancestors": "execution chain", "subtree": "loop subtree"}


def _outstanding_verdicts(calls: list["RecordedCall"],
                          clause: RequireClause) -> list["RecordedCall"]:
    """Each call of a checked tool has its own verdict (told apart by
    check_id; the awaited record is replaced by the verdict when it comes).
    A requirement on verdicts holds only while EVERY one in scope passes: a
    pass on one call must not unlock what another call's failed, or still
    awaited, verdict blocks. Returns the ones not passing now."""
    if not clause.tools or not all(p.startswith("validate:")
                                   for p in clause.tools):
        return []
    current: dict[Any, RecordedCall] = {}
    for i, c in enumerate(calls):
        if c.kind == "validation" and any(fnmatchcase(c.tool, pat)
                                          for pat in clause.tools):
            current[c.args.get("check_id") or i] = c
    return [c for c in current.values() if not c.ok]


def _right_kind(call: "RecordedCall", pattern: str) -> bool:
    """A requirement on a verdict ("validate:<tool>") is met only by a record
    the ENGINE wrote as a verdict, and a requirement on a tool only by a call
    of a tool. A tool name never has a colon, so a pattern with one can only
    be aimed at verdicts."""
    return (call.kind == "validation") == (":" in pattern)


def _select(calls: list["RecordedCall"], path: str, select: str
            ) -> tuple[bool, Any]:
    """The earliest or latest value at `path` among `calls` (already in
    recorded order)."""
    ordered = calls if select == "earliest" else list(reversed(calls))
    for call in ordered:
        values = collect_path(call.result, path)
        if values:
            return True, (values[0] if select == "earliest" else values[-1])
    return False, None


def evaluate_clause(calls: list["RecordedCall"], clause: RequireClause,
                    current_args: dict | None, scope_word: str = "execution"
                    ) -> tuple[bool, str | None]:
    """Evaluate one prerequisite against a list of recorded calls. `scope_word`
    only flavors the failure message ("execution" vs "session")."""
    outstanding = _outstanding_verdicts(calls, clause)
    if outstanding:
        awaited = sum(1 for c in outstanding if isinstance(c.result, dict)
                      and c.result.get("verdict") == "pending")
        states = " and ".join(f"{n} {word}" for n, word in
                              ((len(outstanding) - awaited, "did not pass"),
                               (awaited, "still awaited")) if n)
        return False, (
            f"of the checks {clause.tools} made this {scope_word}, {states}; "
            "every checked call must pass, and a pass on one call does not "
            "cover another")
    matching = [c for c in calls if c.ok and
                any(fnmatchcase(c.tool, pat) and _right_kind(c, pat)
                    for pat in clause.tools)]
    if clause.arg_to_match_return is not None:  # argument must match a return
        args = current_args or {}
        if clause.arg_to_match_return not in args:
            return False, f"this call has no {clause.arg_to_match_return!r} argument to bind"
        needle = args[clause.arg_to_match_return]
        observed: list[Any] = []
        for call in matching:
            observed.extend(collect_path(call.result, clause.path or ""))
        if any(_values_equal(needle, v) for v in observed):
            return True, None
        # What WAS observed is not said: those are recorded results, and a
        # result the policy hides from the model must not come back to it
        # through a refusal. The value the caller sent is its own, and is
        # shown cut to a sensible length.
        return False, (
            f"{clause.arg_to_match_return!r}={digest(needle, 80)} was never observed at "
            f"{clause.path!r} in any result of {clause.tools} this "
            f"{scope_word} ({len(observed)} value(s) were observed there); "
            "only act on entities you have actually inspected"
        )

    if clause.path is not None:  # result_value gate
        qualifying = 0
        for call in matching:
            for value in collect_path(call.result, clause.path):
                if clause.equals is not None:
                    if _values_equal(value, clause.equals):
                        qualifying += 1
                        break
                elif clause.contains is not None:
                    if _value_contains(value, clause.contains):
                        qualifying += 1
                        break
                else:  # bare path = existence
                    qualifying += 1
                    break
        if qualifying >= clause.min_count:
            return True, None
        return False, (f"{qualifying} qualifying result(s) recorded this "
                       f"{scope_word}, {clause.min_count} required")

    # tool_called gate
    if len(matching) >= clause.min_count:
        return True, None
    return False, (f"{len(matching)} prior successful call(s) of "
                   f"{clause.tools} recorded this {scope_word}, "
                   f"{clause.min_count} required")


@dataclass
class BundleAction:
    tool: str
    args: dict
    consumed: bool = False
    # Taken by a call that is admitted and not yet finished (in-process only).
    reserved: bool = False


@dataclass
class ActionBundle:
    """The calls a model declared for one approval block of its pattern:
    frozen when declared, shown to the approver, and afterwards only to be
    triggered as they stand."""
    id: str
    session_id: str
    execution_id: str
    actions: list[BundleAction]
    reason: str = ""
    created_ts: float | None = None
    approval: str = ""                 # the approval's name in the policy
    first_step: int = 0                # the block: these steps of the pattern
    last_step: int = 0
    status: str = "pending"            # pending | approved | denied
    decided_by: str | None = None
    decision_note: str | None = None

    def pending(self) -> list[BundleAction]:
        return [a for a in self.actions if not a.consumed and not a.reserved]


@dataclass
class SessionState:
    id: str
    goal: str
    status: str = "open"  # open | closed
    # The policy version this session gates through for its WHOLE life (§17):
    # pinned at open_session, resolved from policy_versions on rehydrate.
    # None = a pre-versioning session; it follows the current policy.
    policy_version_id: str | None = None
    executions: list[ExecutionState] = field(default_factory=list)
    # Superflow position (dev-note 0006); superflow None = a plain session.
    # stage_seq numbers each stage VISIT, so "this stage" means this visit.
    superflow: str | None = None
    stage: str | None = None
    cycle: int = 0
    stage_seq: int = 0
    # For the record handed to memory.
    open_reason: str | None = None
    created_ts: float | None = None
    closed_ts: float | None = None
    close_reason: str | None = None

    def active_execution(self) -> ExecutionState | None:
        """The running FLOW, if any — bootstrap and finalize are not flows."""
        for ex in self.executions:
            if ex.status == "active" and ex.session_phase is None:
                return ex
        return None

    def bootstrap_execution(self) -> ExecutionState | None:
        return next((ex for ex in self.executions if ex.bootstrap), None)

    def finalize_execution(self) -> ExecutionState | None:
        return next((ex for ex in self.executions if ex.finalize), None)

    def flows(self) -> list[ExecutionState]:
        """Every execution but bootstrap and finalize: the iterations proper."""
        return [ex for ex in self.executions if ex.session_phase is None]

    def suspended_executions(self) -> list[ExecutionState]:
        return [ex for ex in self.executions if ex.status == "suspended"]

    def open_frame(self) -> ExecutionState | None:
        """The innermost loop waiting for its next iteration: a looping
        execution with no running or looping child. execute_pattern without a
        parent_execution_id lands here while it exists."""
        frames = [ex for ex in self.executions if ex.status == "looping"
                  and not any(ch.status in ("active", "looping")
                              for ch in ex.children)]
        return max(frames, key=lambda e: e.depth) if frames else None

    def stage_executions(self) -> list[ExecutionState]:
        """Top-level iterations of the current stage visit."""
        return [ex for ex in self.executions
                if ex.depth == 0 and ex.stage_seq == self.stage_seq]


@dataclass
class GateContext:
    """Everything record_gated needs after a call has been allowed through."""
    tool: str
    execution: ExecutionState
    step_index: int
    forward_args: dict
    reason: str
    fingerprint: str = ""
    injected: list[str] = field(default_factory=list)   # vault-resolved args
    discarded: list[str] = field(default_factory=list)  # LLM-supplied hidden args, dropped
    tool_args: dict = field(default_factory=dict)    # forward_args with alias tokens swapped for real values
    bundle_ref: tuple = ()                               # (ActionBundle, BundleAction) for an approved bundle trigger
    transitions: list = field(default_factory=list)      # engine transitions this call caused (loop_exit), for linkages
    admission: Admission | None = None                   # the engine's record of this call, until it is settled
    due: list = field(default_factory=list)              # outside calls this call made due (linkages on its transitions)
    checks: list = field(default_factory=list)           # http checks its result now owes, as DueCalls
    recorded_result: Any = None                          # the engine's own copy of a successful result


# --------------------------------------------------------------------------- #
# Engine                                                                       #
# --------------------------------------------------------------------------- #

class Engine:
    def __init__(
        self,
        policy: Policy,
        memory: Any = None,
        tools: Any = None,
        clock: Callable[[], float] | None = None,
        ids: Callable[[str], str] | None = None,
        require_policy_read: bool = False,
        require_plan_schema: bool = False,
        delivers_linkages: bool = True,
    ):
        # False = the host has said it cannot make the outside calls a
        # policy's linkages ask for. A policy that has any is then refused
        # when it is loaded, not found to do nothing later.
        self._delivers_linkages = delivers_linkages
        # When set, a plan is refused unless it carries the token handed out
        # with the plan schema. Gate always sets it.
        self.require_plan_schema = require_plan_schema
        # When set, open_session refuses unless it is given the version of
        # the policy now in force. Gate always sets it, so there is no way to
        # open a session through a Gate without the check.
        self.require_policy_read = require_policy_read
        self.policy = policy
        # One transition at a time (see _transition).
        self._tx_lock = threading.RLock()
        # Outside calls (linkages) that are owed and not yet reported, by id.
        self._links: dict[str, DueCall] = {}
        # http checks awaited: check id -> what report_check needs.
        self._checks: dict[str, dict] = {}
        # Approval requests handed to the host and not yet decided:
        # bundle id -> the request.
        self._approvals_due: dict[str, DueCall] = {}
        # Those made due by the session call now running (see _linkable).
        self._due_now: list[DueCall] = []
        self._link_depth = 0
        # The real tools the host has, each "<prefix>__<tool-name>". None =
        # the host has not said (nothing is checked against it).
        # What the host has said about its real tools, per prefix:
        #   prefix -> (status, the tools it listed)
        # status is "complete" (this is the whole list), "partial" (more may
        # exist than are listed) or "unavailable" (it could not be reached).
        # A prefix that is absent has never been registered. None = the host
        # has registered nothing at all, and no name is checked against it.
        self._sources: dict[str, tuple[str, frozenset[str]]] | None = None
        if tools is not None:
            self.register_tools(tools)
        # Adapters with defaults: what time it is, and how ids are made. A
        # host (or a conformance run) may supply its own.
        self._clock = clock or time.time
        self._new_id = ids or system_id
        # Everything a session remembers is kept here, in the process. The
        # host's memory, when it gives one, is handed a document each time a
        # record changes. It is checked against the contract now, and a gate
        # with one that does not match does not start.
        self.memory = Saves(memory, self._clock)
        self._require_handlers(policy)
        self._sessions: dict[str, SessionState] = {}
        self._executions: dict[str, ExecutionState] = {}
        # Per-session alias maps: session_id -> {token: real_value}, for
        # redact_result aliasing (the LLM holds the token; we map it back).
        self._aliases: dict[str, dict[str, Any]] = {}
        # Per-session declared action bundles (PLAN.md §16).
        self._bundles: dict[str, list[ActionBundle]] = {}
        # Every call admitted and not yet settled, by its id. Gated calls
        # map to their GateContext; open and logged calls map to None.
        self._admissions: dict[str, GateContext | Passthrough] = {}
        # (session id, policy version) pairs known to have asked for the
        # plan schema. Filled from the ledger on demand.
        self._schema_asked: set[tuple[str, str]] = set()
        # The call log, kept here: the engine decides from what it holds
        # itself and never reads back from memory.
        self._calls: list[dict] = []
        # Policy versioning (§17 / D1): every policy the engine ever runs is
        # content-addressed and persisted; sessions pin the version current at
        # open_session and gate through it for their whole life.
        self._policy_cache: dict[str, Policy] = {}
        self.policy_version_id = self._register_policy(policy, source="startup")

    def _unique_id(self, prefix: str, held: Any, what: str) -> str:
        """A new id from the id source, refused if a record already has it:
        the source must never return the same id twice, and a repeat would
        otherwise overwrite the earlier record."""
        new = self._new_id(prefix)
        if new in held:
            raise AdapterError(f"{what} {new!r} already exists: the id "
                               "source returned it twice")
        return new

    # ------------------------------------------- documents handed to memory

    def _save_session(self, s: SessionState) -> None:
        self.memory.save("session", {
            "id": s.id, "doc_version": DOC_VERSION, "goal": s.goal,
            "status": s.status, "open_reason": s.open_reason,
            "created_ts": s.created_ts, "closed_ts": s.closed_ts,
            "close_reason": s.close_reason,
            "policy_version_id": s.policy_version_id,
            "superflow": s.superflow, "stage": s.stage, "cycle": s.cycle,
            "stage_seq": s.stage_seq})

    def _save_execution(self, ex: ExecutionState) -> None:
        self.memory.save("execution", {
            "id": ex.id, "doc_version": DOC_VERSION,
            "session_id": ex.session_id, "kind": ex.session_phase or "flow",
            "pattern": ex.pattern.model_dump(mode="json"),
            "adhoc": ex.adhoc, "intent": ex.intent, "status": ex.status,
            "current_step": ex.current_step, "summary": ex.summary,
            "decision": ex.decision, "resume_note": ex.resume_note,
            "counted": ex.counted, "parent_execution_id": ex.parent_id,
            "parent_step": ex.parent_step, "depth": ex.depth,
            "stage": ex.stage, "cycle": ex.cycle, "stage_seq": ex.stage_seq,
            "open_reason": ex.open_reason, "created_ts": ex.created_ts,
            "ended_ts": ex.ended_ts, "end_reason": ex.end_reason})

    def _end_execution(self, ex: ExecutionState, reason: str | None) -> None:
        """Note when and why an execution ended (recounted or suspended) and
        save it."""
        ex.ended_ts = self._clock()
        ex.end_reason = reason
        self._save_execution(ex)

    def _save_bundle(self, b: ActionBundle) -> None:
        self.memory.save("bundle", {
            "id": b.id, "doc_version": DOC_VERSION,
            "session_id": b.session_id, "execution_id": b.execution_id,
            "reason": b.reason, "created_ts": b.created_ts,
            "approval": b.approval, "status": b.status,
            "steps": [b.first_step + 1, b.last_step + 1],
            "decided_by": b.decided_by, "decision_note": b.decision_note,
            "actions": [{"tool": a.tool, "args": _snapshot(a.args),
                         "consumed": a.consumed} for a in b.actions]})

    # ----------------------------------------------------------- call log

    def _log_call(self, *, tool: str, kind: str, ok: bool,
                  verdict: str = "allowed", session_id: str | None = None,
                  execution_id: str | None = None,
                  step_index: int | None = None, args: Any = None,
                  reason: str | None = None, result: Any = None,
                  duration_ms: float | None = None,
                  error: str | None = None) -> int:
        """Add one entry to the call log, then hand it to memory. Returns
        its sequence number."""
        seq = len(self._calls) + 1
        entry = {
            "seq": seq, "ts": self._clock(), "session_id": session_id,
            "execution_id": execution_id, "step_index": step_index,
            "tool": tool, "kind": kind, "verdict": verdict,
            "args": _snapshot(args), "reason": reason, "ok": bool(ok),
            "result": _snapshot(result), "duration_ms": duration_ms,
            "error": error}
        self._calls.append(entry)
        self.memory.save("call", {"id": seq, "doc_version": DOC_VERSION,
                                  **entry})
        return seq

    def _calls_of(self, session_id: str, execution_id: str | None = None,
                  tool: str | None = None) -> list[dict]:
        return [c for c in self._calls
                if c["session_id"] == session_id
                and (not execution_id or c["execution_id"] == execution_id)
                and (not tool or c["tool"] == tool)]

    def _call_counts(self, session_id: str) -> dict[str, int]:
        counts: dict[str, int] = {}
        for c in self._calls_of(session_id):
            if c["kind"] != "control":
                counts[c["tool"]] = counts.get(c["tool"], 0) + 1
        return counts

    # ----------------------------------------------------- policy versioning

    def _register_policy(self, pol: Policy, source: str | None) -> str:
        vid = version_id(pol)
        if vid not in self._policy_cache:
            self._policy_cache[vid] = pol
            self.memory.save("policy_version", {
                "id": vid, "doc_version": DOC_VERSION,
                "policy": pol.model_dump(mode="json"), "source": source,
                "loaded_at": self._clock()})
        return vid

    def _require_handlers(self, pol: Policy) -> None:
        """Refuse a policy that needs an outbound action this host has given
        no handler for, so it fails when loaded and not in the middle of a
        session."""
        if pol.linkages and not self._delivers_linkages:
            raise HostError(
                "this policy has linkages "
                f"({[link.name for link in pol.linkages]}), and the host has "
                "said it does not make the calls they ask for "
                "(delivers_linkages=False)")
        if pol.http_checks and not self._delivers_linkages:
            raise HostError(
                f"this policy has http_checks ({sorted(pol.http_checks)}), "
                "and the host has said it does not make outside calls "
                "(delivers_linkages=False)")

    def set_policy(self, pol: Policy, source: str | None = None,
                   reason: str | None = None) -> dict:
        """Swap the policy for NEW sessions (validate happens at the caller —
        load_policy / admin preflight). Content-addressed dedupe: reloading
        identical content is a no-op; a revert reuses its prior version id.
        In-flight sessions keep gating through their pinned version."""
        self._require_handlers(pol)
        held = (self.policy, self.policy_version_id)
        try:
            return self._set_policy(pol, source, reason)
        except BaseException:
            # Nothing was stored, so nothing changes here either.
            self.policy, self.policy_version_id = held
            raise

    @_transition
    def _set_policy(self, pol: Policy, source: str | None,
                    reason: str | None) -> dict:
        vid = self._register_policy(pol, source)
        changed = vid != self.policy_version_id
        previous = self.policy_version_id
        if changed:
            # Atomic reference swap; per-session resolution happens in
            # policy_for, so nothing else needs to notice.
            self.policy = pol
            self.policy_version_id = vid
            self._control("policy_reload",
                          {"version": vid, "previous": previous,
                           "source": source,
                           "patterns": len(pol.patterns),
                           "rules": len(pol.rules)},
                          reason)
        return {"version_id": vid, "changed": changed, "previous": previous}

    # ---- ad-hoc plans: ask what a plan may contain, then submit one ------ #

    def _plan_token(self, session: SessionState) -> str:
        """Proof of having asked for the plan schema of THIS session under
        THIS policy version. Worked out, not stored, so it is the same after
        a rebuild; it changes if the session's policy does."""
        basis = f"{session.id}|{session.policy_version_id or self.policy_version_id}"
        return "plan-" + hashlib.sha256(basis.encode()).hexdigest()[:16]

    def _schema_was_asked(self, session: SessionState) -> bool:
        """Has the plan schema really been asked for, in this session, under
        the policy version it now has? The token alone could be worked out
        by anything that knows the session's id, so the REQUEST is what is
        checked: it is recorded, and looked up here (and remembered, so the
        ledger is read once)."""
        version = session.policy_version_id or self.policy_version_id
        key = (session.id, version)
        if key in self._schema_asked:
            return True
        for call in self._calls_of(session.id, tool="stratigate.plan_schema"):
            args = call["args"]
            if isinstance(args, dict) and args.get("policy_version") == version:
                self._schema_asked.add(key)
                return True
        return False

    @_transition
    def plan_schema(self, session_id: str) -> dict:
        """What a plan may contain in this session: a JSON Schema for the
        `steps` of a plan, narrowed to this session's policy, and the token
        that submitting a plan requires. Asking is recorded."""
        session = self._get_session(session_id)
        if session.status == "closed":
            raise refuse("SESSION_CLOSED", f"session {session_id} is closed")
        pol = self.policy_for(session)
        cfg = pol.adhoc_plans
        if not cfg.enabled:
            raise refuse(
                "PLAN_REJECTED",
                "ad-hoc plans are not enabled by this policy; choose one of "
                f"its named patterns: {[p.name for p in pol.patterns]}",
                adhoc_rules=cfg.model_dump(),
                patterns=[p.name for p in pol.patterns])

        def plannable(tool: str) -> bool:
            # Eligible under the SESSION's policy, and not blocked under the
            # policy in force now: a name the host has since been told to
            # hide must not be handed to the model through this list.
            return (self.classify(tool, pol) == "gated"
                    and self.classify(tool) != "blocked"
                    and not any(ch in tool for ch in "*?[")
                    and pol.phase_claiming(tool) is None
                    and (cfg.allowed_tools is None
                         or any(fnmatchcase(tool, pat)
                                for pat in cfg.allowed_tools)))

        tools = (sorted(t for t in self.registered_tools if plannable(t))
                 if self._sources is not None else None)
        tool_item: dict[str, Any] = {"type": "string"}
        if tools is not None:
            tool_item["enum"] = tools
        calls: dict[str, Any] = {"type": "integer", "minimum": 1}
        if cfg.max_calls_per_step is not None:
            calls["maximum"] = cfg.max_calls_per_step
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "The steps of a plan",
            "type": "array", "minItems": 1, "maxItems": cfg.max_steps,
            "items": {
                "type": "object", "additionalProperties": False,
                "required": ["tools"],
                "properties": {
                    "name": {"type": "string",
                             "description": "a short label for the step"},
                    "tools": {"type": "array", "minItems": 1,
                              "items": tool_item,
                              "description": "tools that may be called in "
                                             "this step, in any order"},
                    "min_calls": {"type": "integer", "minimum": 0, "default": 1,
                                  **({"maximum": cfg.max_calls_per_step}
                                     if cfg.max_calls_per_step is not None else {}),
                                  "description": "successful calls the step "
                                                 "needs before the next opens; "
                                                 "not more than max_calls"},
                    "max_calls": {**calls,
                                  "description": "the most calls the step allows"},
                },
            },
        }
        version = session.policy_version_id or self.policy_version_id
        self._control("plan_schema", {"policy_version": version}, None,
                      session_id=session_id)
        self._schema_asked.add((session_id, version))
        # Patterns shown only when there is no list of tools to show, and
        # never a literal name that is blocked.
        patterns = None if tools is not None else (
            None if cfg.allowed_tools is None else
            [p for p in cfg.allowed_tools
             if any(ch in p for ch in "*?[")
             or (self.classify(p, pol) != "blocked"
                 and self.classify(p) != "blocked")])
        return {
            "gate_session_id": session_id,
            "plan_token": self._plan_token(session),
            "schema": schema,
            # What the schema cannot say, as data.
            "rules": {
                "max_steps": cfg.max_steps,
                "max_calls_per_step": cfg.max_calls_per_step,
                "max_calls_per_execution": pol.loop_guard.max_calls_per_execution,
                "allowed_tools": patterns,
                "tools": list(tools) if tools is not None else None,
                "tools_named_exactly": True,
                "min_calls_at_most_max_calls": True,
                "steps_run_in_order": True,
                "requirements": "set by the policy's rules on each tool; a "
                                "plan states none",
            },
            "next_call": next_call(
                "submit_plan", session_id=session_id,
                steps=ask("the plan's steps, matching the schema"),
                plan_token=self._plan_token(session), intent=ask(),
                reason=ask()),
        }

    def policy_for(self, session: SessionState | None) -> Policy:
        """The policy a session gates through: its pinned version (§17), or
        the current policy for pre-versioning rows / missing versions."""
        vid = session.policy_version_id if session else None
        if not vid or vid == self.policy_version_id:
            return self.policy
        # Every version this engine has run is in the cache. A pin it does
        # not hold cannot be resolved; gate through the current policy, which
        # is at least operator-approved.
        return self._policy_cache.get(vid, self.policy)

    def _policy_for_ex(self, ex: ExecutionState) -> Policy:
        return self.policy_for(self._sessions.get(ex.session_id))

    @_transition
    def repin_session(self, session_id: str) -> dict:
        """OPERATOR-ONLY (§17 escape hatch): force an in-flight session onto
        the CURRENT policy version — emergency clamp-down when a tightening
        must not wait for old sessions to close. Never exposed as an MCP tool
        (the gated party must not choose its own policy version)."""
        session = self._sessions.get(session_id)
        if session is None:
            raise refuse("UNKNOWN_SESSION", f"no session {session_id!r}")
        previous = session.policy_version_id
        session.policy_version_id = self.policy_version_id
        self._save_session(session)
        self._control("repin_session",
                      {"to": self.policy_version_id, "previous": previous},
                      "operator repin", session_id=session_id)
        return {"session_id": session_id,
                "repinned_to": self.policy_version_id,
                "previous": previous}

    # ---------------------------------------------------------- name mapping

    # ---- which real tools exist ("tool marriage") --------------------------- #
    #
    # TMSPL never connects to anything, retries or discovers. It records what
    # the host tells it about its tools, and reports how that matches the
    # names the policy uses.

    SOURCE_STATUSES = ("complete", "partial", "unavailable")

    @property
    def registered_tools(self) -> frozenset[str] | None:
        """Every tool the host has listed under any prefix that can be
        reached, or None when the host has registered nothing."""
        if self._sources is None:
            return None
        return frozenset(t for status, tools in self._sources.values()
                         if status != "unavailable" for t in tools)

    def register_tools(self, names: Any) -> None:
        """Tell the engine the complete set of real tools. Replaces everything
        said before, so a host whose tools change calls this again. Every
        name must be "<prefix>__<tool-name>"; a malformed one is a HostError
        and leaves what was registered in place. For a prefix whose list is
        not complete, or which could not be reached, use register_prefix."""
        by_prefix: dict[str, set[str]] = {}
        for name in names:
            prefix, _ = split_tool_name(name)
            _no_wildcards(name)
            by_prefix.setdefault(prefix, set()).add(name)
        self._sources = {p: ("complete", frozenset(t))
                         for p, t in by_prefix.items()}

    def register_prefix(self, prefix: str, tools: Any = (),
                        status: str = "complete") -> None:
        """Say what is known about ONE prefix, leaving the others as they are.

          complete     `tools` is the whole list; any other name under this
                       prefix does not exist
          partial      `tools` are known to exist, and more may (a server
                       that loads tools on demand)
          unavailable  the prefix could not be reached; `tools`, if given,
                       are the ones it last had
        """
        if status not in self.SOURCE_STATUSES:
            raise HostError(f"status must be one of {self.SOURCE_STATUSES}; "
                            f"got {status!r}")
        if "__" in prefix or split_tool_name(f"{prefix}__x")[0] != prefix:
            raise HostError(
                f"{prefix!r} cannot be a prefix: a name under it would be "
                "split at its first \"__\" and filed under something else")
        checked = set()
        for name in tools:
            if split_tool_name(name)[0] != prefix:
                raise HostError(f"{name!r} does not belong to prefix {prefix!r}")
            _no_wildcards(name)
            checked.add(name)
        sources = dict(self._sources or {})
        sources[prefix] = (status, frozenset(checked))
        self._sources = sources

    def forget_prefix(self, prefix: str) -> None:
        """Withdraw everything said about a prefix: it is then a prefix the
        host has never registered."""
        if self._sources is not None:
            self._sources = {p: v for p, v in self._sources.items()
                             if p != prefix}

    @property
    def prefixes(self) -> frozenset[str]:
        """The prefixes the host has said anything about."""
        return frozenset(self._sources or ())

    def tool_state(self, name: str) -> str:
        """How a tool name stands against what the host has registered:

          unchecked   the host registers nothing; names are not checked
          ok          listed under a prefix that can be reached
          unverified  not listed, but its prefix is partial: it may exist
          missing     not listed, and its prefix is complete: it does not exist
          down        its prefix could not be reached
          no_source   the host has said nothing about its prefix
        """
        if self._sources is None:
            return "unchecked"
        try:
            prefix, _ = split_tool_name(name)
        except HostError:
            return "missing"
        if prefix not in self._sources:
            return "no_source"
        status, tools = self._sources[prefix]
        if status == "unavailable":
            return "down"
        if name in tools:
            return "ok"
        return "unverified" if status == "partial" else "missing"

    def unregistered_policy_tools(self) -> list[str]:
        """Literal tool names the current policy mentions that definitely do
        not exist (their prefix is complete, or was never registered). Empty
        when nothing is registered. A name here is usually a typo in the
        policy, or a tool the host forgot. See tool_report for the rest."""
        return sorted(n for n in _literal_tool_names(self.policy)
                      if self.tool_state(n) in ("missing", "no_source"))

    def tool_report(self, policy: Policy | None = None) -> dict:
        """How the names a policy uses match the tools the host has. A report,
        not a gate: the engine starts whatever it says.

          ok          False when a name the policy uses definitely does not
                      exist (`missing` or `no_source`)
          sources     what the host said, per prefix
          missing / no_source / down / unverified
                      the policy's literal tool names in each state
          warnings    things worth a look
        """
        pol = policy or self.policy
        names = sorted(_literal_tool_names(pol))
        by_state: dict[str, list[str]] = {
            "missing": [], "no_source": [], "down": [], "unverified": []}
        for name in names:
            state = self.tool_state(name)
            if state in by_state:
                by_state[state].append(name)
        warnings: list[str] = []
        if self._sources is None:
            warnings.append(
                "the host has registered no tools, so no name is checked: a "
                "misspelt tool name in the policy will go unnoticed")
        partial = sorted(p for p, (status, _) in (self._sources or {}).items()
                         if status == "partial")
        if partial and pol.classification.default != "gated":
            # A tool that turns up later, which the policy never named, gets
            # the default classification. If that is not "gated" it can be
            # called with no session at all.
            warnings.append(
                f"prefix(es) {partial} may have more tools than are listed, "
                f"and this policy's default classification is "
                f"{pol.classification.default!r}: a tool that appears later "
                "and is not named in the policy could be called outside any "
                "session. Use `default: gated`")
        return {
            "ok": not (by_state["missing"] or by_state["no_source"]),
            "checked": self._sources is not None,
            "sources": {p: {"status": status, "tools": len(tools)}
                        for p, (status, tools) in sorted(
                            (self._sources or {}).items())},
            **by_state,
            "warnings": warnings,
        }

    def _could_run(self, pattern_or_name: str) -> str:
        """Could a tool matching this step entry run at all? Returns a state:
        "ok" when it could (or it cannot be told), else why not. A wildcard
        is resolved against what the host has listed: it could run if any
        listed tool matches, or if a prefix that may hold more tools than
        were listed could match it."""
        if self._sources is None:
            return "ok"
        if not any(ch in pattern_or_name for ch in "*?["):
            state = self.tool_state(pattern_or_name)
            return "ok" if state in ("ok", "unverified") else state
        if any(fnmatchcase(t, pattern_or_name)
               for t in self.registered_tools or ()):
            return "ok"
        head = pattern_or_name.split("__", 1)[0]
        for prefix, (status, _tools) in self._sources.items():
            if status == "partial" and (
                    "__" not in pattern_or_name or fnmatchcase(prefix, head)):
                return "ok"                      # might yet match there
        return "missing"

    def _unreachable_steps(self, pattern: PatternDef) -> list[dict]:
        """Steps of a pattern that cannot be done because nothing they allow
        could run: every tool named is known not to be available, and every
        wildcard matches nothing the host has. Only steps that MUST be done
        (min_calls of one or more)."""
        out = []
        for i, step in enumerate(pattern.steps):
            if step.loop is not None or step.min_calls < 1 or not step.tools:
                continue
            states = {t: self._could_run(t) for t in step.tools}
            if all(v != "ok" for v in states.values()):
                out.append({"step": i + 1, "name": step.label(i),
                            "tools": states})
        return out

    def _refuse_if_unreachable(self, pattern: PatternDef, what: str) -> None:
        blocked_steps = self._unreachable_steps(pattern)
        if blocked_steps:
            names = sorted({t for b in blocked_steps for t in b["tools"]})
            raise refuse(
                "TOOLS_UNAVAILABLE",
                f"{what} cannot be completed now: step "
                f"{blocked_steps[0]['step']} ({blocked_steps[0]['name']}) must "
                f"be done, and none of its tools is available ({names})",
                steps=blocked_steps,
                hint="try again once the host reports these tools as "
                     "reachable; a different argument will not change this")

    def classify(self, canonical: str, policy: Policy | None = None) -> str:
        # Default = CURRENT policy: the advertised surface deliberately tracks
        # the latest policy (§17); session-pinned callers pass theirs.
        return (policy or self.policy).classification.classify(canonical)

    # -------------------------------------------------------- control plane

    def _control(self, tool: str, args: dict, reason: str | None,
                 session_id: str | None = None, execution_id: str | None = None) -> None:
        self._log_call(
            tool=f"stratigate.{tool}", kind="control", ok=True,
            session_id=session_id, execution_id=execution_id,
            args=args, reason=reason,
        )

    # ---- linkages: outside calls that fall due ---------------------------- #

    def _fire(self, trigger: str, args: dict, result: Any, ok: bool) -> list[DueCall]:
        """The calls a policy's linkages make due for one event, each recorded
        as owed. Matched on the policy the SESSION holds, in the order the
        policy declares them."""
        found = result if isinstance(result, dict) else {}
        execution_id = found.get("execution_id") or args.get("execution_id")
        ex = self._executions.get(execution_id) if isinstance(execution_id, str) else None
        session_id = (found.get("gate_session_id") or args.get("gate_session_id")
                      or (ex.session_id if ex else None))
        session = self._sessions.get(session_id) if isinstance(session_id, str) else None
        if session is None:
            session_id = None
        pol = self.policy_for(session) if session is not None else self.policy
        out: list[DueCall] = []
        for link in pol.linkages_for(trigger):
            if link.when == "ok" and not ok:
                continue
            sent = _own(build_arguments(link, args, result if ok else None))
            due = self._due_call(pol, link, trigger, sent, self._new_id("link"),
                                 session_id, ex.id if ex else None)
            row = dict(tool=f"stratigate.linkage:{link.name}", kind="control",
                       session_id=session_id, execution_id=due.execution_id)
            if due.undeliverable:
                # Nothing for the host to do: recorded as failed here.
                self._log_call(
                    **row, ok=False, verdict="link_done",
                    args={"link_id": due.id, "on": trigger,
                          "target": due.describe(), "sent": sent},
                    reason=f"linkage {link.name!r} on {trigger}: not sent",
                    error=due.undeliverable)
            else:
                self._log_call(
                    **row, ok=False, verdict="link_due",
                    args={"link_id": due.id, "on": trigger,
                          "target": due.describe(), "sent": sent},
                    reason=f"linkage {link.name!r} due on {trigger}")
                self._links[due.id] = due
            out.append(due)
        return out

    def _due_call(self, pol: Policy, link: Any, trigger: str, sent: dict,
                  link_id: str, session_id: str | None,
                  execution_id: str | None) -> DueCall:
        """Build the call as the host is to make it, or say why it cannot be
        made."""
        problem: str | None = None
        tool: str | None = None
        http: dict | None = None
        if link.call.mcp is not None:
            kind, tool = "mcp", link.call.mcp
            state = self.tool_state(tool)
            if state in ("missing", "no_source"):
                problem = (f"{tool} is not a tool this host has registered, "
                           "so the linkage cannot call it")
        else:
            kind, spec = "http", link.call.http
            url: str | None = None
            try:
                url = fill_url(spec.url, sent)
            except ValueError as exc:
                problem = str(exc)
            else:
                # Checked on the address as it will be requested.
                if not pol.outbound.allows(url):
                    problem = (f"the address {url!r} is not in "
                               "outbound.allowlist")
            http = {"method": spec.method, "url": url,
                    "headers": dict(spec.headers), "send": spec.send,
                    "timeout": spec.timeout}
        return DueCall(id=link_id, linkage=link.name, trigger=trigger,
                       kind=kind, arguments=sent, tool=tool, http=http,
                       on_error=link.on_error, session_id=session_id,
                       execution_id=execution_id, undeliverable=problem)

    def take_due(self) -> list[DueCall]:
        """The outside calls made due by the session call that just ran."""
        due, self._due_now = self._due_now, []
        return due

    def due_calls(self, session_id: str | None = None) -> list[DueCall]:
        """Every outside call that is owed and has not been reported, oldest
        first."""
        owed = [*self._links.values(),
                *(c["due"] for c in self._checks.values()),
                *self._approvals_due.values()]
        return [d for d in owed
                if session_id is None or d.session_id == session_id]

    # ---- http checks: an outside verdict on a tool's result ------------------ #

    def _open_checks(self, ctx: GateContext, result: Any) -> list[DueCall]:
        """The http checks a call that just succeeded owes. Each is recorded
        as awaited HERE, in the change that records the call, so there is no
        moment where the tool has run and what it gates is still open."""
        ex = ctx.execution
        pol = self._policy_for_ex(ex)
        out: list[DueCall] = []
        # Owed by the rules on the tool, and by the step the call was made
        # in. A check named by both is made once.
        owed: dict[str, list] = {}
        for rule_key, rule in pol.rules_for(ctx.tool):
            use = rule.http_check
            if use is not None:
                owed.setdefault(use.check, [f"rule {rule_key!r}", []])[1] \
                    .extend(use.gates)
        step = ex.pattern.steps[ctx.step_index]
        if step.http_check is not None:
            owed.setdefault(step.http_check,
                            [f"step {step.label(ctx.step_index)!r}", []])
        for name, (key, gates) in owed.items():
            spec = pol.http_checks.get(name)
            if spec is None:
                continue
            # What the model may see, and no more: the checker is outside.
            body: dict[str, Any] = {}
            if spec.send.tool:
                body["tool"] = ctx.tool
            if spec.send.args:
                shown = self.visible_args(ctx.tool, ctx.forward_args)
                body["args"] = (shown if spec.send.args is True else
                                {k: v for k, v in shown.items()
                                 if k in spec.send.args})
            if spec.send.result:
                body["result"] = self.visible_result(ex.session_id, ctx.tool,
                                                     result)
            if spec.send.session_goal:
                session = self._sessions.get(ex.session_id)
                body["session_goal"] = session.goal if session else None
            body = _own(body)
            check_id = self._new_id("check")
            problem = (None if pol.outbound.allows(spec.url) else
                       f"the address {spec.url!r} is not in outbound.allowlist")
            request = {"method": spec.method, "url": spec.url,
                       "headers": dict(spec.headers), "send": "json",
                       "timeout": spec.timeout}
            due = DueCall(
                id=check_id, linkage=name, trigger=ctx.tool, kind="http",
                arguments=body, check=ctx.tool,
                http=request,
                session_id=ex.session_id, execution_id=ex.id,
                undeliverable=problem)
            held = {"check_id": check_id, "check": name,
                    "for_tool": ctx.tool, "url": spec.url}
            if problem:
                # Nothing for the host to do: it is a failed verdict now.
                self._verdict(ex, ctx.tool, ctx.step_index, held, False,
                              None, problem, f"{key}: check {name!r} not sent")
            else:
                self._verdict(ex, ctx.tool, ctx.step_index, held, False,
                              {"verdict": "pending", "check_id": check_id},
                              None, f"{key}: check {name!r} awaited "
                                    f"from {spec.url}")
                self._checks[check_id] = {
                    "due": due, "spec": spec, "rule": key, "execution": ex,
                    "name": name, "gates": list(dict.fromkeys(gates)),
                    "step_index": ctx.step_index, "held": held}
            out.append(due)
        return out

    def _verdict(self, ex: ExecutionState, for_tool: str, step_index: int,
                 held: dict, passed: bool, result: Any, error: str | None,
                 reason: str) -> None:
        """One verdict record: in the call log, and held on the execution as
        evidence named "validate:<tool>"."""
        seq = self._log_call(
            tool=f"validate:{for_tool}", kind="validation", ok=passed,
            session_id=ex.session_id, execution_id=ex.id,
            step_index=step_index, args=held, reason=reason, result=result,
            error=error)
        ex.calls.append(RecordedCall(
            ts=self._clock(), tool=f"validate:{for_tool}",
            step_index=step_index, args=dict(held), reason=reason, ok=passed,
            kind="validation", result=result, error=error, seq=seq or 0))

    @staticmethod
    def _expect_met(reply: Any, expect: Any) -> tuple[bool, str | None]:
        values = collect_path(reply, expect.path)
        if not values:
            return False, f"the reply has nothing at {expect.path!r}"
        if expect.equals is not None:
            if any(_values_equal(v, expect.equals) for v in values):
                return True, None
            return False, (f"the reply's {expect.path} is "
                           f"{digest(values[0], 80)}, not {expect.equals!r}")
        if expect.contains is not None:
            if any(_value_contains(v, expect.contains) for v in values):
                return True, None
            return False, (f"the reply's {expect.path} does not contain "
                           f"{expect.contains!r}")
        return True, None

    def report_check(self, check_id: str, outcome: str, result: Any = None,
                     error: str | None = None) -> dict:
        """The host gives back the reply to an http check: succeeded (with
        the reply), failed or unknown. The ENGINE judges the reply against
        the policy's `expect`; a request that failed, or whose fate is not
        known, is a verdict that did not pass. Returns the verdict."""
        if outcome not in ("succeeded", "failed", "unknown"):
            raise HostError(
                "a check is reported as succeeded, failed or unknown; got "
                f"{outcome!r}")
        if check_id not in self._checks:
            raise HostError(
                f"no check {check_id!r} is awaited on this engine: it was "
                "already reported, or was never due")
        return self._report_check(
            check_id, outcome, _own(result) if outcome == "succeeded" else None,
            error)

    @_transition
    def _report_check(self, check_id: str, outcome: str, result: Any,
                      error: str | None) -> dict:
        held = self._checks[check_id]
        spec, due = held["spec"], held["due"]
        if outcome == "succeeded":
            passed, detail = self._expect_met(result, spec.expect)
        elif outcome == "unknown":
            passed, detail = False, ("outcome unknown: " + (
                error or "the host could not say whether the check was made"))
        else:
            passed, detail = False, error or "the check could not be made"
        self._verdict(held["execution"], due.check, held["step_index"],
                      held["held"], passed, result, detail,
                      f"{held['rule']}: check {held['name']!r} at {spec.url} "
                      f"{'passed' if passed else 'did not pass'}")
        del self._checks[check_id]
        verdict = {"check_id": check_id, "check": held["name"],
                   "for_tool": due.check,
                   "verdict": "pass" if passed else "fail",
                   "gates": held["gates"]}
        if detail:
            verdict["detail"] = detail
        return verdict

    def report_linkage(self, link_id: str, outcome: str, result: Any = None,
                       error: str | None = None) -> None:
        """The host says how an owed outside call went: succeeded, failed or
        unknown. Recorded, and the call is no longer owed. The result of a
        linkage is a record only: it earns no step and satisfies nothing."""
        if outcome not in ("succeeded", "failed", "unknown"):
            raise HostError(
                "a linkage is reported as succeeded, failed or unknown; got "
                f"{outcome!r}")
        due = self._links.get(link_id)
        if due is None:
            raise HostError(
                f"no outside call {link_id!r} is owed on this engine: it was "
                "already reported, or was never due")
        self._report_link(due, outcome, _own(result) if outcome == "succeeded" else None,
                          error)

    @_transition
    def _report_link(self, due: DueCall, outcome: str, result: Any,
                     error: str | None) -> None:
        if outcome == "unknown":
            error = f"outcome unknown: {error or 'the host could not say whether the call was made'}"
        self._log_call(
            tool=f"stratigate.linkage:{due.linkage}", kind="control",
            ok=outcome == "succeeded", verdict="link_done",
            session_id=due.session_id, execution_id=due.execution_id,
            args={"link_id": due.id, "on": due.trigger,
                  "target": due.describe(), "outcome": outcome},
            reason=f"linkage {due.linkage!r} on {due.trigger}: {outcome}",
            result=result, error=error)
        self._links.pop(due.id, None)

    @_transition
    def record_linkage(self, name: str, on_tool: str, target: str,
                       sent: dict, ok: bool, session_id: str | None = None,
                       execution_id: str | None = None, result: Any = None,
                       error: str | None = None) -> None:
        """Ledger a fired linkage (control-kind row) for provenance — the
        subsequent MCP/HTTP call a control transition triggered, the
        transformed args it sent, and whether it succeeded."""
        self._log_call(
            tool=f"stratigate.linkage:{name}", kind="control", ok=ok,
            session_id=session_id, execution_id=execution_id,
            args={"on": on_tool, "target": target, "sent": sent},
            reason=f"linkage {name!r} fired by {on_tool}",
            result=result if ok else None, error=error,
        )

    def _get_session(self, session_id: str) -> SessionState:
        session = self._sessions.get(session_id)
        if session is None:
            # Deliberately do NOT list other sessions here — a session_id is a
            # private capability; leaking ids would let one context take over
            # another's session.
            raise refuse(
                "UNKNOWN_SESSION",
                f"no session {session_id!r} (or it is not yours)",
                hint="use the gate_session_id you received from open_session, or "
                     "open_session(goal=..., reason=...) to start a new one",
            )
        return session

    def check_policy_read(self, policy_version: str | None) -> None:
        """The MCP surface's open_session precondition: the caller must hand
        back the `policy_version` get_policy gave it, proving it read the
        rules the session will pin (and that they have not since reloaded)."""
        hint = 'get_policy() -> open_session(..., policy_version="<its policy_version>")'
        if not (policy_version or "").strip():
            raise refuse(
                "POLICY_NOT_READ",
                "call get_policy before opening a session and pass its "
                "policy_version to open_session",
                next_call=next_call("read_policy"), hint=hint)
        if policy_version != self.policy_version_id:
            raise refuse(
                "POLICY_STALE",
                f"policy_version {policy_version!r} is not the policy in force "
                "(it has been reloaded since you read it); read it again",
                next_call=next_call("read_policy"), hint=hint)

    @_transition
    @_linkable('open_session')
    def open_session(self, goal: str, reason: str,
                     superflow: str | None = None, *,
                     policy_version: str | None = None) -> dict:
        if self.require_policy_read or policy_version is not None:
            self.check_policy_read(policy_version)
        if not goal.strip():
            raise refuse("BAD_REQUEST", "goal must be a non-empty description "
                                        "of what this session is trying to achieve")
        flow = self._lookup_superflow(self.policy, superflow) if superflow else None
        if self.policy.bootstrap is not None:
            # A session whose bootstrap cannot be done is not opened: it
            # could never get past it.
            self._refuse_if_unreachable(self.policy.bootstrap.as_pattern(),
                                        "the session's bootstrap")
        sid = self._unique_id("sess", self._sessions, "session")
        stage = flow.start_stage if flow else None
        cycle, stage_seq = (1, 1) if flow else (0, 0)
        # Pin the session to the policy version in force RIGHT NOW: it gates
        # through this exact version for its whole life; later reloads only
        # affect sessions opened after them (§17).
        session = SessionState(
            id=sid, goal=goal, policy_version_id=self.policy_version_id,
            superflow=flow.name if flow else None, stage=stage, cycle=cycle,
            stage_seq=stage_seq, open_reason=reason, created_ts=self._clock())
        self._save_session(session)
        self._sessions[sid] = session
        self._control("open_session",
                      {"goal": goal, **({"superflow": flow.name} if flow else {})},
                      reason, session_id=sid)
        out = {
            "gate_session_id": sid,
            "goal": goal,
            "policy_version": self.policy_version_id,
            "phase": "OPEN -> PLAN",
            "directive": "Session open. Now [PLAN] the first iteration: choose "
                         "a pattern with execute_pattern, or build one with "
                         "submit_plan. (Reuse the policy you already have; only "
                         "call get_policy if you have not seen it.)",
            "patterns_available": [p.name for p in self.policy.patterns],
            "next_call": next_call(
                "start_pattern", session_id=sid, pattern=ask("name"),
                intent=ask("what this iteration is for"), reason=ask("why")),
        }
        if flow is not None:
            out.update(self._bound_guidance(session, self.policy, flow))
        elif self.policy.superflows:
            out.update(self._unbound_guidance(session, self.policy))
        if self.policy.bootstrap is not None:
            out.update(self._start_bootstrap(session, self.policy, reason))
        return out

    # ------------------------------------------------------- bootstrap

    def _start_bootstrap(self, session: SessionState, pol: Policy,
                         reason: str) -> dict:
        """Open the session's bootstrap execution (policy `bootstrap`): no
        PLAN — the gate starts it — and no stage, cycle, or count."""
        pattern = pol.bootstrap.as_pattern()
        eid = self._unique_id("exec", self._executions, "execution")
        ex = ExecutionState(id=eid, session_id=session.id, pattern=pattern,
                            adhoc=False, intent="bootstrap", bootstrap=True,
                            open_reason=reason, created_ts=self._clock())
        self._save_execution(ex)
        session.executions.append(ex)
        self._executions[eid] = ex
        self._control("start_bootstrap", {}, reason, session_id=session.id,
                      execution_id=eid)
        allowed = self._allowed_now(ex)
        return {
            "phase": "OPEN -> BOOTSTRAP",
            "bootstrap": {"execution_id": eid, **pattern.render(),
                          "allowed_now": allowed},
            "directive": (
                "Session open. [BOOTSTRAP] first: this policy sets every "
                "session up before any work. Call the bootstrap's tools in "
                f"step order, passing {EXEC_ARG}=\"{eid}\" and a {REASON_ARG} "
                "with every call. There is no execute_pattern and no recount: "
                "the bootstrap closes itself when you start the first flow"
                + (" or declare a superflow" if pol.superflows else "")
                + ", and nothing else may start until it is complete. Its tools "
                "cannot be called after that."),
            "next_call": next_tool(allowed[0]["tools"], eid),
        }

    def _pending_bootstrap(self, session: SessionState,
                           what: str) -> ExecutionState | None:
        """The session's still-open bootstrap, once it is complete enough to
        close; refuses `what` while it is not. None when there is nothing to
        close (no bootstrap, or already closed)."""
        boot = session.bootstrap_execution()
        if boot is None or boot.status != "active":
            return None
        unmet = boot.first_unmet_step()
        if unmet is not None:
            step = boot.pattern.steps[unmet]
            raise refuse(
                "BOOTSTRAP_INCOMPLETE",
                f"{what} must wait for the session's bootstrap; its step "
                f"{step.label(unmet)!r} needs {step.min_calls} call(s) and has "
                f"{boot.step_call_count(unmet)}",
                bootstrap={"execution_id": boot.id,
                           "allowed_now": self._allowed_now(boot)},
                hint=f'call the bootstrap tools with {EXEC_ARG}="{boot.id}"')
        return boot

    def _close_bootstrap(self, boot: ExecutionState, reason: str,
                         why: str) -> dict:
        boot.status = "recounted"
        boot.summary = f"bootstrap complete ({why})"
        boot.decision = "close"
        self._end_execution(boot, reason)
        self._control("bootstrap_complete", {"why": why}, reason,
                      session_id=boot.session_id, execution_id=boot.id)
        return {"event": "bootstrap_complete",
                "gate_session_id": boot.session_id, "execution_id": boot.id}

    # -------------------------------------------------------- finalize

    @_transition
    @_linkable('finalize_session')
    def finalize_session(self, session_id: str, reason: str) -> dict:
        """Open the session's finalize (policy `finalize`): the calls that
        finish its work, after the last flow and before close_session. No
        flow may start once it is open; close_session completes it."""
        session = self._get_session(session_id)
        if session.status == "closed":
            raise refuse("SESSION_CLOSED",
                         f"session {session_id} is closed; open a new one",
                         next_call=next_call(
                             "open_session", goal=ask(), reason=ask(),
                             policy_version=ask("the policy version in force")))
        if not (reason or "").strip():
            raise refuse("MISSING_REASON",
                         "a non-empty reason is required (recorded for provenance)")
        pol = self.policy_for(session)      # the session's pinned policy (§17)
        if pol.finalize is None:
            raise refuse(
                "NO_FINALIZE",
                "this policy has no finalize; close the session directly",
                next_call=next_call("close_session", session_id=session.id,
                                    reason=ask()))
        fin = session.finalize_execution()
        if fin is not None:                 # idempotent: hand back the same one
            return {"gate_session_id": session.id, "phase": "FINALIZE",
                    **self._finalize_guidance(session, fin)}
        self._refuse_if_work_open(session, "finalize_session")
        # Before anything is changed: a finalize that cannot be done is not
        # opened, so the session is not left stuck in it.
        self._refuse_if_unreachable(pol.finalize.as_pattern(),
                                    "the session's finalize")
        boot = self._pending_bootstrap(session, "finalize_session")
        transitions = ([self._close_bootstrap(boot, reason, "session finalizing")]
                       if boot is not None else [])
        pattern = pol.finalize.as_pattern()
        eid = self._unique_id("exec", self._executions, "execution")
        fin = ExecutionState(id=eid, session_id=session.id, pattern=pattern,
                             adhoc=False, intent="finalize", finalize=True,
                             open_reason=reason, created_ts=self._clock())
        self._save_execution(fin)
        session.executions.append(fin)
        self._executions[eid] = fin
        self._control("finalize_session", {}, reason, session_id=session.id,
                      execution_id=eid)
        out = {"gate_session_id": session.id, "phase": "PLAN -> FINALIZE",
               **self._finalize_guidance(session, fin)}
        if transitions:
            out["transitions"] = transitions
        return out

    def _finalize_guidance(self, session: SessionState,
                           fin: ExecutionState) -> dict:
        allowed = self._allowed_now(fin)
        out = {
            "finalize": {"execution_id": fin.id, **fin.pattern.render(),
                         "complete_enough": fin.first_unmet_step() is None,
                         "allowed_now": allowed},
            "directive": (
                "[FINALIZE]: finish the session's work. Call the finalize "
                f"tools in step order, passing {EXEC_ARG}=\"{fin.id}\" and a "
                f"{REASON_ARG} with every call. There is no recount, and no "
                "flow may start now: close_session completes the finalize, "
                "and is refused until its steps are met."),
        }
        out["next_call"] = (
            next_tool(allowed[0]["tools"], fin.id) if allowed else
            next_call("close_session", session_id=session.id, reason=ask()))
        return out

    def _refuse_if_finalizing(self, session: SessionState, what: str) -> None:
        fin = session.finalize_execution()
        if fin is not None:
            raise refuse(
                "SESSION_FINALIZING",
                f"{what} is refused: session {session.id} is finalizing "
                f"({fin.id}) and no flow may start after finalize_session",
                hint=f'call the finalize tools with {EXEC_ARG}="{fin.id}", '
                     "then close_session",
                next_call=next_call("close_session", session_id=session.id,
                                    reason=ask()))

    def _refuse_if_work_open(self, session: SessionState, what: str) -> None:
        """finalize_session needs every flow done: none running, waiting on
        a nested loop, or suspended."""
        open_ex = (session.active_execution()
                   or next((ex for ex in session.executions
                            if ex.status == "looping"), None)
                   or next(iter(session.suspended_executions()), None))
        if open_ex is not None:
            raise refuse(
                "ACTIVE_EXECUTION_EXISTS",
                f"{what} must wait: execution {open_ex.id} is still "
                f"{open_ex.status}; recount it first",
                next_call=next_call("recount", execution_id=open_ex.id,
                                    summary=ask("what happened"),
                                    decision="close", reason=ask("why")))

    def _close_finalize(self, fin: ExecutionState, reason: str,
                        complete: bool) -> dict | None:
        """End the finalize at close_session. Returns the finalize_complete
        event, or None when close_session(force=true) cut it short."""
        fin.status = "recounted"
        fin.summary = ("finalize complete" if complete else
                       "finalize abandoned by close_session(force=true)")
        fin.decision = "close" if complete else "abandon"
        self._end_execution(fin, reason)
        if not complete:
            return None
        self._control("finalize_complete", {}, reason,
                      session_id=fin.session_id, execution_id=fin.id)
        return {"event": "finalize_complete",
                "gate_session_id": fin.session_id, "execution_id": fin.id}

    @staticmethod
    def _finalize_status(session: SessionState, pol: Policy) -> str | None:
        """not_started | open | complete | abandoned | skipped — None when the
        policy has no finalize and the session never ran one."""
        fin = session.finalize_execution()
        if fin is None:
            if pol.finalize is None:
                return None
            return "skipped" if session.status == "closed" else "not_started"
        if fin.status == "active":
            return "open"
        return "complete" if fin.decision == "close" else "abandoned"

    def _close_call(self, session: SessionState, pol: Policy) -> dict:
        """What ends a session under `pol`: finalize_session when the policy
        finalizes and the session has not started it, else close_session."""
        if pol.finalize is not None and session.finalize_execution() is None:
            return next_call("finalize_session", session_id=session.id,
                             reason=ask())
        return next_call("close_session", session_id=session.id, reason=ask())

    @_transition
    @_linkable('declare_superflow')
    def declare_superflow(self, session_id: str, superflow: str,
                          reason: str) -> dict:
        """Bind an open session to a superflow after open_session (and, by
        then, get_policy) — before its first iteration. Once bound, or once
        any iteration has started, a session's superflow is fixed."""
        session = self._get_session(session_id)
        if session.status == "closed":
            raise refuse("SESSION_CLOSED",
                         f"session {session_id} is closed; open a new one",
                         next_call=next_call(
                             "open_session", goal=ask(), reason=ask(),
                             policy_version=ask("the policy version in force")))
        if not (reason or "").strip():
            raise refuse("MISSING_REASON",
                         "a non-empty reason is required (recorded for provenance)")
        pol = self.policy_for(session)      # the session's pinned policy (§17)
        flow = self._lookup_superflow(pol, superflow)
        self._refuse_if_finalizing(session, "declare_superflow")
        boot = self._pending_bootstrap(session, "declare_superflow")
        self._check_unbound(session, pol)
        transitions = ([self._close_bootstrap(boot, reason, "superflow declared")]
                       if boot is not None else [])
        self._bind_superflow(session, flow)
        self._control("declare_superflow", {"superflow": flow.name}, reason,
                      session_id=session.id)
        out = {"gate_session_id": session.id, "phase": "DECLARE -> PLAN",
               **self._bound_guidance(session, pol, flow)}
        if transitions:
            out["transitions"] = transitions
        return out

    def _lookup_superflow(self, pol: Policy, name: str) -> SuperflowDef:
        flow = pol.superflow(name)
        if flow is None:
            raise refuse(
                "UNKNOWN_SUPERFLOW", f"no superflow named {name!r}",
                superflows_available=[f.name for f in pol.superflows],
                hint="call get_policy() for the superflow definitions, or "
                     "run the session without one")
        return flow

    def _check_unbound(self, session: SessionState, pol: Policy) -> None:
        if session.superflow is not None:
            raise refuse(
                "SUPERFLOW_LOCKED",
                f"session {session.id} already follows superflow "
                f"{session.superflow!r}; a session's superflow cannot change",
                superflow=self._superflow_status(session, pol))
        if session.flows():
            raise refuse(
                "SUPERFLOW_LOCKED",
                f"session {session.id} has already run "
                f"{len(session.flows())} iteration(s) without a superflow; "
                "declare one before the first iteration, or open a new session",
                next_call=next_call(
                    "open_session", goal=ask(), reason=ask(),
                    policy_version=ask("the policy version in force")))

    @staticmethod
    def _place_on_superflow(session: SessionState,
                            flow: SuperflowDef | None) -> None:
        """Set (or, with None, clear) a session's in-memory superflow position
        at the start of cycle 1. _bind_superflow also persists it."""
        session.superflow = flow.name if flow else None
        session.stage = flow.start_stage if flow else None
        session.cycle = session.stage_seq = 1 if flow else 0

    def _bind_superflow(self, session: SessionState, flow: SuperflowDef) -> None:
        self._place_on_superflow(session, flow)
        self._save_session(session)

    def _first_iteration_superflow(self, session: SessionState,
                                   pol: Policy) -> SuperflowDef | None:
        """For a top-level iteration of a session on no superflow: the
        policy's default superflow when this is the session's first iteration;
        a refusal when the policy requires one and none was declared."""
        if session.superflow is not None:
            return None
        rules = pol.sessions
        if session.flows():
            # Ran free from the start (a pre-`sessions` session, or none was
            # declared in time); position accounting cannot begin mid-way.
            return None
        if rules.default_superflow is not None:
            return pol.superflow(rules.default_superflow)
        if rules.require_superflow:
            names = [f.name for f in pol.superflows]
            raise refuse(
                "SUPERFLOW_REQUIRED",
                "this policy requires every session to follow a superflow; "
                "declare one before the first iteration",
                superflows_available=names,
                next_call=next_call(
                    "declare_superflow", session_id=session.id,
                    superflow=ask("one of the superflows", one_of=names),
                    reason=ask()))
        return None

    def _bound_guidance(self, session: SessionState, pol: Policy,
                        flow: SuperflowDef) -> dict:
        """What a session just bound to `flow` should do next."""
        first = flow.stage(session.stage)
        status = self._superflow_status(session, pol)
        directive = (
            f"Session follows superflow {flow.name!r}, at stage "
            f"{first.name!r} (cycle {session.cycle}). [PLAN] its "
            f"first iteration with execute_pattern, choosing one of "
            f"{first.patterns}. The superflow decides which patterns may run "
            "when; each response's `superflow` block says what is allowed next.")
        if first.adhoc.allow and pol.adhoc_plans.enabled:
            directive += (" This stage also runs ad-hoc plans via submit_plan"
                          + (f": {first.adhoc.guidance}" if first.adhoc.guidance
                             else "."))
        return {
            "superflow": status,
            "patterns_available": list(first.patterns),
            "directive": directive,
            "next_call": next_call(
                "start_pattern", session_id=session.id,
                pattern=ask("one of the stage's patterns",
                            one_of=first.patterns),
                intent=ask(), reason=ask()),
        }

    def _unbound_guidance(self, session: SessionState, pol: Policy) -> dict:
        """An open session not (yet) on a superflow, in a policy that has
        some: say whether declaring one is optional, defaulted or required."""
        rules = pol.sessions
        names = [f.name for f in pol.superflows]
        declare = next_call("declare_superflow", session_id=session.id,
                            superflow=ask("one of the superflows", one_of=names),
                            reason=ask())
        if rules.default_superflow is not None:
            return {"superflows_available": names, "directive": (
                f"Session open. [DECLARE] a superflow with declare_superflow "
                f"before the first iteration, or it will follow the policy's "
                f"default, {rules.default_superflow!r}. Then [PLAN].")}
        if rules.require_superflow:
            return {"superflows_available": names, "next_call": declare,
                    "directive": (
                        "Session open. This policy requires a superflow: "
                        "[DECLARE] one with declare_superflow before the first "
                        "iteration — execute_pattern and submit_plan are "
                        "refused until you do. Then [PLAN].")}
        return {"superflows_available": names}

    @_transition
    @_linkable('close_session')
    def close_session(self, session_id: str, reason: str, force: bool = False) -> dict:
        session = self._get_session(session_id)
        if session.status == "closed":
            return {"gate_session_id": session_id, "status": "closed",
                    "note": "session was already closed (close_session is idempotent)"}
        open_calls = [a for other in session.executions for a in other.running]
        if open_calls and not force:
            raise refuse(
                "CALL_IN_PROGRESS",
                f"session {session_id} has {len(open_calls)} call(s) let through "
                "and not finished: "
                + ", ".join(f"{a.tool} ({a.id})" for a in open_calls),
                hint="wait for them to finish, or pass force=true: each is then "
                     "recorded as outcome unknown",
                open_calls=[{"id": a.id, "tool": a.tool} for a in open_calls])
        for a in open_calls:
            # Forced: nobody will report these now. Record that the outcome is
            # not known, so a late report cannot change a closed session.
            self.settle_open(a.id, "unknown",
                             "the session was closed while this call was running")
        active = session.active_execution()
        if active is not None and not force:
            raise refuse(
                "ACTIVE_EXECUTION_EXISTS",
                f"execution {active.id} is still active; recount it before "
                "closing the session (or pass force=true to abandon it)",
                next_call=next_call("recount", execution_id=active.id,
                                    summary=ask("what happened"),
                                    decision="close", reason=ask("why")),
            )
        suspended = session.suspended_executions()
        if suspended and not force:
            ids = ", ".join(ex.id for ex in suspended)
            raise refuse(
                "SUSPENDED_EXECUTIONS_EXIST",
                f"session has suspended execution(s) {ids}; resume and recount "
                "them, or pass force=true to abandon them",
                next_call=next_call("resume", execution_id=suspended[0].id,
                                    reason=ask()),
            )
        looping = [ex for ex in session.executions if ex.status == "looping"]
        if looping and not force:
            # Between iterations: the loop's parent is still mid-pattern.
            frame = looping[-1]
            raise refuse(
                "ACTIVE_EXECUTION_EXISTS",
                f"execution {frame.id} is waiting on its nested loop; recount "
                "it before closing the session (or pass force=true to abandon it)",
                next_call=next_call("recount", execution_id=frame.id,
                                    summary=ask("what happened"),
                                    decision="close", reason=ask("why")),
            )
        pol = self.policy_for(session)
        fin = session.finalize_execution()
        if pol.finalize is not None and not force:
            if fin is None:
                raise refuse(
                    "FINALIZE_REQUIRED",
                    "this policy finalizes every session: call finalize_session "
                    "and its tools before closing (or pass force=true to close "
                    "without it, recorded as never finalized)",
                    finalize=pol.finalize.as_pattern().render(),
                    next_call=self._close_call(session, pol))
            unmet = fin.first_unmet_step()
            if unmet is not None:
                step = fin.pattern.steps[unmet]
                raise refuse(
                    "FINALIZE_INCOMPLETE",
                    f"close_session must wait for the session's finalize; its "
                    f"step {step.label(unmet)!r} needs {step.min_calls} call(s) "
                    f"and has {fin.step_call_count(unmet)} (or pass force=true "
                    "to close without it)",
                    finalize={"execution_id": fin.id,
                              "allowed_now": self._allowed_now(fin)},
                    hint=f'call the finalize tools with {EXEC_ARG}="{fin.id}"')
        transitions = []
        boot = session.bootstrap_execution()
        if boot is not None and boot.status == "active":
            self._close_bootstrap(boot, reason, "session closed")
        if fin is not None and fin.status == "active":
            event = self._close_finalize(fin, reason,
                                         complete=fin.first_unmet_step() is None)
            transitions += [event] if event else []
        elif pol.finalize is not None and fin is None:
            self._control("finalize_skipped", {}, reason, session_id=session_id)
        for ex in ([active] if active is not None else []) + suspended + looping:
            ex.status = "recounted"
            ex.summary = ex.summary or "abandoned by close_session(force=true)"
            ex.decision = "close"
            ex.resume_note = None
            self._end_execution(ex, reason)
        session.status = "closed"
        session.closed_ts = self._clock()
        session.close_reason = reason
        self._save_session(session)
        self._control("close_session", {}, reason, session_id=session_id)
        out = {
            "gate_session_id": session_id,
            "status": "closed",
            "goal": session.goal,
            "iterations_completed": len(session.flows()),
            # where the full record is to be had, as a call
            "provenance": next_call("ledger", session_id=session_id),
        }
        if (finalized := self._finalize_status(session, pol)) is not None:
            out["finalize"] = finalized
        if transitions:
            out["transitions"] = transitions
        return out

    @_transition
    @_linkable()
    def start_execution(
        self,
        session_id: str,
        reason: str,
        intent: str = "",
        pattern_name: str | None = None,
        plan_steps: list[dict] | None = None,
        parent_execution_id: str | None = None,
        stage: str | None = None,
        plan_token: str | None = None,
    ) -> dict:
        session = self._get_session(session_id)
        plan_warnings: list = []
        if plan_steps is not None and pattern_name is None and (
                self.require_plan_schema or plan_token is not None):
            # A plan is accepted only from a caller that has asked what a
            # plan may contain under this session's policy.
            if not (plan_token or "").strip():
                raise refuse(
                    "PLAN_SCHEMA_NOT_READ",
                    "ask for the plan schema before submitting a plan, and "
                    "pass the plan_token it returns",
                    next_call=next_call("plan_schema", session_id=session_id))
            if plan_token != self._plan_token(session):
                raise refuse(
                    "PLAN_SCHEMA_STALE",
                    "that plan_token is not the one for this session and its "
                    "policy; ask for the plan schema again",
                    next_call=next_call("plan_schema", session_id=session_id))
            if not self._schema_was_asked(session):
                # The right token, but no request on record: it was worked
                # out or carried over, not obtained by asking.
                raise refuse(
                    "PLAN_SCHEMA_NOT_READ",
                    "the plan schema has not been asked for in this session "
                    "under its present policy; ask for it, then submit",
                    next_call=next_call("plan_schema", session_id=session_id))
        if session.status == "closed":
            raise refuse("SESSION_CLOSED",
                         f"session {session_id} is closed; open a new one",
                         next_call=next_call(
                             "open_session", goal=ask(), reason=ask(),
                             policy_version=ask("the policy version in force")))
        active = session.active_execution()
        # The one exception to one-active: the active execution opening its
        # OWN loop step — it goes to `looping` as the child starts.
        if active is not None and active.id != parent_execution_id:
            nested = any(s.loop is not None and pattern_name in s.loop.patterns
                         for s in active.pattern.steps[active.current_step:])
            raise refuse(
                "ACTIVE_EXECUTION_EXISTS",
                f"execution {active.id} ({active.pattern.name}) is still active; "
                "finish it with recount before starting another",
                hint=(f"to run {pattern_name!r} as a nested iteration of its "
                      f'loop, pass parent_execution_id="{active.id}"')
                if nested else None,
                next_call=next_call("recount", execution_id=active.id,
                                    summary=ask(), decision="continue",
                                    reason=ask()),
            )
        pol = self.policy_for(session)      # the session's pinned policy (§17)
        what = "submit_plan" if pattern_name is None else "execute_pattern"
        self._refuse_if_finalizing(session, what)
        boot = self._pending_bootstrap(session, what)
        limit = pol.max_executions_per_session
        if limit is not None and len(session.flows()) >= limit:
            raise refuse(
                "SESSION_LIMIT",
                f"this session has used all {limit} allowed executions; "
                "close it and justify a new session if more work is required",
            )
        if not (reason or "").strip():
            raise refuse("MISSING_REASON",
                         "a non-empty reason is required (recorded for provenance)")

        if pattern_name is not None:
            pattern = pol.pattern(pattern_name)
            if pattern is None:
                raise refuse(
                    "UNKNOWN_PATTERN",
                    f"no pattern named {pattern_name!r}",
                    patterns_available=[p.name for p in pol.patterns],
                    hint="call get_policy() for full pattern definitions, or "
                         "submit_plan(...) to build an ad-hoc pattern",
                )
            adhoc = False
        else:
            try:
                # Validated against the policy's rules for plans, then held to
                # the SAME checks a named pattern gets when a policy loads.
                pattern, plan_warnings = lint_plan(pol, plan_steps or [])
                if self._sources is not None:
                    unknown = sorted({t for step in pattern.steps
                                      for t in step.tools
                                      if self.tool_state(t) != "ok"
                                      and self.tool_state(t) != "down"})
                    if unknown:
                        raise PolicyError(
                            f"the plan uses {unknown}, which this host has "
                            "not listed among its tools; a plan uses only the "
                            "tools the plan schema offers")
            except PolicyError as exc:
                raise refuse("PLAN_REJECTED", str(exc),
                             adhoc_rules=pol.adhoc_plans.model_dump(),
                             next_call=next_call("plan_schema",
                                                 session_id=session_id))
            adhoc = True

        # A pattern with a step that must be done, whose every tool is known
        # not to be available, cannot be completed. Say so now, not halfway
        # through it.
        self._refuse_if_unreachable(
            pattern, "the plan" if adhoc else f"pattern {pattern.name!r}")

        # ---- where does this iteration run? Every check happens BEFORE any
        # state moves, so a refused start leaves loop and superflow untouched.
        parent = self._loop_parent(session, parent_execution_id)
        flow_move: dict | None = None
        default: SuperflowDef | None = None
        if parent is not None:
            if stage:
                raise refuse("BAD_REQUEST",
                             "`stage` chooses a superflow stage for a top-level "
                             "iteration; a loop iteration runs at its parent's "
                             "stage — drop it")
            loop_step = self._loop_admit(parent, pattern, adhoc, pol)
        else:
            # A session the policy defaults onto a superflow is placed on it
            # tentatively: if this start is refused, it stays unbound.
            default = self._first_iteration_superflow(session, pol)
            if default is not None:
                self._place_on_superflow(session, default)
            try:
                flow_move = self._superflow_admit(session, pol, pattern, adhoc,
                                                  stage)
                if adhoc and flow_move is not None:
                    flow, _ = self._flow(session, pol)
                    target = flow.stage(flow_move["stage"])
                    try:
                        pol.check_stage_plan(pattern, target)
                    except PolicyError as exc:
                        raise refuse("PLAN_REJECTED", str(exc),
                                     adhoc_rules=pol.adhoc_plans.model_dump(),
                                     stage_adhoc=target.adhoc.render())
            except Refused:
                if default is not None:
                    self._place_on_superflow(session, None)
                raise
            if default is not None:
                self._bind_superflow(session, default)
                self._control("declare_superflow",
                              {"superflow": default.name, "defaulted": True},
                              reason, session_id=session.id)

        transitions: list[dict] = []
        if boot is not None:                # admitted: the bootstrap is over
            transitions.append(self._close_bootstrap(boot, reason,
                                                     "first flow started"))
        if flow_move is not None and flow_move["move"] != "stay":
            transitions.extend(self._enter_stage(session, pol, flow_move, reason))
        if parent is not None and parent.status == "active":
            transitions.append(self._enter_loop(parent, loop_step, reason))

        eid = self._unique_id("exec", self._executions, "execution")
        if parent is not None:
            position = dict(parent_id=parent.id, parent_step=parent.current_step,
                            depth=parent.depth + 1, stage=parent.stage,
                            cycle=parent.cycle, stage_seq=parent.stage_seq)
        elif session.superflow:
            position = dict(stage=session.stage, cycle=session.cycle,
                            stage_seq=session.stage_seq)
        else:
            position = {}
        ex = ExecutionState(id=eid, session_id=session_id, pattern=pattern,
                            adhoc=adhoc, intent=intent, open_reason=reason,
                            created_ts=self._clock(), **position)
        self._save_execution(ex)
        session.executions.append(ex)
        self._executions[eid] = ex
        if parent is not None:
            parent.children.append(ex)
        self._control("start_execution",
                      {"pattern": pattern.name, "intent": intent, "adhoc": adhoc,
                       **({"parent_execution_id": parent.id} if parent else {}),
                       **({"stage": ex.stage, "cycle": ex.cycle}
                          if ex.stage else {})},
                      reason, session_id=session_id, execution_id=eid)
        out = {
            "execution_id": eid,
            "gate_session_id": session_id,
            "pattern": pattern.render(),
            "iteration": len(session.flows()),
            "phase": "PLAN -> ACT",
            "directive": "[PLAN] set. Now [ACT]: call the upstream tools in "
                         f"pattern order, passing {EXEC_ARG}=\"{eid}\" and a "
                         f"{REASON_ARG} with EVERY call (plus each tool's own "
                         "args). When this iteration's work is done, [REFLECT] "
                         "by calling recount.",
            "allowed_now": self._allowed_now(ex),
        }
        if plan_warnings:
            # The plan was accepted; these are things about it worth knowing.
            out["plan_warnings"] = [{"code": w.code, "message": w.message}
                                    for w in plan_warnings]
        if parent is not None:
            out["loop"] = self._loop_status(parent)
            out["directive"] += (
                f" This is a NESTED iteration inside execution {parent.id}'s "
                "loop: recount it with decision=\"continue\" for another "
                "iteration, or decision=\"close\" to end the loop and return "
                "to the parent.")
        if session.superflow and parent is None:
            out["superflow"] = self._superflow_status(session, pol)
            if default is not None:
                out["superflow"]["defaulted"] = True
        if transitions:
            out["transitions"] = transitions
        return out

    # ------------------------------------------------- nested loops (0006)

    def _loop_parent(self, session: SessionState,
                     parent_execution_id: str | None) -> ExecutionState | None:
        """Which execution's loop a new iteration belongs to: the one named,
        else the open frame (a loop between iterations), else None (a
        top-level iteration)."""
        if not parent_execution_id:
            return session.open_frame()
        parent = self._executions.get(parent_execution_id)
        if parent is None or parent.session_id != session.id:
            raise refuse("UNKNOWN_EXECUTION",
                         f"no execution {parent_execution_id!r} in this session",
                         hint="parent_execution_id names the execution whose "
                              "loop step this iteration runs in")
        if parent.status == "looping" and any(
                ch.status in ("active", "looping") for ch in parent.children):
            raise refuse("LOOP_NOT_HERE",
                         f"execution {parent.id}'s loop already has a running "
                         "iteration; finish it with recount first")
        if parent.status not in ("active", "looping"):
            raise refuse("LOOP_NOT_HERE",
                         f"execution {parent.id} is {parent.status}; only an "
                         "active execution can enter its loop step")
        return parent

    def _loop_admit(self, parent: ExecutionState, pattern: PatternDef,
                    adhoc: bool, pol: Policy) -> int:
        """Validate a new iteration of `parent`'s loop; returns the loop step
        index. Raises (without changing state) when it may not run."""
        if adhoc:
            raise refuse("LOOP_NOT_HERE",
                         "a loop iteration must be one of the loop's named "
                         "patterns; ad-hoc plans cannot run inside a loop",
                         loop=self._loop_status(parent) if parent.status == "looping"
                         else None)
        if parent.depth + 1 > pol.max_loop_depth:
            raise refuse("LOOP_DEPTH_EXCEEDED",
                         f"a loop iteration here would run at depth "
                         f"{parent.depth + 1}; max_loop_depth is "
                         f"{pol.max_loop_depth}")
        steps = parent.pattern.steps
        if parent.status == "looping":       # next iteration of an open loop
            j = parent.current_step
            loop = steps[j].loop
            if pattern.name not in loop.patterns:
                raise refuse("LOOP_NOT_HERE",
                             f"execution {parent.id}'s loop at step {j + 1} "
                             f"({steps[j].label(j)}) runs {loop.patterns}, not "
                             f"{pattern.name!r}",
                             loop=self._loop_status(parent))
            return j
        blocker: tuple[str, str] | None = None
        for j in range(parent.current_step, len(steps)):
            step = steps[j]
            if step.loop is None or pattern.name not in step.loop.patterns:
                continue
            unmet = [k for k in range(parent.current_step, j)
                     if parent.step_call_count(k) < steps[k].min_calls]
            if unmet:
                k = unmet[0]
                blocker = blocker or ("STEP_UNMET", (
                    f"the loop at step {j + 1} ({step.label(j)}) is not reached "
                    f"yet: step {k + 1} ({steps[k].label(k)}) still needs "
                    f"{self._step_need(parent, k)}"))
                continue
            if step.max_calls is not None and \
                    parent.loop_started(j) >= step.max_calls:
                blocker = blocker or ("LOOP_NOT_HERE", (
                    f"the loop at step {j + 1} ({step.label(j)}) has used all "
                    f"{step.max_calls} of its iterations"))
                continue
            for clause in step.requires:
                ok, detail = self._clause_satisfied(parent, clause, {})
                if not ok:
                    raise refuse(
                        "PREREQ_UNMET",
                        f"the loop at step {j + 1} ({step.label(j)}) requires "
                        f"{clause.describe()} before it starts: {detail}",
                        allowed_now=self._allowed_now(parent),
                        source={"kind": "step", "pattern": parent.pattern.name,
                                "step": step.label(j), "index": j + 1})
            return j
        if blocker is not None:
            raise refuse(blocker[0], blocker[1],
                         allowed_now=self._allowed_now(parent))
        loops = [{"step": j + 1, "name": s.label(j), "patterns": s.loop.patterns}
                 for j, s in enumerate(steps)
                 if s.loop is not None and j >= parent.current_step]
        raise refuse("LOOP_NOT_HERE",
                     f"execution {parent.id} ({parent.pattern.name!r}) has no "
                     f"loop step from step {parent.current_step + 1} on that "
                     f"runs {pattern.name!r}",
                     loops_ahead=loops or None)

    def _enter_loop(self, parent: ExecutionState, step_index: int,
                    reason: str) -> dict:
        parent.status = "looping"
        parent.current_step = step_index
        self._save_execution(parent)
        step = parent.pattern.steps[step_index]
        self._control("loop_enter",
                      {"step": step_index + 1, "name": step.label(step_index)},
                      reason, session_id=parent.session_id,
                      execution_id=parent.id)
        return {"event": "loop_enter", "gate_session_id": parent.session_id,
                "execution_id": parent.id, "step": step_index + 1,
                "step_name": step.label(step_index), "depth": parent.depth + 1}

    def _exit_loop(self, parent: ExecutionState, reason: str,
                   why: str) -> dict:
        parent.status = "active"
        self._save_execution(parent)
        j = parent.current_step
        step = parent.pattern.steps[j]
        counted = parent.step_call_count(j)
        self._control("loop_exit",
                      {"step": j + 1, "name": step.label(j), "why": why,
                       "iterations_counted": counted,
                       "iterations_started": parent.loop_started(j)},
                      reason, session_id=parent.session_id,
                      execution_id=parent.id)
        return {"event": "loop_exit", "gate_session_id": parent.session_id,
                "execution_id": parent.id, "step": j + 1,
                "step_name": step.label(j), "why": why,
                "iterations_counted": counted,
                "loop_satisfied": counted >= step.min_calls}

    def _loop_status(self, parent: ExecutionState) -> dict:
        """Where a parent's loop stands — returned with every iteration."""
        j = parent.current_step
        step = parent.pattern.steps[j]
        counted = parent.step_call_count(j)
        started = parent.loop_started(j)
        out: dict[str, Any] = {
            "parent_execution_id": parent.id,
            "parent_pattern": parent.pattern.name,
            "step": j + 1,
            "step_name": step.label(j),
            "patterns": step.loop.patterns if step.loop else [],
            "iterations_counted": counted,
            "iterations_started": started,
            "min": step.min_calls,
            "max": step.max_calls,
            "satisfied": counted >= step.min_calls,
            "open": parent.status == "looping",
        }
        if step.loop is not None:
            out["counts"] = ("satisfied iterations only"
                             if step.loop.count == "satisfied" else
                             "every recounted iteration")
        return out

    # --------------------------------------------------- superflows (0006)

    def _flow(self, session: SessionState,
              pol: Policy) -> tuple[SuperflowDef, StageDef] | None:
        if not session.superflow:
            return None
        flow = pol.superflow(session.superflow)
        if flow is None or flow.stage(session.stage or "") is None:
            # Impossible through the API (validated at open, policy pinned);
            # an operator repin onto a policy without this flow would land here.
            raise refuse("UNKNOWN_SUPERFLOW",
                         f"this session's superflow {session.superflow!r} (stage "
                         f"{session.stage!r}) is not in its policy version",
                         hint="close this session and open a new one")
        return flow, flow.stage(session.stage)

    def _superflow_admit(self, session: SessionState, pol: Policy,
                         pattern: PatternDef, adhoc: bool,
                         stage_arg: str | None) -> dict | None:
        """Decide where a top-level iteration of a superflow session runs:
        {"move": "stay" | "advance" | "cycle", "stage": name}. Raises (without
        changing state) when the superflow does not allow `pattern` now."""
        found = self._flow(session, pol)
        if found is None:
            if stage_arg:
                raise refuse("BAD_REQUEST",
                             "`stage` applies only to sessions opened with a "
                             "superflow — drop it")
            return None
        flow, cur = found
        status = self._superflow_status(session, pol)
        started = len(session.stage_executions())
        room = cur.iterations.max is None or started < cur.iterations.max
        stay_ok = cur.runs(pattern.name, adhoc) and room
        complete = status["stage_complete"]
        options: list[dict] = []
        if stay_ok:
            options.append({"move": "stay", "stage": cur.name})
        for nxt in cur.next:
            if flow.stage(nxt).runs(pattern.name, adhoc) \
                    and (complete or not flow.strict):
                move = "cycle" if nxt == flow.start_stage else "advance"
                options.append({"move": move, "stage": nxt})

        if stage_arg:
            chosen = [o for o in options if o["stage"] == stage_arg]
            if stage_arg == cur.name and stay_ok:
                chosen = [{"move": "stay", "stage": cur.name}]
            if not chosen:
                self._refuse_stage(flow, cur, pattern, adhoc, status, room,
                                   stage_arg)
            options = chosen[:1]
        if not options:
            self._refuse_stage(flow, cur, pattern, adhoc, status, room, None)
        if adhoc and len(options) > 1:
            # Offer only the stages this plan actually fits; a retry that is
            # already known to fail is not a choice.
            fitting = []
            for option in options:
                try:
                    pol.check_stage_plan(pattern, flow.stage(option["stage"]))
                    fitting.append(option)
                except PolicyError:
                    pass
            if fitting:
                options = fitting
        if len(options) > 1:
            what = "an ad-hoc plan" if adhoc else repr(pattern.name)
            raise refuse(
                "STAGE_AMBIGUOUS",
                f"{what} could run in more than one stage now: "
                f"{[o['stage'] for o in options]}; pass stage=<name> to choose",
                next_calls=[
                    next_call("submit_plan", session_id=session.id,
                              steps=ask("the plan's steps"), stage=o["stage"],
                              plan_token=self._plan_token(session),
                              intent=ask(), reason=ask()) if adhoc else
                    next_call("start_pattern", session_id=session.id,
                              pattern=pattern.name, stage=o["stage"],
                              intent=ask(), reason=ask()) for o in options],
                superflow=status)
        move = options[0]
        if move["move"] == "cycle" and flow.max_cycles is not None \
                and session.cycle >= flow.max_cycles:
            raise refuse(
                "MAX_CYCLES",
                f"superflow {flow.name!r} has run all {flow.max_cycles} "
                f"allowed cycle(s); starting stage {move['stage']!r} again "
                "would begin another",
                next_call=next_call("close_session", session_id=session.id,
                                    reason=ask()),
                superflow=status)
        return move

    def _refuse_stage(self, flow: SuperflowDef, cur: StageDef,
                      pattern: PatternDef, adhoc: bool, status: dict,
                      room: bool, stage_arg: str | None) -> None:
        """The most useful refusal for a pattern (or ad-hoc plan) the
        superflow disallows now."""
        what = "an ad-hoc plan" if adhoc else repr(pattern.name)
        if stage_arg and stage_arg != cur.name and stage_arg not in cur.next:
            raise refuse(
                "STAGE_PATTERN_NOT_ALLOWED",
                f"stage {stage_arg!r} is neither the current stage "
                f"({cur.name!r}) nor one of its next stages {cur.next}",
                superflow=status)
        if cur.runs(pattern.name, adhoc) and not room and \
                (stage_arg in (None, cur.name)):
            raise refuse(
                "STAGE_MAX_REACHED",
                f"stage {cur.name!r} has started all "
                f"{cur.iterations.max} of its iterations",
                hint=("move on: " + ", ".join(
                    f"{a['stage']} runs {a['patterns']}"
                    + (" or an ad-hoc plan" if "adhoc" in a else "")
                    for a in status["allowed_next"]))
                if status["allowed_next"] else
                "this stage can no longer complete; close the session",
                superflow=status)
        targets = [n for n in cur.next if flow.stage(n).runs(pattern.name, adhoc)]
        if stage_arg:
            targets = [n for n in targets if n == stage_arg]
        if targets and not status["stage_complete"]:
            raise refuse(
                "STAGE_INCOMPLETE",
                f"{what} runs in stage {targets[0]!r}, which comes "
                f"after stage {cur.name!r}; {cur.name!r} is not complete: "
                f"{status['incomplete_because']}",
                superflow=status)
        raise refuse(
            "STAGE_PATTERN_NOT_ALLOWED",
            f"superflow {flow.name!r} does not run {what} now (stage "
            f"{cur.name!r}, cycle {status['cycle']})",
            allowed_next=status["allowed_next"],
            superflow=status)

    def _enter_stage(self, session: SessionState, pol: Policy, move: dict,
                     reason: str) -> list[dict]:
        """Move a superflow session to another stage visit; a return to the
        start stage closes the current cycle and opens the next."""
        flow, cur = self._flow(session, pol)
        events: list[dict] = []
        if move["move"] == "cycle":
            events.append({"event": "cycle_complete",
                           "gate_session_id": session.id,
                           "superflow": flow.name, "cycle": session.cycle,
                           "summary": self._cycle_rollup(session, flow,
                                                         session.cycle)})
            session.cycle += 1
        session.stage = move["stage"]
        session.stage_seq += 1
        self._save_session(session)
        self._control("stage_enter",
                      {"superflow": flow.name, "from": cur.name,
                       "stage": session.stage, "cycle": session.cycle},
                      reason, session_id=session.id)
        events.append({"event": "stage_enter", "gate_session_id": session.id,
                       "superflow": flow.name, "from": cur.name,
                       "stage": session.stage, "cycle": session.cycle})
        return events

    def _stage_complete(self, session: SessionState, stage: StageDef
                        ) -> tuple[bool, str | None, int]:
        """(complete, why-not, effective iteration minimum) for the CURRENT
        stage visit."""
        counted = sum(1 for e in session.stage_executions() if e.counted)
        effective_min = stage.iterations.min
        if stage.min_from is not None:
            wanted = self._count_from(session, stage.min_from)
            if wanted is not None:
                effective_min = max(stage.iterations.min, wanted)
                if stage.iterations.max is not None:
                    effective_min = min(effective_min, stage.iterations.max)
        if counted < effective_min:
            return False, (f"{counted} of {effective_min} required iteration(s) "
                           "counted"), effective_min
        for clause in stage.complete_when:
            scope = clause.scope if clause.scope in ("cycle", "session") \
                else "stage"
            ok, detail = evaluate_clause(
                self._position_calls(session, scope), clause, None, scope)
            if not ok:
                return False, (f"complete_when needs {clause.describe()}: "
                               f"{detail}"), effective_min
        return True, None, effective_min

    def _position_calls(self, session: SessionState,
                        scope: str) -> list[RecordedCall]:
        """Calls of the session's CURRENT stage visit / cycle / whole session
        (loop iterations included — they inherit their parent's position)."""
        if scope == "stage":
            execs = [e for e in session.executions
                     if e.stage_seq == session.stage_seq]
        elif scope == "cycle":
            execs = [e for e in session.executions if e.cycle == session.cycle]
        else:
            execs = session.executions
        return [c for e in execs for c in e.calls]

    def _count_from(self, session: SessionState, spec: CountFrom) -> int | None:
        calls = sorted((c for c in self._position_calls(session, spec.scope)
                        if c.ok and any(fnmatchcase(c.tool, p) for p in spec.tools)),
                       key=lambda c: c.seq)
        found, value = _select(calls, spec.path, spec.select)
        if not found:
            return None
        if spec.measure == "length":
            return len(value) if isinstance(value, (list, dict, str)) else None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def _cycle_rollup(self, session: SessionState, flow: SuperflowDef,
                      cycle: int) -> str | None:
        """A cycle's one-line summary: the last recount summary of a
        `rollup: true` stage in that cycle."""
        rollups = {s.name for s in flow.stages if s.rollup}
        for e in reversed(session.executions):
            if e.depth == 0 and e.cycle == cycle and e.stage in rollups \
                    and e.status == "recounted":
                return e.summary
        return None

    def _superflow_status(self, session: SessionState, pol: Policy) -> dict:
        """Where a superflow session stands and what may run next."""
        flow, cur = self._flow(session, pol)
        visit = session.stage_executions()
        started = len(visit)
        counted = sum(1 for e in visit if e.counted)
        complete, why, effective_min = self._stage_complete(session, cur)
        allowed: list[dict] = []

        def offer(stage: StageDef, move: str) -> dict:
            entry = {"stage": stage.name, "patterns": stage.patterns,
                     "move": move}
            if stage.adhoc.allow and pol.adhoc_plans.enabled:
                entry["adhoc"] = stage.adhoc.render()
            return entry

        if cur.iterations.max is None or started < cur.iterations.max:
            allowed.append(offer(cur, "stay"))
        if complete or not flow.strict:
            for nxt in cur.next:
                cycle_move = nxt == flow.start_stage
                if cycle_move and flow.max_cycles is not None \
                        and session.cycle >= flow.max_cycles:
                    continue
                allowed.append(offer(flow.stage(nxt),
                                     "new cycle" if cycle_move else "advance"))
        out: dict[str, Any] = {
            "name": flow.name,
            "stage": cur.name,
            "cycle": session.cycle,
            "max_cycles": flow.max_cycles,
            "strict": flow.strict,
            "iterations_started": started,
            "iterations_counted": counted,
            "iterations_min": effective_min,
            "iterations_max": cur.iterations.max,
            "stage_complete": complete,
            "allowed_next": allowed,
        }
        if why:
            out["incomplete_because"] = why
        if not cur.next:
            out["terminal"] = True
        if not allowed:
            out["note"] = ("nothing more can run in this superflow"
                           + (" — the goal path is finished" if complete else
                              " — this stage cannot complete")
                           + "; close the session")
        return out

    def _bundles_of(self, ex: ExecutionState) -> list[ActionBundle]:
        return [b for b in self._bundles.get(ex.session_id, [])
                if b.execution_id == ex.id]

    @_transition
    @_linkable('declare_actions')
    def declare_actions(self, execution_id: str, actions: list[dict],
                        reason: str) -> dict:
        """Declare the calls for the next approval block of the execution's
        pattern. The arguments are fixed now, and the host is handed an
        approval request showing them (on the reply's `.due`). Once the host
        reports the approval, the model may only TRIGGER these calls: it
        cannot change their arguments."""
        ex = self._executions.get(execution_id)
        if ex is None or ex.status != "active":
            raise refuse("UNKNOWN_EXECUTION",
                         f"no active execution {execution_id!r}",
                         hint="execute_pattern/submit_plan first, then declare_actions")
        pol = self._policy_for_ex(ex)       # session-pinned (§17)
        steps = ex.pattern.steps
        if not isinstance(actions, list) or not actions:
            raise refuse("BAD_REQUEST",
                         "actions must be a non-empty list of {tool, args}")
        for i, a in enumerate(actions):
            if not isinstance(a, dict) or "tool" not in a:
                raise refuse("BAD_REQUEST",
                             f"action {i + 1} must be an object with a 'tool'")
            if not isinstance(a["tool"], str) or (
                    a.get("args") is not None and not isinstance(a["args"], dict)):
                raise refuse("BAD_REQUEST",
                             f"action {i + 1}: 'tool' is a tool name and "
                             "'args', if given, is an object")
        held = self._bundles_of(ex)
        awaited = [b for b in held if b.status == "pending"]
        if awaited:
            raise refuse("BUNDLE_UNAPPROVED",
                         f"the approval {awaited[0].approval!r} asked for in "
                         "this execution has not been decided yet",
                         hint="wait for the decision before declaring more")
        declared = {b.first_step for b in held}
        block = None
        for j in range(ex.current_step, len(steps)):
            found = ex.pattern.block_at(j)
            if found is not None and found[1] not in declared:
                block = found
                break
        if block is None:
            raise refuse(
                "NO_APPROVAL_BLOCK",
                f"the pattern {ex.pattern.name!r} has no step ahead that is "
                "under an approval and not yet declared for",
                hint="call the tools of the current step directly",
                allowed_now=self._allowed_now(ex))
        name, first, last = block
        spec = pol.approvals.get(name)
        most = spec.max_actions if spec is not None else 8
        if len(actions) > most:
            raise refuse("BUNDLE_SIZE",
                         f"the approval {name!r} takes at most {most} "
                         f"actions; got {len(actions)}")
        covered = steps[first:last + 1]
        parsed: list[BundleAction] = []
        for a in actions:
            canonical = a["tool"]
            if not any(step.matches(canonical) for step in covered):
                raise refuse(
                    "TOOL_NOT_BUNDLEABLE",
                    f"{canonical} is not a tool of the steps the approval "
                    f"{name!r} covers",
                    allow=sorted({t for step in covered for t in step.tools}))
            if self.classify(canonical, pol) != "gated":
                raise refuse("TOOL_NOT_BUNDLEABLE",
                             f"{canonical} is not a gated tool; only gated tools "
                             "can be declared")
            parsed.append(BundleAction(tool=canonical,
                                       args=_own(dict(a.get("args") or {}))))
        unmet = [k for k in range(ex.current_step, first)
                 if ex.step_call_count(k) < steps[k].min_calls]
        if unmet:
            k = unmet[0]
            raise refuse(
                "STEP_UNMET",
                f"the approval {name!r} covers step {first + 1} "
                f"({steps[first].label(first)}), but step {k + 1} "
                f"({steps[k].label(k)}) still needs {self._step_need(ex, k)}",
                hint="finish the earlier steps, then declare",
                allowed_now=self._allowed_now(ex))
        bundle_ids = {b.id for held_ in self._bundles.values() for b in held_}
        bundle = ActionBundle(id=self._unique_id("bundle", bundle_ids, "bundle"),
                              session_id=ex.session_id,
                              execution_id=execution_id, actions=parsed, reason=reason,
                              created_ts=self._clock(), approval=name,
                              first_step=first, last_step=last)
        self._bundles.setdefault(ex.session_id, []).append(bundle)
        self._save_bundle(bundle)
        frozen = [{"tool": a.tool, "args": _own(a.args)} for a in parsed]
        self._control("declare_actions",
                      {"bundle": bundle.id, "approval": name, "actions": frozen},
                      reason, session_id=ex.session_id, execution_id=execution_id)
        # The request, as the approver is to see it: what the model may see,
        # and no more.
        session = self._sessions.get(ex.session_id)
        request = _own({
            "approval": name,
            "description": spec.description if spec is not None else "",
            "expires": spec.expires if spec is not None else None,
            "session_goal": session.goal if session else None,
            "pattern": ex.pattern.name,
            "intent": ex.intent,
            "reason": reason,
            "steps": [step.label(first + n) for n, step in enumerate(covered)],
            "actions": [{"tool": a.tool,
                         "args": self.visible_args(a.tool, a.args)}
                        for a in parsed],
            "calls_so_far": [
                {"tool": c.tool,
                 "args": self.visible_args(c.tool, c.args),
                 "result": self.visible_result(ex.session_id, c.tool, c.result)}
                for c in ex.successful_calls() if c.kind == "gated"],
        })
        due = DueCall(id=bundle.id, linkage=name, trigger="declare_actions",
                      kind="approval", arguments=request,
                      session_id=ex.session_id, execution_id=ex.id)
        self._approvals_due[bundle.id] = due
        self._due_now.append(due)
        self._log_call(
            tool=f"approval:{name}", kind="approval", ok=False,
            session_id=ex.session_id, execution_id=ex.id, step_index=first,
            args={"bundle": bundle.id}, reason="approval asked for",
            result={"verdict": "pending"})
        return {
            "bundle_id": bundle.id,
            "approval": name,
            "declared_actions": frozen,
            "status": "declared: awaiting approval",
            "directive": "These actions and their args are now FROZEN, and "
                         "the approver is shown this exact list. Until the "
                         "approval is decided, no tool call is let through "
                         "in this execution. Once approved, TRIGGER each "
                         "action by calling its tool: your args at trigger "
                         "time are ignored; the declared args are used.",
        }

    def report_approval(self, bundle_id: str, approved: bool, by: str = "",
                        note: str = "") -> dict:
        """The host gives back the decision on an approval request. A
        request that lapsed, or that could not be put to anybody, is
        reported as not approved."""
        if not isinstance(approved, bool):
            raise HostError("report_approval: approved is True or False, "
                            f"not {type(approved).__name__}")
        if bundle_id not in self._approvals_due:
            raise HostError(
                f"no approval {bundle_id!r} is awaited on this engine: it "
                "was already decided, or was never asked for")
        return self._report_approval(bundle_id, approved, str(by or ""),
                                     str(note or ""))

    @_transition
    def _report_approval(self, bundle_id: str, approved: bool, by: str,
                         note: str) -> dict:
        due = self._approvals_due[bundle_id]
        bundle = next(b for b in self._bundles.get(due.session_id, [])
                      if b.id == bundle_id)
        bundle.status = "approved" if approved else "denied"
        bundle.decided_by = by or None
        bundle.decision_note = note or None
        self._save_bundle(bundle)
        self._log_call(
            tool=f"approval:{bundle.approval}", kind="approval", ok=approved,
            session_id=bundle.session_id, execution_id=bundle.execution_id,
            step_index=bundle.first_step,
            args={"bundle": bundle.id, "by": by or None},
            reason=f"approval {bundle.status}" + (f": {note}" if note else ""),
            result={"verdict": bundle.status})
        del self._approvals_due[bundle_id]
        return {"bundle_id": bundle.id, "approval": bundle.approval,
                "verdict": bundle.status}

    @_transition
    def prepare_wait(self, execution_id: str, reason: str,
                     seconds: float | None = None) -> dict:
        """Validate + ledger a wait and return the clamped duration the gateway
        should sleep for. Waiting is a CONTROL action: it does not count against
        the loop budget and is not subject to the repeat guard (re-waiting on a
        pending approval is the whole point)."""
        ex = self._executions.get(execution_id)
        if ex is None or ex.status != "active":
            raise refuse(
                "UNKNOWN_EXECUTION",
                f"no active execution {execution_id!r} (or it is not yours)",
                hint="wait parks an ACTIVE iteration; execute_pattern/"
                     "submit_plan first")
        cfg = self._policy_for_ex(ex).wait      # session-pinned (§17)
        if not cfg.enabled:
            raise refuse(
                "WAIT_DISABLED", "the wait tool is not enabled by policy",
                hint="add a `wait: {enabled: true, max_seconds: N}` policy block")
        if not isinstance(reason, str) or not reason.strip():
            raise refuse("MISSING_REASON",
                         "wait requires a non-empty reason (recorded for provenance)")
        clamped = cfg.resolve(seconds)
        self._control("wait", {"seconds": clamped, "requested": seconds}, reason,
                      session_id=ex.session_id, execution_id=execution_id)
        return {"seconds": clamped, "max_seconds": cfg.max_seconds}

    def _next_bundle_action(self, bundle: ActionBundle, tool: str
                            ) -> tuple[Any, str | None]:
        """The declared action a trigger of `tool` takes: (action, problem)."""
        for a in bundle.pending():
            if a.tool == tool:
                return a, None
        mine = [a for a in bundle.actions if a.tool == tool]
        if not mine:
            return None, (f"{tool} was not among the calls declared for the "
                          f"approval {bundle.approval!r}")
        if any(a.reserved for a in mine):
            return None, (f"the declared call of {tool} has been let through "
                          "and has not finished")
        return None, (f"every declared call of {tool} has already been made")

    @_transition
    @_linkable('recount')
    def recount(self, execution_id: str, summary: str, decision: str, reason: str,
                resume_note: str = "") -> dict:
        ex = self._executions.get(execution_id)
        if ex is None:
            raise refuse("UNKNOWN_EXECUTION",
                         f"no execution {execution_id!r}",
                         hint="call get_session(gate_session_id) with your session id "
                              "to re-orient")
        if ex.bootstrap:
            raise refuse(
                "BOOTSTRAP_NOT_RECOUNTED",
                "the bootstrap is not planned or recounted — it closes itself "
                "when you start the first flow",
                next_call=next_call("start_pattern", session_id=ex.session_id,
                                    pattern=ask("name"), intent=ask(),
                                    reason=ask()))
        if ex.finalize:
            raise refuse(
                "FINALIZE_NOT_RECOUNTED",
                "the finalize is not recounted — close_session completes it "
                "once its steps are met",
                next_call=next_call("close_session", session_id=ex.session_id,
                                    reason=ask()))
        if ex.status == "looping":
            self._refuse_if_loop_busy(ex)
        elif ex.status != "active":
            raise refuse("EXECUTION_ENDED",
                         f"execution {execution_id} was already recounted",
                         hint="start the next iteration with execute_pattern or "
                              "submit_plan, or close_session")
        if ex.running:
            # A call that is still running could finish after the recap was
            # written and change what the recap said. Settle it first.
            raise refuse(
                "CALL_IN_PROGRESS",
                f"execution {execution_id} has {len(ex.running)} call(s) let "
                "through and not finished: "
                + ", ".join(f"{a.tool} ({a.id})" for a in ex.running),
                hint="wait for them to finish. A host that has lost track of "
                     "one settles it by id as failed, not run or unknown",
                open_calls=[{"id": a.id, "tool": a.tool} for a in ex.running])
        if decision not in ("continue", "close", "suspend"):
            raise refuse("BAD_REQUEST",
                         'decision must be "continue" (more iterations needed), '
                         '"close" (goal reached or abandoned), or "suspend" '
                         '(park this iteration on an async wait, e.g. approval)')
        if not (summary or "").strip():
            raise refuse("BAD_REQUEST",
                         "summary must describe what this execution actually "
                         "accomplished — it is replayed to future iterations")
        session = self._sessions[ex.session_id]
        pol = self.policy_for(session)
        transitions: list[dict] = []
        if ex.status == "looping":
            # Between iterations: recounting the parent ends its loop first.
            transitions.append(self._exit_loop(ex, reason, "parent recounted"))
        parent = self._executions.get(ex.parent_id) if ex.parent_id else None
        if decision == "suspend":
            ex.status = "suspended"
            ex.summary = summary
            ex.decision = "suspend"
            ex.resume_note = resume_note or None
            self._end_execution(ex, reason)
        else:
            ex.status = "recounted"
            ex.summary = summary
            ex.decision = decision
            ex.counted = self._counts(ex, session, pol)
            self._end_execution(ex, reason)
        self._control("recount",
                      {"summary": summary, "decision": decision,
                       "resume_note": resume_note,
                       **({"counted": ex.counted} if decision != "suspend"
                          and (parent or ex.stage) else {})},
                      reason, session_id=ex.session_id, execution_id=execution_id)
        # A loop iteration's recount may end the loop: "close" says so, and a
        # loop that has started all of its max_calls iterations ends itself.
        loop_ended = False
        if parent is not None and decision != "suspend" \
                and parent.status == "looping":
            step = parent.pattern.steps[parent.current_step]
            exhausted = (step.max_calls is not None and
                         parent.loop_started(parent.current_step) >= step.max_calls)
            if decision == "close" or exhausted:
                if not any(ch.status in ("active", "suspended", "looping")
                           for ch in parent.children):
                    why = "iteration closed the loop" if decision == "close" \
                        else f"all {step.max_calls} iterations used"
                    transitions.append(self._exit_loop(parent, reason, why))
                    loop_ended = True

        recap = self._session_recap(session)
        # The authoritative replay: every call this iteration actually made,
        # why, and what came back — server-recorded fact the next iteration
        # can trust even if the context window has degraded.
        steps = ex.pattern.steps
        recap.update({
            "execution_id": execution_id,
            "intent": ex.intent,
            "pattern_satisfied": ex.pattern_satisfied(),
            "ledger": [
                {"seq": n, "tool": c.tool, "step": c.step_index + 1,
                 "args": digest(self.visible_args(c.tool, c.args), 200),
                 "reason": c.reason,
                 "result": digest(self.visible_result(ex.session_id, c.tool, c.result))}
                for n, c in enumerate(ex.successful_calls(), start=1)
            ],
            "blocked_attempts": [
                {"tool": c.tool, "error": c.error, "reason": c.reason}
                for c in ex.blocked_calls()[-10:]
            ],
            "step_status": [
                {"step": i + 1, "name": s.label(i),
                 "calls": ex.step_call_count(i), "min_calls": s.min_calls,
                 "satisfied": ex.step_call_count(i) >= s.min_calls}
                for i, s in enumerate(steps)
            ],
        })
        if not ex.pattern_satisfied():
            unmet = ex.first_unmet_step()
            recap["warning"] = (
                f"pattern ended without satisfying step "
                f"{(unmet or 0) + 1} ({steps[unmet or 0].label(unmet or 0)})"
                " — recorded as-is"
            )
        ground_truth = (
            "Treat this recount as ground truth for what has already been "
            "done — do NOT redo any work listed in the ledger above. "
        )
        if decision == "suspend":
            recap["phase"] = "REFLECT -> WAIT"
            recap["resume_note"] = resume_note
            recap["directive"] = ground_truth + (
                "This iteration is now SUSPENDED (parked), not ended — its work, "
                "step position, and any pending dependency are preserved. When "
                "the thing it waits on resolves (e.g. an approval is granted), "
                "call resume_execution to continue [ACT] exactly where you left "
                "off — do NOT start a fresh iteration (that would redo the work "
                "and re-request the approval). The session has no active "
                "execution while suspended, so you may also start other work."
            )
            recap["next_call"] = next_call(
                "resume", execution_id=execution_id, reason=ask())
        elif parent is not None:
            self._recount_in_loop(recap, ex, parent, decision, loop_ended,
                                  ground_truth)
        elif decision == "continue":
            recap["phase"] = "REFLECT -> PLAN"
            recap["directive"] = ground_truth + (
                "Looping back to [PLAN]: re-read the goal and the iteration "
                "summaries, decide what the NEXT iteration must accomplish that "
                "the ledger shows is not yet done, then execute_pattern / "
                "submit_plan (same session). If the goal is already met, close "
                "instead."
            )
            recap["next_call"] = next_call(
                "start_pattern", session_id=ex.session_id, pattern=ask("name"),
                intent=ask(), reason=ask())
            if session.superflow:
                flow_status = recap["superflow"]
                allowed = flow_status.get("allowed_next") or []
                if allowed:
                    choices = "; ".join(
                        f"{a['move']} -> stage {a['stage']!r}: {a['patterns']}"
                        for a in allowed)
                    recap["directive"] = ground_truth + (
                        f"Looping back to [PLAN] inside superflow "
                        f"{flow_status['name']!r} (stage {flow_status['stage']!r}, "
                        f"cycle {flow_status['cycle']}). Allowed next: {choices}. "
                        "Pick what the ledger shows is still needed.")
                    patterns = sorted({p for a in allowed for p in a["patterns"]})
                    recap["next_call"] = next_call(
                        "start_pattern", session_id=ex.session_id,
                        pattern=ask("one of the allowed patterns",
                                    one_of=patterns),
                        intent=ask(), reason=ask())
                else:
                    recap["directive"] = ground_truth + flow_status["note"] + "."
                    recap["next_call"] = self._close_call(session, pol)
        elif pol.finalize is not None:
            recap["phase"] = "REFLECT -> FINALIZE"
            recap["directive"] = ground_truth + (
                "You decided the goal is reached (or abandoned). This policy "
                "finalizes every session: [FINALIZE] with finalize_session, "
                "call its tools, then [CLOSE] with close_session."
            )
            recap["next_call"] = self._close_call(session, pol)
        else:
            recap["phase"] = "REFLECT -> CLOSE"
            recap["directive"] = ground_truth + (
                "You decided the goal is reached (or abandoned). [CLOSE] the "
                "session to finalize the record."
            )
            recap["next_call"] = next_call(
                "close_session", session_id=ex.session_id, reason=ask())
        if decision != "suspend" and (parent is not None or ex.stage):
            recap["counted"] = ex.counted
        if transitions:
            recap["transitions"] = transitions
        return recap

    def _recount_in_loop(self, recap: dict, ex: ExecutionState,
                         parent: ExecutionState, decision: str,
                         loop_ended: bool, ground_truth: str) -> None:
        """The phase/directive of a recounted LOOP ITERATION: back to [PLAN]
        inside the loop, or back to the parent's [ACT] when the loop ended."""
        recap["loop"] = self._loop_status(parent)
        sid = ex.session_id
        if loop_ended:
            recap["phase"] = "REFLECT -> ACT (parent)"
            recap["parent_allowed_now"] = self._allowed_now(parent)
            recap["directive"] = ground_truth + (
                f"The loop has ended; execution {parent.id} "
                f"({parent.pattern.name!r}) is back in [ACT] at step "
                f"{parent.current_step + 1}. Continue it with "
                f'{EXEC_ARG}="{parent.id}", or [REFLECT] on it with recount.')
            recap["next_call"] = (
                next_call("recount", execution_id=parent.id, summary=ask(),
                          decision="continue", reason=ask())
                if parent.pattern_satisfied() else
                next_tool([t for step in self._allowed_now(parent)
                           for t in step.get("tools", [])], parent.id))
            return
        loop = parent.pattern.steps[parent.current_step].loop
        recap["phase"] = "REFLECT -> PLAN (loop)"
        waiting = [ch.id for ch in parent.children if ch.status == "suspended"]
        if decision == "close" and waiting:
            recap["directive"] = ground_truth + (
                f"The loop cannot end yet: iteration(s) {waiting} are suspended "
                "in it. resume_execution and recount them (decision=\"close\") "
                "to end the loop.")
            recap["next_call"] = next_call(
                "resume", execution_id=waiting[0], reason=ask())
            return
        recap["directive"] = ground_truth + (
            f"Back to [PLAN] inside execution {parent.id}'s loop: start the "
            f"next iteration with one of {loop.patterns}. To end the loop "
            "instead, call one of the parent's later-step tools with "
            f'{EXEC_ARG}="{parent.id}" or recount the parent.')
        recap["next_call"] = next_call(
            "start_pattern", session_id=sid,
            pattern=ask("one of the loop's patterns", one_of=loop.patterns),
            parent_execution_id=parent.id, intent=ask(), reason=ask())

    def _counts(self, ex: ExecutionState, session: SessionState,
                pol: Policy) -> bool:
        """Does a recounted iteration count toward its parent loop / superflow
        stage? `satisfied` (the default) counts only satisfied patterns."""
        mode = None
        if ex.parent_id:
            parent = self._executions.get(ex.parent_id)
            if parent is not None and ex.parent_step is not None:
                loop = parent.pattern.steps[ex.parent_step].loop
                mode = loop.count if loop else None
        elif ex.stage and session.superflow:
            flow = pol.superflow(session.superflow)
            stage = flow.stage(ex.stage) if flow else None
            mode = stage.count if stage else None
        if mode is None:
            return False
        return mode == "any" or ex.pattern_satisfied()

    def _refuse_if_loop_busy(self, ex: ExecutionState) -> None:
        """A looping execution may act again only between iterations (then
        acting on it ends its loop); while an iteration is open it is refused."""
        busy = ex.live_children()
        if busy:
            child = busy[-1]
            raise refuse(
                "PARENT_IN_LOOP",
                f"execution {ex.id} is waiting on its nested loop; iteration "
                f"{child.id} ({child.pattern.name!r}) is {child.status}",
                hint=f"work in {child.id}; recount it (decision=\"close\" ends "
                     "the loop) to return to this execution",
                next_call=(
                    next_call("resume", execution_id=child.id, reason=ask())
                    if child.status == "suspended" else
                    next_call("recount", execution_id=child.id, summary=ask(),
                              decision="close", reason=ask())))

    @_transition
    @_linkable('resume_execution')
    def resume_execution(self, execution_id: str, reason: str) -> dict:
        """Re-open a SUSPENDED execution (PLAN.md §14): suspended -> active,
        continuing [ACT] exactly where it was parked. Nothing is re-run; the
        ledger, step position, and any pending dependency are preserved. The
        parked iteration's loop-guard fingerprints are cleared so the agent may
        re-observe state that changed during the wait (e.g. re-check an approval
        that has since been granted) without tripping the repeat guard."""
        ex = self._executions.get(execution_id)
        if ex is None:
            raise refuse("UNKNOWN_EXECUTION",
                         f"no execution {execution_id!r} (or it is not yours)",
                         hint="call get_session(gate_session_id) to find your "
                              "suspended executions")
        if ex.status != "suspended":
            raise refuse("NOT_SUSPENDED",
                         f"execution {execution_id} is {ex.status}, not suspended; "
                         "only a suspended execution can be resumed")
        session = self._sessions[ex.session_id]
        if session.status == "closed":
            raise refuse("SESSION_CLOSED",
                         f"session {ex.session_id} is closed")
        active = session.active_execution()
        if active is not None:
            raise refuse(
                "ACTIVE_EXECUTION_EXISTS",
                f"execution {active.id} is active; recount or suspend it before "
                "resuming another",
                next_call=next_call("recount", execution_id=active.id,
                                    summary=ask(), decision="continue",
                                    reason=ask()),
            )
        ex.status = "active"
        ex.decision = None
        ex.resume_note = None
        ex.fingerprints = {}   # allow re-observing state that changed while parked
        ex.ended_ts = ex.end_reason = None
        self._save_execution(ex)
        self._control("resume_execution", {}, reason,
                      session_id=ex.session_id, execution_id=execution_id)
        return {
            "execution_id": execution_id,
            "gate_session_id": ex.session_id,
            "pattern": ex.pattern.name,
            "intent": ex.intent,
            "phase": "WAIT -> ACT",
            "current_step": ex.current_step + 1,
            "of_steps": len(ex.pattern.steps),
            "allowed_now": self._allowed_now(ex),
            "directive": "Resumed [ACT] where you left off. The pending "
                         "dependency may now be satisfied — re-check it (e.g. "
                         "re-call your approval check, or re-attempt the gated "
                         "call it blocked) and continue, then recount when done.",
        }

    # ----------------------------------------------------------- read tools

    def list_sessions(self, include_closed: bool = False) -> list[dict]:
        """OPERATOR-ONLY session enumeration. Intentionally NOT exposed as an
        MCP tool: letting an LLM enumerate sessions would leak other contexts'
        session_ids and enable cross-context takeover. For dashboards/tests
        and in-process operator use only."""
        out = []
        for session in self._sessions.values():     # in the order opened
            if not include_closed and session.status != "open":
                continue
            active = session.active_execution()
            out.append({
                "gate_session_id": session.id,
                "goal": session.goal,
                "status": session.status,
                "iterations": len(session.executions),
                "active_execution": active.id if active else None,
            })
        return out

    def get_session(self, session_id: str) -> dict:
        session = self._get_session(session_id)
        recap = self._session_recap(session)
        active = session.active_execution()
        if active is not None:
            recap["active_execution"] = {
                "execution_id": active.id,
                "pattern": active.pattern.name,
                "intent": active.intent,
                "current_step": active.current_step + 1,
                "of_steps": len(active.pattern.steps),
                "pattern_satisfied": active.pattern_satisfied(),
                "calls_so_far": self._execution_digest(active),
                "allowed_now": self._allowed_now(active),
            }
            if active.parent_id:
                recap["active_execution"]["parent_execution_id"] = active.parent_id
                recap["active_execution"]["depth"] = active.depth
            recap["active_execution"]["phase"] = "ACT"
            recap["directive"] = (
                f"You are mid-[ACT] in execution {active.id}: continue calling "
                "the allowed_now tools, or [REFLECT] with recount when this "
                "iteration is done."
            )
        else:
            recap["active_execution"] = None
            frame = session.open_frame()
            if session.status == "open" and frame is not None:
                loop = frame.pattern.steps[frame.current_step].loop
                recap["phase"] = "PLAN (loop)"
                recap["directive"] = (
                    f"No active execution; execution {frame.id}'s loop is "
                    "between iterations. [PLAN] the next iteration with "
                    f"execute_pattern (one of {loop.patterns}), or end the "
                    f"loop by calling one of {frame.id}'s later-step tools or "
                    "recounting it.")
            elif session.status == "open":
                recap["phase"] = "PLAN"
                recap["directive"] = (
                    "No active execution. [PLAN] the next iteration with "
                    "execute_pattern / submit_plan, or [CLOSE] with "
                    "close_session."
                )
        boot = session.bootstrap_execution()
        if boot is not None:
            still_open = boot.status == "active"
            recap["bootstrap"] = {"execution_id": boot.id,
                                  "status": "open" if still_open else "complete"}
            if still_open:
                recap["bootstrap"].update(
                    complete_enough=boot.first_unmet_step() is None,
                    calls_so_far=self._execution_digest(boot),
                    allowed_now=self._allowed_now(boot))
                if session.status == "open":
                    recap["phase"] = "BOOTSTRAP"
                    recap["directive"] = (
                        f"The session is in its [BOOTSTRAP] ({boot.id}): call "
                        "its allowed_now tools. It closes itself when you start "
                        "the first flow; nothing else may start before it is "
                        "complete.")
        pol = self.policy_for(session)
        finalized = self._finalize_status(session, pol)
        if finalized is not None:
            fin = session.finalize_execution()
            recap["finalize"] = {"status": finalized,
                                 **({"execution_id": fin.id} if fin else {})}
            if finalized == "open":
                recap["finalize"].update(
                    complete_enough=fin.first_unmet_step() is None,
                    calls_so_far=self._execution_digest(fin),
                    allowed_now=self._allowed_now(fin))
                recap["phase"] = "FINALIZE"
                recap["directive"] = (
                    f"The session is in its [FINALIZE] ({fin.id}): call its "
                    "allowed_now tools, then close_session. No flow may start "
                    "now.")
            elif finalized == "not_started" and recap.get("phase") == "PLAN":
                recap["directive"] += (
                    " This policy finalizes every session: call "
                    "finalize_session before close_session.")
        loops =[ex for ex in session.executions if ex.status == "looping"]
        if loops:
            # The open loop stack, outermost first.
            recap["loop_stack"] = [self._loop_status(ex)
                                   for ex in sorted(loops, key=lambda e: e.depth)]
        suspended = session.suspended_executions()
        if suspended:
            recap["suspended_executions"] = [
                {"execution_id": ex.id, "intent": ex.intent,
                 "current_step": ex.current_step + 1,
                 "of_steps": len(ex.pattern.steps),
                 "resume_note": ex.resume_note,
                 "phase": "WAIT",
                 "readiness": "resume when the awaited dependency (e.g. approval) "
                              "has resolved, then re-check it"}
                for ex in suspended
            ]
            if active is None and session.status == "open":
                recap["directive"] = (
                    f"{len(suspended)} suspended execution(s) parked on an async "
                    "wait. resume_execution(execution_id=...) when the dependency "
                    "resolves, or [PLAN] new work with execute_pattern / submit_plan."
                )
        return recap

    def ledger(self, session_id: str, execution_id: str | None = None,
               tool: str | None = None, page: int = 1, page_size: int = 20) -> dict:
        self._get_session(session_id)
        page = max(1, page)
        page_size = max(1, min(100, page_size))
        matching = self._calls_of(session_id, execution_id or None, tool or None)
        total = len(matching)
        offset = (page - 1) * page_size
        rows = matching[offset:offset + page_size]
        entries = []
        for r in rows:
            entries.append({
                "seq": r["seq"], "ts": r["ts"], "kind": r["kind"],
                "tool": r["tool"], "execution_id": r["execution_id"],
                "step_index": r["step_index"], "ok": r["ok"],
                "verdict": r["verdict"],
                "reason": r["reason"],
                "args": self._display_payload(session_id, r["tool"], _dump(r["args"]), "args"),
                "result": self._display_payload(session_id, r["tool"], _dump(r["result"]), "result"),
                "error": r["error"],
                "duration_ms": r["duration_ms"],
            })
        return {"gate_session_id": session_id, "page": page, "page_size": page_size,
                "total": total, "entries": entries}

    # ----------------------------------------- redaction & the value vault

    def redact_rules_for(self, tool: str) -> list[RedactRule]:
        # Deliberately CURRENT policy, not session-pinned (§17 scoping): a
        # tightened redaction must apply to every session immediately —
        # pinning data-hygiene rules would keep leaking under an old policy.
        rules: list[RedactRule] = []
        for _, rule in self.policy.rules_for(tool):
            rules.extend(rule.redact_result)
        return rules

    def redact_paths_for(self, tool: str) -> list[str]:
        """Dot-paths that are STRIPPED (not aliased) from this tool's results."""
        return [r.path for r in self.redact_rules_for(tool) if r.alias is None]

    def alias_rules_for(self, tool: str) -> list[RedactRule]:
        return [r for r in self.redact_rules_for(tool) if r.alias is not None]

    @staticmethod
    def _make_token(alias: str, real: Any) -> str:
        digest = hashlib.sha1(json.dumps(real, sort_keys=True,
                                         default=str).encode()).hexdigest()[:8]
        return f"{alias}-{digest}"

    def _register_aliases(self, session_id: str, tool: str, result: Any) -> None:
        """Populate the session's token->real map from a tool's real result."""
        rules = self.alias_rules_for(tool)
        if not rules:
            return
        amap = self._aliases.setdefault(session_id, {})
        for rule in rules:
            # The SAME walker that puts the token in the result, so every
            # token the model is shown can be turned back.
            for container, key in _locations(result, rule.path):
                real = container[key]
                amap[self._make_token(rule.alias, real)] = real

    def detokenize(self, session_id: str, args: Any) -> Any:
        """Replace any known alias token in outbound args with its real value
        (deep). The real value goes upstream; the LLM only ever held the token."""
        amap = self._aliases.get(session_id)
        if not amap:
            return args
        if isinstance(args, dict):
            return {k: self.detokenize(session_id, v) for k, v in args.items()}
        if isinstance(args, list):
            return [self.detokenize(session_id, v) for v in args]
        if isinstance(args, str) and args in amap:
            return amap[args]
        return args

    def hidden_params_for(self, tool: str,
                          policy: Policy | None = None) -> set[str]:
        """Schema params concealed from the LLM: hide_params plus every
        inject_args key (injected args are implicitly hidden). Defaults to
        the CURRENT policy (schema decoration / display); gate_check passes
        the session-pinned one."""
        hidden: set[str] = set()
        for _, rule in (policy or self.policy).rules_for(tool):
            hidden.update(rule.hide_params)
            hidden.update(rule.inject_args.keys())
        return hidden

    def inject_specs_for(self, tool: str,
                         policy: Policy | None = None) -> dict[str, InjectArg]:
        specs: dict[str, InjectArg] = {}
        for _, rule in (policy or self.policy).rules_for(tool):
            for arg_name, spec in rule.inject_args.items():
                specs.setdefault(arg_name, spec)
        return specs

    def visible_result(self, session_id: str | None, tool: str, value: Any) -> Any:
        """A result as the LLM is allowed to see it: stripped paths removed,
        aliased paths replaced by stand-in tokens. The unredacted value stays
        in session storage."""
        strip = self.redact_paths_for(tool)
        out = _own(value)
        alias_rules = self.alias_rules_for(tool)
        if alias_rules:
            amap = (self._aliases.setdefault(session_id, {})
                    if session_id else None)

            def token_for(real: Any, rule=None) -> str:
                # Every token put in front of the model is registered here,
                # from the very value it stands for, so it can always be
                # turned back, whatever else was stripped first.
                token = self._make_token(rule.alias, real)
                if amap is not None:
                    amap.setdefault(token, _own(real))
                return token

            for rule in alias_rules:
                _replace_path(out, rule.path,
                              lambda real, rule=rule: token_for(real, rule))
        # Aliases first, from the whole value, THEN the stripping. The other
        # way round, a token would stand for a value that already had pieces
        # removed, and would not match the one recorded.
        if strip:
            for path in strip:
                for container, key in reversed(_locations(out, path)):
                    del container[key]
        return out

    def visible_args(self, tool: str, args: dict | None) -> dict:
        hidden = self.hidden_params_for(tool)
        if not hidden:
            return dict(args or {})
        return {k: v for k, v in (args or {}).items() if k not in hidden}

    def _scope_executions(self, ex: ExecutionState,
                          scope: str) -> list[ExecutionState]:
        """The executions an evidence `scope` searches, seen from `ex` — the
        ONE definition both prerequisite clauses and vault lookups use
        (policy.EvidenceScope). stage / cycle are ex's OWN position, so a
        resumed iteration from an earlier stage keeps reading its own stage."""
        session = self._sessions.get(ex.session_id)
        if scope == "execution" or session is None:
            return [ex]
        if scope == "ancestors":
            chain = [ex]
            while chain[-1].parent_id and chain[-1].parent_id in self._executions:
                chain.append(self._executions[chain[-1].parent_id])
            return chain
        if scope == "subtree":
            out, stack = [], [ex]
            while stack:
                e = stack.pop()
                out.append(e)
                stack.extend(e.children)
            return out
        if scope == "stage" and session.superflow and ex.stage_seq is not None:
            return [e for e in session.executions if e.stage_seq == ex.stage_seq]
        if scope == "cycle" and session.superflow and ex.cycle is not None:
            return [e for e in session.executions if e.cycle == ex.cycle]
        return list(session.executions)   # session (stage/cycle outside a flow)

    def _vault_candidates(self, ex: ExecutionState, scope: str) -> list[RecordedCall]:
        execs = self._scope_executions(ex, scope)
        if len(execs) == 1 and execs[0] is ex:
            return ex.successful_calls()
        calls = [c for e in execs for c in e.successful_calls()]
        calls.sort(key=lambda c: c.seq)
        return calls

    def _resolve_injection(self, ex: ExecutionState, spec: InjectArg,
                           args: dict) -> tuple[bool, Any, str | None]:
        """Find the vaulted value for one injected arg.
        Returns (resolved, value, failure_detail)."""
        candidates = [c for c in self._vault_candidates(ex, spec.scope)
                      if any(fnmatchcase(c.tool, pat) for pat in spec.tools)]
        if spec.match_arg is not None:
            if spec.match_arg not in args:
                return False, None, (
                    f"this call needs the {spec.match_arg!r} argument so the "
                    "gateway can select the right stored value")
            needle = args[spec.match_arg]
            candidates = [
                c for c in candidates
                if any(_values_equal(needle, v)
                       for v in collect_path(c.result, spec.match_path or ""))
            ]
        found, value = _select(candidates, spec.path, spec.select)
        if not found:
            detail = f"no stored result of {spec.tools} provides {spec.path!r}"
            if spec.match_arg is not None:
                detail += (f" with {spec.match_path!r} matching this call's "
                           f"{spec.match_arg!r}")
            return False, None, detail
        return True, value, None

    def _display_payload(self, session_id: str | None, tool: str,
                         raw: str | None, kind: str) -> str | None:
        """A stored args/result JSON string, made safe for LLM display."""
        if raw is None:
            return None
        protected = (self.redact_rules_for(tool) if kind == "result"
                     else self.hidden_params_for(tool))
        if protected:
            try:
                value = json.loads(raw)
            except json.JSONDecodeError:
                return ("[withheld: redaction rules apply to this tool and "
                        "the stored copy is not parseable]")
            if kind == "result":
                value = self.visible_result(session_id, tool, value)
            elif isinstance(value, dict):
                value = self.visible_args(tool, value)
            raw = json.dumps(value, default=str)
        if len(raw) > 1500:
            raw = raw[:1500] + "…[truncated for display]"
        return raw

    # ------------------------------------------------------------ data plane

    def _gate_refuse(self, ex: ExecutionState, tool: str, args: dict,
                     reason: Any, code: str, message: str, **extra: Any) -> None:
        """Ledger a refused attempt (refusals are provenance too), then raise
        the structured refusal."""
        clean_reason = reason if isinstance(reason, str) else ""
        error = f"{code}: {message}"
        ex.calls.append(RecordedCall(
            ts=self._clock(),
            tool=tool, step_index=ex.current_step, args=args,
            reason=clean_reason, ok=False, verdict="blocked", error=error,
        ))
        ex.calls[-1].seq = self._log_call(
            tool=tool, kind="gated", ok=False, verdict="blocked",
            session_id=ex.session_id, execution_id=ex.id,
            step_index=ex.current_step, args=args,
            reason=clean_reason or None, error=error,
        ) or 0
        raise refuse(code, message, **extra)

    @_transition
    def record_blocked_attempt(self, tool: str, args: dict | None,
                               code: str, message: str, *,
                               execution_id: Any = _IN_ARGS,
                               reason: Any = _IN_ARGS) -> None:
        """Ledger an attempt to call a policy-blocked tool. Tied to an
        execution when one is named and valid, otherwise recorded
        unattached — rogue attempts are provenance either way. Without the
        keyword arguments, the reference is read out of `args` (the
        gateway's form; see gate_check)."""
        trace("engine", "blocked", tool, code)
        args = dict(args or {})
        if execution_id is _IN_ARGS:
            execution_id = args.pop(EXEC_ARG, None)
            reason = args.pop(REASON_ARG, None)
        # Recorded as the model may see it. An argument the policy hides is
        # not written into the record of a refused attempt, where a later
        # change of policy could bring it back into view.
        args = self.visible_args(tool, args)
        clean_reason = reason if isinstance(reason, str) else None
        error = f"{code}: {message}"
        ex = self._executions.get(execution_id) if execution_id else None
        if ex is not None:
            ex.calls.append(RecordedCall(
                ts=self._clock(),
                tool=tool, step_index=ex.current_step, args=args,
                reason=clean_reason or "", ok=False, verdict="blocked",
                error=error,
            ))
        seq = self._log_call(
            tool=tool, kind="gated", ok=False, verdict="blocked",
            session_id=ex.session_id if ex else None,
            execution_id=ex.id if ex else None,
            step_index=ex.current_step if ex else None,
            args=args, reason=clean_reason, error=error,
        )
        if ex is not None:
            ex.calls[-1].seq = seq or 0

    def _clause_satisfied(self, ex: ExecutionState, clause: RequireClause,
                          args: dict) -> tuple[bool, str | None]:
        """Evaluate a require clause at its configured scope. execution scope
        looks only at this execution's calls; session scope looks across every
        execution of the session (so e.g. an approval granted in one execution
        gates a fix in another); the loop and superflow scopes sit between
        (see _scope_executions)."""
        execs = self._scope_executions(ex, clause.scope)
        calls = [c for e in execs for c in e.calls]
        return evaluate_clause(calls, clause, args,
                               _SCOPE_WORDS.get(clause.scope, clause.scope))

    def gate_check(self, tool: str, args: dict | None) -> GateContext:
        """The gateway's form: the session reference travels INSIDE the
        arguments, as `execution_id` and `reason`, because that is how an MCP
        client sends it. Kept for Stratigate and the tests ported from it.
        TMSPL's own call path never uses this; it calls `admit`, where the
        reference is a separate parameter and the arguments are the tool's
        alone."""
        args = dict(args or {})
        execution_id = args.pop(EXEC_ARG, None)
        reason = args.pop(REASON_ARG, None)
        return self.admit(tool, args, execution_id, reason)

    @_transition
    def admit(self, tool: str, args: dict | None, execution_id: str | None,
              reason: str | None) -> GateContext:
        """See _admit."""
        trace("engine", "admit gated", tool, f"exec={execution_id}")
        try:
            ctx = self._admit(tool, args, execution_id, reason)
            trace("engine", "allowed", tool, f"call={ctx.admission.id}",
                  f"step={ctx.step_index}")
            # Letting this call through may itself have moved the session on
            # (a parent leaving its loop). Linkages on that fall due now.
            for event in ctx.transitions:
                if isinstance(event, dict) and event.get("event"):
                    ctx.due += self._fire(event["event"], event, event, True)
            return ctx
        except Refused as exc:
            trace("engine", "refused", tool, exc.refusal.code)
            raise

    def _admit(self, tool: str, args: dict | None, execution_id: str | None,
               reason: str | None) -> GateContext:
        """Decide whether a gated call may proceed. `args` are the tool's own
        arguments and nothing is read out of them: which execution the call
        belongs to, and why, are stated by the host. Raises a structured
        refusal (with recovery hints) when the call may not go ahead."""
        args = _own(dict(args or {}))

        if not execution_id:
            raise refuse(
                "NO_EXECUTION",
                f"{tool} is gated by stratigate: it may only be called inside "
                f"an active execution, with {EXEC_ARG} and {REASON_ARG} arguments",
                hint="loop: get_policy() -> open_session(...) -> "
                     "execute_pattern(...)/submit_plan(...) -> gated calls -> "
                     "recount(...). Use the execution_id from execute_pattern.",
            )
        ex = self._executions.get(execution_id)
        if ex is None:
            raise refuse("UNKNOWN_EXECUTION",
                         f"no execution {execution_id!r} (or it is not yours)",
                         hint="call get_session(gate_session_id) with your session id "
                              "to recover your active execution_id")
        session = self._sessions.get(ex.session_id)
        if session is None or session.status == "closed":
            self._gate_refuse(ex, tool, args, reason, "SESSION_CLOSED",
                              f"the session for execution {execution_id} is closed")
        if ex.status == "suspended":
            self._gate_refuse(
                ex, tool, args, reason, "SUSPENDED_RESUME_FIRST",
                f"execution {execution_id} is suspended (parked on an async "
                "wait); resume it before calling gated tools",
                next_call=next_call("resume", execution_id=ex.id, reason=ask()),
            )
        # A parent waiting on its nested loop: refused while an iteration is
        # open; between iterations, calling it ENDS the loop — committed only
        # once the call is admitted, so a refused call leaves the loop open.
        exiting_loop = ex.status == "looping"
        if exiting_loop and ex.live_children():
            child = ex.live_children()[-1]
            self._gate_refuse(
                ex, tool, args, reason, "PARENT_IN_LOOP",
                f"execution {execution_id} is waiting on its nested loop; "
                f"iteration {child.id} ({child.pattern.name!r}) is {child.status}",
                hint=f"work in {child.id}; recount it (decision=\"close\" ends "
                     "the loop) to return to this execution",
            )
        if ex.bootstrap and ex.status != "active":
            self._gate_refuse(
                ex, tool, args, reason, "BOOTSTRAP_CLOSED",
                f"the bootstrap {execution_id} closed when the session's first "
                "flow started (or its superflow was declared); bootstrap tools "
                "cannot be called after it",
                hint="carry on in the session's current flow")
        if ex.status not in ("active", "looping"):
            self._gate_refuse(
                ex, tool, args, reason, "EXECUTION_ENDED",
                f"execution {execution_id} was already recounted; start the "
                "next iteration to keep working",
                next_call=next_call("start_pattern", session_id=ex.session_id,
                                    pattern=ask("name"), intent=ask(),
                                    reason=ask()),
            )
        if not isinstance(reason, str) or not reason.strip():
            self._gate_refuse(
                ex, tool, args, reason, "MISSING_REASON",
                f"every gated call must carry a non-empty {REASON_ARG} explaining "
                "why this call serves the current intent (recorded for provenance)",
                state={"execution_id": execution_id, "intent": ex.intent},
            )

        # Every gating decision below reads the SESSION-PINNED policy (§17):
        # a reload after this session opened does not change its rules.
        pol = self.policy_for(session)
        owner = pol.phase_claiming(tool)
        if owner is not None and owner != ex.session_phase:
            code, when = (
                ("BOOTSTRAP_ONLY", "runs before any flow") if owner == "bootstrap"
                else ("FINALIZE_ONLY",
                      "runs after the last flow, opened by finalize_session"))
            self._gate_refuse(
                ex, tool, args, reason, code,
                f"{tool} is a {owner} tool: callable only during the "
                f"session's {owner}, which {when}")

        # LLM-supplied values for hidden/injected params are never trusted —
        # discard them up front (the vault is the only source of truth).
        discarded = [k for k in list(args)
                     if k in self.hidden_params_for(tool, pol)]
        for key in discarded:
            args.pop(key)

        # ---- loop guards and global rules (before pattern admission) ------ #
        guard = pol.loop_guard
        if ex.admitted_count() >= guard.max_calls_per_execution:
            self._gate_refuse(
                ex, tool, args, reason, "LOOP_BUDGET",
                f"this execution has spent its loop-guard budget of "
                f"{guard.max_calls_per_execution} calls",
                hint=f'call recount(execution_id="{ex.id}", ...) to close this '
                     "iteration and decide what (if anything) remains from the "
                     "recap — do not try to push through",
                source={"kind": "loop_guard",
                        "limit": "max_calls_per_execution"},
            )
        matched_rules = pol.rules_for(tool)
        for rule_key, rule in matched_rules:
            if (rule.max_calls_per_execution is not None
                    and ex.tool_admitted(tool) >= rule.max_calls_per_execution):
                self._gate_refuse(
                    ex, tool, args, reason, "RULE_LIMIT",
                    f"{tool} has reached its per-execution limit of "
                    f"{rule.max_calls_per_execution} (rule {rule_key!r})",
                    source={"kind": "rule", "rule": rule_key,
                            "limit": "max_calls_per_execution"},
                )
            if rule.max_calls_per_session is not None:
                # Every admitted call of this tool anywhere in the session,
                # finished or not, successful or not.
                session_count = sum(e.tool_admitted(tool)
                                    for e in session.executions)
                if session_count >= rule.max_calls_per_session:
                    self._gate_refuse(
                        ex, tool, args, reason, "RULE_LIMIT",
                        f"{tool} has reached its per-session limit of "
                        f"{rule.max_calls_per_session} (rule {rule_key!r}); "
                        "this is a hard policy stop",
                        source={"kind": "rule", "rule": rule_key,
                                "limit": "max_calls_per_session"},
                    )
        # ---- pattern admission --------------------------------------------- #
        steps = ex.pattern.steps
        candidates = [j for j in range(ex.current_step, len(steps))
                      if steps[j].matches(tool)]
        # A call still running in a later step holds the position there for
        # now: if it succeeds the pattern is past this step, so an earlier
        # step is not open while it is in flight.
        floor = max([ex.current_step] + [a.step for a in ex.running])
        if candidates and all(j < floor for j in candidates):
            self._gate_refuse(
                ex, tool, args, reason, "CALL_IN_PROGRESS",
                f"{tool} belongs to step {candidates[-1] + 1} "
                f"({steps[candidates[-1]].label(candidates[-1])}), and a call "
                f"in step {floor + 1} ({steps[floor].label(floor)}) has been "
                "let through and has not finished",
                hint="wait for that call to finish; if it succeeds the "
                     "pattern has moved past this step",
                source={"kind": "step", "pattern": ex.pattern.name,
                        "step": steps[floor].label(floor), "index": floor + 1})
        candidates = [j for j in candidates if j >= floor]
        if not candidates:
            passed = [j for j in range(ex.current_step) if steps[j].matches(tool)]
            if passed:
                self._gate_refuse(
                    ex, tool, args, reason, "STEP_PASSED",
                    f"{tool} belongs to step {passed[-1] + 1} "
                    f"({steps[passed[-1]].label(passed[-1])}), which this "
                    f"execution has moved past (now at step {ex.current_step + 1}). "
                    "Steps advance forward only.",
                    hint="if you genuinely need to redo earlier work, recount "
                         "this execution and start a new pattern",
                    allowed_now=self._allowed_now(ex),
                    source={"kind": "step", "pattern": ex.pattern.name,
                            "step": steps[passed[-1]].label(passed[-1]),
                            "index": passed[-1] + 1},
                )
            self._gate_refuse(
                ex, tool, args, reason, "NOT_IN_PATTERN",
                f"{tool} is not part of the pattern {ex.pattern.name!r} for "
                f"execution {execution_id}",
                allowed_now=self._allowed_now(ex),
                hint="finish this pattern and recount, then choose a pattern "
                     "(or submit_plan) that includes this tool",
            )

        blocker: tuple[str, str, dict] | None = None
        chosen: int | None = None
        for j in candidates:
            unmet = [k for k in range(ex.current_step, j)
                     if ex.step_call_count(k) < steps[k].min_calls]
            if unmet:
                k = unmet[0]
                blocker = blocker or (
                    "STEP_UNMET",
                    f"{tool} sits at step {j + 1} ({steps[j].label(j)}), but step "
                    f"{k + 1} ({steps[k].label(k)}) still needs "
                    f"{self._step_need(ex, k)}",
                    {"allowed_now": self._allowed_now(ex),
                     "source": {"kind": "step", "pattern": ex.pattern.name,
                                "step": steps[k].label(k), "index": k + 1}},
                )
                continue
            if (steps[j].max_calls is not None
                    and ex.step_admitted(j) >= steps[j].max_calls):
                blocker = blocker or (
                    "STEP_EXHAUSTED",
                    f"step {j + 1} ({steps[j].label(j)}) has used all "
                    f"{steps[j].max_calls} of its allowed calls",
                    {"allowed_now": self._allowed_now(ex),
                     "source": {"kind": "step", "pattern": ex.pattern.name,
                                "step": steps[j].label(j), "index": j + 1,
                                "limit": "max_calls"},
                     "hint": "move on to a later step, or recount if the "
                             "pattern has run its course"},
                )
                continue
            chosen = j
            break
        if chosen is None:
            code, message, extra = blocker or (
                "NOT_IN_PATTERN", f"{tool} cannot be called now", {})
            self._gate_refuse(ex, tool, args, reason, code, message, **extra)

        # ---- approvals: while one is awaited nothing is let through, and a
        # step under an approval runs only its declared, approved calls, with
        # their FROZEN arguments ------------------------------------------- #
        bundle_ref: tuple = ()
        held = self._bundles_of(ex)
        awaited = [b for b in held if b.status == "pending"]
        if awaited:
            self._gate_refuse(
                ex, tool, args, reason, "BUNDLE_UNAPPROVED",
                f"the approval {awaited[0].approval!r} asked for in this "
                "execution has not been decided yet; no call is let through "
                "until it is",
                hint="wait for the decision; what was declared is what the "
                     "approver is looking at")
        block = ex.pattern.block_at(chosen)
        if block is not None:
            name, first, _last = block
            bundle = next((b for b in held if b.first_step == first), None)
            if bundle is None:
                self._gate_refuse(
                    ex, tool, args, reason, "NOT_IN_BUNDLE",
                    f"step {chosen + 1} ({steps[chosen].label(chosen)}) is "
                    f"under the approval {name!r}: its calls run only once "
                    "declared and approved",
                    hint="declare_actions(execution_id, actions=[{tool, args}, …]) "
                         "with every call you mean to make under this "
                         "approval; then trigger them once it is approved")
            if bundle.status == "denied":
                self._gate_refuse(
                    ex, tool, args, reason, "APPROVAL_DENIED",
                    f"the approval {name!r} was denied"
                    + (f": {bundle.decision_note}" if bundle.decision_note
                       else ""),
                    hint="recount this execution; the denied calls cannot "
                         "be made in it")
            action, problem = self._next_bundle_action(bundle, tool)
            if action is None:
                self._gate_refuse(
                    ex, tool, args, reason, "NOT_IN_BUNDLE", problem,
                    hint="only the calls declared and approved may be made "
                         "under this approval")
            args = _own(action.args)          # FREEZE: the LLM's trigger args are ignored
            bundle_ref = (bundle, action)

        # ---- prerequisites over remembered results -------------------------- #
        step = steps[chosen]
        step_source = {"kind": "step", "pattern": ex.pattern.name,
                       "step": step.label(chosen), "index": chosen + 1}
        rule_clauses: list[tuple[str, dict, RequireClause]] = [
            ("step", step_source, c) for c in step.requires
        ]
        for rule_key, rule in matched_rules:
            rule_clauses.extend(
                (f"rule {rule_key!r}", {"kind": "rule", "rule": rule_key}, c)
                for c in rule.requires)
        # EVERY requirement is checked before refusing, so the refusal can
        # say all of what is missing at once. A model told only the first
        # would fix it and then meet the next.
        unmet: list[dict] = []
        first_message = ""
        for origin, source, clause in rule_clauses:
            satisfied, detail = self._clause_satisfied(ex, clause, args)
            if satisfied:
                continue
            where = (" within this execution" if clause.scope == "execution"
                     else "")      # describe() already names wider scopes
            if not unmet:
                first_message = (f"{tool} requires {clause.describe()}{where} "
                                 f"({origin} prerequisite): {detail}")
            unmet.append({"source": source,
                          "requires": clause.describe(),
                          "tools": list(clause.tools),
                          "scope": clause.scope,
                          "detail": detail})
        if unmet:
            more = (f" (and {len(unmet) - 1} more unmet requirement(s); "
                    "see `unmet`)" if len(unmet) > 1 else "")
            self._gate_refuse(
                ex, tool, args, reason, "PREREQ_UNMET",
                first_message + more,
                hint=("a check of an earlier result has not passed; this "
                      "tool stays refused until every such check passes"
                      if all(t.startswith("validate:")
                             for t in unmet[0]["tools"]) else
                      f"make a qualifying call of {unmet[0]['tools']} first; "
                      "remembered results are checked automatically"),
                allowed_now=self._allowed_now(ex),
                source=unmet[0]["source"],
                unmet=unmet,
            )

        # ---- vault injection ------------------------------------------------ #
        injected: list[str] = []
        for arg_name, spec in self.inject_specs_for(tool, pol).items():
            resolved, value, detail = self._resolve_injection(ex, spec, args)
            if resolved:
                args[arg_name] = value
                injected.append(arg_name)
            elif spec.required:
                self._gate_refuse(
                    ex, tool, self.visible_args(tool, args), reason,
                    "INJECTION_UNRESOLVED",
                    f"{tool} needs {arg_name!r}, which stratigate resolves "
                    f"server-side from stored results of {spec.tools} — {detail}",
                    hint=f"make a successful call of {spec.tools} first; the "
                         "value is stored and injected automatically (you never "
                         "see or supply it yourself)",
                )

        # ---- repeat guard (skipped for `repeatable` poll-style reads whose result changes
        # over time — e.g. an approval check; echoing the stale prior result
        # there would be actively wrong) -------------------------------------- #
        fingerprint = call_fingerprint(tool, args)
        repeatable = any(rule.repeatable for _, rule in matched_rules)
        if not repeatable:
            # Successful identical calls, plus identical ones still running
            # (so two sent together cannot both pass). A FAILED identical
            # call is not counted: retrying after a failure is not a loop.
            repeats = (ex.fingerprints.get(fingerprint, 0)
                       + ex.running_identical(fingerprint))
            if repeats >= guard.max_repeat_identical:
                prior = ex.prior_result(fingerprint)
                self._gate_refuse(
                    ex, tool, self.visible_args(tool, args), reason, "REPEAT_CALL",
                    f"you already made this exact call ({tool} with identical "
                    f"arguments) {repeats}x this execution",
                    prior_result=(digest(self.visible_result(ex.session_id, tool, prior))
                                  if prior is not None else None),
                    hint="do not redo work — use the prior_result above, vary the "
                         "call if you need something different, or recount(...) to "
                         "review everything done so far",
                )

        # Outbound args with alias tokens swapped for their real values (the
        # LLM held tokens; upstream gets the real thing). forward_args keeps the
        # tokens — that is what we record/show, so the ledger never leaks reals.
        upstream = self.detokenize(ex.session_id, args)

        transitions = ([self._exit_loop(ex, str(reason), f"parent called {tool}")]
                       if exiting_loop else [])
        # The call is now ADMITTED and counts against every limit from this
        # moment, before the tool has run. record_gated settles it.
        admission = Admission(id=self._new_admission_id(), tool=tool,
                              step=chosen, fingerprint=fingerprint,
                              execution_id=ex.id)
        ex.running.append(admission)
        if bundle_ref:
            bundle_ref[1].reserved = True     # no other call may take this action
        ctx = GateContext(tool=tool, execution=ex, step_index=chosen,
                          forward_args=args, reason=str(reason),
                          fingerprint=fingerprint, injected=injected,
                          discarded=discarded, tool_args=upstream, bundle_ref=bundle_ref,
                          transitions=transitions, admission=admission)
        self._admissions[admission.id] = ctx
        return ctx

    # ---- admissions: one way in, one way out ----------------------------- #

    def admit_passthrough(self, tool: str, classification: str, args: dict,
                          execution_id: str | None,
                          reason: str | None) -> Passthrough:
        """An open or logged call still gets an admission, so that it too is
        finished exactly once and recorded as it was when it was let through."""
        trace("engine", "pass through", classification, tool,
              f"exec={execution_id}")
        entry = Passthrough(self._new_admission_id(), tool, classification,
                            _own(dict(args or {})), execution_id,
                            reason if isinstance(reason, str) else None)
        self._admissions[entry.id] = entry
        return entry

    def _new_admission_id(self) -> str:
        admission_id = self._new_id("call")
        if admission_id in self._admissions:
            raise HostError(
                f"the id source handed back {admission_id!r}, which is already "
                "the id of an open call. Ids must be unique")
        return admission_id

    def is_open(self, handle: Any) -> bool:
        """True when `handle` is the very record this engine holds for an
        open call. An id that merely matches is not enough."""
        admission_id = getattr(getattr(handle, "admission", handle), "id", None)
        return (admission_id is not None
                and self._admissions.get(admission_id) is handle)

    def _claim(self, handle: Any, tool: str) -> str:
        """Take an open call out of the table, or refuse. The take is a
        single dictionary operation, so two finishers racing for one call
        cannot both get it."""
        admission_id = getattr(getattr(handle, "admission", handle), "id", None)
        claimed = (self._admissions.pop(admission_id, None)
                   if admission_id is not None else None)
        if claimed is not handle:
            if claimed is not None:
                self._admissions[admission_id] = claimed    # someone else's
            raise HostError(
                f"{tool}: this call is not one this engine admitted, or it "
                "was already finished")
        return admission_id

    @_transition
    def settle_passthrough(self, entry: Passthrough, outcome: str,
                           result: Any = None, error: str | None = None,
                           duration_ms: float | None = None) -> None:
        if outcome not in OUTCOMES:
            raise HostError(f"outcome must be one of {OUTCOMES}; got {outcome!r}")
        trace("engine", "finish", entry.classification, entry.tool, outcome)
        admission_id = self._claim(entry, entry.tool)
        if entry.classification != "logged":
            return
        ok = outcome == "succeeded"
        if outcome == "unknown":
            error = f"outcome unknown: {error or 'the host could not say whether the tool ran'}"
        elif outcome == "not_run":
            error = f"not run: {error or 'the host did not run the tool'}"
        ex = (self._executions.get(entry.execution_id)
              if entry.execution_id else None)
        try:
            self._log_call(
                tool=entry.tool, kind="logged", ok=ok,
                verdict={"not_run": "not_run",
                         "unknown": "unknown"}.get(outcome, "allowed"),
                session_id=ex.session_id if ex else None,
                execution_id=ex.id if ex else None,
                args=entry.args, reason=entry.reason,
                result=_own(result) if ok else None,
                duration_ms=duration_ms, error=error)
        except BaseException:
            self._admissions[admission_id] = entry      # still open; try again
            raise

    def open_admissions(self, session_id: str | None = None) -> list[dict]:
        """Gated calls let through and not yet settled. A host that lost track
        of a call (a crash, a cancelled task) finds it here."""
        out = []
        for c in list(self._admissions.values()):
            if isinstance(c, GateContext):
                eid, sid = c.execution.id, c.execution.session_id
                if c.admission is None:
                    continue
                entry = {"id": c.admission.id, "tool": c.tool,
                         "classification": "gated"}
            else:
                ex = self._executions.get(c.execution_id) if c.execution_id else None
                eid, sid = (ex.id, ex.session_id) if ex else (None, None)
                entry = {"id": c.id, "tool": c.tool,
                         "classification": c.classification}
            if session_id is None or sid == session_id:
                out.append({**entry, "execution_id": eid, "session_id": sid})
        return out

    def settle_open(self, admission_id: str, outcome: str,
                    error: str | None = None) -> dict:
        """Settle an open gated call by its id, for a host that no longer has
        the handle. Only for calls that did not succeed: a success carries a
        result and is finished through the handle."""
        trace("engine", "settle open call", admission_id, outcome)
        if outcome not in ("failed", "not_run", "unknown"):
            raise HostError(
                "a call can be settled by id only as failed, not_run or unknown")
        ctx = self._admissions.get(admission_id)
        if isinstance(ctx, Passthrough):
            self.settle_passthrough(ctx, outcome, error=error)
            return {}
        if not isinstance(ctx, GateContext):
            raise HostError(f"no open call {admission_id!r} on this engine")
        return self.record_gated(ctx, error=error, outcome=outcome)

    def record_gated(self, ctx: GateContext, ok: bool | None = None,
                     result: Any = None, error: str | None = None,
                     duration_ms: float | None = None,
                     outcome: str | None = None) -> dict:
        """Settle an admitted gated call. `outcome` is how the host says it
        ended (`ok` True/False is shorthand for the first two):

          succeeded  the tool ran; `result` is evidence; the step may advance
          failed     the tool ran and failed; charged against limits, proves
                     nothing
          not_run    the tool was never run; the admission is given back and
                     nothing is charged
          unknown    the host cannot say; charged against limits like a
                     failure, because it may have gone through

        A call is settled once, by the engine that admitted it. Storage is
        written BEFORE the engine counts the call, so a failed write leaves
        the admission open to be settled again rather than counted twice.
        Returns a status block describing where the execution now stands."""
        trace("engine", "finish gated", ctx.tool, outcome if outcome else
              ("succeeded" if ok else "failed"))
        if outcome is None:
            outcome = "succeeded" if ok else "failed"
        if outcome not in OUTCOMES:
            raise HostError(f"outcome must be one of {OUTCOMES}; got {outcome!r}")
        ok = outcome == "succeeded"
        ex = ctx.execution
        admission = ctx.admission
        if admission is None:
            raise HostError(
                f"{ctx.tool}: this call is not one this engine admitted, or it "
                "was already finished")
        serialized = _own(result) if ok else None      # before the claim: may raise
        self._claim(ctx, ctx.tool)
        return self._settle_gated(ctx, outcome, serialized, error, duration_ms)

    @_transition
    def _settle_gated(self, ctx: GateContext, outcome: str, serialized: Any,
                      error: str | None, duration_ms: float | None) -> dict:
        """Settle a call: its outcome row, the step the pattern moved to, a
        bundle action used up, and every result check the call now owes."""
        ok = outcome == "succeeded"
        ex = ctx.execution
        admission = ctx.admission
        if outcome == "unknown":
            error = f"outcome unknown: {error or 'the host could not say whether the tool ran'}"
        elif outcome == "not_run":
            error = f"not run: {error or 'the host did not run the tool'}"
        elif ctx.discarded and not error:
            # ok rows carry the discard note in the error column — it is a
            # provenance signal (the model tried to supply a managed value)
            error = f"note: discarded LLM-supplied hidden arg(s): {ctx.discarded}"
        verdict = {"not_run": "not_run", "unknown": "unknown"}.get(outcome, "allowed")

        seq = self._log_call(
            tool=ctx.tool, kind="gated", ok=ok, verdict=verdict,
            session_id=ex.session_id, execution_id=ex.id,
            step_index=ctx.step_index, args=ctx.forward_args,
            reason=ctx.reason, result=serialized, duration_ms=duration_ms,
            error=error,
        )

        ctx.recorded_result = serialized
        ex.running[:] = [a for a in ex.running if a is not admission]
        ctx.admission = None
        ex.calls.append(RecordedCall(
            ts=self._clock(),
            tool=ctx.tool, step_index=ctx.step_index, args=ctx.forward_args,
            reason=ctx.reason, ok=ok, verdict=verdict, result=serialized,
            error=error, duration_ms=duration_ms, fingerprint=ctx.fingerprint,
            seq=seq or 0,
        ))
        if ctx.bundle_ref:
            bundle, action = ctx.bundle_ref
            action.reserved = False
            # A triggered action is used up when it ran, and also when nobody
            # can say whether it ran: an approved action must not run twice.
            if outcome in ("succeeded", "unknown"):
                action.consumed = True
                self._save_bundle(bundle)
        if ok:
            # Register alias tokens from the real result so they can be mapped
            # back when the LLM later passes a token to another call.
            self._register_aliases(ex.session_id, ctx.tool, serialized)
            ex.fingerprints[ctx.fingerprint] = \
                ex.fingerprints.get(ctx.fingerprint, 0) + 1
            if any(rule.mutating
                   for _, rule in self._policy_for_ex(ex).rules_for(ctx.tool)):
                # The world changed: prior observations may legitimately be
                # re-made. Reset repeat counters (keeping this call's own).
                ex.fingerprints = {ctx.fingerprint: ex.fingerprints[ctx.fingerprint]}
        # The position only ever moves FORWARD: a call admitted in an earlier
        # step that finishes late must not drag the pattern back.
        if ok and ctx.step_index > ex.current_step:
            ex.current_step = ctx.step_index
            self._save_execution(ex)
        if ok:
            ctx.checks = self._open_checks(ctx, serialized)
        return self._settled_status(ctx)

    def _settled_status(self, ctx: GateContext) -> dict:
        """Where the execution stands after a call was settled."""
        ex = ctx.execution
        step = ex.pattern.steps[ctx.step_index]
        satisfied = ex.pattern_satisfied()
        status: dict[str, Any] = {
            "phase": "ACT",
            "execution_id": ex.id,
            "pattern": ex.pattern.name,
            "step": f"{ctx.step_index + 1}/{len(ex.pattern.steps)}",
            "step_name": step.label(ctx.step_index),
            "calls_in_step": ex.step_call_count(ctx.step_index),
            "pattern_satisfied": satisfied,
        }
        if step.max_calls is not None:
            status["step_calls_remaining"] = step.max_calls - ex.step_admitted(ctx.step_index)
        if ctx.injected:
            status["injected_args"] = ctx.injected  # names only, never values
        if ctx.bundle_ref:
            bundle, _ = ctx.bundle_ref
            done = sum(1 for a in bundle.actions if a.consumed)
            status["bundle"] = {"id": bundle.id, "triggered": done,
                                "of": len(bundle.actions),
                                "note": "frozen declared args were used; any args "
                                        "you passed were ignored"}
        if ctx.discarded:
            status["discarded_args"] = ctx.discarded
            status["warning"] = ("you supplied argument(s) the gateway manages "
                                 "server-side; your values were discarded and "
                                 "the stored ones used instead")
        if ctx.transitions:
            status["transitions"] = ctx.transitions
        if satisfied:
            status["hint"] = ("all required steps satisfied — when this "
                              "iteration's work is done, [REFLECT] by calling "
                              f'recount(execution_id="{ex.id}", ...)')
        else:
            unmet = ex.first_unmet_step()
            if unmet is not None and unmet != ctx.step_index:
                status["hint"] = (f"still in [ACT]: step {unmet + 1} "
                                  f"({ex.pattern.steps[unmet].label(unmet)}) still "
                                  f"needs {self._step_need(ex, unmet)}")
        return status

    @staticmethod
    def _step_need(ex: ExecutionState, k: int) -> str:
        """What step k still needs, phrased for its kind (tools vs loop)."""
        step = ex.pattern.steps[k]
        missing = step.min_calls - ex.step_call_count(k)
        if step.loop is not None:
            return (f"{missing} more counted iteration(s) of its loop over "
                    f"{step.loop.patterns} (execute_pattern with "
                    f'parent_execution_id="{ex.id}")')
        return f"{missing} more call(s) of: {step.tools}"

    @_transition
    def record_logged(self, tool: str, args: dict | None, ok: bool,
                      result: Any = None, error: str | None = None,
                      duration_ms: float | None = None, *,
                      execution_id: Any = _IN_ARGS,
                      reason: Any = _IN_ARGS) -> None:
        """Ledger a pass-through ('logged' class) call; does not advance
        steps. Without the keyword arguments, the session reference is read
        out of `args` (the gateway's form; see gate_check)."""
        args = dict(args or {})
        if execution_id is _IN_ARGS:
            execution_id = args.pop(EXEC_ARG, None)
            reason = args.pop(REASON_ARG, None)
        ex = self._executions.get(execution_id) if execution_id else None
        self._log_call(
            tool=tool, kind="logged", ok=ok,
            session_id=ex.session_id if ex else None,
            execution_id=ex.id if ex else None,
            args=args, reason=reason if isinstance(reason, str) else None,
            result=result if ok else None,
            duration_ms=duration_ms, error=error,
        )

    # -------------------------------------------------------------- recaps

    def _allowed_now(self, ex: ExecutionState) -> list[dict]:
        """Which tools are callable next, and why — bounded, for coaching."""
        steps = ex.pattern.steps
        out = []
        for j in range(ex.current_step, len(steps)):
            if any(ex.step_call_count(k) < steps[k].min_calls
                   for k in range(ex.current_step, j)):
                break
            used = (ex.loop_started(j) if steps[j].loop is not None
                    else ex.step_admitted(j))
            if steps[j].max_calls is not None and used >= steps[j].max_calls:
                continue
            if steps[j].loop is not None:
                entry = {
                    "step": j + 1,
                    "name": steps[j].label(j),
                    "loop": steps[j].loop.patterns,
                    "iterations_counted": ex.step_call_count(j),
                    "iterations_started": used,
                    "min_calls": steps[j].min_calls,
                    "next_call": next_call(
                        "start_pattern", session_id=ex.session_id,
                        pattern=ask("one of the loop's patterns",
                                    one_of=steps[j].loop.patterns),
                        parent_execution_id=ex.id, intent=ask(), reason=ask()),
                }
                if steps[j].max_calls is not None:
                    entry["max_calls"] = steps[j].max_calls
                out.append(entry)
                continue
            entry: dict[str, Any] = {
                "step": j + 1,
                "name": steps[j].label(j),
                "tools": steps[j].tools,
                "calls_used": ex.step_call_count(j),
                "min_calls": steps[j].min_calls,
            }
            if steps[j].max_calls is not None:
                entry["max_calls"] = steps[j].max_calls
            if steps[j].requires:
                entry["requires"] = [c.describe() for c in steps[j].requires]
            if steps[j].approval is not None:
                entry["approval"] = steps[j].approval
            out.append(entry)
        return out

    def _execution_digest(self, ex: ExecutionState) -> dict:
        by_tool: dict[str, int] = {}
        for c in ex.successful_calls():
            by_tool[c.tool] = by_tool.get(c.tool, 0) + 1
        recent = [
            {"tool": c.tool, "verdict": c.verdict, "ok": c.ok, "reason": c.reason}
            for c in ex.calls[-10:]
        ]
        return {"total_calls": len(ex.successful_calls()),
                "blocked_attempts": len(ex.blocked_calls()),
                "by_tool": by_tool, "last_calls": recent}

    def _session_recap(self, session: SessionState) -> dict:
        iterations = []
        for n, ex in enumerate(session.executions, start=1):
            entry = {
                "iteration": n,
                "execution_id": ex.id,
                "pattern": ex.pattern.name,
                "intent": ex.intent,
                "status": ex.status,
                "summary": ex.summary,
                "decision": ex.decision,
                "calls": len(ex.successful_calls()) or None,
                "blocked": len(ex.blocked_calls()) or None,
            }
            if ex.parent_id:
                entry["parent_execution_id"] = ex.parent_id
                entry["depth"] = ex.depth
            if ex.stage:
                entry["stage"] = ex.stage
                entry["cycle"] = ex.cycle
            iterations.append(entry)
        pol = self.policy_for(session)
        recap = {
            "gate_session_id": session.id,
            "goal": session.goal,
            "status": session.status,
            "iterations_completed": sum(1 for e in session.executions
                                        if e.status == "recounted"),
            "iterations": iterations[-20:],
            "session_call_counts": self._call_counts(session.id),
            "policy_version": session.policy_version_id,
            "patterns_available": [
                {"name": p.name, "description": p.description}
                for p in pol.patterns
            ],
        }
        if len(iterations) > 20:
            recap["iterations_omitted"] = (
                f"{len(iterations) - 20} earlier iteration(s) not shown; "
                "get_ledger has the full record")
        if session.superflow and session.status == "open":
            try:
                recap["superflow"] = self._superflow_status(session, pol)
            except Refused as exc:
                # Re-orientation must never fail outright: a session repinned
                # onto a policy without its superflow can still be read and
                # closed.
                recap["superflow"] = {"error": json.loads(str(exc))}
        if session.superflow:
            # One line per cycle survives however long the run: the rollup
            # stage's summary, so a fresh context re-orients from cycles
            # rather than from a truncated tail of iterations (dev-note 0006).
            flow = pol.superflow(session.superflow)
            if flow is not None:
                recap["cycles"] = [
                    {"cycle": c,
                     "stages": [e.stage for e in session.executions
                                if e.depth == 0 and e.cycle == c],
                     "summary": self._cycle_rollup(session, flow, c)}
                    for c in range(max(1, session.cycle - 9), session.cycle + 1)
                ]
        return recap
