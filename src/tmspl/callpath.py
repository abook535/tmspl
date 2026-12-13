"""The one way a tool call goes through the engine.

A host presents every tool call here and nowhere else. This is the sequence
Stratigate's gateway once wrote out twice (once per route); where its two
routes differed, one choice was made and is kept here.

Two steps, with the tool run by the host in between:

    begun = begin_call(engine, tool, args, context)
    if begun.refusal is not None:
        ...                                  # refused: the tool must NOT be run
    # carry out begun.events, if any
    if begun.answer is not None:
        return begun.answer                  # the tool must NOT be run
    ... run the tool with begun.arguments ...
    result = await finish_call(engine, begun, succeeded(data))   # or failed(text)
    for due in result.due:                   # http checks the result now owes
        ...make the request...
        gate.report_check(due.id, succeeded(reply))          # or failed(text)

The host STATES how the call ended. It is not inferred from whether something
raised: an MCP host receives a failed call as an ordinary result carrying an
error flag, and treating that as success is a real defect on Stratigate's
advertised route (see the comparison results).

The host may report four outcomes: succeeded(data), failed(text),
not_run(text) when the tool was never run, and unknown(text) when it cannot
say. A call that was begun and will not be run must be given back with
abort_call (or finished as not_run); otherwise it stays counted.

Every begun call has an id (`Begun.id`), and the ENGINE keeps its own record
of the call. A call is finished ONCE, by the gate that began it. A copy of a
handle is the same call: whichever is finished first settles it, and any
further finish, or a finish on another gate, is a HostError.

An open call is known only to the running process. A new gate starts empty.

`run_call` does both steps around an `invoke` callback, which must return one
of the four outcomes. It settles the call on every way out.

What the host supplies:

  tool      the tool's name as "<prefix>__<tool-name>"
  args      the tool's own arguments, and nothing else. They are never
            searched for a session reference: an argument that happens to be
            called "reason" or "execution_id" is the tool's, and reaches it
  context   which execution the call belongs to, and the stated reason, if any

begin_call never raises for a refusal: the three answers (allow, answer,
refuse) all come back as values. See results.py.

Status: this wraps the engine as it is today and is meant to decide exactly
what the gateway's lazy route decides.
"""

from __future__ import annotations

import copy
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from .engine import (OUTCOMES, Engine, GateContext, Passthrough,
                     refuse)
from .names import is_tool_name
from .results import BREAKAGES, HostError, Refuse, Refused, breakage

Invoke = Callable[[dict], Awaitable["Outcome"]]
Effects = Callable[[list], Awaitable[None]]


@dataclass
class CallContext:
    """Where a call belongs. Kept apart from the tool's own arguments so a
    tool never receives it and a model cannot supply it. Both are None for a
    call outside any session."""
    execution_id: str | None = None
    reason: str | None = None


@dataclass
class Outcome:
    """How the host says a tool call ended."""
    ok: bool
    result: Any = None           # plain JSON data, when ok
    error: str | None = None     # what went wrong, when not ok
    kind: str = ""               # succeeded | failed | not_run | unknown

    def __post_init__(self):
        if not self.kind:
            self.kind = "succeeded" if self.ok else "failed"


def succeeded(result: Any) -> Outcome:
    """The tool ran and this is what it returned."""
    return Outcome(True, result=result, kind="succeeded")


def failed(error: str) -> Outcome:
    """The tool ran and failed."""
    return Outcome(False, error=error, kind="failed")


def not_run(error: str = "") -> Outcome:
    """The tool was never run. The call is given back: nothing is charged."""
    return Outcome(False, error=error or None, kind="not_run")


def unknown(error: str = "") -> Outcome:
    """The host cannot say whether the tool ran (a timeout, a dropped
    connection, a cancelled task). Charged like a failure, since it may have
    gone through."""
    return Outcome(False, error=error or None, kind="unknown")


@dataclass
class CallResult:
    tool: str
    classification: str            # gated | logged | open
    invoked: bool                  # False when the tool was not run
    result: Any                    # what the model may see
    status: dict | None = None     # progress, for gated calls
    error: str | None = None       # set when the call did not succeed
    refusal: Refuse | None = None  # set when the call was refused, or could not be recorded
    outcome: str = "succeeded"     # succeeded | failed | not_run | unknown
    # True when the policy hides anything about this tool from the session
    # (part of its result, an argument). The host must then show the model
    # `result` and `error` as given here and nothing else the tool handed
    # back: no other content, no text of its own.
    hides: bool = False
    exception: BaseException | None = field(default=None, repr=False)
    # Outside checks (the policy's http_check) this call's result now owes.
    # The host makes each request and gives the reply to gate.report_check.
    # They are for the host; the model's result does not carry them.
    due: list = field(default_factory=list)
    # Saves that the host's memory did not take while this call was
    # being finished. The session is unaffected.
    save_failures: list = field(default_factory=list)

    @property
    def broken(self) -> bool:
        """The session is broken: memory failed or the engine did, so this
        call could not be decided or recorded. `refusal.code` says which, and
        `refusal.facts["still_open"]` whether the call is still to be
        settled."""
        return self.refusal is not None and self.refusal.code in BREAKAGES


@dataclass
class Begun:
    """What begin_call hands back. It is also the handle finish_call needs."""
    tool: str
    classification: str
    arguments: dict                         # what the tool must be run with
    events: list = field(default_factory=list)   # session events now due
    answer: CallResult | None = None        # set => do not run the tool
    refusal: Refuse | None = None           # set => refused; do not run the tool
    id: str | None = None                   # the engine's id for this call; None when there is nothing to finish
    # Outside calls (the policy's linkages) that letting this call through
    # made due. The host makes them and reports each: gate.report_linkage.
    due: list = field(default_factory=list)
    # Saves that the host's memory did not take while this call was
    # being begun. The session is unaffected.
    save_failures: list = field(default_factory=list)
    # The engine's own record of this call. The engine recognises a call by
    # this object, not by the id, and records what IT holds, so nothing a
    # host does to this handle afterwards changes what is recorded.
    _ctx: GateContext | Passthrough | None = field(default=None, repr=False)
    _started: float = field(default_factory=time.perf_counter, repr=False)
    exception: BaseException | None = field(default=None, repr=False)

    @property
    def broken(self) -> bool:
        """The call could not be decided because the session is broken
        (memory failed, or the engine did). Nothing was let through."""
        return self.refusal is not None and self.refusal.code in BREAKAGES

    @property
    def decision(self) -> str:
        """allow | answer | refuse"""
        if self.refusal is not None:
            return "refuse"
        return "answer" if self.answer is not None else "allow"


def begin_call(engine: Engine, tool: str, args: dict | None,
               context: CallContext | None = None) -> Begun:
    """Decide whether the call may go ahead. The answer is in the returned
    Begun: `.decision` is allow, answer or refuse. A refusal is recorded by
    the engine before it is returned."""
    # Only this call's own execution is looked at. Other sessions, and other
    # executions, have calls open on the same gate; they are none of this
    # call's business.
    execution_id = context.execution_id if context is not None else None

    def open_here() -> set[str]:
        if execution_id is None:
            return set()
        return {i for i, held in engine._admissions.items()
                if getattr(getattr(held, "execution", None), "id", None) == execution_id
                or getattr(held, "execution_id", None) == execution_id}

    before = open_here()
    try:
        return _begin(engine, tool, args, context)
    except Refused as exc:
        return Begun(tool, "refused", {}, refusal=exc.refusal)
    except HostError:
        raise                      # the host's own mistake (a bad id source)
    except Exception as exc:
        # The engine failed. Reported as a value, like a refusal, with its
        # own code. Normally nothing was let through; if the failure came
        # AFTER the call was admitted, the call is given back here, and if
        # even that cannot be done the reply says it is open and gives its id.
        left = [i for i in open_here() if i not in before]
        for admission_id in list(left):
            try:
                engine.settle_open(admission_id, "not_run",
                                   "the call could not be begun")
                left.remove(admission_id)
            except Exception:
                pass
        facts = {"still_open": bool(left)}
        if left:
            facts["call_id"] = left[0]
        return Begun(tool, "refused", {}, exception=exc,
                     refusal=breakage(exc, "begin_call", **facts))


def _begin(engine: Engine, tool: str, args: dict | None,
           context: CallContext | None) -> Begun:
    tool_args = dict(args or {})
    execution_id = context.execution_id if context is not None else None
    reason = context.reason if context is not None else None

    # No exempt names (decision D5). A tool is "<prefix>__<tool-name>", and
    # once the host has registered its tools, only registered ones exist.
    # Anything else is refused here; it is never waved through as "local".
    if not is_tool_name(tool):
        message = (f"{tool!r} is not a tool name: tools are named "
                   "\"<prefix>__<tool-name>\"")
        # Recorded like any other refused attempt. (Nothing can be hidden
        # from a name that is not a tool, so the arguments are left out.)
        engine.record_blocked_attempt(str(tool)[:200], {}, "TOOL_NOT_REGISTERED",
                                      message, execution_id=execution_id,
                                      reason=reason)
        raise refuse("TOOL_NOT_REGISTERED", message)
    # What the host has said about its tools decides whether the name exists:
    #   missing / no_source  it does not: refused
    #   down                 its prefix cannot be reached: refused, differently
    #   unverified           its prefix may hold more than was listed: let on
    #   ok / unchecked       judged by the policy
    # A refusal here is recorded, like every other refused attempt.
    state = engine.tool_state(tool)
    if state in ("missing", "no_source", "down"):
        code = "TOOLS_UNAVAILABLE" if state == "down" else "TOOL_NOT_REGISTERED"
        message = {
            "missing": f"{tool} is not a tool this host has registered",
            "no_source": f"{tool} is not a tool this host has registered "
                         "(nothing is registered under its prefix)",
            "down": f"{tool} cannot be reached at the moment: the host "
                    "reports its tools as unavailable",
        }[state]
        engine.record_blocked_attempt(tool, tool_args, code, message,
                                      execution_id=execution_id, reason=reason)
        raise refuse(code, message, tool_state=state)

    cls = engine.classify(tool)

    if cls == "blocked":
        engine.record_blocked_attempt(
            tool, tool_args, "TOOL_BLOCKED",
            f"{tool} is blocked by stratigate policy",
            execution_id=execution_id, reason=reason)
        raise refuse(
            "TOOL_BLOCKED",
            f"{tool} is blocked by stratigate policy and can never be called "
            "through this gateway",
            hint="call get_policy() to see what is allowed")

    if cls in ("open", "logged"):
        entry = engine.admit_passthrough(tool, cls, tool_args, execution_id,
                                         reason)
        return Begun(tool, cls, copy.deepcopy(entry.args), id=entry.id,
                     _ctx=entry)

    ctx = engine.admit(tool, tool_args, execution_id, reason)
    # The host gets its own copy: what it does to these arguments afterwards
    # cannot reach what the engine recorded.
    return Begun(tool, cls, copy.deepcopy(ctx.tool_args),
                 events=copy.deepcopy(ctx.transitions),
                 id=ctx.admission.id, _ctx=ctx, due=list(ctx.due))


def _check_outcome(tool: str, outcome: Any) -> None:
    if not isinstance(outcome, Outcome):
        raise HostError(
            f"{tool}: the outcome must be succeeded(...), failed(...), "
            f"not_run(...) or unknown(...); got {type(outcome).__name__}")
    if outcome.kind not in OUTCOMES or outcome.ok != (outcome.kind == "succeeded"):
        raise HostError(
            f"{tool}: not a valid outcome (kind={outcome.kind!r}, "
            f"ok={outcome.ok!r}). Build it with succeeded(...), failed(...), "
            "not_run(...) or unknown(...)")


def _settle(engine: Engine, begun: Begun, outcome: Outcome,
            duration_ms: float | None) -> CallResult | dict:
    """Record the outcome with the engine. For a successful gated call the
    status dict is returned, so the caller can run result checks; otherwise
    the finished CallResult."""
    _check_outcome(begun.tool, outcome)
    handle = begun._ctx
    if handle is None or not engine.is_open(handle):
        raise HostError(
            f"{begun.tool}: this call is not open on this gate. It was already "
            "finished, was answered from a stored result, was refused, or was "
            "begun on a different gate")
    if duration_ms is None:
        duration_ms = (time.perf_counter() - begun._started) * 1000
    tool, cls = begun.tool, begun.classification
    ran = outcome.kind in ("succeeded", "failed")
    why = outcome.error or {"not_run": "the tool was not run",
                            "unknown": "it is not known whether the tool ran"
                            }.get(outcome.kind)

    if isinstance(handle, Passthrough):
        engine.settle_passthrough(handle, outcome.kind, outcome.result,
                                  outcome.error, duration_ms)
        begun.id = None
        return CallResult(tool, cls, ran,
                          copy.deepcopy(outcome.result) if outcome.ok else None,
                          error=None if outcome.ok else why,
                          outcome=outcome.kind)

    status = engine.record_gated(handle, result=outcome.result,
                                 error=outcome.error, duration_ms=duration_ms,
                                 outcome=outcome.kind)
    begun.id = None
    if not outcome.ok:
        # The upstream's own words, with what this call hid cut out of them.
        shown = engine.visible_error(handle.execution.session_id, tool, why,
                                     handle.tool_args)
        return CallResult(tool, cls, ran, None, error=shown,
                          outcome=outcome.kind, hides=True)
    return status


async def finish_call(engine: Engine, begun: Begun, outcome: Outcome,
                      duration_ms: float | None = None) -> CallResult:
    """Record how the call ended and return what the model may see.

    If the outcome cannot be recorded because the engine failed, nothing is
    raised: the result comes back with `.broken` set and a code in
    `.refusal`. `refusal.facts["still_open"]` says whether the call is still
    open; if it is, settle it with gate.settle_open_call.

    Once the call IS recorded it is settled, whatever happens next; the tool
    is not to be reported again."""
    settled = _settle_safely(engine, begun, outcome, duration_ms)
    if isinstance(settled, CallResult):
        return settled
    ctx, tool = begun._ctx, begun.tool
    # Everything from here uses the engine's own copy of the result, taken
    # when it was recorded. The host's object is not looked at again.
    recorded = ctx.recorded_result
    # What can still go wrong HERE is the engine: the result could not be
    # prepared for showing. The call itself is settled either way, and the
    # reply says so.
    try:
        sid = ctx.execution.session_id
        return CallResult(
            tool, begun.classification, True,
            engine.visible_result(sid, tool, recorded),
            settled, due=list(ctx.checks),
            hides=bool(engine.redact_rules_for(tool, sid)
                       or engine.hidden_from(tool, sid)))
    except Exception as exc:
        return CallResult(
            tool, begun.classification, True, None, settled,
            error=f"the call is recorded, but what follows it failed: {exc}",
            refusal=breakage(exc, "finish_call", settled=True,
                             still_open=False),
            exception=exc, due=list(ctx.checks))


def _settle_safely(engine: Engine, begun: Begun, outcome: Outcome,
                   duration_ms: float | None) -> CallResult | dict:
    """_settle, with a broken session reported as a value. A HostError (the
    host finishing a call that is not open, or with something that is not an
    outcome) is still raised: that is a mistake in the host's code."""
    try:
        return _settle(engine, begun, outcome, duration_ms)
    except HostError:
        raise
    except Exception as exc:
        still_open = begun._ctx is not None and engine.is_open(begun._ctx)
        return CallResult(
            begun.tool, begun.classification,
            getattr(outcome, "kind", "") in ("succeeded", "failed"), None,
            error=f"the outcome could not be recorded: {exc}",
            refusal=breakage(exc, "finish_call", call_id=begun.id,
                             still_open=still_open),
            outcome=getattr(outcome, "kind", "unknown"), exception=exc)


def abort_call(engine: Engine, begun: Begun, reason: str = "") -> CallResult:
    """Give back a call that was begun and will NOT be run. Nothing is
    charged against any limit. Needs no await, so it can be used from
    cleanup code."""
    settled = _settle_safely(engine, begun, not_run(reason), None)
    assert isinstance(settled, CallResult)
    return settled


def settle_unknown(engine: Engine, begun: Begun, reason: str = "") -> CallResult:
    """Record that the host cannot say whether the tool ran. Needs no await."""
    settled = _settle_safely(engine, begun, unknown(reason), None)
    assert isinstance(settled, CallResult)
    return settled


def _note_if_open(exc: BaseException, begun: Begun,
                  cleanup: CallResult) -> BaseException:
    """run_call is about to raise `exc`. If its attempt to settle the call
    on the way out did not work, say so on the exception: which call is
    still open, so the host can settle it by id."""
    if cleanup.broken and cleanup.refusal.facts.get("still_open"):
        exc.add_note(
            f"tmspl: call {cleanup.refusal.facts.get('call_id')} "
            f"({begun.tool}) is still open, because session memory failed "
            "while it was being settled. Settle it with "
            "gate.settle_open_call(id, ...); see gate.open_calls()")
    return exc


async def run_call(engine: Engine, tool: str, args: dict | None,
                   invoke: Invoke, context: CallContext | None = None,
                   effects: Effects | None = None) -> CallResult:
    """begin_call, run the tool through `invoke`, finish_call.

    `invoke` is given the arguments to run the tool with and MUST return an
    outcome: succeeded(data), failed(text), not_run(text) or unknown(text).
    A bare return value is not accepted, because "the tool returned
    something" is not the same as "the tool succeeded" (an MCP result
    carrying an error flag is the standing example).

    The call is settled on every way out:

      effects raises            -> not run; the error is raised
      invoke raises             -> failed, with the error text; raised again
      invoke is cancelled       -> unknown; the cancellation is raised again
      invoke returns no outcome -> unknown; HostError

    A refusal comes back as a CallResult with `.refusal` set; nothing is run.
    So does a broken session (`.broken`): memory failed, or the engine did.
    Only two things are raised: whatever `invoke` or `effects` raised, and a
    HostError for a function that returned no outcome.
    """
    begun = begin_call(engine, tool, args, context)
    if begun.refusal is not None:
        return CallResult(tool, "refused", False, None, refusal=begun.refusal,
                          outcome="not_run")
    if effects is not None and begun.events:
        try:
            await effects(begun.events)
        except BaseException as exc:
            if begun.answer is None:
                _note_if_open(exc, begun, abort_call(
                    engine, begun, f"a session event could not be carried "
                                   f"out: {exc}"))
            raise
    if begun.answer is not None:
        return begun.answer
    try:
        returned = await invoke(begun.arguments)
    except Exception as exc:
        _note_if_open(exc, begun, await finish_call(
            engine, begun, failed(str(exc) or type(exc).__name__)))
        raise
    except BaseException as exc:           # cancelled, or the process is going
        _note_if_open(exc, begun, settle_unknown(
            engine, begun, f"interrupted: {type(exc).__name__}"))
        raise
    if not isinstance(returned, Outcome):
        left = settle_unknown(engine, begun,
                              "the host's function returned no outcome")
        raise _note_if_open(HostError(
            f"{tool}: the function given to run_call must return "
            "succeeded(...), failed(...), not_run(...) or unknown(...); got "
            f"{type(returned).__name__}. A bare value is not taken as success"),
            begun, left)
    try:
        done = await finish_call(engine, begun, returned)
    except BaseException as exc:
        # A malformed outcome (HostError) or a cancellation. run_call never
        # hands the caller the handle, so it must not leave the call open.
        if begun._ctx is not None and engine.is_open(begun._ctx):
            _note_if_open(exc, begun, settle_unknown(
                engine, begun, f"the outcome could not be recorded: {exc}"))
        raise
    if done.broken and done.refusal.facts.get("still_open"):
        # The outcome could not be written. Try once to record that it is
        # not known, so the call is not left open.
        again = settle_unknown(engine, begun,
                               f"the outcome could not be recorded: "
                               f"{done.refusal.facts.get('detail')}")
        if not again.broken:
            done.refusal.facts["still_open"] = False
            done.refusal.facts["settled_as"] = "unknown"
        else:
            done.refusal.facts["still_open"] = bool(
                begun._ctx is not None and engine.is_open(begun._ctx))
    return done

