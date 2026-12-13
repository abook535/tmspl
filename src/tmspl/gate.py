"""The interface a host uses. This is the published surface of TMSPL.

    gate = Gate(policy, tools=["local__read", "local__write"])

A host does three things with it:

  1. Session calls. Open a session, start a pattern (or submit a plan), recount,
     close, and the rest. The host decides how these reach the model: as tools
     the model calls, or as steps the host takes itself. Each returns a Reply
     (see results.py): `reply.ok`, and when it is not, `reply.code`.

  2. Tool calls. Every real tool call goes through `begin_call` and
     `finish_call` (or `run_call`, which does both around a callback). Nothing
     else decides whether a tool may run.

  3. Showing tools. `describe_tools` says, for each registered tool, whether
     the model may see it and which of its parameters must be left out.

Everything here returns plain data, and nothing here raises to say no. A
refusal of a tool call comes back as a value (`Begun.refusal`,
`CallResult.refusal`). A refusal of a session call comes back in its Reply
(`reply.error`). So does a broken session (`reply.broken`: the codes
SESSION_MEMORY_FAILED and SESSION_FAULT) and a call the host made wrongly
(`reply.misused`: SESSION_MISUSED).

Operations a model must never be handed are grouped under `gate.operator`.

The engine underneath (`gate.engine`) is not part of the published surface.
"""

from __future__ import annotations

import copy
import functools
import inspect
import logging
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from . import argschema, callpath
from .callpath import (Begun, CallContext, CallResult, Effects, Invoke,
                       Outcome, failed, not_run, succeeded, unknown)
from .engine import Engine
from .linkage import Delivered, DueCall, deliver
from .model import Policy
from .refusals import recovery_for
from .results import HostError, Refuse, Refused, Reply, breakage

__all__ = ["Gate", "GateFactory", "Adapters", "Operator", "ToolView", "UNCHECKED", "Reply", "Begun",
           "judge_reply",
           "DueCall", "Delivered", "deliver",
           "CallContext",
           "CallResult", "Outcome", "succeeded", "failed", "not_run", "unknown"]


def judge_reply(reply: Any, expect: Any) -> tuple[bool, str | None]:
    """Whether a reply meets an `expect` (tmspl.model.Expect), judged exactly
    as an http_check's reply is: (met, why not). For a host that lets an
    operator try a checker out before putting it in a policy. Nothing is
    recorded."""
    return Engine._expect_met(reply, expect)


class _Unchecked:
    """`Gate(policy, tools=UNCHECKED)`: the host registers no tools, and any
    well-formed name is judged by the policy alone. It has to be asked for by
    name, so that "nothing is checked" never happens by leaving something out."""

    def __repr__(self) -> str:
        return "UNCHECKED"


UNCHECKED = _Unchecked()
_MISSING = object()

# Standard library logging, under the name "tmspl.gate". Nothing is printed
# unless the host configures logging; set the level to DEBUG to see these.
log = logging.getLogger(__name__)


def _broken(code: str, exc: BaseException, call: str) -> Reply:
    facts = {"call": call, "exception": type(exc).__name__,
             "detail": str(exc), "recovery": recovery_for(code)}
    return Reply(error=Refuse(code, f"{call}: {type(exc).__name__}: {exc}", facts),
                 exception=exc)


def _breakage(exc: BaseException, call: str) -> Reply:
    return Reply(error=breakage(exc, call), exception=exc)


# What each annotation on a session call accepts. Checked BEFORE the engine
# is touched, so a wrongly typed argument is reported as the host's mistake
# and leaves the session exactly as it was.
_ACCEPTS = {
    "str": (str,), "str | None": (str, type(None)),
    "bool": (bool,), "int": (int,),
    "float | None": (int, float, type(None)),
    "list[dict]": (list,),
}
_NUMBERS = ("int", "float | None")       # where True/False must not pass as 1/0

def _wrong_type(annotation: str, value: Any) -> str | None:
    """Why `value` does not fit `annotation`, or None if it does."""
    types = _ACCEPTS[annotation]
    if not isinstance(value, types) or (
            annotation in _NUMBERS and isinstance(value, bool)):
        return (f"must be {' or '.join(t.__name__ for t in types)}, not "
                f"{type(value).__name__}")
    # What is INSIDE a list of steps or actions is the model's content, not
    # the host's call. A mistake in it is refused by the engine with an
    # ordinary code (PLAN_REJECTED, BAD_REQUEST), as the model's to correct.
    return None


def _replies(method):
    """Make a session call return a Reply and never raise for a refusal or a
    broken session."""
    signature = inspect.signature(method)
    wanted = {name: str(p.annotation)
              for name, p in signature.parameters.items()
              if str(p.annotation) in _ACCEPTS}
    name = method.__name__

    @functools.wraps(method)
    def call(self, /, *args, **kwargs) -> Reply:
        try:
            bound = signature.bind(self, *args, **kwargs)
        except TypeError as exc:
            return _broken("SESSION_MISUSED", exc, name)
        for arg, annotation in wanted.items():
            if arg in bound.arguments:
                problem = _wrong_type(annotation, bound.arguments[arg])
                if problem:
                    return _broken("SESSION_MISUSED",
                                   TypeError(f"{arg} {problem}"), name)
        gate = self if isinstance(self, Gate) else getattr(self, "_gate", None)
        engine = gate.engine if gate else None
        try:
            if engine is None:
                return Reply(method(self, *args, **kwargs))
            # The outside calls this session call made due (the policy's
            # linkages) come back on the reply, for the host and not for the
            # model. A refused call can make some due too (`when: always`).
            with engine._tx_lock:
                engine.take_due()
                failed_before = engine.memory.failed
                try:
                    reply = Reply(method(self, *args, **kwargs))
                except Refused as exc:
                    reply = Reply(error=exc.refusal)
                finally:
                    due = engine.take_due()
                reply.due = due
                # Saves the host's memory did not take during this call.
                reply.save_failures = engine.memory.failures(failed_before)
                return reply
        except Refused as exc:
            return Reply(error=exc.refusal)
        except HostError as exc:
            return _broken("SESSION_MISUSED", exc, name)
        except Exception as exc:
            # The engine failed on this call: a defect in TMSPL. The host is
            # told so as data, with the exception attached. The session is
            # not closed or locked on that account; what to do next is the
            # host's decision.
            return _breakage(exc, name)
    call.__annotations__["return"] = Reply
    return call


@dataclass(frozen=True)
class ToolView:
    """How one registered tool may be presented to the model."""
    name: str
    classification: str            # gated | logged | open | blocked
    visible: bool                  # False = leave it out of what the model sees
    hidden_params: frozenset[str]  # parameters to remove from its schema
    needs_session: bool            # True = the call must carry a session context
    # What the policy's rules ask of the arguments the model sends, as
    # (rule key, argument, condition); see `Gate.shown_schema`.
    arg_conditions: tuple = ()


class Operator:
    """Operations for whoever runs the host, never for the model: they see
    across sessions or override a session's own rules."""

    def __init__(self, engine: Engine, gate: "Gate | None" = None):
        self._engine = engine
        self._gate = gate

    def sessions(self, include_closed: bool = False) -> list[dict]:
        return self._engine.list_sessions(include_closed)

    @_replies
    def repin_session(self, session_id: str) -> dict:
        return self._engine.repin_session(session_id)

    def load_policy(self, policy: Policy, source: str | None = None,
                    reason: str | None = None) -> dict:
        """Put a new policy in force for sessions opened from now on. On a
        gate built with strict_tools the new policy is checked first, and is
        not put in force if it names a tool this host does not have."""
        if self._gate is not None and getattr(self._gate, "_strict_tools", False):
            report = self._engine.tool_report(policy)
            if not report["ok"]:
                raise HostError(
                    "strict_tools: the new policy names tools this host does "
                    f"not have. Not registered: {report['missing']}. Under a "
                    f"prefix nothing is registered for: {report['no_source']}")
        return self._engine.set_policy(policy, source, reason)

    def register_tools(self, names: Iterable[str]) -> None:
        """The complete set of real tools, replacing everything said before."""
        self._engine.register_tools(names)

    def register_prefix(self, prefix: str, tools: Iterable[str] = (),
                        status: str = "complete") -> None:
        """What is known about ONE prefix: "complete" (the whole list),
        "partial" (more may exist), or "unavailable" (it could not be
        reached). The other prefixes are left as they are."""
        self._engine.register_prefix(prefix, tools, status)

    def forget_prefix(self, prefix: str) -> None:
        self._engine.forget_prefix(prefix)

    def tool_report(self) -> dict:
        """How the tool names the policy uses match the tools the host has
        registered: which definitely do not exist, which cannot be reached,
        which cannot be verified. A report; nothing is refused because of it
        unless the gate was built with strict_tools."""
        return self._engine.tool_report()

    def unregistered_policy_tools(self) -> list[str]:
        return self._engine.unregistered_policy_tools()


@dataclass(frozen=True)
class Adapters:
    """Everything a host can plug into a gate. Each left as None takes the
    default named beside it."""
    memory: Any = None                            # in-process only (see tmspl.memory)
    clock: Callable[[], float] | None = None      # the system clock
    ids: Callable[[str], str] | None = None       # random ids


class GateFactory:
    """Builds gates for one environment.

        factory = GateFactory()
        factory.seed_factory("proxy", Adapters(memory=my_adapter))
        gate = factory.render_gate(policy, tools=[...])

    `seed_factory` is called once, with what every gate in this environment
    shares: the kind of host (agent, proxy or mcp) and the adapters.
    `render_gate` then builds a Gate from what differs from gate to gate:
    the policy, the tools and the behaviour flags.

    `kind` is recorded on the factory (`factory.kind`); the gates it builds
    do not yet behave differently because of it."""

    KINDS = ("agent", "proxy", "mcp")

    def __init__(self):
        self._seeded = False
        self.kind: str | None = None
        self.adapters = Adapters()
        log.debug("GateFactory created, not yet seeded")

    def seed_factory(self, kind: str, adapters: Adapters | None = None) -> None:
        """Set what every gate from this factory shares. Once only. The
        memory is checked against the contract here, so a wrong one
        stops the factory rather than its first gate. Every gate built gets
        the SAME adapters; the ids must stay unique across all of them."""
        if self._seeded:
            raise HostError("GateFactory is already seeded; seed_factory is "
                            "called once")
        if kind not in self.KINDS:
            raise HostError(f"kind must be one of {list(self.KINDS)}, "
                            f"not {kind!r}")
        adapters = adapters or Adapters()
        if not isinstance(adapters, Adapters):
            raise HostError("adapters must be an Adapters(...), not "
                            f"{type(adapters).__name__}")
        if adapters.memory is not None:
            from .memory import check_memory
            check_memory(adapters.memory)
        self.kind = kind
        self.adapters = adapters
        self._seeded = True
        log.debug("GateFactory seeded: kind=%s memory=%s clock=%s ids=%s",
                  kind,
                  type(adapters.memory).__name__ if adapters.memory is not None
                  else "default",
                  "host" if adapters.clock is not None else "default",
                  "host" if adapters.ids is not None else "default")

    def render_gate(self, policy: Policy, *, tools: Any = _MISSING,
                    strict_tools: bool = False,
                    delivers_linkages: bool = True) -> "Gate":
        """A new Gate with this factory's shared settings and the given
        policy, tools and flags. `tools` is required as it is for Gate."""
        if not self._seeded:
            raise HostError("GateFactory must be seeded (seed_factory) before "
                            "render_gate")
        a = self.adapters
        log.debug("GateFactory rendering a gate: kind=%s strict_tools=%s "
                  "delivers_linkages=%s", self.kind, strict_tools,
                  delivers_linkages)
        return Gate(policy, a.memory, tools=tools, clock=a.clock,
                    ids=a.ids,
                    strict_tools=strict_tools,
                    delivers_linkages=delivers_linkages)


class Gate:
    def __init__(self, policy: Policy, memory: Any = None, *,
                 tools: Any = _MISSING,
                 clock: Callable[[], float] | None = None,
                 ids: Callable[[str], str] | None = None,
                 strict_tools: bool = False,
                 delivers_linkages: bool = True):
        """`memory`, when given, is handed a document each time a record
        changes (see tmspl.memory). It is checked against the contract here;
        a gate whose memory does not match is not built. Without one,
        everything is kept in the process and nowhere else.

        `ids`, when given, is the host's own source of ids: a callable taking
        a prefix ("sess", "exec", "call", "bundle", ...) and returning a new
        id. It MUST never return the same id twice. A repeated session,
        execution or bundle id is refused; other ids are taken on trust. Without it, TMSPL makes random ids.

        `tools` must be given. Either the host's real tools, each
        "<prefix>__<tool-name>" (the complete list; use
        `gate.operator.register_prefix` afterwards for a prefix that is
        partial or unreachable), or UNCHECKED to say plainly that this host
        registers none.

        `strict_tools=True` refuses to build the gate when a tool name the
        policy uses definitely does not exist. Meant for tests and CI; in
        service a gate should start and report (`operator.tool_report`)."""
        if tools is _MISSING:
            raise HostError(
                "Gate needs to be told the host's tools: pass tools=[...] "
                "with every real tool as \"<prefix>__<tool-name>\", or "
                "tools=UNCHECKED if this host registers none (then no tool "
                "name is checked against anything)")
        if tools is None:
            raise HostError(
                "tools=None is not accepted: pass the list of tools, or "
                "tools=UNCHECKED to register none on purpose")
        if strict_tools and tools is UNCHECKED:
            raise HostError(
                "strict_tools checks the policy's tool names against the "
                "host's tools, and tools=UNCHECKED says there are none to "
                "check against. Choose one")
        self._strict_tools = strict_tools
        registered = None if tools is UNCHECKED else list(tools)
        self.engine = Engine(policy, memory, tools=registered, clock=clock, ids=ids,
                             require_policy_read=True,
                             require_plan_schema=True,
                             delivers_linkages=delivers_linkages)
        self.operator = Operator(self.engine, self)
        if strict_tools:
            report = self.engine.tool_report()
            if not report["ok"]:
                raise HostError(
                    "strict_tools: the policy names tools this host does not "
                    f"have. Not registered: {report['missing']}. Under a "
                    f"prefix nothing is registered for: {report['no_source']}")
        log.debug("Gate built: policy_version=%s tools=%s strict_tools=%s "
                  "delivers_linkages=%s", self.engine.policy_version_id,
                  "UNCHECKED" if registered is None else len(registered),
                  strict_tools, delivers_linkages)

    # ---- the policy, as the model is to be told of it -----------------------

    @property
    def policy_version(self) -> str:
        """Identifies the policy now in force. A session must be opened with
        the version its opener was shown."""
        return self.engine.policy_version_id

    # ---- session calls -------------------------------------------------------

    @_replies
    def open_session(self, goal: str, reason: str, policy_version: str,
                     superflow: str | None = None) -> dict:
        """Opening a session ALWAYS checks that the opener holds the policy
        version now in force. The check is made inside the engine, so going
        round this method to `gate.engine` does not skip it."""
        return self.engine.open_session(goal, reason, superflow or None,
                                        policy_version=policy_version or "")

    @_replies
    def declare_superflow(self, session_id: str, superflow: str,
                          reason: str) -> dict:
        return self.engine.declare_superflow(session_id, superflow, reason)

    @_replies
    def start_pattern(self, session_id: str, pattern: str, reason: str,
                      intent: str = "", parent_execution_id: str | None = None,
                      stage: str | None = None) -> dict:
        return self.engine.start_execution(
            session_id, reason, intent, pattern_name=pattern,
            parent_execution_id=parent_execution_id or None,
            stage=stage or None)

    @_replies
    def plan_schema(self, session_id: str) -> dict:
        """What a plan may contain in this session: a JSON Schema for a
        plan's steps under this session's policy, the limits a schema cannot
        express, and the `plan_token` that submit_plan requires. A model that
        is to write a plan is shown this first."""
        return self.engine.plan_schema(session_id)

    @_replies
    def submit_plan(self, session_id: str, steps: list[dict], reason: str,
                    intent: str = "", stage: str | None = None,
                    plan_token: str = "") -> dict:
        """Start an execution from a plan the model wrote. Refused unless
        `plan_token` is the one plan_schema returned for this session. The
        plan is held to the same checks as a named pattern; one that could
        never be completed is refused, with every problem listed."""
        return self.engine.start_execution(
            session_id, reason, intent, plan_steps=steps, stage=stage or None,
            plan_token=plan_token)

    @_replies
    def recount(self, execution_id: str, summary: str, decision: str,
                reason: str, resume_note: str = "") -> dict:
        return self.engine.recount(execution_id, summary, decision, reason,
                                   resume_note)

    @_replies
    def resume(self, execution_id: str, reason: str) -> dict:
        return self.engine.resume_execution(execution_id, reason)

    @_replies
    def declare_bundle(self, execution_id: str, actions: list[dict],
                       reason: str) -> dict:
        return self.engine.declare_actions(execution_id, actions, reason)

    @_replies
    def prepare_wait(self, execution_id: str, reason: str,
                     seconds: float | None = None) -> dict:
        """Record a wait and return how long it should last, under
        "seconds". The HOST does the waiting; TMSPL never sleeps."""
        return self.engine.prepare_wait(execution_id, reason, seconds)

    @_replies
    def finalize_session(self, session_id: str, reason: str) -> dict:
        return self.engine.finalize_session(session_id, reason)

    @_replies
    def close_session(self, session_id: str, reason: str,
                      force: bool = False) -> dict:
        return self.engine.close_session(session_id, reason, force)

    # ---- reading back ---------------------------------------------------------

    def session_of(self, execution_id: str) -> str | None:
        """The id of the session an execution belongs to, or None when
        there is no such execution. For a host that keeps something of its
        own per session (who opened it, say) and is handed an execution id."""
        ex = self.engine._executions.get(execution_id) \
            if isinstance(execution_id, str) else None
        return ex.session_id if ex is not None else None

    @_replies
    def session(self, session_id: str) -> dict:
        return self.engine.get_session(session_id)

    @_replies
    def ledger(self, session_id: str, execution_id: str | None = None,
               tool: str | None = None, page: int = 1,
               page_size: int = 20) -> dict:
        return self.engine.ledger(session_id, execution_id or None,
                                  tool or None, page, page_size)

    # ---- tool calls -----------------------------------------------------------

    def begin_call(self, tool: str, args: dict | None = None,
                   context: CallContext | None = None) -> Begun:
        failed_before = self.engine.memory.failed
        begun = callpath.begin_call(self.engine, tool, args, context)
        begun.save_failures = self.engine.memory.failures(failed_before)
        return begun

    async def finish_call(self, begun: Begun, outcome: Outcome,
                          duration_ms: float | None = None) -> CallResult:
        failed_before = self.engine.memory.failed
        done = await callpath.finish_call(self.engine, begun, outcome,
                                          duration_ms)
        done.save_failures = self.engine.memory.failures(failed_before)
        return done

    def abort_call(self, begun: Begun, reason: str = "") -> CallResult:
        """Give back a call that was begun and will not be run."""
        return callpath.abort_call(self.engine, begun, reason)

    def open_calls(self, session_id: str | None = None) -> list[dict]:
        """Calls begun and not yet finished, in this process."""
        return self.engine.open_admissions(session_id)

    # ---- linkages: outside calls that fall due ---------------------------------

    def due_calls(self, session_id: str | None = None) -> list[DueCall]:
        """Every outside call that is owed and not yet reported, oldest
        first. Each was first handed over on a reply's or a begun call's
        `.due`."""
        return self.engine.due_calls(session_id)

    def report_linkage(self, link_id: str, outcome: Outcome) -> None:
        """Say how an owed outside call went: succeeded(result),
        failed(text) or unknown(text)."""
        callpath._check_outcome(link_id, outcome)
        self.engine.report_linkage(link_id, outcome.kind, outcome.result,
                                   outcome.error)

    def report_approval(self, request_id: str, approved: bool, by: str = "",
                        note: str = "", who: str = "human") -> dict:
        """Give back a decision on one approval request (a `.due` entry of
        kind "approval", from declare_bundle; its `id` is the request id).
        One declaration can need several approvals, each its own request.
        A declaration that needs only one may be decided by its bundle id.

        `who` is the kind of decider: "human" (a person) or "reviewer"
        (anything else the host lets review, such as another model). The
        policy's `approval_mode` says what a reviewer's word is worth:
        under "hitl" it is not taken; under "hotl" its approval stands and
        its refusal passes the request to a person. A person's decision is
        final under both. A request that lapsed is reported as not
        approved, by a person.

        Returns {"request_id", "bundle_id", "approval", "verdict"}, where
        the verdict is "approved", "denied", "needs_person" (a reviewer
        refused; it still waits) or "refused" (a reviewer's decision was not
        taken; see "message"). A decided request also carries "bundle", the
        state of the whole declaration, and "withdrawn", the ids of the
        declaration's other requests a denial made moot."""
        return self.engine.report_approval(request_id, approved, by, note, who)

    def report_check(self, check_id: str, outcome: Outcome) -> dict:
        """Give back the reply to an http check (a finished call's `.due`):
        succeeded(reply), failed(text) or unknown(text). TMSPL judges the
        reply against the policy's `expect` and records the verdict, which
        is returned: {"verdict": "pass" | "fail", "for_tool", "gates", ...}."""
        callpath._check_outcome(check_id, outcome)
        return self.engine.report_check(check_id, outcome.kind,
                                        outcome.result, outcome.error)

    # ---- the host's memory -------------------------------------------------------

    def save_failures(self, since: int = 0) -> list[dict]:
        """Saves the memory did not take (the last 1000), oldest first: which
        save, the record's id, the error, and when. Each also came back on
        the reply of the call that caused it. Empty when the gate has no
        memory."""
        return self.engine.memory.failures(since)

    def settle_open_call(self, call_id: str, outcome: Outcome) -> None:
        """Settle an open call by its id, for a host that no longer has the
        handle. The outcome must be failed(...), not_run(...) or
        unknown(...). """
        callpath._check_outcome(call_id, outcome)
        self.engine.settle_open(call_id, outcome.kind, outcome.error)

    async def run_call(self, tool: str, args: dict | None, invoke: Invoke,
                       context: CallContext | None = None,
                       effects: Effects | None = None) -> CallResult:
        failed_before = self.engine.memory.failed
        done = await callpath.run_call(self.engine, tool, args, invoke,
                                       context, effects)
        done.save_failures = self.engine.memory.failures(failed_before)
        return done

    # ---- showing tools --------------------------------------------------------

    def describe_tool(self, name: str) -> ToolView:
        cls = self.engine.classify(name)
        hide = cls == "blocked" and self.engine.policy.classification.hide_blocked
        return ToolView(
            name=name, classification=cls, visible=not hide,
            hidden_params=frozenset(self.engine.hidden_params_for(name))
            if cls == "gated" else frozenset(),
            needs_session=cls == "gated",
            arg_conditions=tuple(self.engine.arg_conditions_for(name))
            if cls == "gated" else ())

    def shown_schema(self, name: str, schema: dict | None) -> dict:
        """A tool's input schema as the model should be shown it: hidden
        parameters removed, and the conditions the policy puts on its
        arguments written in (an allowed list as `enum`, a bound as
        `maximum`, a required argument under `required`, the rest as a
        sentence in the description). The schema given is not changed.

        This is advice to the model. The call is checked when it is made."""
        view = self.describe_tool(name)
        out = copy.deepcopy(schema or {})
        if view.hidden_params and isinstance(out.get("properties"), dict):
            out["properties"] = {k: v for k, v in out["properties"].items()
                                 if k not in view.hidden_params}
            if isinstance(out.get("required"), list):
                out["required"] = [r for r in out["required"]
                                   if r not in view.hidden_params]
        return argschema.constrain_schema(
            out, [(key, cond) for _, key, cond in view.arg_conditions])

    def schema_findings(self, name: str, schema: dict | None) -> list:
        """Lint warnings that need the tool's own schema: a condition on an
        argument the tool does not have, and one that is skipped when the
        argument is left out. See `argschema.schema_findings`."""
        view = self.describe_tool(name)
        return argschema.schema_findings(name, schema, list(view.arg_conditions))

    def describe_tools(self, names: Iterable[str] | None = None) -> list[ToolView]:
        """One ToolView per tool: the names given, or every registered tool.
        A host builds its tool list AND any search or describe feature from
        this, so they can never disagree about what is hidden."""
        if names is None:
            names = sorted(self.engine.registered_tools or ())
        return [self.describe_tool(n) for n in names]
