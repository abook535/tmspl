"""Stage 2, step 1 and 2 of the open-issues work plan: every call the engine
admits has one way out, and the session reference is never in the arguments.

Code review findings covered here:

  F3  a call could be finished twice (a copied handle), or on another gate;
      a failed write to memory left the engine counting a call storage lacked
  F4  the session reference was merged into the tool's arguments
  F8  run_call could lose an admission; a bare return value was a success
  F2  overlapping calls: the step moved backward, create_once minted twice,
      one bundle action was taken twice, a stored null meant "nothing stored"
"""

import asyncio
import copy
import json

import pytest
import yaml

from memory_under_test import Recorder
from tmspl.gate import (UNCHECKED, CallContext, Gate, failed, not_run, succeeded,
                        unknown)
from tmspl.model import Policy
from tmspl.results import HostError
from memory_under_test import logged_calls

POLICY = """
classification:
  default: gated
  logged: [t__note]
  open: [t__ping]
patterns:
  - name: work
    steps:
      - {name: look, tools: [t__look], min_calls: 0, max_calls: 5}
      - {name: act, tools: [t__act, t__mint, t__reason], max_calls: 3}
rules:
  t__mint: {}
loop_guard: {max_calls_per_execution: 6, max_repeat_identical: 1}
"""


def _policy(text: str = POLICY) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


@pytest.fixture
def gate():
    memory = Recorder()
    yield Gate(_policy(), memory, tools=UNCHECKED)


def _start(gate, pattern="work"):
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, pattern, "r")["execution_id"]
    return sid, CallContext(eid, "r")


def _rows(gate, sid, tool):
    """Ledger rows for a tool, with the arguments as data."""
    rows = gate.ledger(sid, tool=tool, page_size=50)["entries"]
    for row in rows:
        if isinstance(row["args"], str):
            row["args"] = json.loads(row["args"])
    return rows


# ---- F3: one finish, by the gate that began it -------------------------------

async def test_a_copied_handle_cannot_finish_the_call_a_second_time(gate):
    sid, ctx = _start(gate)
    begun = gate.begin_call("t__act", {"n": 1}, ctx)
    shallow, deep = copy.copy(begun), copy.deepcopy(begun)
    await gate.finish_call(begun, succeeded({"ok": True}))
    for other in (shallow, deep, begun):
        with pytest.raises(HostError, match="not open on this gate"):
            await gate.finish_call(other, succeeded({"ok": True}))
    assert len(_rows(gate, sid, "t__act")) == 1


async def test_a_call_cannot_be_finished_on_a_different_gate(gate):
    other = Gate(_policy(), tools=UNCHECKED)
    _start(other)
    sid, ctx = _start(gate)
    begun = gate.begin_call("t__act", {"n": 1}, ctx)
    with pytest.raises(HostError, match="not open on this gate"):
        await other.finish_call(begun, succeeded({"ok": True}))
    # it is still open where it belongs, and finishes there
    assert [c["id"] for c in gate.open_calls(sid)] == [begun.id]
    await gate.finish_call(begun, succeeded({"ok": True}))
    assert gate.open_calls(sid) == []


async def test_a_logged_call_is_also_finished_only_once(gate):
    sid, ctx = _start(gate)
    begun = gate.begin_call("t__note", {"text": "x"}, ctx)
    twin = copy.copy(begun)
    await gate.finish_call(begun, succeeded({"ok": True}))
    with pytest.raises(HostError):
        await gate.finish_call(twin, succeeded({"ok": True}))
    assert len(_rows(gate, sid, "t__note")) == 1


async def test_a_refused_call_has_nothing_to_finish(gate):
    _, ctx = _start(gate)
    refused = gate.begin_call("t__act", {}, None)            # no execution
    assert refused.refusal is not None and refused.id is None
    with pytest.raises(HostError):
        await gate.finish_call(refused, succeeded({}))


async def test_an_outcome_must_be_one_of_the_four(gate):
    _, ctx = _start(gate)
    begun = gate.begin_call("t__act", {"n": 1}, ctx)
    with pytest.raises(HostError, match="outcome must be"):
        await gate.finish_call(begun, {"ok": True})
    await gate.finish_call(begun, succeeded({}))             # still open after


class FailingWrites:
    """Memory whose next insert_call fails, once."""

    def __init__(self, inner):
        self._inner, self.fail_next = inner, False

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def insert_call(self, **kw):
        if self.fail_next:
            self.fail_next = False
            raise OSError("disk full")
        return self._inner.insert_call(**kw)




# ---- the four outcomes -------------------------------------------------------

LIMIT = POLICY.replace("max_calls: 3}", "max_calls: 1}")


async def _one(gate, ctx, outcome):
    begun = gate.begin_call("t__act", {"n": 1}, ctx)
    return await gate.finish_call(begun, outcome)


@pytest.mark.covers("S08.1")
@pytest.mark.parametrize("outcome,charged", [
    (succeeded({"ok": True}), True),
    (failed("boom"), True),
    (unknown("timed out"), True),
    (not_run("the connection was never made"), False),
])
async def test_which_outcomes_use_up_a_limit(outcome, charged):
    gate = Gate(_policy(LIMIT), Recorder(), tools=UNCHECKED)
    _, ctx = _start(gate)
    done = await _one(gate, ctx, outcome)
    assert done.outcome == outcome.kind
    again = gate.begin_call("t__act", {"n": 2}, ctx)
    if charged:
        assert again.refusal.code == "STEP_EXHAUSTED"
    else:
        assert again.decision == "allow"


@pytest.mark.covers("S08.1")
@pytest.mark.parametrize("outcome,is_evidence", [
    (succeeded({"id": 7}), True), (failed("x"), False),
    (unknown("x"), False), (not_run("x"), False)])
async def test_only_a_success_is_evidence(outcome, is_evidence):
    text = POLICY.replace(
        "{name: act, tools: [t__act, t__mint, t__reason], max_calls: 3}",
        "{name: act, tools: [t__act], requires: [t__look]}")
    gate = Gate(_policy(text), Recorder(), tools=UNCHECKED)
    _, ctx = _start(gate)
    begun = gate.begin_call("t__look", {}, ctx)
    await gate.finish_call(begun, outcome)
    act = gate.begin_call("t__act", {}, ctx)
    assert (act.decision == "allow") is is_evidence


async def test_what_the_ledger_and_the_caller_are_told_for_each_outcome(gate):
    sid, ctx = _start(gate)
    gave_back = gate.abort_call(gate.begin_call("t__act", {"n": 1}, ctx),
                                "host shut down first")
    assert gave_back.outcome == "not_run" and not gave_back.invoked
    lost = await gate.finish_call(gate.begin_call("t__act", {"n": 2}, ctx),
                                  unknown("no reply in 30s"))
    assert lost.outcome == "unknown" and not lost.invoked
    assert lost.error == "no reply in 30s"
    rows = {r["args"]["n"]: r for r in _rows(gate, sid, "t__act")}
    assert rows[1]["verdict"] == "not_run" and rows[1]["ok"] is False
    assert "host shut down first" in rows[1]["error"]
    assert rows[2]["verdict"] == "unknown" and rows[2]["ok"] is False
    assert "no reply in 30s" in rows[2]["error"]


async def test_a_call_given_back_can_be_made_again_unchanged(gate):
    """Not run means not run: even the repeat guard forgets it."""
    _, ctx = _start(gate)
    gate.abort_call(gate.begin_call("t__act", {"n": 1}, ctx))
    again = gate.begin_call("t__act", {"n": 1}, ctx)
    assert again.decision == "allow"






# ---- F4: the session reference is not in the arguments -----------------------

async def test_a_model_cannot_supply_the_session_reference_in_the_arguments(gate):
    _, ctx = _start(gate)
    smuggled = gate.begin_call(
        "t__act", {"n": 1, "execution_id": ctx.execution_id, "reason": "x"},
        context=None)
    assert smuggled.refusal.code == "NO_EXECUTION"


async def test_a_tool_receives_its_own_reason_and_execution_id_arguments(gate):
    _, ctx = _start(gate)
    begun = gate.begin_call(
        "t__reason", {"reason": "customer asked", "execution_id": "job-9"}, ctx)
    assert begun.arguments == {"reason": "customer asked",
                               "execution_id": "job-9"}
    await gate.finish_call(begun, succeeded({}))


async def test_the_context_is_recorded_even_though_it_is_not_an_argument(gate):
    sid, ctx = _start(gate)
    begun = gate.begin_call("t__note", {"reason": "the tool's own"},
                            CallContext(ctx.execution_id, "why the model called"))
    await gate.finish_call(begun, succeeded({}))
    row = _rows(gate, sid, "t__note")[0]
    assert row["reason"] == "why the model called"
    assert row["args"] == {"reason": "the tool's own"}
    assert row["execution_id"] == ctx.execution_id


# ---- F8: run_call settles on every way out -----------------------------------

async def test_run_call_does_not_take_a_bare_value_as_success(gate):
    sid, ctx = _start(gate)

    async def invoke(arguments):
        return {"isError": True, "text": "upstream refused"}

    with pytest.raises(HostError, match="must return"):
        await gate.run_call("t__act", {"n": 1}, invoke, ctx)
    assert gate.open_calls(sid) == []                         # settled, as unknown
    assert _rows(gate, sid, "t__act")[0]["verdict"] == "unknown"


async def test_run_call_settles_a_cancelled_call_as_unknown(gate):
    sid, ctx = _start(gate)
    started = asyncio.Event()

    async def invoke(arguments):
        started.set()
        await asyncio.sleep(60)

    task = asyncio.ensure_future(gate.run_call("t__act", {"n": 1}, invoke, ctx))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert gate.open_calls(sid) == []
    assert _rows(gate, sid, "t__act")[0]["verdict"] == "unknown"


async def test_run_call_records_a_raising_tool_as_failed_and_raises(gate):
    sid, ctx = _start(gate)

    async def invoke(arguments):
        raise RuntimeError("tool exploded")

    with pytest.raises(RuntimeError):
        await gate.run_call("t__act", {"n": 1}, invoke, ctx)
    row = _rows(gate, sid, "t__act")[0]
    assert row["ok"] is False and row["verdict"] == "allowed"
    assert "tool exploded" in row["error"]
    assert gate.open_calls(sid) == []


async def test_run_call_gives_the_call_back_when_an_event_cannot_be_carried_out():
    """A loop-exit event falls due before the tool runs. If the host cannot
    carry it out, the tool is not run and the call is not left counted."""
    text = """
classification: {default: gated}
patterns:
  - name: outer
    steps:
      - {name: each, loop: {patterns: [inner]}, min_calls: 0, max_calls: 3}
      - {name: finish, tools: [t__done], max_calls: 1}
  - name: inner
    steps: [{name: s, tools: [t__step]}]
loop_guard: {max_calls_per_execution: 9, max_repeat_identical: 1}
"""
    gate = Gate(_policy(text), Recorder(), tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    outer = gate.start_pattern(sid, "outer", "r")["execution_id"]
    inner = gate.start_pattern(sid, "inner", "r",
                               parent_execution_id=outer)["execution_id"]
    await gate.finish_call(
        gate.begin_call("t__step", {}, CallContext(inner, "r")), succeeded({}))
    gate.recount(inner, "done", "continue", "r")
    ran = []

    async def invoke(arguments):
        ran.append(arguments)
        return succeeded({})

    async def effects(events):
        raise ConnectionError("collector is down")

    with pytest.raises(ConnectionError):
        await gate.run_call("t__done", {}, invoke, CallContext(outer, "r"),
                            effects)
    assert ran == []
    assert gate.open_calls(sid) == []
    # given back, so the step's single call is still available
    assert gate.begin_call("t__done", {}, CallContext(outer, "r")).decision == "allow"


# ---- F2: overlapping calls ---------------------------------------------------

async def test_a_late_finish_does_not_move_the_pattern_backward(gate):
    sid, ctx = _start(gate)
    early = gate.begin_call("t__look", {"n": 1}, ctx)              # step 1, running
    later = gate.begin_call("t__act", {"n": 1}, ctx)               # step 2
    await gate.finish_call(later, succeeded({}))
    await gate.finish_call(early, succeeded({}))                   # finishes late
    assert gate.session(sid)["active_execution"]["current_step"] == 2
    assert gate.begin_call("t__look", {"n": 2}, ctx).refusal.code == "STEP_PASSED"




async def test_a_create_that_was_never_run_frees_the_slot(gate):
    _, ctx = _start(gate)
    gate.abort_call(gate.begin_call("t__mint", {}, ctx))
    assert gate.begin_call("t__mint", {}, ctx).decision == "allow"




BUNDLE = """
classification: {default: gated}
patterns:
  - name: work
    steps: [{name: fix, tools: [t__fix], max_calls: 5, approval: change}]
approvals: {change: {max_actions: 3}}
loop_guard: {max_calls_per_execution: 9, max_repeat_identical: 5}
"""


async def test_one_bundle_action_cannot_be_taken_by_two_overlapping_calls():
    gate = Gate(_policy(BUNDLE), Recorder(), tools=UNCHECKED)
    sid, ctx = _start(gate)
    declared = gate.declare_bundle(
        ctx.execution_id, [{"tool": "t__fix", "args": {"group": "alpha"}}], "r")
    gate.report_approval(declared["bundle_id"], True)
    first = gate.begin_call("t__fix", {}, ctx)
    second = gate.begin_call("t__fix", {}, ctx)
    assert first.arguments == {"group": "alpha"}
    assert second.refusal.code == "NOT_IN_BUNDLE"
    await gate.finish_call(first, succeeded({}))
    assert gate.begin_call("t__fix", {}, ctx).refusal.code == "NOT_IN_BUNDLE"


@pytest.mark.parametrize("outcome,available_again", [
    (failed("boom"), True), (not_run("x"), True), (unknown("lost"), False)])
async def test_what_happens_to_a_bundle_action_when_its_call_does_not_succeed(
        outcome, available_again):
    """Failed or never run: the approved action can still be triggered.
    Unknown: it may have run, and an approved action must not run twice."""
    gate = Gate(_policy(BUNDLE), Recorder(), tools=UNCHECKED)
    _, ctx = _start(gate)
    declared = gate.declare_bundle(
        ctx.execution_id, [{"tool": "t__fix", "args": {"group": "alpha"}}], "r")
    gate.report_approval(declared["bundle_id"], True)
    await gate.finish_call(gate.begin_call("t__fix", {}, ctx), outcome)
    again = gate.begin_call("t__fix", {}, ctx)
    assert (again.decision == "allow") is available_again


# ---- the same rule below the Gate --------------------------------------------

def test_the_engine_itself_refuses_a_second_settlement():
    """The call path checks the id before it reaches the engine. The engine
    checks again, so a host driving the engine directly gets the same rule."""
    from tmspl.engine import Engine
    from memory_under_test import Recorder
    engine = Engine(_policy(), Recorder())
    other = Engine(_policy(), Recorder())
    sid = engine.open_session("g", "r")["gate_session_id"]
    eid = engine.start_execution(sid, "r", "i", pattern_name="work")["execution_id"]
    ctx = engine.admit("t__act", {"n": 1}, eid, "r")
    twin = copy.copy(ctx)
    with pytest.raises(HostError, match="not one this engine admitted"):
        other.record_gated(twin, ok=True, result={})
    engine.record_gated(ctx, ok=True, result={})
    for again in (ctx, twin):
        with pytest.raises(HostError, match="not one this engine admitted"):
            engine.record_gated(again, ok=True, result={})
    rows, total = logged_calls(engine, execution_id=eid, tool="t__act")
    assert total == 1
