"""What the third code review (2026-11-23, of the stage 3 changes) found,
each pinned by a test. Numbers are that review's.

Stage 6 then changed what three of these assert: a call's writes are now
stored together or not at all, so a write that fails leaves the call open
with its outcome kept, instead of settled with the session broken. The rest
of what that review moved to stage 6 is in test_memory_groups.py.
"""

import asyncio
import json

import pytest
import yaml

from tmspl.engine import Engine
from tmspl.gate import UNCHECKED, CallContext, Gate, Reply, failed, succeeded, unknown
from memory_under_test import Recorder
from tmspl.model import Policy
from tmspl.results import AdapterError, HostError
from tmspl.wording import GATEWAY, call_text, with_text

POLICY = """
classification:
  default: gated
  logged: [t__note]
patterns:
  - name: work
    steps:
      - {name: look, tools: [t__look, t__peek], min_calls: 0, max_calls: 9}
      - name: act
        tools: [t__act, t__mint]
        max_calls: 9
      - {name: fix, tools: [t__fix], min_calls: 0, approval: change}
rules:
  t__look: {redact_result: [secret]}
  t__act:
    requires:
      - t__peek
      - {required_call: t__look, arg_binding: [{required_call_result_path: secret, gated_call_arg: key}]}
  t__mint: {}
approvals: {change: {}}
wait: {enabled: true, max_seconds: 5}
adhoc_plans: {enabled: true}
loop_guard: {max_calls_per_execution: 30, max_repeat_identical: 5}
"""


def _policy(text: str = POLICY) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


def _start(gate, pattern="work"):
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, pattern, "r")["execution_id"]
    return sid, CallContext(eid, "r")


async def test_a_fault_while_preparing_the_result_is_reported_as_settled(monkeypatch):
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, ctx = _start(gate)
    begun = gate.begin_call("t__peek", {}, ctx)

    def boom(*a, **kw):
        raise ZeroDivisionError("a defect in rendering")

    monkeypatch.setattr(gate.engine, "visible_result", boom)
    done = await gate.finish_call(begun, succeeded({"ok": True}))
    assert done.broken and done.refusal.code == "SESSION_FAULT"
    assert done.refusal.facts["settled"] is True
    assert gate.open_calls(sid) == []
    assert gate.ledger(sid, tool="t__peek")["total"] == 1


# ---- 3. a write that FOLLOWS from the outcome ---------------------------------


# ---- 2. a session that broke is not carried on with ---------------------------


# ---- 4. diagnostics do not carry recorded values ------------------------------

async def test_a_refusal_does_not_hand_back_a_value_the_policy_hides():
    gate = Gate(_policy(), tools=UNCHECKED)
    _, ctx = _start(gate)
    seen = await gate.finish_call(gate.begin_call("t__look", {}, ctx),
                                  succeeded({"secret": "TOP-SECRET-7", "ok": True}))
    assert seen.result == {"ok": True}                      # hidden from the model
    refusal = gate.begin_call("t__act", {"key": "a-guess"}, ctx).refusal
    assert refusal.code == "PREREQ_UNMET" and len(refusal.facts["unmet"]) == 2
    everything = json.dumps({"m": refusal.message, "f": refusal.facts}, default=str)
    assert "TOP-SECRET-7" not in everything
    assert "1 value(s) were observed" in refusal.facts["unmet"][1]["detail"]


async def test_a_very_long_argument_is_cut_down_in_the_refusal():
    gate = Gate(_policy(), tools=UNCHECKED)
    _, ctx = _start(gate)
    await gate.finish_call(gate.begin_call("t__peek", {}, ctx), succeeded({}))
    refusal = gate.begin_call("t__act", {"key": "x" * 5000}, ctx).refusal
    assert len(refusal.facts["unmet"][0]["detail"]) < 500


# ---- 5. a call left open is never hidden --------------------------------------


async def test_an_open_logged_call_is_listed_and_can_be_settled_by_id():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, ctx = _start(gate)
    begun = gate.begin_call("t__note", {"text": "x"}, ctx)
    listed = gate.open_calls(sid)
    assert listed == [{"id": begun.id, "tool": "t__note",
                       "classification": "logged",
                       "execution_id": ctx.execution_id, "session_id": sid}]
    gate.settle_open_call(begun.id, failed("the note service is down"))
    assert gate.open_calls(sid) == []
    assert gate.ledger(sid, tool="t__note")["entries"][0]["ok"] is False


def test_more_misuse_is_caught_up_front():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, ctx = _start(gate)
    cases = {
        "a bool is not a number of seconds":
            gate.prepare_wait(ctx.execution_id, "r", seconds=True),
        "steps must be a list":
            gate.submit_plan(sid, {"tools": ["t__look"]}, "r", plan_token="x"),
    }
    for why, reply in cases.items():
        assert reply.code == "SESSION_MISUSED" and reply.misused, why
    # What is INSIDE a bundle or a plan is the model's content. A mistake
    # there is an ordinary refusal for the model to correct, not misuse, and
    # never an engine fault.
    wrong_action = gate.declare_bundle(ctx.execution_id,
                                       [{"tool": "t__fix", "args": 3}], "r")
    assert wrong_action.code == "BAD_REQUEST" and not wrong_action.broken
    assert gate.prepare_wait(ctx.execution_id, "r", seconds=2).ok       # an int is fine


def test_the_declared_return_type_is_a_reply():
    assert Gate.open_session.__annotations__["return"] is Reply
    assert Gate.recount.__annotations__["return"] is Reply


# ---- 9. the order of refusals is kept -----------------------------------------

GATE_CALLS = {"open_session", "declare_superflow", "start_pattern", "plan_schema",
              "submit_plan", "recount", "resume", "declare_bundle", "prepare_wait",
              "finalize_session", "close_session", "session", "ledger"}
HOST_ACTIONS = {"read_policy", "tool"}


def _suggestions(value):
    if isinstance(value, dict):
        if "call" in value and ("args" in value or "tools" in value):
            yield value
        for v in value.values():
            yield from _suggestions(v)
    elif isinstance(value, list):
        for v in value:
            yield from _suggestions(v)


async def test_every_suggestion_names_a_gate_method_or_a_stated_host_action():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, ctx = _start(gate)
    seen = []
    replies = [gate.open_session("g", "r", ""),
               gate.start_pattern(sid, "work", "r"),
               gate.start_pattern("sess-none", "work", "r"),
               gate.close_session(sid, "r"),
               gate.session(sid), gate.plan_schema(sid)]
    await gate.finish_call(gate.begin_call("t__peek", {}, ctx), succeeded({}))
    replies.append(gate.recount(ctx.execution_id, "s", "close", "r"))
    for reply in replies:
        seen.extend(_suggestions(reply.data if reply.ok else reply.error.facts))
    assert len(seen) >= 5
    for s in seen:
        assert s["call"] in GATE_CALLS | HOST_ACTIONS, s
        if s["call"] in GATE_CALLS:
            import inspect
            params = set(inspect.signature(getattr(Gate, s["call"])).parameters)
            given = set(s["args"]) | set(s["needs"])
            assert given <= params, (s["call"], given - params)


def test_a_suggestion_to_open_a_session_asks_for_the_policy_version():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    assert gate.close_session(sid, "done").ok
    reply = gate.start_pattern(sid, "work", "r")
    assert reply.code == "SESSION_CLOSED"
    suggestion = reply.error.facts["next_call"]
    assert suggestion["call"] == "open_session"
    assert set(suggestion["needs"]) == {"goal", "reason", "policy_version"}


def test_text_names_one_tool_and_the_data_lists_them_all():
    s = {"call": "tool", "tools": ["t__a", "t__b"],
         "context": {"execution_id": "exec-1"},
         "needs": {"arguments": "x", "reason": "why"}}
    assert call_text(s, GATEWAY) == (
        't__a(<its own args>, execution_id="exec-1", reason="...")')


def test_with_text_reaches_nested_suggestions_and_takes_a_reply():
    inner = {"call": "start_pattern", "args": {"session_id": "s"},
             "needs": {"pattern": "name"}}
    result = {"allowed_now": [{"step": 1, "next_call": inner}],
              "next_call": inner}
    out = with_text(result, GATEWAY)
    assert out["allowed_now"][0]["next_call_template"].startswith("execute_pattern(")
    assert out["next_call_template"].startswith("execute_pattern(")
    assert "next_call_template" not in result["allowed_now"][0]     # original untouched

    gate = Gate(_policy(), tools=UNCHECKED)
    failed_reply = gate.open_session("g", "r", "")
    assert with_text(failed_reply, GATEWAY)["next_call_template"] == "get_policy()"
    ok_reply = gate.open_session("g", "r", gate.policy_version)
    assert with_text(ok_reply, GATEWAY)["gate_session_id"] == ok_reply["gate_session_id"]


# ---- 13. the tests the review found weak --------------------------------------

@pytest.mark.covers("P05.1")
def test_each_refused_session_call_gives_its_own_code():
    """Not merely "a catalogued code": the code that says what was wrong."""
    gate = Gate(_policy(), tools=UNCHECKED)
    idle = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    sid, ctx = _start(gate)
    expected = {
        "POLICY_STALE": gate.open_session("g", "r", "pv-wrong"),
        "UNKNOWN_PATTERN": gate.start_pattern(idle, "no-such-pattern", "r"),
        "ACTIVE_EXECUTION_EXISTS": gate.start_pattern(sid, "work", "r"),
        "PLAN_SCHEMA_NOT_READ": gate.submit_plan(sid, [{"tools": ["t__look"]}], "r"),
        "UNKNOWN_EXECUTION": gate.recount("exec-nope", "s", "close", "r"),
        "NOT_SUSPENDED": gate.resume(ctx.execution_id, "r"),
        "TOOL_NOT_BUNDLEABLE": gate.declare_bundle(
            ctx.execution_id, [{"tool": "t__look"}], "r"),
        "UNKNOWN_SESSION": gate.close_session("sess-nope", "r"),
    }
    got = {code: reply.code for code, reply in expected.items()}
    assert got == {code: code for code in expected}
