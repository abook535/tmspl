"""A call counts when it is admitted, not when it finishes (decision D8).

Before this, every limit counted only calls that had already succeeded. Two
consequences, both reproduced in the November 2026 review:

  * calls sent together all passed a limit of one, because none had finished
    when the others were checked;
  * a call that reached its tool and then failed or timed out did not count,
    so it could be made again and again under a cap.

Limits (maximums, budgets, the repeat guard for calls still running) now count
admitted calls. Requirements (min_calls, requires) still count only successes.
"""

import pytest
import yaml

from memory_under_test import Recorder
from tmspl.gate import UNCHECKED, CallContext, Gate, failed, succeeded
from tmspl.model import Policy

POLICY = """
classification: {default: gated}
patterns:
  - name: work
    steps:
      - {name: look, tools: [ops__get_status], min_calls: 1, max_calls: 2}
      - {name: act, tools: [ops__restart], max_calls: 1}
rules:
  ops__restart: {max_calls_per_session: 1}
  ops__get_status: {max_calls_per_execution: 2}
loop_guard: {max_calls_per_execution: 3, max_repeat_identical: 1}
"""


def _gate(doc: str = POLICY) -> Gate:
    # On the adapter the suite was asked to run on, not always the default.
    return Gate(Policy.model_validate(yaml.safe_load(doc)), Recorder(), tools=UNCHECKED)


def _start(gate) -> tuple[str, CallContext]:
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    return sid, CallContext(eid, "r")


async def _looked(gate, ctx) -> None:
    b = gate.begin_call("ops__get_status", {"service": "db"}, ctx)
    await gate.finish_call(b, succeeded({"health": "degraded"}))


# ---- calls sent together ----------------------------------------------------

async def test_two_calls_sent_together_cannot_both_pass_a_limit_of_one():
    gate = _gate()
    _, ctx = _start(gate)
    await _looked(gate, ctx)
    first = gate.begin_call("ops__restart", {"service": "db"}, ctx)
    second = gate.begin_call("ops__restart", {"service": "db2"}, ctx)   # first not finished
    assert first.decision == "allow"
    assert second.decision == "refuse"
    await gate.finish_call(first, succeeded({"restarted": True}))


async def test_identical_calls_sent_together_trip_the_repeat_guard():
    gate = _gate()
    _, ctx = _start(gate)
    first = gate.begin_call("ops__get_status", {"service": "db"}, ctx)
    second = gate.begin_call("ops__get_status", {"service": "db"}, ctx)
    assert first.decision == "allow"
    assert second.refusal.code == "REPEAT_CALL"


async def test_a_call_that_is_never_finished_stays_counted():
    gate = _gate()
    _, ctx = _start(gate)
    await _looked(gate, ctx)
    gate.begin_call("ops__restart", {"service": "db"}, ctx)   # the host never reports back
    again = gate.begin_call("ops__restart", {"service": "db"}, ctx)
    assert again.decision == "refuse"


# ---- calls that fail --------------------------------------------------------

async def test_a_failed_call_uses_up_the_step_limit():
    gate = _gate()
    _, ctx = _start(gate)
    await _looked(gate, ctx)
    b = gate.begin_call("ops__restart", {"service": "db"}, ctx)
    await gate.finish_call(b, failed("timed out; it may have gone through"))
    again = gate.begin_call("ops__restart", {"service": "db"}, ctx)
    assert again.refusal.code == "RULE_LIMIT"      # the rule is checked first


# Each limit on its own, so a test fails if THAT limit stops counting
# admissions. (With POLICY above, the rule on ops__restart always answers
# before the step limit is reached, which hid a broken step counter.)

STEP_ONLY = """
classification: {default: gated}
patterns:
  - name: work
    steps:
      - {name: look, tools: [ops__get_status], min_calls: 1, max_calls: 9}
      - {name: act, tools: [ops__restart], max_calls: 1}
loop_guard: {max_calls_per_execution: 50, max_repeat_identical: 9}
"""


@pytest.mark.covers("S03.2")
async def test_the_step_limit_alone_counts_a_failed_call():
    gate = _gate(STEP_ONLY)
    _, ctx = _start(gate)
    await _looked(gate, ctx)
    b = gate.begin_call("ops__restart", {"service": "db"}, ctx)
    await gate.finish_call(b, failed("timed out"))
    again = gate.begin_call("ops__restart", {"service": "other"}, ctx)
    assert again.refusal.code == "STEP_EXHAUSTED"


async def test_the_step_limit_alone_counts_a_call_still_running():
    gate = _gate(STEP_ONLY)
    _, ctx = _start(gate)
    await _looked(gate, ctx)
    gate.begin_call("ops__restart", {"service": "db"}, ctx)        # not finished
    again = gate.begin_call("ops__restart", {"service": "other"}, ctx)
    assert again.refusal.code == "STEP_EXHAUSTED"


EXECUTION_RULE_ONLY = STEP_ONLY.replace(
    "max_calls: 1}", "max_calls: 9}") + """
rules:
  ops__restart: {max_calls_per_execution: 1}
"""


async def test_the_per_execution_rule_alone_counts_a_failed_call():
    gate = _gate(EXECUTION_RULE_ONLY)
    _, ctx = _start(gate)
    await _looked(gate, ctx)
    b = gate.begin_call("ops__restart", {"service": "db"}, ctx)
    await gate.finish_call(b, failed("timed out"))
    again = gate.begin_call("ops__restart", {"service": "other"}, ctx)
    assert again.refusal.code == "RULE_LIMIT"
    assert again.refusal.facts["source"]["limit"] == "max_calls_per_execution"


async def test_a_failed_call_uses_up_the_session_cap_in_a_later_pattern_too():
    gate = _gate()
    sid, ctx = _start(gate)
    await _looked(gate, ctx)
    b = gate.begin_call("ops__restart", {"service": "db"}, ctx)
    await gate.finish_call(b, failed("timed out"))
    gate.recount(ctx.execution_id, "gave up", "continue", "r")
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    ctx2 = CallContext(eid, "r")
    await _looked(gate, ctx2)
    assert gate.begin_call("ops__restart", {"service": "db"}, ctx2).refusal.code == "RULE_LIMIT"


async def test_failed_calls_use_up_the_execution_budget():
    gate = _gate(POLICY.replace("max_calls: 2}", "max_calls: 9}")
                       .replace("max_calls_per_execution: 2}", "max_calls_per_execution: 9}"))
    _, ctx = _start(gate)
    for n in range(3):                                   # budget is 3
        b = gate.begin_call("ops__get_status", {"service": f"s{n}"}, ctx)
        await gate.finish_call(b, failed("down"))
    assert gate.begin_call("ops__get_status", {"service": "s9"}, ctx).refusal.code == "LOOP_BUDGET"


# ---- what did NOT change ----------------------------------------------------

@pytest.mark.covers("A.3")
async def test_a_failed_call_still_does_not_satisfy_a_requirement():
    gate = _gate()
    _, ctx = _start(gate)
    b = gate.begin_call("ops__get_status", {"service": "db"}, ctx)
    await gate.finish_call(b, failed("down"))
    assert gate.begin_call("ops__restart", {"service": "db"}, ctx).refusal.code == "STEP_UNMET"


@pytest.mark.covers("S07.2")
async def test_an_identical_call_may_be_retried_after_it_failed():
    """The repeat guard is about looping on something that already worked.
    Retrying after a failure is not that, while the step still has room."""
    gate = _gate()
    _, ctx = _start(gate)
    b = gate.begin_call("ops__get_status", {"service": "db"}, ctx)
    await gate.finish_call(b, failed("down"))
    retry = gate.begin_call("ops__get_status", {"service": "db"}, ctx)
    assert retry.decision == "allow"
    await gate.finish_call(retry, succeeded({"health": "ok"}))


@pytest.mark.covers("A.4", "S08.1")
async def test_a_refused_call_uses_up_nothing():
    gate = _gate()
    _, ctx = _start(gate)
    for _ in range(5):
        assert gate.begin_call("ops__restart", {"service": "db"}, ctx).refusal.code == "STEP_UNMET"
    await _looked(gate, ctx)
    assert gate.begin_call("ops__restart", {"service": "db"}, ctx).decision == "allow"


