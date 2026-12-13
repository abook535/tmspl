"""The four basic patterns of the permutation chart (sections A to D), on the
chart's own policy fragments. Each test names the chart case it covers
(tests/permutations/chart.yaml).

Every call goes through a host that records what it was asked to run, so
"runs" means the host ran it and "refused" means it did not."""

import itertools

import pytest

from memory_under_test import Recorder
from tmspl.gate import UNCHECKED, CallContext, Gate, failed, succeeded
from tmspl.load import parse_policy_text

INSPECT, APPLY, LIST = "ops__inspect", "ops__apply", "ops__list"

A = """
patterns:
  - name: inspect-then-apply
    steps:
      - tools: [ops__inspect]
        min_calls: 1
      - tools: [ops__apply]
"""

B = """
patterns:
  - name: workspace
    steps:
      - tools: [ops__inspect, ops__apply, ops__list]
"""

C = """
patterns:
  - name: inspect-then-apply
    steps:
      - tools: [ops__inspect]
      - tools: [ops__apply]
        requires:
          - required_call: ops__inspect
            result_checks:
              - {required_call_result_path: health, equals: degraded}
"""

D = B + """
rules:
  ops__apply:
    requires: [ops__inspect]
"""

STEP_1 = {"kind": "step", "pattern": "inspect-then-apply", "step": "step1",
          "index": 1}
STEP_2 = {"kind": "step", "pattern": "inspect-then-apply", "step": "step2",
          "index": 2}
APPLY_RULE = {"kind": "rule", "rule": APPLY}


def start(doc: str):
    policy, _findings = parse_policy_text(doc)      # the loader, so lint applies
    gate = Gate(policy, Recorder(), tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, policy.patterns[0].name, "r")["execution_id"]
    return gate, CallContext(eid, "r")


async def send(gate, ctx, tool, outcome):
    """One call through a recording host: (what came back, what the host ran)."""
    ran = []

    async def host(arguments):
        ran.append(arguments)
        return outcome

    return await gate.run_call(tool, {}, host, ctx), ran


async def run(gate, ctx, tool, outcome=None):
    """The call is let through, the host runs it, and it ends as `outcome`."""
    outcome = outcome or succeeded({})
    done, ran = await send(gate, ctx, tool, outcome)
    assert done.refusal is None, (tool, done.refusal)
    assert ran == [{}] and done.outcome == outcome.kind, (tool, done.outcome)
    if outcome.kind == "succeeded":
        assert done.result == outcome.result
    return done


async def refused(gate, ctx, tool):
    """The call is refused and the host is not asked to run it."""
    done, ran = await send(gate, ctx, tool, succeeded({}))
    assert done.refusal is not None and ran == [], tool
    return done.refusal


def held_by_step_1(refusal) -> bool:
    return (refusal.code == "STEP_UNMET" and refusal.facts["source"] == STEP_1
            and "unmet" not in refusal.facts)


def satisfied(gate, ctx) -> bool:
    return gate.recount(ctx.execution_id, "done", "close", "r")["pattern_satisfied"]


# ---- A. step 2 waits for step 1 to succeed -----------------------------------

@pytest.mark.covers("A.2")
async def test_a_step_1_call_still_running_does_not_open_step_2():
    gate, ctx = start(A)
    running = gate.begin_call(INSPECT, {}, ctx)
    assert running.decision == "allow"
    assert held_by_step_1(await refused(gate, ctx, APPLY))
    await gate.finish_call(running, succeeded({}))
    await run(gate, ctx, APPLY)


# ---- B. three tools in one step, in any order --------------------------------

@pytest.mark.covers("B.2")
@pytest.mark.parametrize("order", list(itertools.permutations((INSPECT, APPLY, LIST))),
                         ids=lambda order: "-".join(t[5:] for t in order))
async def test_three_tools_in_one_step_run_in_every_order(order):
    gate, ctx = start(B)
    for tool in order:
        await run(gate, ctx, tool)
    assert satisfied(gate, ctx)


@pytest.mark.covers("B.3")
async def test_no_call_does_not_meet_a_minimum_that_is_not_written():
    gate, ctx = start(B)
    assert not satisfied(gate, ctx)


@pytest.mark.covers("B.3")
@pytest.mark.parametrize("tool", [
    INSPECT,
    pytest.param(APPLY, marks=pytest.mark.covers("D.1")),   # apply first, no rule: allowed
    LIST])
async def test_one_success_meets_a_minimum_that_is_not_written(tool):
    gate, ctx = start(B)
    await run(gate, ctx, tool)
    assert satisfied(gate, ctx)


# ---- C. step 2 needs a particular value from step 1 --------------------------

@pytest.mark.covers("C.1")
@pytest.mark.parametrize("inspect", [None, failed("down")],
                         ids=["never-called", "failed"])
async def test_a_value_requirement_is_not_reached_before_step_1_succeeds(inspect):
    gate, ctx = start(C)
    if inspect is not None:
        await run(gate, ctx, INSPECT, inspect)
    assert held_by_step_1(await refused(gate, ctx, APPLY))


@pytest.mark.parametrize("result", [
    pytest.param({}, id="no-health", marks=pytest.mark.covers("C.2")),
    pytest.param({"health": "healthy"}, id="healthy", marks=pytest.mark.covers("C.3"))])
async def test_a_result_without_the_value_is_refused_by_step_2(result):
    gate, ctx = start(C)
    await run(gate, ctx, INSPECT, succeeded(result))
    refusal = await refused(gate, ctx, APPLY)
    assert refusal.code == "PREREQ_UNMET"
    assert refusal.facts["source"] == STEP_2


# ---- D. a tool rule restricts one call in a permissive step ------------------

def by_the_apply_rule(refusal) -> bool:
    return (refusal.code == "PREREQ_UNMET"
            and refusal.facts["source"] == APPLY_RULE)


@pytest.mark.covers("D.2")
async def test_the_rule_refuses_apply_as_the_first_call():
    gate, ctx = start(D)
    assert by_the_apply_rule(await refused(gate, ctx, APPLY))   # and apply was not run


@pytest.mark.covers("D.3")
async def test_another_tool_of_the_step_does_not_satisfy_the_rule():
    gate, ctx = start(D)
    await run(gate, ctx, LIST)
    assert by_the_apply_rule(await refused(gate, ctx, APPLY))


@pytest.mark.covers("D.4")
async def test_a_failed_inspect_does_not_satisfy_the_rule():
    gate, ctx = start(D)
    await run(gate, ctx, INSPECT, failed("down"))
    assert by_the_apply_rule(await refused(gate, ctx, APPLY))


@pytest.mark.covers("D.5")
async def test_inspect_then_apply_run_in_the_same_step_without_list():
    gate, ctx = start(D)
    looked = await run(gate, ctx, INSPECT)
    applied = await run(gate, ctx, APPLY)
    assert looked.status["step"] == applied.status["step"] == "1/1"
    assert satisfied(gate, ctx)


@pytest.mark.covers("D.6")
@pytest.mark.parametrize("order", list(itertools.permutations((INSPECT, APPLY, LIST))),
                         ids=lambda order: "-".join(t[5:] for t in order))
async def test_all_three_once_only_in_the_orders_with_inspect_before_apply(order):
    gate, ctx = start(D)
    inspect_first = order.index(INSPECT) < order.index(APPLY)
    for tool in order:
        if tool == APPLY and not inspect_first:
            assert by_the_apply_rule(await refused(gate, ctx, APPLY))
            return
        await run(gate, ctx, tool)
    assert satisfied(gate, ctx)
