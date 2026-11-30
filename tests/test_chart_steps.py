"""Step order and limits: sections S01 to S10 of the permutation chart. The
demo cases run on the shipped examples/policy.yaml; S09 runs on the chart's
own fragment. Each test names the chart case it covers
(tests/permutations/chart.yaml)."""

import pytest

from color_status_world import COLORS
from demo_checks import (  # noqa: F401  (world is a fixture)
    CHECK, FIX, FIX_STEP, READ, REQUEST, REQUEST_STEP, allowed,
    fails, held_by, recount, refused, settle, world)
from memory_under_test import Recorder
from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.load import parse_policy_text

GROUPS = ("alpha", "beta", "charlie")
PAIRS = [(color, group) for group in GROUPS for color in COLORS]   # nine


def step_status(recap) -> dict:
    return {s["name"]: s["satisfied"] for s in recap["step_status"]}


# ---- S01. a read is required and a fix is optional ---------------------------

@pytest.mark.covers("S01.1")
@pytest.mark.parametrize("read", ["none", "failed"])
async def test_recount_before_a_successful_read_is_unsatisfied(world, read):
    eid = world.start(world.open(), "diagnose-then-fix")
    if read == "failed":
        await fails(world, eid, READ["red"], group="nowhere")
    recap = recount(world, eid)
    assert recap["pattern_satisfied"] is False
    # it is the read that is missing; the fix step asks for nothing
    assert step_status(recap) == {"diagnose": False, "fix": True}


@pytest.mark.covers("S01.2")
@pytest.mark.parametrize("pattern", ["diagnose-then-fix", "diagnose-only"])
@pytest.mark.parametrize("reads", [1, 3], ids=["one-read", "several-reads"])
async def test_recount_after_reads_and_no_fix_is_satisfied(world, pattern, reads):
    eid = world.start(world.open(), pattern)
    for color, group in PAIRS[:reads]:
        await allowed(world, eid, READ[color], group=group)
    recap = recount(world, eid)
    assert recap["pattern_satisfied"] is True
    expected = {"diagnose": True, "fix": True} if pattern == "diagnose-then-fix" \
        else {"diagnose": True}
    assert step_status(recap) == expected


@pytest.mark.covers("S01.2")
@pytest.mark.parametrize("read", ["none", "failed"])
async def test_diagnose_only_has_the_same_read_minimum(world, read):
    eid = world.start(world.open(), "diagnose-only")
    if read == "failed":
        await fails(world, eid, READ["red"], group="nowhere")
    recap = recount(world, eid)
    assert recap["pattern_satisfied"] is False
    assert step_status(recap) == {"diagnose": False}


# ---- S02. calls move forward through the steps -------------------------------

@pytest.mark.covers("S02.1")
@pytest.mark.parametrize("fixes", [("red", "blue"), ("blue", "red")],
                         ids=lambda order: "fix-" + "-".join(order))
@pytest.mark.parametrize("reads", [("blue", "red"), ("red", "blue")],
                         ids=lambda order: "read-" + "-".join(order))
async def test_two_reads_then_two_fixes_run_in_either_order(world, reads, fixes):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    for color in reads:
        done = await allowed(world, eid, READ[color], group="alpha")
        assert done.status["step_name"] == "diagnose"
    for color in fixes:
        done = await allowed(world, eid, FIX[color], group="alpha")
        assert done.status["step_name"] == "fix"


# ---- S03. the 13th status attempt is refused ---------------------------------

@pytest.mark.covers("S03.1")
@pytest.mark.parametrize("pattern", ["diagnose-only", "diagnose-then-fix"])
async def test_the_thirteenth_status_attempt_is_refused(world, pattern):
    eid = world.start(world.open(), pattern)
    # Only nine reads are distinct, so three failed ones make up the twelve.
    for n in range(3):
        await fails(world, eid, READ["red"], group=f"nowhere-{n}")
    for color, group in PAIRS:                       # attempts 4 to 12
        await allowed(world, eid, READ[color], group=group)
    refusal = await refused(world, eid, READ["red"], "STEP_EXHAUSTED",
                            group="nowhere-13")
    assert refusal.facts["source"]["step"] == "diagnose"
    assert refusal.facts["source"]["limit"] == "max_calls"


# ---- S04. the seventh fix is refused -----------------------------------------

@pytest.mark.covers("S04.1", "S04.2")
async def test_the_seventh_fix_is_refused(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    seven = PAIRS[:7]
    for color, group in seven:                       # read before fixing any
        await allowed(world, eid, READ[color], group=group)
    assert world.received[-7:] == [(READ[c], {"group": g}) for c, g in seven]
    for color, group in seven[:6]:                   # fixes 1 to 6
        await allowed(world, eid, FIX[color], group=group)
    color, group = seven[6]                          # approved and read: eligible
    refusal = await refused(world, eid, FIX[color], "STEP_EXHAUSTED", group=group)
    assert refusal.facts["source"] == {**FIX_STEP, "limit": "max_calls"}


# ---- S05. request precedes polling -------------------------------------------

@pytest.mark.covers("S05.1")
async def test_a_check_waits_for_this_execution_s_request(world):
    sid = world.open()
    await world.get_approved(sid)              # an older uuid is held
    eid = world.start(sid, "approval-flow")
    assert held_by(await refused(world, eid, CHECK, "STEP_UNMET"), REQUEST_STEP)
    await allowed(world, eid, REQUEST)
    recap = recount(world, eid)                # no check was made
    assert recap["pattern_satisfied"] is True
    assert step_status(recap) == {"request": True, "check": True}


@pytest.mark.covers("S05.1")
async def test_a_request_alone_satisfies_the_approval_flow(world):
    eid = world.start(world.open(), "approval-flow")
    await allowed(world, eid, REQUEST)
    recap = recount(world, eid)                # no check was made or tried
    assert recap["pattern_satisfied"] is True
    assert step_status(recap) == {"request": True, "check": True}


@pytest.mark.covers("S05.1")
async def test_no_request_after_a_check(world):
    eid = world.start(world.open(), "approval-flow")
    await allowed(world, eid, REQUEST)
    await allowed(world, eid, CHECK)
    refusal = await refused(world, eid, REQUEST, "STEP_PASSED")
    assert refusal.facts["source"] == REQUEST_STEP


# ---- S06. each step has its own cap ------------------------------------------

class FailsFirst:
    """A server whose first `times` calls of one tool raise."""

    def __init__(self, server, tool: str, times: int):
        self.server, self.tool, self.left = server, tool, times

    def call(self, tool, args):
        if tool == self.tool and self.left:
            self.left -= 1
            raise ValueError("the approval server is unavailable")
        return self.server.call(tool, args)


@pytest.mark.covers("S06.1")
async def test_failed_requests_use_up_the_request_cap(world):
    world.servers["svc8091"] = FailsFirst(world.approver, "request_approval", 2)
    eid = world.start(world.open(), "approval-flow")
    await fails(world, eid, REQUEST)
    await fails(world, eid, REQUEST)
    await allowed(world, eid, REQUEST)                       # the third, and last
    refusal = await refused(world, eid, REQUEST, "STEP_EXHAUSTED")
    assert refusal.facts["source"] == {**REQUEST_STEP, "limit": "max_calls"}


@pytest.mark.covers("S06.2")
async def test_the_sixth_poll_is_refused(world):
    eid = world.start(world.open(), "approval-flow")
    await allowed(world, eid, REQUEST)
    for _ in range(5):                                       # identical polls
        await allowed(world, eid, CHECK)
    refusal = await refused(world, eid, CHECK, "STEP_EXHAUSTED")
    assert refusal.facts["source"]["step"] == "check"
    assert refusal.facts["source"]["limit"] == "max_calls"


# ---- S07. the same call is repeated ------------------------------------------

async def _ready_for(world, kind: str):
    """An execution in which one `kind` of call is eligible: (eid, tool, its
    arguments, other arguments that are just as eligible, or None)."""
    sid = world.open()
    if kind == "request":
        return world.start(sid, "approval-flow"), REQUEST, {}, None
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    if kind == "read":
        return eid, READ["red"], {"group": "alpha"}, {"group": "beta"}
    await allowed(world, eid, READ["red"], group="alpha")
    await allowed(world, eid, READ["red"], group="beta")
    return eid, FIX["red"], {"group": "alpha"}, {"group": "beta"}


@pytest.mark.covers("S07.1")
@pytest.mark.parametrize("kind", ["read", "fix", "request"])
async def test_an_identical_call_after_success_is_a_repeat(world, kind):
    eid, tool, args, _other = await _ready_for(world, kind)
    await allowed(world, eid, tool, **args)
    await refused(world, eid, tool, "REPEAT_CALL", **args)


@pytest.mark.covers("S07.1")
@pytest.mark.parametrize("kind", ["read", "fix", "request"])
async def test_an_identical_call_while_the_first_runs_is_a_repeat(world, kind):
    eid, tool, args, other = await _ready_for(world, kind)
    running = world.gate.begin_call(tool, args, CallContext(eid, "test"))
    assert running.decision == "allow"
    await refused(world, eid, tool, "REPEAT_CALL", **args)
    if other is not None:          # the same tool with other arguments is no repeat
        await allowed(world, eid, tool, **other)
    await settle(world.gate, running)


@pytest.mark.covers("S07.3")
async def test_a_new_execution_starts_with_no_repeat_history(world):
    sid = world.open()
    for _ in range(2):
        eid = world.start(sid, "diagnose-only")
        await allowed(world, eid, READ["red"], group="alpha")
        await refused(world, eid, READ["red"], "REPEAT_CALL", group="alpha")
        recount(world, eid)


@pytest.mark.covers("S07.3")
async def test_resume_clears_repeats_but_keeps_the_attempt_count(world):
    world.servers["svc8091"] = FailsFirst(world.approver, "request_approval", 1)
    eid = world.start(world.open(), "approval-flow")        # request: at most 3

    def park_and_return():
        recount(world, eid, "suspend")
        resumed = world.gate.resume(eid, "test")
        assert resumed.ok, resumed.error

    await fails(world, eid, REQUEST)                         # attempt 1, charged
    park_and_return()
    await allowed(world, eid, REQUEST)                       # attempt 2
    await refused(world, eid, REQUEST, "REPEAT_CALL")        # the guard is still on
    park_and_return()
    await allowed(world, eid, REQUEST)                       # attempt 3: the same call
    #                                                          again, so resume cleared it
    # three attempts are spent, the failed one before the first park among them
    refusal = await refused(world, eid, REQUEST, "STEP_EXHAUSTED")
    assert refusal.facts["source"] == {**REQUEST_STEP, "limit": "max_calls"}


# ---- S09. an admitted call reserves capacity ---------------------------------

INSPECT, APPLY = "ops__inspect", "ops__apply"

S09 = """
patterns:
  - name: inspect-then-apply
    steps:
      - {tools: [ops__inspect], min_calls: 1, max_calls: 2}
      - {tools: [ops__apply], max_calls: 1}
"""


async def _inspected():
    """The S09 pattern with its one required inspect done."""
    policy, _ = parse_policy_text(S09)
    gate = Gate(policy, Recorder(), tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    ctx = CallContext(gate.start_pattern(sid, "inspect-then-apply", "r")["execution_id"], "r")
    first = gate.begin_call(INSPECT, {"n": 1}, ctx)
    assert first.decision == "allow"
    done = await settle(gate, first)
    assert done.status["calls_in_step"] == 1
    return gate, ctx


@pytest.mark.covers("S09.1")
async def test_two_applies_begun_together_take_one_slot():
    gate, ctx = await _inspected()
    first = gate.begin_call(APPLY, {"n": 1}, ctx)
    second = gate.begin_call(APPLY, {"n": 2}, ctx)
    assert first.decision == "allow"
    assert second.refusal.code == "STEP_EXHAUSTED"
    await settle(gate, first)


@pytest.mark.covers("S09.2")
async def test_an_inspect_is_held_while_an_apply_runs():
    gate, ctx = await _inspected()
    running = gate.begin_call(APPLY, {}, ctx)
    assert running.decision == "allow"
    held = gate.begin_call(INSPECT, {"n": 2}, ctx)           # the step has room for it
    assert held.refusal.code == "CALL_IN_PROGRESS"
    await settle(gate, running)


@pytest.mark.covers("S09.2")
async def test_an_inspect_that_finishes_late_does_not_move_the_pattern_back():
    gate, ctx = await _inspected()
    late = gate.begin_call(INSPECT, {"n": 2}, ctx)           # admitted in step 1
    applied = gate.begin_call(APPLY, {}, ctx)
    assert late.decision == applied.decision == "allow"
    done = await settle(gate, applied)
    assert done.status["step"] == "2/2"
    finished = await settle(gate, late)                      # after step 2 was reached
    # it did succeed and was counted, in the step it was let through at
    assert (finished.status["step"], finished.status["calls_in_step"]) == ("1/2", 2)
    # still at step 2: step 1 is behind, and the pattern is complete
    assert gate.begin_call(INSPECT, {"n": 3}, ctx).refusal.code == "STEP_PASSED"
    recap = gate.recount(ctx.execution_id, "done", "close", "r")
    assert recap["pattern_satisfied"] is True


# ---- S10. the 41st admitted attempt exceeds the execution budget -------------

@pytest.mark.covers("S10.1")
async def test_the_forty_first_poll_exceeds_the_execution_budget(world):
    sid = world.open()
    earlier = world.start(sid, "approval-flow")
    await allowed(world, earlier, REQUEST)                   # the uuid polls will use
    [minted] = world.approver.records
    recount(world, earlier)

    eid = world.plan(sid, [{"tools": [CHECK]}])
    for _ in range(40):                                      # polls 1 to 40
        await allowed(world, eid, CHECK)
    assert world.ran(CHECK) == [{"uuid": minted}] * 40
    refusal = await refused(world, eid, CHECK, "LOOP_BUDGET")
    assert refusal.facts["source"] == {"kind": "loop_guard",
                                       "limit": "max_calls_per_execution"}
