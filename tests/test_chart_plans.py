"""Ad-hoc plans and session state: sections P02 to P06 of the permutation
chart. The plan cases run on the shipped examples/policy.yaml; P05 and P06 run
on the chart's own fragment. Each test names the chart case it covers
(tests/permutations/chart.yaml)."""

import pytest

from demo_checks import (  # noqa: F401  (world is a fixture)
    CHECK, FIX, GROUPS, GUIDE, READ, REQUEST, allowed, approval_clause,
    color_clause, held_by, missing, recount, refused, world)
from memory_under_test import Recorder
from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.load import parse_policy_text

GREEN = [READ["green"], FIX["green"]]


def submit(world, sid, steps):
    token = world.gate.plan_schema(sid)["plan_token"]
    return world.gate.submit_plan(sid, steps, "test", plan_token=token)


# ---- P02. a plan within the policy's limits ----------------------------------

@pytest.mark.covers("P02.1")
@pytest.mark.parametrize("steps,starts", [(1, True), (12, True), (0, False),
                                          (13, False)])
async def test_a_plan_has_one_to_twelve_steps(world, steps, starts):
    sid = world.open()
    # one call a step, so a plan of several steps can be walked through
    reply = submit(world, sid, [{"tools": [READ["red"]], "max_calls": 1}] * steps)
    if starts:
        assert reply.ok and len(reply["pattern"]["steps"]) == steps
        active = world.gate.session(sid)["active_execution"]
        assert (active["execution_id"], active["of_steps"]) == (reply["execution_id"], steps)
    else:
        assert reply.code == "PLAN_REJECTED"
        assert world.gate.session(sid)["active_execution"] is None


ONE_READ = {"tools": [READ["red"]]}

# What is wrong, the step, the words of the rejection that say so (the code
# is the same for all of them), and the same step with only that put right.
BAD_STEPS = {
    "an open tool": ({"tools": [GUIDE]}, "ungated-in-pattern", ONE_READ),
    "a logged tool": ({"tools": [GROUPS]}, "ungated-in-pattern", ONE_READ),
    "another prefix": ({"tools": ["svc9999__probe"]},
                       "outside the tools this policy allows", ONE_READ),
    "a tool the host does not have": ({"tools": ["svc8090__get_purple_status"]},
                                      "not listed among its tools", ONE_READ),
    "a wildcard": ({"tools": ["svc8090__get_*"]}, "without wildcards", ONE_READ),
    "inverted bounds": ({"tools": [READ["red"]], "min_calls": 3, "max_calls": 2},
                        "below min_calls",
                        {"tools": [READ["red"]], "min_calls": 2, "max_calls": 3}),
    "its own requires": ({"tools": [READ["red"]], "requires": [READ["green"]]},
                         "a plan may not", ONE_READ),
    "an unknown field": ({"tools": [READ["red"]], "approval": "change"},
                         "unknown key", ONE_READ),
}


@pytest.mark.covers("P02.2")
@pytest.mark.parametrize("bad,says,good", list(BAD_STEPS.values()), ids=list(BAD_STEPS))
async def test_only_an_exact_gated_tool_with_valid_fields_makes_a_plan(
        world, bad, says, good):
    # a registered gated tool under a prefix plans may not use
    world.gate.operator.register_prefix("svc9999", ["svc9999__probe"])
    sid = world.open()
    reply = submit(world, sid, [bad])
    assert reply.code == "PLAN_REJECTED" and says in reply.error.message, reply.error
    assert world.gate.session(sid)["active_execution"] is None
    # the same step with only that one thing put right is accepted, in the
    # same session
    accepted = submit(world, sid, [good])
    assert accepted.ok, accepted.error
    await allowed(world, accepted["execution_id"], READ["red"], group="alpha")


# ---- P03. a plan still obeys the fix tool's rules ----------------------------

@pytest.mark.covers("P03.1")
async def test_in_a_plan_the_fix_is_held_by_its_rules_alone(world):
    sid = world.open()
    eid = world.plan(sid, [{"tools": GREEN}])
    # fix first: nothing in the plan objects, both rules do
    held = await refused(world, eid, FIX["green"], "PREREQ_UNMET", group="alpha")
    assert missing(held) == sorted([approval_clause(), color_clause("green")])


@pytest.mark.covers("P03.1")
async def test_in_a_plan_an_approved_read_then_fix_runs(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.plan(sid, [{"tools": GREEN}])
    await allowed(world, eid, READ["green"], group="alpha")
    await allowed(world, eid, FIX["green"], group="alpha")


@pytest.mark.covers("P03.2")
async def test_a_plan_s_own_step_order_and_tool_list_hold(world):
    sid = world.open()
    await world.get_approved(sid)              # the approval rule has no objection

    two_steps = world.plan(sid, [{"tools": [READ["green"]]}, {"tools": [FIX["green"]]}])
    refusal = await refused(world, two_steps, FIX["green"], "STEP_UNMET", group="alpha")
    # the step order alone: no rule is named, though green is not read yet either
    assert held_by(refusal, {"kind": "step", "pattern": "adhoc", "step": "step1",
                             "index": 1})
    recount(world, two_steps)

    no_fix = world.plan(sid, [{"tools": [READ["green"]]}])
    await allowed(world, no_fix, READ["green"], group="alpha")
    await refused(world, no_fix, FIX["green"], "NOT_IN_PATTERN", group="alpha")
    recount(world, no_fix)

    # a new plan with only the fix: the read above was in another execution
    only_fix = world.plan(sid, [{"tools": [FIX["green"]]}])
    held = await refused(world, only_fix, FIX["green"], "PREREQ_UNMET", group="alpha")
    assert missing(held) == [color_clause("green")]


# ---- P04. a check-only plan and the stored uuid ------------------------------

async def request_in(world, sid):
    eid = world.start(sid, "approval-flow")
    await allowed(world, eid, REQUEST)
    recount(world, eid)


@pytest.mark.covers("P04.1")
async def test_a_check_only_plan_uses_the_uuid_of_an_earlier_execution(world):
    sid = world.open()
    await request_in(world, sid)
    [minted] = world.approver.records
    eid = world.plan(sid, [{"tools": [CHECK]}])
    checked = await allowed(world, eid, CHECK)
    assert world.ran(CHECK) == [{"uuid": minted}]
    assert checked.result == {"approved": False}


@pytest.mark.covers("P04.2")
@pytest.mark.parametrize("request_made", ["nowhere", "in another session"])
async def test_a_check_only_plan_with_no_uuid_in_its_session_is_refused(world, request_made):
    sid, other = world.open(), world.open("another")     # both open beforehand
    if request_made == "in another session":
        await request_in(world, other)
        assert len(world.approver.records) == 1
    eid = world.plan(sid, [{"tools": [CHECK]}])
    await refused(world, eid, CHECK, "INJECTION_UNRESOLVED")


# ---- P05 and P06. the same call in different session states ------------------

INSPECT = "ops__inspect"
SURVEY = """
patterns:
  - name: survey
    steps:
      - tools: [ops__inspect]
"""


class Survey:
    """A gate over the chart's P05 fragment, a session, and a host that
    records what it runs."""

    def __init__(self):
        policy, _ = parse_policy_text(SURVEY)
        self.memory = Recorder()
        self.gate = Gate(policy, self.memory, tools=UNCHECKED)
        self.sid = self.gate.open_session("g", "r", self.gate.policy_version)["gate_session_id"]
        self.ran = []

    def start(self) -> str:
        reply = self.gate.start_pattern(self.sid, "survey", "r")
        assert reply.ok, reply.error
        return reply["execution_id"]

    async def inspect(self, eid, reason="r", n=1):
        async def host(arguments):
            self.ran.append(arguments)
            return succeeded({})
        return await self.gate.run_call(INSPECT, {"n": n}, host,
                                        CallContext(eid, reason))

    async def inspected(self, eid, n=1):
        before = list(self.ran)
        done = await self.inspect(eid, n=n)
        assert done.refusal is None and done.outcome == "succeeded"
        assert self.ran == before + [{"n": n}]         # run once, by this call

    async def refused(self, eid, code, reason="r"):
        before = list(self.ran)
        done = await self.inspect(eid, reason, n=99)
        assert done.refusal is not None and done.refusal.code == code, done
        assert self.ran == before


@pytest.mark.covers("P05.2")
@pytest.mark.parametrize("state,code", [
    ("no reason", "MISSING_REASON"),
    ("empty reason", "MISSING_REASON"),
    ("unknown execution", "UNKNOWN_EXECUTION"),
    ("ended", "EXECUTION_ENDED"),
    ("suspended", "SUSPENDED_RESUME_FIRST"),
    ("session closed", "SESSION_CLOSED"),
])
async def test_inspect_is_refused_by_the_state_it_is_called_in(state, code):
    s = Survey()
    eid = s.start()
    await s.inspected(eid)                     # the same call works before the change
    if state in ("no reason", "empty reason"):
        await s.refused(eid, code, reason=None if state == "no reason" else "")
        return
    if state == "unknown execution":
        await s.refused("exec-does-not-exist", code)
        return
    decision = "suspend" if state == "suspended" else "close"
    assert s.gate.recount(eid, "done", decision, "r").ok
    if state == "session closed":
        assert s.gate.close_session(s.sid, "r").ok
    else:                                      # the session itself is still open
        assert s.gate.session(s.sid)["status"] == "open"
    await s.refused(eid, code)


@pytest.mark.covers("P06.1")
@pytest.mark.parametrize("decision,next_call", [("continue", "start_pattern"),
                                                ("close", "close_session")])
@pytest.mark.parametrize("successes", [0, 1])
async def test_recount_reports_satisfaction_and_what_to_do_next(
        successes, decision, next_call):
    s = Survey()
    eid = s.start()
    for _ in range(successes):
        await s.inspected(eid)
    recap = s.gate.recount(eid, "done", decision, "r")
    assert recap.ok
    assert recap["pattern_satisfied"] is (successes == 1)
    assert [(row["name"], row["calls"], row["satisfied"])
            for row in recap["step_status"]] == [("step1", successes, successes == 1)]
    assert recap["next_call"]["call"] == next_call
    assert recap["next_call"]["args"] == {"session_id": s.sid}


@pytest.mark.covers("P06.2")
async def test_one_execution_is_active_at_a_time():
    s = Survey()
    first = s.start()
    assert s.gate.start_pattern(s.sid, "survey", "r").code == "ACTIVE_EXECUTION_EXISTS"
    # park the first, start a second, and the first cannot come back yet
    assert s.gate.recount(first, "parked", "suspend", "r").ok
    second = s.start()
    assert s.gate.resume(first, "r").code == "ACTIVE_EXECUTION_EXISTS"
    assert s.gate.recount(second, "done", "close", "r").ok
    assert s.gate.resume(first, "r").ok


@pytest.mark.covers("P06.2")
async def test_a_suspended_execution_is_resumed_and_carried_on():
    s = Survey()
    eid = s.start()
    await s.inspected(eid, n=1)
    assert s.gate.recount(eid, "parked", "suspend", "r").ok
    await s.refused(eid, "SUSPENDED_RESUME_FIRST")
    resumed = s.gate.resume(eid, "r")
    assert resumed.ok and resumed["execution_id"] == eid
    await s.inspected(eid, n=2)                # the same execution, carried on
    recap = s.gate.recount(eid, "done", "close", "r")
    assert recap["step_status"][0]["calls"] == 2


@pytest.mark.covers("P06.2")
@pytest.mark.parametrize("work,code", [
    ("active", "ACTIVE_EXECUTION_EXISTS"),
    ("suspended", "SUSPENDED_EXECUTIONS_EXIST"),
])
async def test_close_is_refused_over_open_work_and_force_records_its_end(work, code):
    s = Survey()
    eid = s.start()
    record = s.memory.docs["execution"]
    if work == "suspended":
        assert s.gate.recount(eid, "parked", "suspend", "why it was parked",
                              "the approver").ok
        assert (record[eid]["resume_note"], record[eid]["end_reason"]) == (
            "the approver", "why it was parked")

    refused_close = s.gate.close_session(s.sid, "all done")
    assert refused_close.code == code
    assert s.gate.session(s.sid)["status"] == "open"
    closes = lambda: s.memory.calls(session_id=s.sid, tool="stratigate.close_session")
    assert closes() == []                              # a refused close records none

    forced = s.gate.close_session(s.sid, "giving up", force=True)
    assert forced.ok and forced["status"] == "closed"
    ended = record[eid]                                # what was recorded of it
    assert (ended["status"], ended["decision"]) == ("recounted", "close")
    assert ended["end_reason"] == "giving up" and ended["ended_ts"] is not None
    assert ended["resume_note"] is None
    if work == "suspended":
        assert ended["summary"] == "parked"            # its own summary is kept
    else:
        assert ended["summary"]                        # and one is given where there was none
    closed = s.memory.docs["session"][s.sid]
    assert (closed["status"], closed["close_reason"]) == ("closed", "giving up")
    [row] = closes()                                   # one row, for the session itself
    assert (row["ok"], row["execution_id"], row["reason"]) == (True, None, "giving up")
