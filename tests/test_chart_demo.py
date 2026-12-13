"""The demo policy at a glance, and which first fix is allowed: sections DEMO
and FIX of the permutation chart, on the shipped examples/policy.yaml. Each
test names the chart case it covers (tests/permutations/chart.yaml).

What counts as proof of "allowed" and "refused" is in demo_checks.py."""

import pytest

from color_status_world import COLORS
from memory_under_test import Recorder
from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.load import parse_policy_text

from demo_checks import (  # noqa: F401  (world is a fixture)
    CHECK, DIAGNOSE_STEP, FIX, GROUPS, GUIDE, READ, REQUEST, REQUEST_STEP,
    allowed, approval_clause, color_clause, first_source, group_clause,
    held_by, missing, refused, world)


# ---- DEMO: which tools each kind of execution takes --------------------------

@pytest.mark.covers("DEMO.1")
@pytest.mark.parametrize("tool", [*READ.values(), *FIX.values(), REQUEST, CHECK])
async def test_no_gated_tool_runs_without_an_execution(world, tool):
    world.open()
    args = {} if tool in (REQUEST, CHECK) else {"group": "alpha"}
    ran = []

    async def host(arguments):
        ran.append(arguments)
        return succeeded({})

    # a reason is given: the execution id is the only thing missing
    done = await world.gate.run_call(tool, args, host, CallContext(None, "test"))
    assert done.refusal.code == "NO_EXECUTION" and ran == []


@pytest.mark.covers("DEMO.2")
async def test_diagnose_only_takes_reads_and_nothing_else(world):
    sid = world.open()
    await world.get_approved(sid)              # so only the pattern stands in the way
    eid = world.start(sid, "diagnose-only")
    for color in COLORS:
        await allowed(world, eid, READ[color], group="alpha")
    for color in COLORS:
        await refused(world, eid, FIX[color], "NOT_IN_PATTERN", group="alpha")
    await refused(world, eid, REQUEST, "NOT_IN_PATTERN")
    await refused(world, eid, CHECK, "NOT_IN_PATTERN")


@pytest.mark.covers("DEMO.3")
async def test_diagnose_then_fix_takes_reads_then_fixes_and_no_approval_tools(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await refused(world, eid, REQUEST, "NOT_IN_PATTERN")
    await refused(world, eid, CHECK, "NOT_IN_PATTERN")
    read = await allowed(world, eid, READ["red"], group="alpha")
    assert read.status["step_name"] == "diagnose"
    # the fix step is open, and its rules apply: green was not read
    held = await refused(world, eid, FIX["green"], "PREREQ_UNMET", group="alpha")
    assert missing(held) == [color_clause("green")]
    for color in ("green", "blue"):                 # still on the diagnose step
        read = await allowed(world, eid, READ[color], group="alpha")
        assert read.status["step_name"] == "diagnose"
    fixed = await allowed(world, eid, FIX["red"], group="alpha")
    assert fixed.status["step_name"] == "fix"
    await refused(world, eid, REQUEST, "NOT_IN_PATTERN")
    await refused(world, eid, CHECK, "NOT_IN_PATTERN")


@pytest.mark.covers("DEMO.4")
async def test_approval_flow_takes_request_then_check_and_nothing_else(world):
    sid = world.open()
    await world.get_approved(sid)       # an approval and a stored uuid are held
    eid = world.start(sid, "approval-flow")
    for color in COLORS:
        await refused(world, eid, READ[color], "NOT_IN_PATTERN", group="alpha")
        await refused(world, eid, FIX[color], "NOT_IN_PATTERN", group="alpha")
    # request comes first, even with a uuid to give the check
    assert held_by(await refused(world, eid, CHECK, "STEP_UNMET"), REQUEST_STEP)
    requested = await allowed(world, eid, REQUEST)
    assert requested.status["step_name"] == "request"
    checked = await allowed(world, eid, CHECK)
    assert checked.status["step_name"] == "check"


@pytest.mark.covers("DEMO.5")
async def test_a_plan_takes_what_it_lists_under_the_fix_rules(world):
    sid = world.open()
    look_and_fix = [{"tools": [READ["green"], FIX["green"]]}]

    # no approval, green read: only the approval rule is unmet
    eid = world.plan(sid, look_and_fix)
    for omitted, args in ((READ["red"], {"group": "alpha"}), (REQUEST, {}),
                          (CHECK, {})):
        await refused(world, eid, omitted, "NOT_IN_PATTERN", **args)
    await allowed(world, eid, READ["green"], group="alpha")
    held = await refused(world, eid, FIX["green"], "PREREQ_UNMET", group="alpha")
    assert missing(held) == [approval_clause()]
    world.close(eid)

    # request and check as listed; the check is given the stored uuid
    eid = world.plan(sid, [{"tools": [REQUEST]}, {"tools": [CHECK]}])
    await refused(world, eid, CHECK, "STEP_UNMET")           # in the order listed
    await refused(world, eid, READ["green"], "NOT_IN_PATTERN", group="alpha")
    await allowed(world, eid, REQUEST)
    [minted] = world.approver.records                        # the one uuid made
    world.approver.approve_all()
    checked = await allowed(world, eid, CHECK)
    assert world.ran(CHECK) == [{"uuid": minted}]
    assert checked.result == {"approved": True}
    world.close(eid)

    # approval held, no green read: only the color rule is unmet
    eid = world.plan(sid, look_and_fix)
    held = await refused(world, eid, FIX["green"], "PREREQ_UNMET", group="alpha")
    assert missing(held) == [color_clause("green")]
    # both met: the fix runs
    await allowed(world, eid, READ["green"], group="alpha")
    await allowed(world, eid, FIX["green"], group="alpha")


@pytest.mark.covers("DEMO.6")
async def test_guideline_and_list_groups_run_anywhere_and_only_one_is_logged(world):
    async def both(eid):
        before = world_calls(world)
        await allowed(world, eid, GUIDE)
        await allowed(world, eid, GROUPS)
        [row] = [r for r in world_calls(world) if r not in before]
        assert (row["tool"], row["kind"], row["ok"]) == (GROUPS, "logged", True)
        assert row["execution_id"] == eid

    await both(None)                                         # before a session
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await allowed(world, eid, READ["red"], group="alpha")
    await both(eid)                                          # between steps
    await allowed(world, eid, FIX["red"], group="alpha")     # and the pattern goes on
    world.close(eid)
    eid = world.start(sid, "approval-flow")
    await allowed(world, eid, REQUEST)
    await both(eid)                                          # between request and check
    await allowed(world, eid, CHECK)

    assert [r for r in world_calls(world) if r["tool"] == GUIDE] == []


def world_calls(world) -> list[dict]:
    """Every call document the gate handed its memory."""
    return list(world.memory.docs["call"].values())


EVIDENCE = """
classification:
  default: gated
  open: [ops__help]
  logged: [ops__list]
patterns:
  - name: work
    steps:
      - tools: [ops__inspect, ops__apply]
rules:
  ops__apply:
    requires:
      - {required_calls: [ops__help, ops__list, ops__inspect], arg_binding: [{required_call_result_path: group, gated_call_arg: group}]}
"""


@pytest.mark.covers("DEMO.6")
async def test_open_and_logged_results_are_not_evidence():
    """The clause names the open and the logged tool, and each returns the
    value it asks for. Only the gated tool's result counts."""
    policy, _ = parse_policy_text(EVIDENCE)
    gate = Gate(policy, Recorder(), tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    ctx = CallContext(gate.start_pattern(sid, "work", "r")["execution_id"], "r")
    names = {"group": "alpha"}

    async def call(tool):
        ran = []

        async def host(arguments):
            ran.append(arguments)
            return succeeded(dict(names))

        return await gate.run_call(tool, dict(names), host, ctx), ran

    for tool in ("ops__help", "ops__list"):
        done, ran = await call(tool)
        assert done.refusal is None and ran == [names]
        assert done.outcome == "succeeded" and done.result == names
        held, ran = await call("ops__apply")
        assert held.refusal.code == "PREREQ_UNMET" and ran == []
    done, ran = await call("ops__inspect")                   # the gated one
    assert done.outcome == "succeeded" and ran == [names]
    done, ran = await call("ops__apply")
    assert done.refusal is None and done.outcome == "succeeded" and ran == [names]


@pytest.mark.covers("DEMO.7")
async def test_a_gated_tool_the_plan_left_out_is_refused(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.plan(sid, [{"tools": [READ["red"]]}])
    await allowed(world, eid, READ["red"], group="alpha")
    # approved, inspected, and a tool plans may use: only the plan omits it
    await refused(world, eid, FIX["red"], "NOT_IN_PATTERN", group="alpha")


# ---- FIX: which first fix is allowed -----------------------------------------
#
# The target is green for alpha. Each row is the status reads made first.

FIRST_FIX = {
    "FIX.1": ([], "STEP_UNMET", "STEP_UNMET"),
    "FIX.2": ([("green", "charlie")],
              [group_clause(), approval_clause(), color_clause("green")],
              [group_clause(), color_clause("green")]),
    "FIX.3": ([("red", "alpha"), ("blue", "alpha")],
              [approval_clause(), color_clause("green")],
              [color_clause("green")]),
    "FIX.4": ([("green", "alpha")], [approval_clause()], "allow"),
}


@pytest.mark.parametrize("approved", [False, True], ids=["no-approval", "approved"])
@pytest.mark.parametrize("reads,without,with_approval", [
    pytest.param(*row, id=case, marks=pytest.mark.covers(case))
    for case, row in FIRST_FIX.items()])
async def test_the_first_fix_names_everything_it_is_missing(
        world, reads, without, with_approval, approved):
    sid = world.open()
    if approved:
        await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    for color, group in reads:
        await allowed(world, eid, READ[color], group=group)
    expected = with_approval if approved else without

    if expected == "allow":
        await allowed(world, eid, FIX["green"], group="alpha")
        return
    if expected == "STEP_UNMET":
        refusal = await refused(world, eid, FIX["green"], "STEP_UNMET", group="alpha")
        assert held_by(refusal, DIAGNOSE_STEP)
    else:
        refusal = await refused(world, eid, FIX["green"], "PREREQ_UNMET", group="alpha")
        assert missing(refusal) == sorted(expected)
        assert refusal.facts["source"] == first_source(expected)
    # a refusal leaves diagnosis open
    await allowed(world, eid, READ["red"], group="beta")


# With approval held: which colors were read for alpha, and so which fixes go.
# The other group is read on every color, so the diagnose step is always met
# and a refusal can only be about alpha's own reads.
# Each row as the chart writes it: the colors read, then the three cells.
READ_FOR_ALPHA = {
    "FIX.5": ((), {"red": "hold", "green": "hold", "blue": "hold"}),
    "FIX.9": (("red", "green"), {"red": "allow", "green": "allow", "blue": "hold"}),
    "FIX.10": (("red", "blue"), {"red": "allow", "green": "hold", "blue": "allow"}),
    "FIX.11": (("green", "blue"), {"red": "hold", "green": "allow", "blue": "allow"}),
    "FIX.12": (("red", "green", "blue"),
               {"red": "allow", "green": "allow", "blue": "allow"}),
}


@pytest.mark.parametrize("fix", COLORS)
@pytest.mark.parametrize("read,cells", [
    pytest.param(*row, id=case, marks=pytest.mark.covers(case))
    for case, row in READ_FOR_ALPHA.items()])
async def test_a_first_fix_goes_only_for_a_color_read_for_that_group(
        world, read, cells, fix):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    for color in COLORS:
        await allowed(world, eid, READ[color], group="charlie")
    for color in read:
        await allowed(world, eid, READ[color], group="alpha")

    if cells[fix] == "allow":
        await allowed(world, eid, FIX[fix], group="alpha")
        return
    refusal = await refused(world, eid, FIX[fix], "PREREQ_UNMET", group="alpha")
    expected = ([] if read else [group_clause()]) + [color_clause(fix)]
    assert missing(refusal) == sorted(expected)
    assert refusal.facts["source"] == first_source(expected)
    # a refusal leaves diagnosis open
    await allowed(world, eid, READ["red"], group="beta")
