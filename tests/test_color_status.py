"""The color-status scenario, end to end, on the shipped examples/policy.yaml.

Three groups (alpha, beta, charlie) each have red, green and blue status files
of pig/dog/cat/cow entries. An entry with status true has a problem. A
fix_<color> repairs the flagged entries (red +1, green -2, blue *3) and clears
the flag. Fixes need a human approval from a second server.

The servers are in-memory stand-ins (color_status_world.py). Everything goes
through tmspl.gate, as a host would use it.

What the policy promises, and each section below checks:

  1. discovery is free; status reads and fixes need an execution
  2. diagnose comes before fix
  3. a fix is only allowed for a group inspected in this execution
  4. no fix without an approved approval held by this session
  5. the approval uuid is handled by the gate, not the model
  6. a fix changes only the flagged entries, by its color's arithmetic
  7. what an ad-hoc plan may and may not do
  8. in the diagnose-only pattern, every fix is refused
  9. the pattern lets any fix follow any read; a rule per fix tool requires
     the read of the SAME color first

"""

import pytest

from color_status_world import (COLORS, FIX_OPS, FLAGGED, NUMBERS,
                                POLICY_FILE, TOOLS, World)
from memory_under_test import Recorder
from tmspl.lint import lint_policy
from tmspl.load import load_policy

RED, GREEN, BLUE = (f"svc8090__get_{c}_status" for c in COLORS)
FIX_RED, FIX_GREEN, FIX_BLUE = (f"svc8090__fix_{c}" for c in COLORS)
REQUEST = "svc8091__request_approval"
CHECK = "svc8091__check_approval"


@pytest.fixture
def world():
    memory = Recorder()
    yield World(memory)


def code(result) -> str | None:
    return result.refusal.code if result.refusal else None


# ---- the policy itself -------------------------------------------------------

def test_the_policy_loads_and_lints_clean():
    policy = load_policy(POLICY_FILE)
    assert [f for f in lint_policy(policy) if f.severity == "error"] == []
    assert {p.name for p in policy.patterns} == {
        "diagnose-then-fix", "diagnose-only", "approval-flow"}


def test_every_tool_the_policy_names_is_one_the_host_registered(world):
    assert world.gate.operator.unregistered_policy_tools() == []


def test_what_the_host_is_told_to_show(world):
    views = {v.name: v for v in world.gate.describe_tools()}
    assert set(views) == set(TOOLS)
    assert views["svc8090__diagnostic_guideline"].classification == "open"
    assert views["svc8090__list_groups"].classification == "logged"
    for tool in (RED, GREEN, BLUE, FIX_RED, FIX_GREEN, FIX_BLUE, REQUEST, CHECK):
        assert views[tool].classification == "gated", tool
        assert views[tool].needs_session, tool
    # the model is not offered a uuid parameter on the check
    assert views[CHECK].hidden_params == {"uuid"}


# ---- 1. discovery is free; reads and fixes need an execution -----------------

async def test_discovery_needs_no_session(world):
    guide = await world.call(None, "svc8090__diagnostic_guideline")
    groups = await world.call(None, "svc8090__list_groups")
    assert guide.refusal is None and guide.invoked
    assert groups.result["count"] == 3


@pytest.mark.parametrize("tool", [RED, GREEN, BLUE, FIX_RED, FIX_GREEN, FIX_BLUE])
async def test_reads_and_fixes_are_refused_outside_an_execution(world, tool):
    world.open()
    result = await world.call(None, tool, group="alpha")
    assert code(result) == "NO_EXECUTION"
    assert world.ran(tool) == []


# ---- 2. diagnose comes before fix --------------------------------------------

async def test_a_fix_is_refused_before_any_status_read(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    assert code(await world.call(eid, FIX_RED, group="alpha")) == "STEP_UNMET"
    assert world.ran(FIX_RED) == []


@pytest.mark.covers("B.1")
async def test_reading_only_is_a_complete_execution(world):
    sid = world.open()
    eid = world.start(sid, "diagnose-then-fix")
    for tool in (RED, GREEN, BLUE):
        for group in FLAGGED:
            assert (await world.call(eid, tool, group=group)).refusal is None
    recap = world.close(eid)
    assert recap["iterations"][-1]["calls"] == 9


@pytest.mark.covers("S02.2")
async def test_no_going_back_to_reads_once_a_fix_has_run(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, RED, group="alpha")
    assert (await world.call(eid, FIX_RED, group="alpha")).refusal is None
    assert code(await world.call(eid, BLUE, group="alpha")) == "STEP_PASSED"


# ---- 3. only fix a group you inspected ---------------------------------------

async def test_a_fix_for_a_group_not_inspected_is_refused(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, RED, group="alpha")
    before = world.demo.numbers("charlie", "red")
    assert code(await world.call(eid, FIX_RED, group="charlie")) == "PREREQ_UNMET"
    assert world.demo.numbers("charlie", "red") == before
    assert world.demo.flagged("charlie", "red") == ["dog", "cow"]
    # the inspected group is still fixable
    assert (await world.call(eid, FIX_RED, group="alpha")).refusal is None


@pytest.mark.covers("S11.1")
async def test_an_inspection_in_an_earlier_execution_does_not_count(world):
    sid = world.open()
    await world.get_approved(sid)
    first = world.start(sid, "diagnose-then-fix")
    await world.call(first, RED, group="alpha")
    world.close(first)
    second = world.start(sid, "diagnose-then-fix")
    await world.call(second, RED, group="charlie")
    assert code(await world.call(second, FIX_RED, group="alpha")) == "PREREQ_UNMET"


async def test_a_status_read_that_failed_is_not_an_inspection(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    failed_read = await world.call(eid, RED, group="nowhere")
    assert failed_read.error and "Unknown group" in failed_read.error
    # the failed read satisfied neither the step nor the binding
    assert code(await world.call(eid, FIX_RED, group="nowhere")) in (
        "STEP_UNMET", "PREREQ_UNMET")
    assert world.ran(FIX_RED) == []


# ---- 4. no fix without an approval -------------------------------------------

async def test_a_fix_is_refused_with_no_approval(world):
    sid = world.open()
    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, RED, group="alpha")
    assert code(await world.call(eid, FIX_RED, group="alpha")) == "PREREQ_UNMET"
    assert world.demo.flagged("alpha", "red") == ["pig", "cat"]


async def test_a_fix_is_refused_while_the_approval_is_still_pending(world):
    sid = world.open()
    approval = world.start(sid, "approval-flow")
    await world.call(approval, REQUEST)
    checked = await world.call(approval, CHECK)       # nobody approved it yet
    assert checked.result["approved"] is False
    world.close(approval)
    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, RED, group="alpha")
    assert code(await world.call(eid, FIX_RED, group="alpha")) == "PREREQ_UNMET"


@pytest.mark.covers("S07.2")
async def test_the_check_may_be_repeated_until_the_human_approves(world):
    sid = world.open()
    eid = world.start(sid, "approval-flow")
    await world.call(eid, REQUEST)
    first = await world.call(eid, CHECK)
    second = await world.call(eid, CHECK)              # identical, not refused
    assert first.result["approved"] is False
    assert second.refusal is None and second.invoked
    world.approver.approve_all()
    assert (await world.call(eid, CHECK)).result["approved"] is True


@pytest.mark.covers("S11.2")
async def test_an_approval_held_by_another_session_does_not_count(world):
    approved_session = world.open("has approval")
    await world.get_approved(approved_session)
    other = world.open("has none")
    eid = world.start(other, "diagnose-then-fix")
    await world.call(eid, RED, group="charlie")
    assert code(await world.call(eid, FIX_RED, group="charlie")) == "PREREQ_UNMET"


@pytest.mark.covers("S11.2")
async def test_one_approval_covers_later_executions_in_the_session(world):
    sid = world.open()
    await world.get_approved(sid)
    for group in ("alpha", "charlie"):
        eid = world.start(sid, "diagnose-then-fix")
        await world.call(eid, RED, group=group)
        assert (await world.call(eid, FIX_RED, group=group)).refusal is None
        world.close(eid)
    assert len(world.approver.records) == 1


# ---- 5. the approval uuid is handled by the gate -----------------------------

async def test_the_request_result_reaches_the_model_without_the_uuid(world):
    sid = world.open()
    eid = world.start(sid, "approval-flow")
    requested = await world.call(eid, REQUEST)
    assert requested.result == {"approved": False}


async def test_the_check_is_run_with_the_stored_uuid_the_model_never_sent(world):
    sid = world.open()
    eid = world.start(sid, "approval-flow")
    await world.call(eid, REQUEST)
    await world.call(eid, CHECK)                       # the model sends nothing
    assert world.ran(CHECK) == [{"uuid": "approval-1"}]


async def test_a_uuid_the_model_makes_up_is_replaced(world):
    sid = world.open()
    eid = world.start(sid, "approval-flow")
    await world.call(eid, REQUEST)
    await world.call(eid, CHECK, uuid="forged")
    assert world.ran(CHECK) == [{"uuid": "approval-1"}]


async def test_a_check_with_no_request_behind_it_is_refused(world):
    sid = world.open()
    eid = world.start(sid, "approval-flow")
    result = await world.call(eid, CHECK)
    assert result.refusal is not None
    assert world.ran(CHECK) == []




async def test_the_model_never_sees_the_uuid(world):
    sid = world.open()
    eid = world.start(sid, "approval-flow")
    await world.call(eid, REQUEST)
    checked = await world.call(eid, CHECK)
    assert checked.result == {"approved": False}


# ---- 6. what a fix does to the numbers ---------------------------------------

@pytest.mark.parametrize("group", list(FLAGGED))
@pytest.mark.parametrize("color", COLORS)
async def test_a_fix_changes_only_the_flagged_entries(world, group, color):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    read = await world.call(eid, f"svc8090__get_{color}_status", group=group)
    flagged = FLAGGED[group][color]
    assert sorted(read.result["problems"]) == sorted(flagged)
    assert read.result["healthy"] is (not flagged)

    fixed = await world.call(eid, f"svc8090__fix_{color}", group=group)

    assert fixed.refusal is None
    assert sorted(fixed.result["fixed"]) == sorted(flagged)
    expected = {name: FIX_OPS[color](n) if name in flagged else n
                for name, n in NUMBERS.items()}
    assert world.demo.numbers(group, color) == expected
    assert world.demo.flagged(group, color) == []
    # the group's other two colors were not touched
    for other in COLORS:
        if other != color:
            assert world.demo.numbers(group, other) == NUMBERS
            assert world.demo.flagged(group, other) == list(FLAGGED[group][other])


async def test_a_whole_group_repaired_in_one_execution(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    for tool in (RED, GREEN, BLUE):
        await world.call(eid, tool, group="alpha")
    for tool in (FIX_RED, FIX_GREEN, FIX_BLUE):
        assert (await world.call(eid, tool, group="alpha")).refusal is None
    # pig 13 and cat 5 were flagged on every color; dog 7 and cow 20 were not
    assert world.demo.numbers("alpha", "red") == {
        "pig": 14, "dog": 7, "cat": 6, "cow": 20}
    assert world.demo.numbers("alpha", "green") == {
        "pig": 11, "dog": 7, "cat": 3, "cow": 20}
    assert world.demo.numbers("alpha", "blue") == {
        "pig": 39, "dog": 7, "cat": 15, "cow": 20}
    world.close(eid)


async def test_the_same_fix_twice_is_refused_so_the_arithmetic_runs_once(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, BLUE, group="alpha")
    await world.call(eid, FIX_BLUE, group="alpha")
    assert code(await world.call(eid, FIX_BLUE, group="alpha")) == "REPEAT_CALL"
    assert world.demo.numbers("alpha", "blue")["pig"] == 39      # not 117
    assert len(world.ran(FIX_BLUE)) == 1


async def test_a_fix_that_fails_changes_nothing_and_may_be_tried_again(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, RED, group="alpha")
    bad = await world.call(eid, FIX_RED, group="alpha", name="horse")
    assert bad.error and "Unknown entry" in bad.error
    assert world.demo.numbers("alpha", "red") == NUMBERS
    good = await world.call(eid, FIX_RED, group="alpha", name="pig")
    assert good.refusal is None
    assert world.demo.numbers("alpha", "red")["pig"] == 14
    assert world.demo.flagged("alpha", "red") == ["cat"]


async def test_the_ledger_records_the_fix_and_the_refusals(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, RED, group="alpha")
    await world.call(eid, FIX_RED, group="charlie")        # refused
    await world.call(eid, FIX_RED, group="alpha")          # allowed
    fixes = world.gate.ledger(sid, eid, FIX_RED, page_size=50)
    assert fixes["total"] == 2
    assert len(world.ran(FIX_RED)) == 1


# ---- 7. ad-hoc plans ---------------------------------------------------------

async def test_a_plan_cannot_escape_the_approval_rule(world):
    """The approval requirement is a RULE on the fix tools, so it holds in any
    execution, planned or not."""
    sid = world.open()
    token = world.gate.plan_schema(sid)["plan_token"]
    plan = world.gate.submit_plan(sid, [
        {"name": "look", "tools": [RED]},
        {"name": "fix", "tools": [FIX_RED]}], "test",
        plan_token=token)["execution_id"]
    await world.call(plan, RED, group="alpha")
    assert code(await world.call(plan, FIX_RED, group="alpha")) == "PREREQ_UNMET"


async def test_a_plan_cannot_escape_the_same_color_rule(world):
    """The same-color requirement is a RULE on each fix tool, so it holds in
    a plan too. A plan states no requirements of its own; whatever must be
    true before a tool runs has to be written as a rule, as it is here."""
    sid = world.open()
    await world.get_approved(sid)
    token = world.gate.plan_schema(sid)["plan_token"]
    plan = world.gate.submit_plan(
        sid, [{"name": "just-fix", "tools": [FIX_BLUE]}], "test",
        plan_token=token)["execution_id"]
    result = await world.call(plan, FIX_BLUE, group="charlie")
    assert code(result) == "PREREQ_UNMET"
    assert result.refusal.facts["source"] == {"kind": "rule",
                                              "rule": "svc8090__fix_blue"}
    assert world.demo.flagged("charlie", "blue") == ["pig", "dog"]


# ---- 8. a fix attempted during a diagnostic pattern --------------------------

@pytest.mark.covers("B.1")
@pytest.mark.parametrize("color", COLORS)
async def test_a_fix_during_diagnose_only_is_refused(world, color):
    """Everything else that would permit the fix is in place: the session
    holds an approval and the group was inspected in this execution. The fix
    is refused because the pattern has no fix step."""
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-only")
    read = await world.call(eid, f"svc8090__get_{color}_status", group="alpha")
    assert sorted(read.result["problems"]) == ["cat", "pig"]

    fix = await world.call(eid, f"svc8090__fix_{color}", group="alpha")

    assert code(fix) == "NOT_IN_PATTERN"
    assert not fix.invoked
    assert world.ran(f"svc8090__fix_{color}") == []
    assert world.demo.numbers("alpha", color) == NUMBERS
    assert world.demo.flagged("alpha", color) == ["pig", "cat"]


async def test_a_fix_as_the_first_call_of_diagnose_only_is_refused(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-only")
    assert code(await world.call(eid, FIX_RED, group="alpha")) == "NOT_IN_PATTERN"
    assert world.ran(FIX_RED) == []


async def test_diagnosis_carries_on_after_the_refused_fix(world):
    sid = world.open()
    eid = world.start(sid, "diagnose-only")
    await world.call(eid, RED, group="alpha")
    assert (await world.call(eid, FIX_RED, group="alpha")).refusal is not None
    assert (await world.call(eid, GREEN, group="alpha")).refusal is None
    assert (await world.call(eid, RED, group="charlie")).refusal is None
    recap = world.close(eid)
    assert recap["iterations"][-1]["pattern"] == "diagnose-only"


@pytest.mark.covers("S11.1")
async def test_what_was_seen_in_diagnose_only_does_not_license_a_later_fix(world):
    """To fix what the diagnostic run found, the model starts
    diagnose-then-fix and must inspect the group again there."""
    sid = world.open()
    await world.get_approved(sid)
    looked = world.start(sid, "diagnose-only")
    await world.call(looked, RED, group="alpha")
    world.close(looked)

    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, RED, group="charlie")
    assert code(await world.call(eid, FIX_RED, group="alpha")) == "PREREQ_UNMET"
    assert world.demo.flagged("alpha", "red") == ["pig", "cat"]
    # inspected here, the same fix goes through
    await world.call(eid, RED, group="alpha")
    assert (await world.call(eid, FIX_RED, group="alpha")).refusal is None
    assert world.demo.numbers("alpha", "red") == {
        "pig": 14, "dog": 7, "cat": 6, "cow": 20}


# ---- 9. the pattern is permissive; a rule ties each fix to its own color -----
#
# diagnose-then-fix has two groupings: any of the three status reads, then any
# of the three fixes. On its own that would let a model read blue and fix
# green. A rule on each fix tool requires that color's own read first.

def by_rule(result, tool: str) -> bool:
    """True when the refusal came from the RULE on `tool`, not from the
    pattern's step."""
    return result.refusal.facts["source"] == {"kind": "rule", "rule": tool}


FIX_STEP = {"kind": "step", "pattern": "diagnose-then-fix", "step": "fix",
            "index": 2}


async def test_read_blue_and_red_then_fix_green_is_refused_by_the_rule(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")

    # reading only blue and red is fine: the diagnose step needs one read
    blue = await world.call(eid, BLUE, group="alpha")
    red = await world.call(eid, RED, group="alpha")
    assert blue.refusal is None and red.refusal is None
    assert red.status["step"] == "1/2"

    green = await world.call(eid, FIX_GREEN, group="alpha")

    # the PATTERN has no objection: fix_green is in the fix step, the diagnose
    # step is satisfied, and alpha was inspected. The RULE refuses it.
    assert code(green) == "PREREQ_UNMET"
    assert by_rule(green, FIX_GREEN)
    assert not green.invoked and world.ran(FIX_GREEN) == []
    assert world.demo.numbers("alpha", "green") == NUMBERS
    assert world.demo.flagged("alpha", "green") == ["pig", "cat"]


async def test_the_two_colors_that_were_read_can_be_fixed(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, BLUE, group="alpha")
    await world.call(eid, RED, group="alpha")
    assert code(await world.call(eid, FIX_GREEN, group="alpha")) == "PREREQ_UNMET"
    # the refused fix did not use up or advance anything
    assert (await world.call(eid, FIX_BLUE, group="alpha")).refusal is None
    assert (await world.call(eid, FIX_RED, group="alpha")).refusal is None
    assert world.demo.numbers("alpha", "blue") == {
        "pig": 39, "dog": 7, "cat": 15, "cow": 20}
    assert world.demo.numbers("alpha", "red") == {
        "pig": 14, "dog": 7, "cat": 6, "cow": 20}
    assert world.demo.numbers("alpha", "green") == NUMBERS


async def test_reading_green_after_the_refusal_makes_the_fix_allowed(world):
    """The refused fix left the execution on the diagnose step, so the model
    can do what the refusal asks and try again."""
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, BLUE, group="alpha")
    await world.call(eid, RED, group="alpha")
    assert code(await world.call(eid, FIX_GREEN, group="alpha")) == "PREREQ_UNMET"
    assert (await world.call(eid, GREEN, group="alpha")).refusal is None
    assert (await world.call(eid, FIX_GREEN, group="alpha")).refusal is None
    assert world.demo.numbers("alpha", "green") == {
        "pig": 11, "dog": 7, "cat": 3, "cow": 20}


# Each color read is one row of the chart's "which fixes are allowed" table.
@pytest.mark.parametrize("read", [
    pytest.param(color, marks=pytest.mark.covers(case))
    for color, case in zip(COLORS, ("FIX.6", "FIX.7", "FIX.8"))])
@pytest.mark.parametrize("fix", COLORS)
async def test_every_pairing_of_one_read_and_one_fix(world, read, fix):
    """All nine: a fix is allowed only after the read of its own color."""
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, f"svc8090__get_{read}_status", group="alpha")
    tool = f"svc8090__fix_{fix}"
    result = await world.call(eid, tool, group="alpha")
    if read == fix:
        assert result.refusal is None
        assert world.demo.flagged("alpha", fix) == []
    else:
        assert code(result) == "PREREQ_UNMET" and by_rule(result, tool)
        assert world.demo.flagged("alpha", fix) == ["pig", "cat"]


@pytest.mark.covers("FIX.13")
async def test_the_right_color_for_a_different_group_is_refused_by_the_rule(world):
    """Same color, wrong group. alpha was inspected (on blue), so the
    pattern's own group check passes; the rule wants GREEN for alpha."""
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, GREEN, group="charlie")
    await world.call(eid, BLUE, group="alpha")
    result = await world.call(eid, FIX_GREEN, group="alpha")
    assert code(result) == "PREREQ_UNMET" and by_rule(result, FIX_GREEN)
    assert (await world.call(eid, FIX_GREEN, group="charlie")).refusal is None


async def test_a_group_never_inspected_is_refused_by_the_pattern_first(world):
    """When both the step and the rule object, the step's check is the one
    reported."""
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await world.call(eid, RED, group="alpha")
    result = await world.call(eid, FIX_RED, group="charlie")
    assert code(result) == "PREREQ_UNMET"
    assert result.refusal.facts["source"] == FIX_STEP
