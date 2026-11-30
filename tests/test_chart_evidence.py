"""Evidence, approval and tool results: sections E01 to E07 of the permutation
chart, on the shipped examples/policy.yaml. Each test names the chart case it
covers (tests/permutations/chart.yaml).

In E01 and E02 the target is the green fix for alpha. A fix has three
requirements (demo_checks.py): the step's group clause, the approval rule and
the color rule. Each of those tests holds two of them met and varies the
third."""

import json

import pytest

from color_status_world import COLORS
from demo_checks import (  # noqa: F401  (world is a fixture)
    CHECK, DIAGNOSE_STEP, FIX, GROUPS, READ, REQUEST, Scripted, allowed,
    approval_clause, color_clause, fails, group_clause, held_by, missing,
    recount, refused, world)

# The demo's starting data, written out here and not taken from the helper,
# so a change to the helper's tables cannot go unnoticed.
NUMBERS = {"pig": 13, "dog": 7, "cat": 5, "cow": 20}
FLAGGED = {
    ("alpha", "red"): ["pig", "cat"], ("alpha", "green"): ["pig", "cat"],
    ("alpha", "blue"): ["pig", "cat"],
    ("beta", "red"): [], ("beta", "green"): [], ("beta", "blue"): [],
    ("charlie", "red"): ["dog", "cow"], ("charlie", "green"): [],
    ("charlie", "blue"): ["pig", "dog"],
}


def repaired(color: str, n: int) -> int:
    """Red adds 1, green subtracts 2, blue multiplies by 3."""
    return {"red": n + 1, "green": n - 2, "blue": n * 3}[color]


async def fix_green_alpha_ready(world, sid):
    """A diagnose-then-fix execution in which the step's group clause is met
    for alpha (by a red read), so a refused green fix can only be about the
    approval or about green itself."""
    eid = world.start(sid, "diagnose-then-fix")
    await allowed(world, eid, READ["red"], group="alpha")
    return eid


# ---- E01. the group must appear in a successful result -----------------------

@pytest.mark.covers("E01.1")
@pytest.mark.parametrize("reply,permits", [
    (None, True),                                   # the server's own: {group: alpha, ...}
    ({"group": "beta", "color": "green"}, False),
    ({}, False),
], ids=["alpha", "beta", "empty"])
async def test_the_fix_is_bound_to_the_group_the_read_returned(world, reply, permits):
    if reply is not None:
        world.servers["svc8090"] = Scripted(world.demo, {"get_green_status": [reply]})
    sid = world.open()
    await world.get_approved(sid)
    eid = await fix_green_alpha_ready(world, sid)
    read = await allowed(world, eid, READ["green"], group="alpha")
    assert read.result.get("group") == (None if reply == {} else
                                        "beta" if reply else "alpha")
    if permits:
        await allowed(world, eid, FIX["green"], group="alpha")
    else:
        held = await refused(world, eid, FIX["green"], "PREREQ_UNMET", group="alpha")
        assert missing(held) == [color_clause("green")]


@pytest.mark.covers("E01.2")
@pytest.mark.parametrize("where", ["arguments", "discovery", "failed read",
                                   "previous execution", "different session"])
async def test_alpha_seen_anywhere_else_does_not_bind_the_fix(world, where):
    sid = world.open()
    await world.get_approved(sid)
    if where == "arguments":            # the read was asked about alpha; its result names no group
        world.servers["svc8090"] = Scripted(
            world.demo, {"get_green_status": [{"color": "green"}]})
    if where == "failed read":
        world.servers["svc8090"] = Scripted(
            world.demo, {"get_green_status": [ValueError("status file unreadable")]})
    if where == "previous execution":      # the same pattern as the one below
        earlier = world.start(sid, "diagnose-then-fix")
        seen = await allowed(world, earlier, READ["green"], group="alpha")
        assert seen.result["group"] == "alpha"
        recount(world, earlier)
    if where == "different session":
        other = world.start(world.open("another"), "diagnose-then-fix")
        seen = await allowed(world, other, READ["green"], group="alpha")
        assert seen.result["group"] == "alpha"
        recount(world, other)

    eid = await fix_green_alpha_ready(world, sid)
    if where == "arguments":
        read = await allowed(world, eid, READ["green"], group="alpha")
        assert read.result == {"color": "green"}
    if where == "discovery":
        listed = await allowed(world, eid, GROUPS)
        assert {"name": "alpha"} in listed.result["groups"]
    if where == "failed read":
        await fails(world, eid, READ["green"], group="alpha")
    held = await refused(world, eid, FIX["green"], "PREREQ_UNMET", group="alpha")
    assert missing(held) == [color_clause("green")]


# ---- E02. one approved check qualifies the session ---------------------------

async def approval_history(world, sid, events):
    """One approval-flow execution: `events` is a list of
    "request" | "approve" | "revoke" | "lose" | True | False (a check that
    must return that value) | "failed check"."""
    eid = world.start(sid, "approval-flow")
    for event in events:
        latest = list(world.approver.records)[-1] if world.approver.records else None
        if event == "request":
            await allowed(world, eid, REQUEST)
        elif event == "approve":
            world.approver.records[latest] = True
        elif event == "revoke":
            world.approver.records[latest] = False
        elif event == "lose":                      # the server forgets the record
            del world.approver.records[latest]
        elif event == "failed check":
            await fails(world, eid, CHECK)
        else:
            checked = await allowed(world, eid, CHECK)
            assert checked.result == {"approved": event}
    recount(world, eid)


@pytest.mark.covers("E02.1")
@pytest.mark.parametrize("history", [
    None,
    ["request"],
    ["request", False, False],
    ["request", "lose", "failed check"],
    "true in another session",
], ids=["no check", "request only", "all false", "failed check", "another session"])
async def test_without_a_true_check_in_this_session_the_approval_is_missing(world, history):
    sid = world.open()
    if history == "true in another session":
        await approval_history(world, world.open("another"), ["request", "approve", True])
    elif history:
        await approval_history(world, sid, history)
    eid = await fix_green_alpha_ready(world, sid)
    await allowed(world, eid, READ["green"], group="alpha")
    held = await refused(world, eid, FIX["green"], "PREREQ_UNMET", group="alpha")
    assert missing(held) == [approval_clause()]


@pytest.mark.covers("E02.2")
@pytest.mark.parametrize("histories", [
    [["request", "approve", True]],
    [["request", False, "approve", True]],
    [["request", "approve", True, "revoke", False]],
    [["request", "approve", True], ["request"]],      # a newer request, still pending
], ids=["true", "false then true", "true then false", "newer pending request"])
async def test_one_true_check_in_the_session_satisfies_the_approval(world, histories):
    sid = world.open()
    for events in histories:
        await approval_history(world, sid, events)
    if len(histories) == 2:
        older, newer = world.approver.records.values()
        assert (older, newer) == (True, False)
    eid = await fix_green_alpha_ready(world, sid)
    await allowed(world, eid, READ["green"], group="alpha")
    await allowed(world, eid, FIX["green"], group="alpha")


# ---- E03. the check is given the latest uuid ---------------------------------

@pytest.mark.covers("E03.1")
async def test_the_check_is_given_the_latest_uuid_whatever_the_caller_sends(world):
    sid = world.open()
    await approval_history(world, sid, ["request"])           # mints A
    eid = world.start(sid, "approval-flow")
    await allowed(world, eid, REQUEST)                        # mints B
    a, b = world.approver.records
    assert a != b
    for sent in ({}, {"uuid": b}, {"uuid": a}, {"uuid": "made-up"}):
        await allowed(world, eid, CHECK, **sent)
        assert world.ran(CHECK)[-1] == {"uuid": b}, sent


@pytest.mark.covers("E03.2")
@pytest.mark.parametrize("later", [ValueError("the approval server is down"),
                                   {"approved": False}],
                         ids=["later request fails", "later request has no uuid"])
async def test_a_later_request_without_a_uuid_leaves_the_earlier_one_in_use(world, later):
    sid = world.open()
    await approval_history(world, sid, ["request"])           # mints A
    await approval_history(world, sid, ["request"])           # mints B
    a, b = world.approver.records
    assert a != b
    world.servers["svc8091"] = Scripted(world.approver, {"request_approval": [later]})
    eid = world.start(sid, "approval-flow")
    if isinstance(later, Exception):
        await fails(world, eid, REQUEST)
    else:
        requested = await allowed(world, eid, REQUEST)
        assert requested.result == {"approved": False}
    recount(world, eid)

    plan = world.plan(sid, [{"tools": [CHECK]}])              # the check is eligible
    await allowed(world, plan, CHECK)
    assert world.ran(CHECK) == [{"uuid": b}]                  # the latest that has one


@pytest.mark.covers("E03.2")
@pytest.mark.parametrize("requests", [[], [{"approved": False}]],
                         ids=["no request", "only a request with no uuid"])
async def test_an_eligible_check_with_no_uuid_to_give_is_refused(world, requests):
    world.servers["svc8091"] = Scripted(world.approver, {"request_approval": requests})
    sid = world.open()
    if requests:
        eid = world.start(sid, "approval-flow")
        await allowed(world, eid, REQUEST)
        recount(world, eid)
    plan = world.plan(sid, [{"tools": [CHECK]}])
    await refused(world, plan, CHECK, "INJECTION_UNRESOLVED")
    # and a uuid the caller sends is no substitute
    await refused(world, plan, CHECK, "INJECTION_UNRESOLVED", uuid="made-up")


# ---- E04. the model never sees the uuid --------------------------------------

@pytest.mark.covers("E04.1")
async def test_the_uuid_is_in_nothing_the_model_is_shown(world):
    assert world.gate.describe_tool(CHECK).hidden_params == {"uuid"}

    sid = world.open()
    eid = world.start(sid, "approval-flow")
    requested = await allowed(world, eid, REQUEST)
    [uuid] = world.approver.records
    repeat = await refused(world, eid, REQUEST, "REPEAT_CALL")
    checked = await allowed(world, eid, CHECK)
    assert world.ran(CHECK) == [{"uuid": uuid}]               # it was really used

    assert requested.result == {"approved": False}            # both returned results
    assert checked.result == {"approved": False}
    assert uuid not in str(requested) and uuid not in str(checked)
    # the repeat echo, and everything else the refusal carries
    assert json.loads(repeat.facts["prior_result"]) == {"approved": False}
    assert uuid not in str(repeat.as_payload())

    ledger = world.gate.ledger(sid, page_size=50)             # the ledger
    rows = {e["tool"]: e for e in ledger["entries"] if e["verdict"] == "allowed"}
    assert json.loads(rows[REQUEST]["result"]) == {"approved": False}
    assert json.loads(rows[CHECK]["result"]) == {"approved": False}
    assert json.loads(rows[CHECK]["args"]) == {}
    assert uuid not in str(ledger.data)

    recap = recount(world, eid)                               # the recount
    assert [row["tool"] for row in recap["ledger"]] == [REQUEST, CHECK]
    assert uuid not in str(recap.data)
    # while the gate's own record does hold it
    for tool in (REQUEST, CHECK):
        [stored] = world.memory.calls(execution_id=eid, tool=tool, verdict="allowed")
        assert uuid in str(stored["result"]), tool


# ---- E05. waiting does not grant approval ------------------------------------

@pytest.mark.covers("E05.1")
@pytest.mark.parametrize("asked,given", [(None, 50), (-1, 0), (0, 0), (10, 10),
                                         (50, 50), (51, 50)])
async def test_a_wait_is_clamped_to_the_policy(world, asked, given):
    eid = world.start(world.open(), "approval-flow")
    wait = world.gate.prepare_wait
    reply = (wait(eid, "waiting on the approver") if asked is None    # really omitted
             else wait(eid, "waiting on the approver", asked))
    assert reply.ok and reply["seconds"] == given


@pytest.mark.covers("E05.2")
async def test_a_wait_grants_nothing_and_moves_nothing(world):
    sid = world.open()
    # one plan, so the fix can be tried between the polls
    # (and a third step still to come, so a wait that moved things on would show)
    eid = world.plan(sid, [{"tools": [REQUEST]},
                           {"tools": [CHECK, READ["green"], FIX["green"]]},
                           {"tools": [READ["blue"]]}])
    await allowed(world, eid, REQUEST)
    await allowed(world, eid, READ["green"], group="alpha")

    async def fix_is_held():
        held = await refused(world, eid, FIX["green"], "PREREQ_UNMET", group="alpha")
        assert missing(held) == [approval_clause()]

    def progress():
        view = world.gate.session(sid)["active_execution"]
        return (view["current_step"], view["pattern_satisfied"],
                view["allowed_now"], view["calls_so_far"]["by_tool"])

    assert (await allowed(world, eid, CHECK)).result == {"approved": False}
    await fix_is_held()
    before = progress()
    assert world.gate.prepare_wait(eid, "waiting on the approver", 10).ok
    assert progress() == before                               # the wait moved nothing
    assert before[0] == 2 and before[1] is False              # step 2 of 3, unfinished
    await fix_is_held()                                       # and granted nothing
    world.approver.approve_all()
    await fix_is_held()                                       # approved, not yet checked
    assert (await allowed(world, eid, CHECK)).result == {"approved": True}
    await allowed(world, eid, FIX["green"], group="alpha")


# ---- E06. what a fix does ----------------------------------------------------

def untouched(world, *, but=()):
    """Every group and color still holds its starting numbers and flags,
    except the (group, color) pairs named."""
    return all(world.demo.numbers(g, c) == NUMBERS and world.demo.flagged(g, c) == f
               for (g, c), f in FLAGGED.items() if (g, c) not in but)


@pytest.mark.covers("E06.1")
@pytest.mark.parametrize("group,color", list(FLAGGED),
                         ids=[f"{g}-{c}" for g, c in FLAGGED])
async def test_a_fix_with_no_name_repairs_the_flagged_entries(world, group, color):
    assert untouched(world)                    # the data is what the chart says
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await allowed(world, eid, READ[color], group=group)
    fixed = await allowed(world, eid, FIX[color], group=group)
    flagged = FLAGGED[group, color]
    assert world.ran(FIX[color])[-1] == {"group": group}     # the host was asked for this one
    assert (fixed.result["group"], fixed.result["color"]) == (group, color)
    assert sorted(fixed.result["fixed"]) == sorted(flagged)
    assert world.demo.flagged(group, color) == []
    assert world.demo.numbers(group, color) == {
        name: repaired(color, n) if name in flagged else n
        for name, n in NUMBERS.items()}
    assert untouched(world, but=[(group, color)])


@pytest.mark.covers("E06.2")
@pytest.mark.parametrize("color", COLORS)
@pytest.mark.parametrize("name,flagged_before", [("pig", True), ("dog", False)],
                         ids=["a flagged entry", "a healthy entry"])
async def test_a_named_fix_changes_that_entry_alone(world, color, name, flagged_before):
    assert (name in world.demo.flagged("alpha", color)) is flagged_before
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await allowed(world, eid, READ[color], group="alpha")
    fixed = await allowed(world, eid, FIX[color], group="alpha", name=name)
    assert fixed.result["fixed"] == [name]
    # red adds 1, green subtracts 2, blue multiplies by 3: pig is 13, dog is 7
    now = {("red", "pig"): 14, ("green", "pig"): 11, ("blue", "pig"): 39,
           ("red", "dog"): 8, ("green", "dog"): 5, ("blue", "dog"): 21}[color, name]
    assert world.demo.numbers("alpha", color) == {**NUMBERS, name: now}
    assert world.demo.flagged("alpha", color) == [
        n for n in FLAGGED["alpha", color] if n != name]
    assert untouched(world, but=[("alpha", color)])


@pytest.mark.covers("E06.2")
async def test_a_fix_naming_an_unknown_entry_is_a_host_error(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    await allowed(world, eid, READ["red"], group="alpha")
    failed = await fails(world, eid, FIX["red"], group="alpha", name="horse")
    assert "Unknown entry" in failed.error
    assert untouched(world)


# ---- E07. admission is not the tool's result ---------------------------------

@pytest.mark.covers("E07.1")
async def test_a_read_of_an_unknown_group_ran_spent_an_attempt_and_proves_nothing(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    failed = await fails(world, eid, READ["green"], group="nowhere")    # the host ran
    assert "Unknown group" in failed.error
    # no evidence: the failed read does not even meet the step's minimum of one
    assert held_by(await refused(world, eid, FIX["green"], "STEP_UNMET", group="nowhere"),
                   DIAGNOSE_STEP)
    # no evidence: with the step otherwise met, the fix still lacks the group and the color
    await allowed(world, eid, READ["red"], group="alpha")
    held = await refused(world, eid, FIX["green"], "PREREQ_UNMET", group="nowhere")
    assert missing(held) == sorted([group_clause(), color_clause("green")])
    # one attempt spent: of the twelve the step allows, eleven are left
    for n in range(10):
        await fails(world, eid, READ["blue"], group=f"nowhere-{n}")
    await refused(world, eid, READ["blue"], "STEP_EXHAUSTED", group="nowhere-last")


@pytest.mark.covers("E07.1")
async def test_a_fix_of_an_unknown_name_ran_spent_an_attempt_and_proves_nothing(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    pairs = [(c, g) for g in ("alpha", "beta") for c in COLORS]         # six
    for color, group in pairs:
        await allowed(world, eid, READ[color], group=group)
    failed = await fails(world, eid, FIX["red"], group="alpha", name="horse")
    assert "Unknown entry" in failed.error
    for color, group in pairs[:5]:                                      # five more
        await allowed(world, eid, FIX[color], group=group)
    # six attempts are spent, the failed one among them
    await refused(world, eid, FIX["blue"], "STEP_EXHAUSTED", group="beta")
    steps = {s["name"]: s["calls"] for s in recount(world, eid)["step_status"]}
    assert steps == {"diagnose": 6, "fix": 5}          # the failure is not a success


@pytest.mark.covers("E07.1")
async def test_a_refused_fix_is_not_run_and_spends_no_attempt(world):
    sid = world.open()
    await world.get_approved(sid)
    eid = world.start(sid, "diagnose-then-fix")
    pairs = [(c, g) for g in ("alpha", "beta") for c in COLORS]         # six
    for color, group in pairs:
        await allowed(world, eid, READ[color], group=group)
    def used():
        view = world.gate.session(sid)["active_execution"]
        return ([step["calls_used"] for step in view["allowed_now"]],
                view["calls_so_far"]["total_calls"])

    before = used()
    for _ in range(10):                                # charlie was never read
        held = await refused(world, eid, FIX["red"], "PREREQ_UNMET", group="charlie")
        assert missing(held) == sorted([group_clause(), color_clause("red")])
    assert used() == before == ([6, 0], 6)             # neither step was charged
    for color, group in pairs:                         # all six fixes still go
        await allowed(world, eid, FIX[color], group=group)


@pytest.mark.covers("E07.1")
async def test_refused_calls_do_not_use_up_the_execution_budget(world):
    eid = world.plan(world.open(), [{"tools": [READ["green"], FIX["green"]]}])
    for _ in range(41):                                # one more than the budget of 40
        await refused(world, eid, FIX["green"], "PREREQ_UNMET", group="alpha")
    await allowed(world, eid, READ["green"], group="alpha")
