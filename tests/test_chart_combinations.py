"""Tranche 6 of the permutation plan: what no chart case exercises: the SESSION_LIMIT refusal, and the step
combinations no other test ran."""

import pytest

from chart_bench import Bench, held_by_step
from tmspl.gate import succeeded

LOOK = "ops__look"


def limited(limit: int) -> str:
    return f"""
max_executions_per_session: {limit}
adhoc_plans: {{enabled: true}}
patterns:
  - name: look
    steps:
      - {{tools: [{LOOK}], min_calls: 1}}
"""


# ---- SESSION_LIMIT. a session runs only so many executions -------------------

@pytest.mark.parametrize("limit", [1, 2])
async def test_a_session_runs_its_limit_of_executions_and_no_more(limit):
    bench = Bench(limited(limit))
    for _ in range(limit):                     # each one up to the limit runs whole
        await bench.one("look", (LOOK, {}))
    # nothing is active and the session is still open: the count alone refuses
    session = bench.gate.session(bench.sid)
    assert session["active_execution"] is None and session["status"] == "open"

    over = bench.try_start("look")
    assert over.code == "SESSION_LIMIT", over.error
    assert bench.gate.session(bench.sid)["active_execution"] is None
    # an ad-hoc plan is an execution too
    assert bench.try_plan([{"tools": [LOOK]}]).code == "SESSION_LIMIT"

    # the limit is each session's own: another session starts from nothing
    other = bench.open()
    eid = bench.start("look", sid=other)
    await bench.call(eid, LOOK)


async def test_a_second_start_while_the_first_is_active_is_not_the_limit():
    bench = Bench(limited(1))
    bench.start("look")
    assert bench.try_start("look").code == "ACTIVE_EXECUTION_EXISTS"


# ---- A step's requires with its tools, tags and call bounds ------------------
# Thirteen second steps, chosen to cover between them the pairs of these
# fields no other test ran (tests/permutations/REPORT.md). Each is checked
# for every field it sets: which tools it takes, what its requires hold back,
# and where its minimum and maximum fall.

INSPECT, SURVEY, CLOSE = "ops__inspect", "ops__survey", "ops__close"
TAGGED = ["ops__patch", "ops__tune"]                  # what the tag names
GLOBBED = ["ops__apply_one", "ops__apply_all"]        # what "ops__apply_*" takes
LISTED = ["ops__apply", "ops__restart"]

# The clauses a step may carry, as written, under the name the tests use.
WRITTEN = {
    "called": "ops__inspect",
    "state": "{required_call: ops__survey, result_checks: [{required_call_result_path: state, equals: ready}]}",
    "id": "{required_call: ops__inspect, arg_binding: [{required_call_result_path: id, gated_call_arg: id}]}",
}


def stepped(step: str) -> str:
    return f"""
tags:
  changes: [ops__patch, ops__tune]
patterns:
  - name: work
    steps:
      - {{tools: [ops__inspect, ops__survey], min_calls: 0}}
      - {step}
      - {{tools: [ops__close], min_calls: 0}}
"""


def requires(*names: str) -> str:
    return "requires: [%s]" % ", ".join(WRITTEN[n] for n in names)


# (the step as written, the tools it takes, a tool it does not, the calls it
# needs, the calls it allows or None, its clauses)
STEPS = {
    "glob+tag, at most the default one, a binding": (
        '{tools: ["ops__apply_*", tag:changes], max_calls: 1, %s}' % requires("id"),
        GLOBBED + TAGGED, "ops__restart", 1, 1, ["id"]),
    "list+tag, exactly two, two plain": (
        "{tools: [ops__apply, ops__restart, tag:changes], min_calls: 2, "
        "max_calls: 2, %s}" % requires("called", "state"),
        LISTED + TAGGED, "ops__apply_one", 2, 2, ["called", "state"]),
    "glob+tag, one or more, one plain": (
        '{tools: ["ops__apply_*", tag:changes], min_calls: 1, %s}' % requires("called"),
        GLOBBED + TAGGED, "ops__restart", 1, None, ["called"]),
    "glob+tag, exactly two, plain and binding": (
        '{tools: ["ops__apply_*", tag:changes], min_calls: 2, max_calls: 2, %s}'
        % requires("state", "id"),
        GLOBBED + TAGGED, "ops__restart", 2, 2, ["id", "state"]),
    "tag only, none to one, two plain": (
        "{tools: [tag:changes], min_calls: 0, max_calls: 1, %s}" % requires("called", "state"),
        TAGGED, "ops__apply", 0, 1, ["called", "state"]),
    "tag only, one or more, a binding": (
        "{tools: [tag:changes], min_calls: 1, %s}" % requires("id"),
        TAGGED, "ops__apply", 1, None, ["id"]),
    "tag only, one or more, plain and binding": (
        "{tools: [tag:changes], min_calls: 1, %s}" % requires("state", "id"),
        TAGGED, "ops__apply", 1, None, ["id", "state"]),
    "tag only, two or more, one plain": (
        "{tools: [tag:changes], min_calls: 2, %s}" % requires("called"),
        TAGGED, "ops__apply", 2, None, ["called"]),
    "one tool+tag, one or more, two plain": (
        "{tools: [ops__apply, tag:changes], min_calls: 1, %s}"
        % requires("called", "state"),
        ["ops__apply"] + TAGGED, "ops__restart", 1, None, ["called", "state"]),
    "tag only, two or more, a binding": (
        "{tools: [tag:changes], min_calls: 2, %s}" % requires("id"),
        TAGGED, "ops__apply", 2, None, ["id"]),
    "list, bounds not written, one plain": (
        "{tools: [ops__apply, ops__restart], %s}" % requires("called"),
        LISTED, "ops__patch", 1, None, ["called"]),
    "list, bounds not written, plain and binding": (
        "{tools: [ops__apply, ops__restart], %s}" % requires("state", "id"),
        LISTED, "ops__patch", 1, None, ["id", "state"]),
    "glob, bounds not written, two plain": (
        '{tools: ["ops__apply_*"], %s}' % requires("called", "state"),
        GLOBBED, "ops__patch", 1, None, ["called", "state"]),
}
each_step = pytest.mark.parametrize(
    "step,takes,outside,needed,limit,clauses", list(STEPS.values()), ids=list(STEPS))

STEP_2 = {"kind": "step", "pattern": "work", "step": "step2", "index": 2}


def unmet(refusal) -> list[str]:
    """Which of the step's clauses a refusal lists, each named once."""
    assert refusal.facts["source"] == STEP_2
    found = []
    for entry in refusal.facts["unmet"]:
        assert entry["source"] == STEP_2 and entry["scope"] == "execution"
        found.append("id" if "argument 'id'" in entry["requires"] else
                     "state" if entry["tools"] == [SURVEY] else "called")
        assert entry["tools"] == [SURVEY if found[-1] == "state" else INSPECT]
    assert len(found) == len(set(found))
    return sorted(found)


async def held(bench, eid, tool, entity: str) -> list[str]:
    return unmet(await bench.refused(eid, tool, "PREREQ_UNMET", id=entity))


async def show(bench, eid, clauses):
    """Make the calls the step's clauses ask for; entity "a" is the one seen."""
    if "called" in clauses or "id" in clauses:
        await bench.call(eid, INSPECT, {"id": "a"})
    if "state" in clauses:
        await bench.call(eid, SURVEY, {"state": "ready"})


@each_step
async def test_a_step_takes_its_tools_and_tags_and_holds_them_by_its_requires(
        step, takes, outside, needed, limit, clauses):
    bench = Bench(stepped(step))
    eid = bench.start("work")
    # every tool the step names, by list, glob or tag, is the step's and is
    # held by all of its clauses; a tool it does not name is not in the pattern
    for tool in takes:
        assert await held(bench, eid, tool, "a") == clauses
    await bench.refused(eid, outside, "NOT_IN_PATTERN", id="a")

    # the clauses are met one at a time, and each still holds until it is
    if "called" in clauses or "id" in clauses:
        await bench.call(eid, INSPECT, {"id": "a"})
        if "id" in clauses:                    # an entity that was not inspected
            assert await held(bench, eid, takes[0], "zz") == [
                c for c in clauses if c != "called"]
    if "state" in clauses:
        assert await held(bench, eid, takes[-1], "a") == ["state"]
        await bench.call(eid, SURVEY, {"state": "ready"})
        if "id" in clauses:
            assert await held(bench, eid, takes[0], "zz") == ["id"]
    for n, tool in enumerate(takes[:needed or 1]):
        await bench.call(eid, tool, id="a", n=n)


@each_step
async def test_a_step_with_requires_keeps_its_minimum_and_maximum(
        step, takes, outside, needed, limit, clauses):
    bench = Bench(stepped(step))
    eid = bench.start("work")
    await show(bench, eid, clauses)
    made = 0

    async def make():
        nonlocal made
        await bench.call(eid, takes[made % len(takes)], id="a", n=made)
        made += 1

    while made < needed:                       # short of the minimum: step 3 waits
        assert held_by_step(await bench.refused(eid, CLOSE, "STEP_UNMET"), 2, "work")
        await make()
    while made < (limit if limit is not None else needed + 2):
        await make()
    if limit is not None:                      # one past the maximum
        over = await bench.refused(eid, takes[0], "STEP_EXHAUSTED", id="a")
        assert over.facts["source"] == {**STEP_2, "limit": "max_calls"}
    await bench.call(eid, CLOSE)
    assert bench.recount(eid)["pattern_satisfied"] is True

    # exactly the minimum is enough for step 3, in a fresh execution
    eid, made = bench.start("work"), 0
    if needed:
        await show(bench, eid, clauses)
    while made < needed:
        await make()
    await bench.call(eid, CLOSE)


# ---- A loop step with requires and call bounds -------------------------------
# Five loop steps covering the pairs of `loop` with `requires`, `min_calls`
# and `max_calls` no other test ran.

def looped(step: str) -> str:
    return f"""
max_loop_depth: 2
patterns:
  - name: work
    steps:
      - {{tools: [ops__inspect, ops__survey], min_calls: 0}}
      - {step}
      - {{tools: [ops__close]}}
  - name: item
    steps:
      - {{tools: [ops__look]}}
"""


# (the step as written, the iterations it needs, the starts it allows or
# None, its clauses, whether one iteration that made no call is enough for
# step 3)
LOOPS = {
    "count any, bounds not written, one plain": (
        "{loop: {patterns: [item], count: any}, %s}" % requires("called"),
        1, None, ["called"], True),
    "count satisfied, exactly two, one plain": (
        "{loop: {patterns: [item], count: satisfied}, min_calls: 2, max_calls: 2, %s}"
        % requires("called"),
        2, 2, ["called"], False),
    "count any, exactly two, two plain": (
        "{loop: {patterns: [item], count: any}, min_calls: 2, max_calls: 2, %s}"
        % requires("called", "state"),
        2, 2, ["called", "state"], False),
    "count satisfied, bounds not written, two plain": (
        "{loop: {patterns: [item], count: satisfied}, %s}" % requires("called", "state"),
        1, None, ["called", "state"], False),
    "count any, optional, no requires": (
        "{loop: {patterns: [item], count: any}, min_calls: 0}",
        0, None, [], True),
}
each_loop = pytest.mark.parametrize(
    "step,needed,limit,clauses,empty_is_enough", list(LOOPS.values()), ids=list(LOOPS))


async def iteration(bench, parent, calls: bool = True, decision: str = "continue"):
    """One child iteration, recounted; it is satisfied only if it `calls`."""
    eid = bench.start("item", parent=parent)
    if calls:
        await bench.call(eid, LOOK)
    recap = bench.recount(eid, decision)
    assert recap["pattern_satisfied"] is calls
    return recap


@each_loop
async def test_a_loop_step_s_requires_hold_its_iterations_back(
        step, needed, limit, clauses, empty_is_enough):
    bench = Bench(looped(step))
    parent = bench.start("work")
    if "called" in clauses:
        assert bench.try_start("item", parent=parent).code == "PREREQ_UNMET"
        await bench.call(parent, INSPECT, {"id": "a"})
    if "state" in clauses:                     # the second clause alone still holds
        assert bench.try_start("item", parent=parent).code == "PREREQ_UNMET"
        await bench.call(parent, SURVEY, {"state": "ready"})
    assert bench.gate.session(bench.sid)["active_execution"]["execution_id"] == parent
    assert (await iteration(bench, parent))["counted"] is True


@each_loop
async def test_a_loop_step_counts_as_its_count_says(
        step, needed, limit, clauses, empty_is_enough):
    bench = Bench(looped(step))
    parent = bench.start("work")
    await show(bench, parent, clauses)
    # an iteration that made no call counts only under `count: any`
    recap = await iteration(bench, parent, calls=False, decision="close")
    assert recap["counted"] is ("count: any" in step)
    if empty_is_enough:
        await bench.call(parent, CLOSE)
    else:
        assert held_by_step(await bench.refused(parent, CLOSE, "STEP_UNMET"), 2, "work")


@each_loop
async def test_a_loop_step_with_requires_keeps_its_minimum_and_maximum(
        step, needed, limit, clauses, empty_is_enough):
    bench = Bench(looped(step))
    parent = bench.start("work")
    await show(bench, parent, clauses)
    for counted in range(needed):              # short of the minimum: step 3 waits
        assert held_by_step(await bench.refused(parent, CLOSE, "STEP_UNMET"), 2, "work")
        assert (await iteration(bench, parent))["loop"]["iterations_counted"] == counted + 1
    if limit is None:                          # no maximum: two more
        for _ in range(2):
            assert (await iteration(bench, parent))["counted"] is True
    else:
        assert bench.try_start("item", parent=parent).code == "LOOP_NOT_HERE"
    await bench.call(parent, CLOSE)


async def test_an_optional_loop_step_is_passed_with_no_iteration():
    step, needed, *_ = LOOPS["count any, optional, no requires"]
    bench = Bench(looped(step))
    parent = bench.start("work")
    await bench.call(parent, CLOSE)
    assert needed == 0 and bench.recount(parent)["pattern_satisfied"] is True


# ---- A step under an approval and an http_check, with requires and bounds ----
# Four steps covering the pairs of `approval` and `http_check` with each
# other and with `tools`, `tags`, `requires`, `min_calls` and `max_calls`.

def gated(step: str) -> str:
    return f"""
tags:
  changes: [ops__patch, ops__tune]
approvals:
  change: {{max_actions: 3}}
outbound:
  allowlist: ["https://checks.example"]
http_checks:
  ready:
    url: https://checks.example/ready
    expect: {{path: verdict, equals: pass}}
patterns:
  - name: work
    steps:
      - {{tools: [ops__inspect, ops__survey], min_calls: 0}}
      - {step}
      - {{tools: [ops__close], min_calls: 0}}
"""


BOTH = "http_check: ready, approval: change"
GATED = {
    "tag only, exactly two, one plain": (
        "{tools: [tag:changes], min_calls: 2, max_calls: 2, %s, %s}" % (requires("called"), BOTH),
        TAGGED, "ops__apply", 2, 2, ["called"]),
    "glob, none to one, a binding": (
        '{tools: ["ops__apply_*"], min_calls: 0, max_calls: 1, %s, %s}'
        % (requires("id"), BOTH),
        GLOBBED, "ops__patch", 0, 1, ["id"]),
    "list, one or more, two plain": (
        "{tools: [ops__apply, ops__restart], min_calls: 1, %s, %s}"
        % (requires("called", "state"), BOTH),
        LISTED, "ops__patch", 1, None, ["called", "state"]),
    "tag only, bounds not written, plain and binding": (
        "{tools: [tag:changes], %s, %s}" % (requires("state", "id"), BOTH),
        TAGGED, "ops__apply", 1, None, ["id", "state"]),
}
each_gated = pytest.mark.parametrize(
    "step,takes,outside,needed,limit,clauses", list(GATED.values()), ids=list(GATED))

STEP_3 = {"kind": "step", "pattern": "work", "step": "step3", "index": 3}
PASS = succeeded({"verdict": "pass"})


def actions(takes, count: int) -> list[dict]:
    return [{"tool": takes[n % len(takes)], "args": {"id": "a", "n": n}}
            for n in range(count)]


def approve(bench, eid, declared):
    reply = bench.gate.declare_bundle(eid, declared, "r")
    assert reply.ok, reply.error
    assert bench.gate.report_approval(reply["bundle_id"], True)["verdict"] == "approved"


async def approved_call(bench, eid, action):
    """A declared call runs as declared and owes one check; returns the check."""
    done = await bench.runs(eid, action["tool"], action["args"], action["args"])
    [due] = done.due
    assert (due.kind, due.linkage) == ("http", "ready")
    return due


async def waits_for_a_verdict(bench, eid):
    held = await bench.refused(eid, CLOSE, "PREREQ_UNMET")
    assert held.facts["source"] == STEP_3
    [entry] = held.facts["unmet"]
    assert entry["source"] == STEP_3
    assert entry["tools"] and all(t.startswith("validate:") for t in entry["tools"])


@each_gated
async def test_a_step_is_held_by_its_approval_then_its_requires_then_its_check(
        step, takes, outside, needed, limit, clauses):
    bench = Bench(gated(step))
    eid = bench.start("work")
    # the approval: no tool of the step runs undeclared
    for tool in takes:
        await bench.refused(eid, tool, "NOT_IN_BUNDLE", id="a", n=0)
    await bench.refused(eid, outside, "NOT_IN_PATTERN", id="a")
    declared = actions(takes, needed or 1)     # as many calls as the step needs
    action = declared[0]
    approve(bench, eid, declared)

    # the requires: approved, and still held by every clause, one at a time
    assert await held(bench, eid, action["tool"], "a") == clauses
    if "called" in clauses or "id" in clauses:
        await bench.call(eid, INSPECT, {"id": "a"})
    if "state" in clauses:
        assert await held(bench, eid, action["tool"], "a") == ["state"]
        await bench.call(eid, SURVEY, {"state": "ready"})

    # the check: the calls run, and step 3 waits for their verdicts
    owed = [await approved_call(bench, eid, each) for each in declared]
    await waits_for_a_verdict(bench, eid)
    for due in owed:
        assert bench.gate.report_check(due.id, PASS)["verdict"] == "pass"
    await bench.call(eid, CLOSE)


@each_gated
async def test_a_step_under_approval_and_check_keeps_its_minimum_and_maximum(
        step, takes, outside, needed, limit, clauses):
    bench = Bench(gated(step))
    eid = bench.start("work")
    await show(bench, eid, clauses)
    declared = actions(takes, limit if limit is not None else needed + 1)
    approve(bench, eid, declared)
    owed = []
    for made, action in enumerate(declared):
        if made < needed:                      # short of the minimum: step 3 waits
            assert held_by_step(await bench.refused(eid, CLOSE, "STEP_UNMET"), 2, "work")
        owed.append(await approved_call(bench, eid, action))
    if limit is not None:                      # one past the maximum
        over = await bench.refused(eid, takes[0], "STEP_EXHAUSTED", id="a")
        assert over.facts["source"] == {**STEP_2, "limit": "max_calls"}
    # every call owes its own verdict: all but one passing is not enough
    for due in owed:
        await waits_for_a_verdict(bench, eid)
        assert bench.gate.report_check(due.id, PASS)["verdict"] == "pass"
    await bench.call(eid, CLOSE)
    assert bench.recount(eid)["pattern_satisfied"] is True


# ---- A step one of whose tools needs approval by a rule -----------------------
# Four steps covering the pairs of "a rule on a tool names an approval" with
# `tools`, `tags`, `requires`, `http_check`, `min_calls` and `max_calls`. The
# step itself is under no approval: only the protected tool is declared.

def protected_by_rule(step: str, tool: str) -> str:
    return gated(step) + f"""
rules:
  {tool}: {{approval: change}}
"""


# (the step as written, the protected tool, another tool of the step, the
# calls it needs, the calls it allows or None, its clauses, has a check)
RULED = {
    "tag only, exactly two, one plain, a check": (
        "{tools: [tag:changes], min_calls: 2, max_calls: 2, %s, http_check: ready}"
        % requires("called"),
        "ops__patch", "ops__tune", 2, 2, ["called"], True),
    "list, none to two, a binding": (
        "{tools: [ops__apply, ops__restart], min_calls: 0, max_calls: 2, %s}"
        % requires("id"),
        "ops__apply", "ops__restart", 0, 2, ["id"], False),
    "glob, one or more, two plain": (
        '{tools: ["ops__apply_*"], min_calls: 1, %s}' % requires("called", "state"),
        "ops__apply_one", "ops__apply_all", 1, None, ["called", "state"], False),
    "tag only, bounds not written, plain and binding": (
        "{tools: [tag:changes], %s}" % requires("state", "id"),
        "ops__tune", "ops__patch", 1, None, ["id", "state"], False),
}
each_ruled = pytest.mark.parametrize(
    "step,protected,other,needed,limit,clauses,checked",
    list(RULED.values()), ids=list(RULED))


async def settle(bench, done, checked: bool):
    """A call of a step with a check owes one verdict; give it a pass."""
    if not checked:
        assert done.due == []
        return
    [due] = done.due
    assert (due.kind, due.linkage) == ("http", "ready")
    assert bench.gate.report_check(due.id, PASS)["verdict"] == "pass"


@each_ruled
async def test_a_rule_s_approval_holds_its_tool_and_the_step_keeps_its_requires(
        step, protected, other, needed, limit, clauses, checked):
    bench = Bench(protected_by_rule(step, protected))
    eid = bench.start("work")
    # the rule: the protected tool does not run undeclared; nor is it the
    # step's other tool that is held by the approval
    await bench.refused(eid, protected, "NOT_IN_BUNDLE", id="a", n=0)
    assert await held(bench, eid, other, "a") == clauses
    declared = actions([protected], 1)
    approve(bench, eid, declared)

    # approved, and still held by every clause of the step
    assert await held(bench, eid, protected, "a") == clauses
    await show(bench, eid, clauses)
    # it runs as declared, whatever is sent; the other tool runs as sent
    done = await bench.runs(eid, protected, {"id": "a", "n": 99},
                            declared[0]["args"])
    await settle(bench, done, checked)
    # the step is declared for once
    again = bench.gate.declare_bundle(eid, actions([protected], 1), "r")
    assert again.code == "ALREADY_DECLARED"


@each_ruled
async def test_a_step_with_a_protected_tool_keeps_its_minimum_and_maximum(
        step, protected, other, needed, limit, clauses, checked):
    bench = Bench(protected_by_rule(step, protected))
    eid = bench.start("work")
    await show(bench, eid, clauses)
    approve(bench, eid, actions([protected], 1))
    # the declared call and the undeclared ones count toward the step alike
    total = limit if limit is not None else needed + 1
    for made in range(total):
        if made < needed:
            assert held_by_step(await bench.refused(eid, CLOSE, "STEP_UNMET"), 2, "work")
        if made == 0:
            done = await bench.runs(eid, protected, {"id": "a"}, {"id": "a", "n": 0})
        else:
            done = await bench.call(eid, other, id="a", n=made)
        await settle(bench, done, checked)
    if limit is not None:                      # one past the maximum
        over = await bench.refused(eid, other, "STEP_EXHAUSTED", id="a")
        assert over.facts["source"] == {**STEP_2, "limit": "max_calls"}
    else:                                      # room in the step, none declared
        await bench.refused(eid, protected, "NOT_IN_BUNDLE", id="a")
    await bench.call(eid, CLOSE)
    assert bench.recount(eid)["pattern_satisfied"] is True


# ---- A plan's steps approved together ---------------------------------------
# Three grouped steps covering the pairs of `together` with `tools`, `tags`,
# `min_calls` and `max_calls`. A plan states no requires, check or loop, and
# names each tool exactly.

PLANNED = """
adhoc_plans: {enabled: true}
tags:
  changes: [ops__patch, ops__tune]
approvals:
  change: {max_actions: 3}
rules:
  ops__patch: {approval: change}
patterns:
  - name: unused
    steps: [{tools: [ops__close]}]
"""

# (the grouped step, the tools it takes, the calls it needs, the calls it allows)
GROUPED = {
    "tag only, exactly two": (
        {"tools": ["tag:changes"], "min_calls": 2, "max_calls": 2},
        ["ops__patch", "ops__tune"], 2, 2),
    "list, none to one": (
        {"tools": ["ops__patch", "ops__restart"], "min_calls": 0, "max_calls": 1},
        ["ops__patch", "ops__restart"], 0, 1),
    "one tool, one to two": (
        {"tools": ["ops__patch"], "min_calls": 1, "max_calls": 2},
        ["ops__patch"], 1, 2),
}
each_grouped = pytest.mark.parametrize(
    "step,takes,needed,limit", list(GROUPED.values()), ids=list(GROUPED))


@each_grouped
async def test_a_grouped_step_is_declared_whole_and_keeps_its_minimum_and_maximum(
        step, takes, needed, limit):
    bench = Bench(PLANNED)
    reply = bench.try_plan([
        {"tools": [INSPECT], "min_calls": 0},
        {"approve_together": [step]},
        {"tools": [CLOSE], "min_calls": 0},
    ])
    assert reply.ok, reply.error
    eid = reply["execution_id"]
    [group] = reply["needs_declaring"]
    assert group["steps"] == [2, 2] and group["approve_together"] == 1
    # every tool of the group is held, the unprotected ones too
    for tool in takes:
        await bench.refused(eid, tool, "NOT_IN_BUNDLE", id="a", n=0)
    declared = actions(takes, limit)
    approve(bench, eid, declared)
    for made, action in enumerate(declared):
        if made < needed:
            assert held_by_step(await bench.refused(eid, CLOSE, "STEP_UNMET"), 2)
        await bench.runs(eid, action["tool"], {"id": "other"}, action["args"])
    # one past the maximum
    await bench.refused(eid, takes[0], "STEP_EXHAUSTED", id="a")
    await bench.call(eid, CLOSE)
    assert bench.recount(eid)["pattern_satisfied"] is True


# ---- A requires clause: which tools, how many, what result, and where --------
# Seventeen clauses covering the pairs of clause fields no other test ran,
# most of them clauses that name their tools by tag. Each is the one clause
# of a rule on ops__apply, and is checked for every field it sets: a call
# of a tool it does not name, a result that fails its condition, too few
# results, and results outside its scope each leave the apply held.
# (A clause may also carry `arg_binding` and `result_checks` together, both
# judged on one result; tests/test_requires_format.py shows that.)

APPLY, OTHER = "ops__apply", "ops__other"
READS = ["ops__inspect", "ops__list"]                 # what the tag names
PROBES = ["ops__probe", "ops__check"]
SCANS = ["ops__scan_a", "ops__scan_b"]                # what "ops__scan_*" takes
CHANGE = "ops__change"                                # the one mutating tool
EVIDENCE = "[%s]" % ", ".join(READS + PROBES + SCANS + [OTHER, CHANGE])

# A result that meets every condition the clauses below set, and one that
# meets none of them.
GOOD = {"id": "a", "state": "ready",
        "items": [{"labels": ["draft"]}, {"labels": ["reviewed"]}]}
BAD = {"id": "b", "state": "pending", "items": [{"labels": ["draft"]}]}

LABELLED = ('result_checks: [{required_call_result_path: "items.*.labels", '
            'has_item: reviewed}]')
READY = "result_checks: [{required_call_result_path: state, equals: ready}]"
BOUND = "arg_binding: [{required_call_result_path: id, gated_call_arg: id}]"

# (the clause as written, the tools whose calls count, the tools the
# refusal lists, how many results it needs, whether it sets a condition on
# the result, its scope)
CLAUSES = {
    "tag, two, labelled, ancestors": (
        "{required_call: tag:reads, min_count: 2, %s, scope: ancestors}" % LABELLED,
        READS, READS, 2, True, "ancestors"),
    "list+tag, two, ready, subtree": (
        "{required_calls: [ops__probe, ops__check, tag:reads], min_count: 2, %s, "
        "scope: subtree}" % READY,
        PROBES + READS, PROBES + READS, 2, True, "subtree"),
    "glob+tag, two, labelled, stage": (
        '{required_calls: ["ops__scan_*", tag:reads], min_count: 2, %s, scope: stage}' % LABELLED,
        SCANS + READS, ["ops__scan_*"] + READS, 2, True, "stage"),
    "tag, bound, execution": (
        "{required_call: tag:reads, %s}" % BOUND, READS, READS, 1, True, "execution"),
    "list+tag, two, labelled, cycle": (
        "{required_calls: [ops__probe, ops__check, tag:reads], min_count: 2, %s, "
        "scope: cycle}" % LABELLED,
        PROBES + READS, PROBES + READS, 2, True, "cycle"),
    "tag, two, session": (
        "{required_call: tag:reads, min_count: 2, scope: session}", READS, READS, 2, False, "session"),
    "tag, labelled, subtree": (
        "{required_call: tag:reads, %s, scope: subtree}" % LABELLED, READS, READS, 1, True, "subtree"),
    "one tool+tag, labelled, session": (
        "{required_calls: [ops__probe, tag:reads], %s, scope: session}" % LABELLED,
        ["ops__probe"] + READS, ["ops__probe"] + READS, 1, True, "session"),
    "tag, ready, stage": (
        "{required_call: tag:reads, %s, scope: stage}" % READY, READS, READS, 1, True, "stage"),
    "list, ancestors": (
        "{required_calls: [ops__probe, ops__check], scope: ancestors}",
        PROBES, PROBES, 1, False, "ancestors"),
    "glob, ancestors": (
        '{required_calls: ["ops__scan_*"], scope: ancestors}',
        SCANS, ["ops__scan_*"], 1, False, "ancestors"),
    "glob, bound, subtree": (
        '{required_calls: ["ops__scan_*"], %s, scope: subtree}' % BOUND,
        SCANS, ["ops__scan_*"], 1, True, "subtree"),
    "tag, cycle": (
        "{required_call: tag:reads, scope: cycle}", READS, READS, 1, False, "cycle"),
    "list, stage": (
        "{required_calls: [ops__probe, ops__check], scope: stage}",
        PROBES, PROBES, 1, False, "stage"),
    "list, session": (
        "{required_calls: [ops__probe, ops__check], scope: session}",
        PROBES, PROBES, 1, False, "session"),
    "glob, cycle": (
        '{required_calls: ["ops__scan_*"], scope: cycle}', SCANS, ["ops__scan_*"], 1, False, "cycle"),
    "glob, session": (
        '{required_calls: ["ops__scan_*"], scope: session}',
        SCANS, ["ops__scan_*"], 1, False, "session"),
}
each_clause = pytest.mark.parametrize(
    "clause,counted,listed,needed,conditional,scope", list(CLAUSES.values()),
    ids=list(CLAUSES))

FLAT = f"""
  - name: work
    steps:
      - {{tools: {EVIDENCE}, min_calls: 0}}
      - {{tools: [ops__apply], min_calls: 0}}
"""
NESTED = f"""
  - name: top
    steps:
      - {{tools: {EVIDENCE}, min_calls: 0}}
      - {{loop: {{patterns: [mid]}}, min_calls: 0}}
  - name: mid
    steps:
      - {{tools: {EVIDENCE}, min_calls: 0}}
      - {{loop: {{patterns: [leaf]}}, min_calls: 0}}
      - {{tools: [ops__apply], min_calls: 0}}
  - name: leaf
    steps:
      - {{tools: {EVIDENCE}, min_calls: 0}}
      - {{tools: [ops__apply], min_calls: 0}}
"""
STAGED = f"""
  - {{name: look, steps: [{{tools: {EVIDENCE}}}]}}
  - {{name: idle, steps: [{{tools: [ops__noop]}}]}}
  - {{name: act, steps: [{{tools: [ops__apply]}}]}}
superflows:
  - name: round
    stages:
      - {{name: one, patterns: [look, idle], next: [two]}}
      - {{name: two, patterns: [look, idle, act], next: [one]}}
"""
PATTERNS = {"execution": FLAT, "session": FLAT, "ancestors": NESTED,
            "subtree": NESTED, "stage": STAGED, "cycle": STAGED}


def ruled(clause: str, scope: str) -> Bench:
    return Bench(f"""
tags:
  reads: [ops__inspect, ops__list]
rules:
  ops__change: {{mutating: true}}
  ops__apply:
    requires:
      - {clause}
patterns:{PATTERNS[scope]}""", superflow="round" if PATTERNS[scope] is STAGED else None)


async def make(bench, eid, calls):
    for n, (tool, result) in enumerate(calls):
        await bench.call(eid, tool, result, n=n)


async def round_of(bench, calls, stage: str):
    """One whole iteration at `stage`: the calls if there are any, else idle."""
    if calls:
        await bench.one("look", *calls, stage=stage)
    else:
        await bench.one("idle", ("ops__noop", {}), stage=stage)


async def placed(bench, scope: str, calls, inside: bool = True) -> str:
    """Make `calls` just inside the scope of the execution that will apply,
    or just outside it; returns that execution."""
    if scope in ("execution", "session"):
        # inside execution scope: the applying execution itself. Inside session
        # scope: an earlier execution. Outside: one step further out.
        own = scope == "execution" and inside
        if not own:
            other = scope == "session" and not inside
            earlier = bench.start("work", sid=bench.open() if other else None)
            await make(bench, earlier, calls)
            bench.recount(earlier)
        eid = bench.start("work")
        if own:
            await make(bench, eid, calls)
        return eid
    if scope == "ancestors":                   # inside: the parent. Outside: a sibling
        mid = bench.start("mid", parent=bench.start("top"))
        if inside:
            await make(bench, mid, calls)
        else:
            sibling = bench.start("leaf", parent=mid)
            await make(bench, sibling, calls)
            bench.recount(sibling)
        return bench.start("leaf", parent=mid)
    if scope == "subtree":                     # inside: its own child. Outside: its parent
        top = bench.start("top")
        if not inside:
            await make(bench, top, calls)
        mid = bench.start("mid", parent=top)
        if inside and calls:
            leaf = bench.start("leaf", parent=mid)
            await make(bench, leaf, calls)
            bench.recount(leaf, "close")
        return mid
    if scope == "stage":                       # inside: this stage. Outside: the stage before
        await round_of(bench, [] if inside else calls, "one")
        await round_of(bench, calls if inside else [], "two")
    else:                                      # cycle. inside: this cycle. Outside: the one before
        await round_of(bench, calls, "one")
        if not inside:
            await round_of(bench, [], "two")
            await round_of(bench, [], "one")
    eid = bench.start("act")
    assert bench.gate.session(bench.sid)["superflow"]["stage"] == "two"
    return eid


async def apply_held(bench, eid, listed, scope, entity: str = "a"):
    refusal = await bench.refused(eid, APPLY, "PREREQ_UNMET", id=entity)
    assert refusal.facts["source"] == {"kind": "rule", "rule": APPLY}
    [entry] = refusal.facts["unmet"]
    assert (sorted(entry["tools"]), entry["scope"]) == (sorted(listed), scope)


def results(tools, count: int, result=GOOD, lead: int = 0) -> list[tuple]:
    """`count` calls with `result`, taking the tools in turn from `lead`."""
    return [(tools[(lead + n) % len(tools)], result) for n in range(count)]


@each_clause
async def test_a_clause_holds_the_apply_until_its_tools_are_called(
        clause, counted, listed, needed, conditional, scope):
    eid = await placed(bench := ruled(clause, scope), scope, [])
    await apply_held(bench, eid, listed, scope)
    # calls of a tool the clause does not name, by list, glob or tag
    eid = await placed(bench := ruled(clause, scope), scope, results([OTHER], needed))
    await apply_held(bench, eid, listed, scope)


@each_clause
async def test_a_clause_is_met_by_any_tool_it_names(
        clause, counted, listed, needed, conditional, scope):
    for lead in range(len(counted)):           # each named tool goes first once
        bench = ruled(clause, scope)
        eid = await placed(bench, scope, results(counted, needed, lead=lead))
        if "gated_call_arg: id" in clause:                     # an entity no result showed
            await apply_held(bench, eid, listed, scope, entity="zz")
        await bench.call(eid, APPLY, id="a")


@each_clause
async def test_a_clause_counts_only_results_that_meet_its_condition(
        clause, counted, listed, needed, conditional, scope):
    bench = ruled(clause, scope)
    eid = await placed(bench, scope, results(counted, needed, BAD))
    if conditional:
        await apply_held(bench, eid, listed, scope)
    else:                                      # no condition: any result counts
        await bench.call(eid, APPLY, id="a")
    if needed > 1:                             # one short, the last one failing
        short = results(counted, needed - 1) + results(counted, 1, BAD, lead=1)
        if conditional:
            eid = await placed(bench := ruled(clause, scope), scope, short)
            await apply_held(bench, eid, listed, scope)
        eid = await placed(bench := ruled(clause, scope), scope, short[:-1])
        await apply_held(bench, eid, listed, scope)


@each_clause
async def test_a_clause_counts_only_results_inside_its_scope(
        clause, counted, listed, needed, conditional, scope):
    bench = ruled(clause, scope)
    eid = await placed(bench, scope, results(counted, needed), inside=False)
    await apply_held(bench, eid, listed, scope)


# ---- An argument binding that ignores case and type (`soft: true`) ------------
# Five clauses covering the pairs of a soft binding with the clause's tools,
# tags, path and scope. The earlier result names the entity "Node-A"; the
# apply names it in another case.

SOFT = "arg_binding: [{required_call_result_path: id, gated_call_arg: id, soft: true}]"
SOFT_EACH = ('arg_binding: [{required_call_result_path: "items.*.id", '
             'gated_call_arg: id, soft: true}]')
SEEN = {"id": "Node-A", "items": [{"id": "Node-A"}, {"id": "Node-B"}]}

# (the clause as written, tools that meet it, the tools its refusal lists, its scope)
SOFT_CLAUSES = {
    "tag, ancestors": (
        "{required_call: tag:reads, %s, scope: ancestors}" % SOFT, READS, READS, "ancestors"),
    "glob, each item, cycle": (
        '{required_calls: ["ops__scan_*"], %s, scope: cycle}' % SOFT_EACH,
        SCANS, ["ops__scan_*"], "cycle"),
    "list, session": (
        "{required_calls: [ops__probe, ops__check], %s, scope: session}" % SOFT,
        PROBES, PROBES, "session"),
    "one tool, stage": (
        "{required_calls: [ops__probe], %s, scope: stage}" % SOFT,
        ["ops__probe"], ["ops__probe"], "stage"),
    "list+tag, subtree": (
        "{required_calls: [ops__probe, ops__check, tag:reads], %s, scope: subtree}" % SOFT,
        PROBES + READS, PROBES + READS, "subtree"),
}
each_soft = pytest.mark.parametrize(
    "clause,meets,listed,scope", list(SOFT_CLAUSES.values()), ids=list(SOFT_CLAUSES))


@each_soft
async def test_a_soft_match_takes_the_entity_in_another_case_inside_its_scope(
        clause, meets, listed, scope):
    bench = ruled(clause, scope)
    eid = await placed(bench, scope, results(meets, 1, SEEN))
    # not the entity that was seen, however it is written
    await apply_held(bench, eid, listed, scope, entity="node-c")
    # the entity that was seen, written in another case
    await bench.call(eid, APPLY, id="node-a")


@each_soft
async def test_a_soft_match_is_not_met_from_outside_its_scope(
        clause, meets, listed, scope):
    bench = ruled(clause, scope)
    eid = await placed(bench, scope, results(meets, 1, SEEN), inside=False)
    for entity in ("node-a", "Node-A"):
        await apply_held(bench, eid, listed, scope, entity=entity)


@each_soft
async def test_without_soft_match_the_same_clause_is_exact(
        clause, meets, listed, scope):
    bench = ruled(clause.replace(", soft: true", ""), scope)
    eid = await placed(bench, scope, results(meets, 1, SEEN))
    await apply_held(bench, eid, listed, scope, entity="node-a")
    await bench.call(eid, APPLY, id="Node-A")



# ---- A clause of several lines: every line on the SAME result -----------------
# Seventy-four clauses covering the pairs of a clause's
# two sections (`arg_binding`, `result_checks`) with each other and with its
# calls, count, scope and `any_result`. Each is checked the same way: results
# that each fail ONE of its lines leave the apply held, although between
# them every line holds somewhere; results that meet every line at once let
# it through; and the same results outside its scope do not.

WHOLE = {"id": "a", "region": "eu", "state": "ready", "owner": "kim",
         "labels": ["reviewed"], "items": [{"id": "a", "state": "ready"}],
         "s1": {"state": "ready"}, "parent": None,
         "summary": "approved by kim",
         "parts": [{"ok": True, "pieces": [{"ok": True}]}]}


def _without(key):
    return lambda r: {k: v for k, v in r.items() if k != key}


def _with(key, value):
    return lambda r: {**r, key: value}


# a line as written, and what makes a result fail that line alone
BIND_ID = ("{required_call_result_path: id, gated_call_arg: id}", _with("id", "b"))
BIND_SOFT = ("{required_call_result_path: id, gated_call_arg: id, soft: true}",
             _with("id", "b"))
BIND_REGION = ("{required_call_result_path: region, gated_call_arg: region}",
               _with("region", "us"))
BIND_ITEM = ('{required_call_result_path: "items.*.id", gated_call_arg: id}',
             _with("items", [{"id": "b", "state": "ready"}]))
HAS_OWNER = ("{required_call_result_path: owner}", _without("owner"))
IS_READY = ("{required_call_result_path: state, equals: ready}",
            _with("state", "pending"))
IS_REVIEWED = ("{required_call_result_path: labels, has_item: reviewed}",
               _with("labels", ["draft"]))
ITEM_READY = ('{required_call_result_path: "items.*.state", equals: ready}',
              _with("items", [{"id": "a", "state": "pending"}]))

# the key is filled from the apply's `slot` argument
SLOT_READY = ('{required_call_result_path: "{slot}.state", equals: ready}',
              _with("s1", {"state": "pending"}))

# the value is there and is null; and nothing is there at all
NO_PARENT = ("{required_call_result_path: parent, equals: null}",
             _with("parent", "p"))
NO_LOCK = ("{required_call_result_path: lock, exists: false}",
           _with("lock", "held"))

SAYS_APPROVED = ("{required_call_result_path: summary, has_text: approved}",
                 _with("summary", "pending"))

BINDINGS = {"none": [], "exact": [BIND_ID], "soft": [BIND_SOFT],
            "each item": [BIND_ITEM], "two": [BIND_ID, BIND_REGION]}
CHECKS = {"none": [], "present": [HAS_OWNER], "equals": [IS_READY],
          "has_item": [IS_REVIEWED], "each item": [ITEM_READY],
          "by key": [SLOT_READY], "two": [IS_READY, HAS_OWNER],
          "null": [NO_PARENT], "absent": [NO_LOCK],
          "has_text": [SAYS_APPROVED]}
# Where the records are: the result is one record; or it holds a list of
# them at `items`; or it is itself the list.
COLLECTIONS = {"none": ("", lambda records: records[0]),
               "named": ("one_entry_of: items, ", lambda records: {"items": records}),
               "result": ("one_entry_of_result: true, ", lambda records: records)}
# A collection inside each entry (`within_that_entry`), one level down or
# two, and what makes an entry fail it alone: the part, or the piece, that
# is ok is in another entry.
NESTED = {
    1: ("within_that_entry: {one_entry_of: parts, result_checks: "
        "[{required_call_result_path: ok, equals: true}]}",
        _with("parts", [{"ok": False, "pieces": [{"ok": True}]}])),
    2: ("within_that_entry: {one_entry_of: parts, within_that_entry: "
        "{one_entry_of: pieces, result_checks: "
        "[{required_call_result_path: ok, equals: true}]}}",
        _with("parts", [{"ok": True, "pieces": [{"ok": False}]}])),
}
CALLS = {"one": ("[ops__probe]", ["ops__probe"]),
         "several": ("[ops__probe, ops__check]", PROBES),
         "glob": ('["ops__scan_*"]', SCANS)}

# (calls, results needed, binding lines, check lines, any_result, scope,
#  and where the records are: one per result unless said)
LINED = [
    ("several", 2, "two", "two", True, "session"),
    ("glob", 2, "soft", "present", True, "cycle"),
    ("glob", 2, "two", "has_item", True, "ancestors"),
    ("one", 1, "exact", "two", True, "subtree"),
    ("several", 1, "two", "present", True, "stage"),
    ("glob", 1, "none", "two", False, "execution"),
    ("several", 1, "exact", "has_item", False, "session"),
    ("several", 2, "each item", "none", False, "session"),
    ("one", 1, "exact", "present", False, "session"),
    ("one", 1, "soft", "has_item", False, "subtree"),
    ("one", 1, "soft", "two", False, "ancestors"),
    ("one", 1, "two", "present", False, "subtree"),
    ("one", 1, "two", "equals", False, "cycle"),
    ("one", 1, "none", "present", False, "ancestors"),
    ("one", 1, "none", "has_item", False, "stage"),
    ("one", 1, "none", "has_item", False, "cycle"),
    ("one", 1, "none", "each item", True, "execution"),
    ("one", 1, "none", "two", False, "stage"),
    ("one", 1, "none", "two", False, "cycle"),
    ("one", 1, "soft", "equals", False, "execution"),
    ("one", 1, "each item", "none", False, "ancestors"),
    ("one", 1, "each item", "none", False, "subtree"),
    ("one", 1, "each item", "none", False, "stage"),
    # one entry of a collection, and a key filled from an argument
    ("several", 2, "none", "present", True, "session", "result"),
    ("several", 1, "none", "present", True, "session", "named"),
    ("several", 2, "exact", "by key", True, "session"),
    ("glob", 1, "soft", "none", False, "ancestors", "named"),
    ("glob", 1, "exact", "none", False, "ancestors", "result"),
    ("one", 1, "soft", "has_item", False, "subtree", "result"),
    ("glob", 1, "soft", "by key", False, "ancestors"),
    ("one", 1, "two", "by key", False, "subtree"),
    ("one", 1, "none", "has_item", False, "subtree", "named"),
    ("one", 1, "none", "two", False, "stage", "named"),
    ("one", 1, "none", "two", False, "stage", "result"),
    ("one", 1, "none", "by key", False, "stage"),
    ("one", 1, "none", "by key", False, "cycle"),
    ("one", 1, "none", "present", False, "cycle", "named"),
    ("one", 1, "none", "present", False, "cycle", "result"),
    ("one", 1, "exact", "by key", False, "execution", "named"),
    ("one", 1, "none", "by key", False, "execution", "result"),
    # a value that is null, and a path with nothing at it
    ("several", 2, "exact", "absent", True, "session", "named"),
    ("several", 2, "soft", "null", True, "session", "result"),
    ("glob", 1, "soft", "absent", False, "ancestors", "result"),
    ("glob", 1, "two", "null", False, "ancestors"),
    ("one", 1, "two", "absent", False, "subtree"),
    ("one", 1, "none", "null", False, "subtree"),
    ("one", 1, "none", "null", False, "stage"),
    ("one", 1, "none", "null", False, "cycle"),
    ("one", 1, "none", "absent", False, "stage"),
    ("one", 1, "none", "absent", False, "cycle"),
    # text that holds a given text
    ("several", 2, "exact", "has_text", True, "session", "named"),
    ("glob", 1, "soft", "has_text", False, "ancestors", "result"),
    ("one", 1, "two", "has_text", False, "subtree"),
    ("one", 1, "none", "has_text", False, "stage"),
    ("one", 1, "none", "has_text", False, "cycle"),
    # how recent the evidence must be
    ("several", 2, "exact", "none", True, "ancestors", "named", "ever"),
    ("several", 1, "soft", "present", True, "ancestors", "named", "last_mutation"),
    ("glob", 1, "soft", "present", False, "subtree", "result", "ever"),
    ("glob", 1, "two", "has_item", False, "subtree", "result", "last_mutation"),
    ("one", 1, "two", "has_item", False, "stage", "none", "ever"),
    ("one", 1, "none", "has_text", False, "stage", "none", "last_mutation"),
    ("one", 1, "none", "has_text", False, "cycle", "none", "ever"),
    ("one", 1, "none", "each item", False, "cycle", "none", "last_mutation"),
    ("one", 1, "none", "each item", False, "execution", "none", "ever"),
    ("one", 1, "none", "null", False, "execution", "none", "last_mutation"),
    ("one", 1, "none", "null", False, "execution", "none", "ever"),
    ("one", 1, "none", "absent", False, "execution", "none", "last_mutation"),
    ("one", 1, "none", "absent", False, "execution", "none", "ever"),
    ("one", 1, "none", "by key", False, "execution", "none", "last_mutation"),
    ("one", 1, "none", "by key", False, "execution", "none", "ever"),
    ("one", 1, "none", "two", False, "execution", "none", "last_mutation"),
    ("one", 1, "none", "two", False, "execution", "none", "ever"),
    ("one", 1, "each item", "none", False, "execution", "none", "last_mutation"),
    ("one", 1, "each item", "none", False, "execution", "none", "ever"),
    # a collection inside each entry, one level down and two
    ("several", 2, "soft", "absent", True, "session", "result", "ever", 1),
    ("glob", 1, "two", "by key", False, "ancestors", "named", "last_mutation", 1),
    ("one", 1, "none", "equals", False, "cycle", "result", None, 1),
    ("one", 1, "none", "has_item", False, "stage", "named", None, 1),
    ("one", 1, "none", "has_text", False, "subtree", "named", None, 1),
    ("one", 1, "exact", "null", False, "execution", "named", None, 1),
    ("one", 1, "exact", "present", False, "execution", "named", None, 1),
    ("one", 1, "exact", "two", False, "execution", "named", None, 1),
    ("several", 2, "soft", "absent", True, "session", "result", "ever", 2),
    ("glob", 1, "two", "by key", False, "ancestors", "named", "last_mutation", 2),
    ("one", 1, "none", "equals", False, "cycle", "result", None, 2),
    ("one", 1, "none", "has_item", False, "stage", "named", None, 2),
    ("one", 1, "none", "has_text", False, "subtree", "named", None, 2),
    ("one", 1, "exact", "null", False, "execution", "named", None, 2),
    ("one", 1, "exact", "present", False, "execution", "named", None, 2),
    ("one", 1, "exact", "two", False, "execution", "named", None, 2),
]
each_lined = pytest.mark.parametrize(
    "spec", LINED,
    ids=[", ".join(f"{word} {value}" for word, value in zip(
        ("calls", "needs", "binds", "checks", "any_result", "scope", "in",
         "since", "nested"), spec))
        for spec in LINED])


class Lined:
    """One of the clauses above, as a rule on ops__apply."""

    def __init__(self, calls, needed, binding, checks, any_result, scope,
                 collection="none", since=None, nested=0):
        written, self.tools = CALLS[calls]
        self.needed, self.scope, self.since = needed, scope, since
        self.lines = BINDINGS[binding] + CHECKS[checks]
        named, self.holding = COLLECTIONS[collection]
        parts = [f"required_calls: {written}", f"min_count: {needed}",
                 f"{named}scope: {scope}"]
        if since:
            parts.append(f"since: {since}")
        if BINDINGS[binding]:
            parts.append("arg_binding: [%s]" % ", ".join(
                line for line, _ in BINDINGS[binding]))
        if CHECKS[checks]:
            parts.append("result_checks: [%s]" % ", ".join(
                line for line, _ in CHECKS[checks]))
        if nested:
            written_inner, spoil = NESTED[nested]
            parts.append(written_inner)
            self.lines = self.lines + [(written_inner, spoil)]
        clause = "{%s}" % ", ".join(parts)
        if any_result:
            # `any_result` loads only beside another clause on the same call.
            # That one asks for a result with an id, which every result here has.
            clause = clause[:-1] + ", any_result: true}\n      - " + (
                "{required_calls: %s, %sscope: %s, result_checks: "
                "[{required_call_result_path: id}]}" % (written, named, scope))
        self.clause = clause
        # what the apply sends: the entity as the result names it, or, where
        # the binding is soft, the same entity in another case
        self.args = {"id": "A" if binding == "soft" else "a", "region": "eu",
                     "slot": "s1"}

    def bench(self) -> Bench:
        return ruled(self.clause, self.scope)

    def whole(self, count: int) -> list[tuple]:
        return results(self.tools, count, self.holding([WHOLE]))

    def one_line_short(self) -> list[tuple]:
        """A record for each line, failing that line and no other: each in
        a result of its own, or, where the clause names a collection, all
        of them as the entries of ONE result."""
        spoiled = [spoil(WHOLE) for _, spoil in self.lines]
        if self.holding([WHOLE]) is not WHOLE:
            return [(self.tools[0], self.holding(spoiled))]
        return [(self.tools[n % len(self.tools)], record)
                for n, record in enumerate(spoiled)]

    async def held(self, bench, eid, **changed):
        await bench.refused(eid, APPLY, "PREREQ_UNMET", **{**self.args, **changed})


@each_lined
async def test_results_that_each_miss_one_line_do_not_add_up(spec):
    lined = Lined(*spec)
    # every line holds on some result, and no result has them all; with a
    # count above one, there is also one result short that does
    short = lined.one_line_short() + lined.whole(lined.needed - 1)
    eid = await placed(bench := lined.bench(), lined.scope, short)
    await lined.held(bench, eid)


@each_lined
async def test_results_that_meet_every_line_let_the_apply_through(spec):
    lined = Lined(*spec)
    calls = lined.one_line_short() + lined.whole(lined.needed)
    eid = await placed(bench := lined.bench(), lined.scope, calls)
    if "gated_call_arg: id" in lined.clause:       # an entity no result showed
        await lined.held(bench, eid, id="zz")
    if "gated_call_arg: region" in lined.clause:   # in a region no result showed
        await lined.held(bench, eid, region="zz")
    if "{slot}" in lined.clause:                   # a key no result had
        await lined.held(bench, eid, slot="zz")
    await bench.call(eid, APPLY, **lined.args)


@each_lined
async def test_lines_are_met_only_by_results_inside_the_clause_s_scope(spec):
    lined = Lined(*spec)
    eid = await placed(bench := lined.bench(), lined.scope,
                       lined.whole(lined.needed), inside=False)
    await lined.held(bench, eid)


@pytest.mark.parametrize("spec", [s for s in LINED if len(s) == 8 and s[5] == "execution"],
                         ids=lambda s: ", ".join(str(v) for v in s))
async def test_a_change_after_the_reading(spec):
    """`since: last_mutation` stops counting the reading; `since: ever` does
    not. (For the clauses above at other scopes, `since` is exercised with
    no change in between; tests/test_since.py covers what a change does.)"""
    lined = Lined(*spec)
    eid = await placed(bench := lined.bench(), lined.scope, lined.whole(lined.needed))
    await bench.call(eid, CHANGE)
    if lined.since == "ever":
        await bench.call(eid, APPLY, **lined.args)
    else:
        await lined.held(bench, eid)
        await make(bench, eid, [(tool, result) for tool, result in lined.whole(lined.needed)])
        await bench.call(eid, APPLY, **lined.args)


async def test_an_optional_step_with_room_to_spare_and_two_requirements():
    """A step that may be skipped (`min_calls: 0`), allows more calls than
    it needs, and has two requirements of which one binds an argument."""
    bench = Bench("""
patterns:
  - name: work
    steps:
      - {tools: [ops__seed]}
      - tools: [ops__apply]
        min_calls: 0
        max_calls: 2
        requires:
          - ops__seed
          - required_call: ops__seed
            arg_binding: [{required_call_result_path: group, gated_call_arg: group}]
      - {tools: [ops__close]}
""")
    eid = bench.start("work")
    await bench.call(eid, "ops__seed", {"group": "g"})
    await bench.refused(eid, "ops__apply", "PREREQ_UNMET", group="other")
    await bench.call(eid, "ops__apply", group="g")
    await bench.call(eid, "ops__apply", group="g", again=True)
    await bench.refused(eid, "ops__apply", "STEP_EXHAUSTED", group="g", third=True)
    await bench.call(eid, "ops__close")
    assert bench.recount(eid, "close").ok
