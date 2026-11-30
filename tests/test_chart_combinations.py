"""Tranche 6 of the permutation plan (notes/PERMUTATION-TEST-PLAN.md, section
6): what no chart case exercises: the SESSION_LIMIT refusal, and the step
combinations no other test ran."""

import pytest

from chart_bench import Bench, held_by_step
from tmspl.gate import succeeded

LOOK = "ops__look"


def limited(limit: int) -> str:
    return f"""
max_executions_per_session: {limit}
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
    "state": "{tool: ops__survey, return: {path: state, equals: ready}}",
    "id": "{tool: ops__inspect, return: {path: id}, arg_to_match_return: id}",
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
        '{tools: ["ops__apply_*"], tags: [changes], max_calls: 1, %s}' % requires("id"),
        GLOBBED + TAGGED, "ops__restart", 1, 1, ["id"]),
    "list+tag, exactly two, two plain": (
        "{tools: [ops__apply, ops__restart], tags: [changes], min_calls: 2, "
        "max_calls: 2, %s}" % requires("called", "state"),
        LISTED + TAGGED, "ops__apply_one", 2, 2, ["called", "state"]),
    "glob+tag, one or more, one plain": (
        '{tools: ["ops__apply_*"], tags: [changes], min_calls: 1, %s}' % requires("called"),
        GLOBBED + TAGGED, "ops__restart", 1, None, ["called"]),
    "glob+tag, exactly two, plain and binding": (
        '{tools: ["ops__apply_*"], tags: [changes], min_calls: 2, max_calls: 2, %s}'
        % requires("state", "id"),
        GLOBBED + TAGGED, "ops__restart", 2, 2, ["id", "state"]),
    "tag only, none to one, two plain": (
        "{tags: [changes], min_calls: 0, max_calls: 1, %s}" % requires("called", "state"),
        TAGGED, "ops__apply", 0, 1, ["called", "state"]),
    "tag only, one or more, a binding": (
        "{tags: [changes], min_calls: 1, %s}" % requires("id"),
        TAGGED, "ops__apply", 1, None, ["id"]),
    "tag only, one or more, plain and binding": (
        "{tags: [changes], min_calls: 1, %s}" % requires("state", "id"),
        TAGGED, "ops__apply", 1, None, ["id", "state"]),
    "tag only, two or more, one plain": (
        "{tags: [changes], min_calls: 2, %s}" % requires("called"),
        TAGGED, "ops__apply", 2, None, ["called"]),
    "one tool+tag, one or more, two plain": (
        "{tools: [ops__apply], tags: [changes], min_calls: 1, %s}"
        % requires("called", "state"),
        ["ops__apply"] + TAGGED, "ops__restart", 1, None, ["called", "state"]),
    "tag only, two or more, a binding": (
        "{tags: [changes], min_calls: 2, %s}" % requires("id"),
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
  allowlist: ["https://checks.example/*"]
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
        "{tags: [changes], min_calls: 2, max_calls: 2, %s, %s}" % (requires("called"), BOTH),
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
        "{tags: [changes], %s, %s}" % (requires("state", "id"), BOTH),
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


# ---- A requires clause: which tools, how many, what result, and where --------
# Seventeen clauses covering the pairs of clause fields no other test ran,
# most of them clauses that name their tools by tag. Each is the one clause
# of a rule on ops__apply, and is checked for every field it sets: a call
# of a tool it does not name, a result that fails its condition, too few
# results, and results outside its scope each leave the apply held.
# (`arg_to_match_return` together with `equals`, `contains` or a `min_count`
# above one does not load; tests/test_requires_format.py shows that.)

APPLY, OTHER = "ops__apply", "ops__other"
READS = ["ops__inspect", "ops__list"]                 # what the tag names
PROBES = ["ops__probe", "ops__check"]
SCANS = ["ops__scan_a", "ops__scan_b"]                # what "ops__scan_*" takes
EVIDENCE = "[%s]" % ", ".join(READS + PROBES + SCANS + [OTHER])

# A result that meets every condition the clauses below set, and one that
# meets none of them.
GOOD = {"id": "a", "state": "ready",
        "items": [{"labels": ["draft"]}, {"labels": ["reviewed"]}]}
BAD = {"id": "b", "state": "pending", "items": [{"labels": ["draft"]}]}

LABELLED = 'return: {path: "items.*.labels", contains: reviewed}'
READY = "return: {path: state, equals: ready}"
BOUND = "return: {path: id}, arg_to_match_return: id"

# (the clause as written, the tools whose calls count, the tools the
# refusal lists, how many results it needs, whether it sets a condition on
# the result, its scope)
CLAUSES = {
    "tag, two, labelled, ancestors": (
        "{tags: [reads], min_count: 2, %s, scope: ancestors}" % LABELLED,
        READS, READS, 2, True, "ancestors"),
    "list+tag, two, ready, subtree": (
        "{tools: [ops__probe, ops__check], tags: [reads], min_count: 2, %s, "
        "scope: subtree}" % READY,
        PROBES + READS, PROBES + READS, 2, True, "subtree"),
    "glob+tag, two, labelled, stage": (
        '{tools: ["ops__scan_*"], tags: [reads], min_count: 2, %s, scope: stage}' % LABELLED,
        SCANS + READS, ["ops__scan_*"] + READS, 2, True, "stage"),
    "tag, bound, execution": (
        "{tags: [reads], %s}" % BOUND, READS, READS, 1, True, "execution"),
    "list+tag, two, labelled, cycle": (
        "{tools: [ops__probe, ops__check], tags: [reads], min_count: 2, %s, "
        "scope: cycle}" % LABELLED,
        PROBES + READS, PROBES + READS, 2, True, "cycle"),
    "tag, two, session": (
        "{tags: [reads], min_count: 2, scope: session}", READS, READS, 2, False, "session"),
    "tag, labelled, subtree": (
        "{tags: [reads], %s, scope: subtree}" % LABELLED, READS, READS, 1, True, "subtree"),
    "one tool+tag, labelled, session": (
        "{tools: [ops__probe], tags: [reads], %s, scope: session}" % LABELLED,
        ["ops__probe"] + READS, ["ops__probe"] + READS, 1, True, "session"),
    "tag, ready, stage": (
        "{tags: [reads], %s, scope: stage}" % READY, READS, READS, 1, True, "stage"),
    "list, ancestors": (
        "{tools: [ops__probe, ops__check], scope: ancestors}",
        PROBES, PROBES, 1, False, "ancestors"),
    "glob, ancestors": (
        '{tools: ["ops__scan_*"], scope: ancestors}',
        SCANS, ["ops__scan_*"], 1, False, "ancestors"),
    "glob, bound, subtree": (
        '{tools: ["ops__scan_*"], %s, scope: subtree}' % BOUND,
        SCANS, ["ops__scan_*"], 1, True, "subtree"),
    "tag, cycle": (
        "{tags: [reads], scope: cycle}", READS, READS, 1, False, "cycle"),
    "list, stage": (
        "{tools: [ops__probe, ops__check], scope: stage}",
        PROBES, PROBES, 1, False, "stage"),
    "list, session": (
        "{tools: [ops__probe, ops__check], scope: session}",
        PROBES, PROBES, 1, False, "session"),
    "glob, cycle": (
        '{tools: ["ops__scan_*"], scope: cycle}', SCANS, ["ops__scan_*"], 1, False, "cycle"),
    "glob, session": (
        '{tools: ["ops__scan_*"], scope: session}',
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
        if "arg_to_match_return: id" in clause:                # an entity no result showed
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
