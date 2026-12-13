"""Other policy constructs, first half: sections D01 to D06 of the permutation
chart, each on the chart's own policy fragment (completed only with what
makes it run). Each test names the chart case it covers
(tests/permutations/chart.yaml)."""

import pytest
from pydantic import ValidationError

from chart_bench import Bench, held_by_step
from tmspl.load import parse_policy_text
from tmspl.model import PolicyError

INSPECT, APPLY = "ops__inspect", "ops__apply"


# ---- D01. two steps accept the same tool -------------------------------------

def d01(first_step: str) -> str:
    return f"""
tags:
  reads: [ops__inspect, "ops__list_*"]
patterns:
  - name: survey
    steps:
      - {first_step}
      - {{tools: [ops__inspect, ops__close], min_calls: 1}}
"""
# (ops__close is added to the chart's second step: a tool only that step
# takes, so the first step's minimum can be seen to hold it back.)


async def landings(bench, eid, calls: int) -> list[str]:
    """Which step each of `calls` successive inspects was let through at."""
    return [(await bench.call(eid, INSPECT, n=n)).status["step"]
            for n in range(calls)]


@pytest.mark.covers("D01.1")
async def test_a_shared_tool_goes_to_the_second_step_once_the_first_is_full():
    bench = Bench(d01("{tools: [tag:reads], min_calls: 0, max_calls: 1}"))
    eid = bench.start("survey")
    assert await landings(bench, eid, 2) == ["1/2", "2/2"]
    # a tool only the first step takes is now behind
    refusal = await bench.refused(eid, "ops__list_alerts", "STEP_PASSED")
    assert refusal.facts["source"]["index"] == 1


@pytest.mark.covers("D01.2")
@pytest.mark.parametrize("bounds,lands", [
    ("min_calls: 0, max_calls: 1", ["1/2", "2/2", "2/2"]),          # optional
    ("min_calls: 1, max_calls: 1", ["1/2", "2/2", "2/2"]),          # exactly once
    ("min_calls: 2, max_calls: 2", ["1/2", "1/2", "2/2"]),          # exactly twice
    ("min_calls: 1, max_calls: 3", ["1/2", "1/2", "1/2", "2/2"]),   # a range
    ("min_calls: 1", ["1/2", "1/2", "1/2", "1/2", "1/2"]),          # no maximum
], ids=["0-1", "1-1", "2-2", "1-3", "open"])
async def test_the_first_step_s_bounds_decide_where_a_shared_tool_lands(bounds, lands):
    bench = Bench(d01("{tools: [tag:reads], %s}" % bounds))
    eid = bench.start("survey")
    assert await landings(bench, eid, len(lands)) == lands
    # the pattern is satisfied only if the second step got its one call
    assert bench.recount(eid)["pattern_satisfied"] is ("2/2" in lands)


@pytest.mark.covers("D01.2")
@pytest.mark.parametrize("bounds,needed", [
    ("min_calls: 0, max_calls: 1", 0), ("min_calls: 1, max_calls: 1", 1),
    ("min_calls: 2, max_calls: 2", 2), ("min_calls: 1, max_calls: 3", 1),
    ("min_calls: 1", 1),
], ids=["0-1", "1-1", "2-2", "1-3", "open"])
async def test_the_first_step_s_minimum_holds_the_second_step_back(bounds, needed):
    bench = Bench(d01("{tools: [tag:reads], %s}" % bounds))
    eid = bench.start("survey")
    for made in range(needed):                 # each call still short of the minimum
        assert held_by_step(await bench.refused(eid, "ops__close", "STEP_UNMET"), 1)
        await bench.call(eid, INSPECT, n=made)
    done = await bench.call(eid, "ops__close")
    assert done.status["step"] == "2/2"


@pytest.mark.covers("D01.2")
@pytest.mark.parametrize("tools", [
    "tools: [ops__inspect, ops__list_alerts]", "tools: [tag:reads]", 'tools: ["ops__*"]',
], ids=["literal", "tag", "glob"])
async def test_literal_tools_tags_and_globs_place_a_shared_tool_alike(tools):
    bench = Bench(d01("{%s, min_calls: 0, max_calls: 1}" % tools))
    eid = bench.start("survey")
    assert await landings(bench, eid, 2) == ["1/2", "2/2"]
    await bench.refused(eid, "ops__list_alerts", "STEP_PASSED")


@pytest.mark.covers("D01.2")
@pytest.mark.parametrize("first_step", [
    "{tools: []}",
    "{tools: [tag:no-such-tag]}",
    "{tools: [tag:reads], min_calls: 3, max_calls: 2}",
], ids=["empty tools", "unknown tag", "inverted bounds"])
def test_a_malformed_first_step_does_not_load(first_step):
    parse_policy_text(d01("{tools: [tag:reads], min_calls: 0, max_calls: 1}"))   # the base loads
    with pytest.raises((PolicyError, ValidationError)):
        parse_policy_text(d01(first_step))


# ---- D02. count only results that satisfy the evidence clause ----------------

D02 = """
patterns:
  - name: work
    steps:
      - tools: [ops__inspect, ops__apply]
rules:
  ops__apply:
    requires:
      - {required_call: ops__inspect, min_count: 2}
      - {required_call: ops__inspect, result_checks: [{required_call_result_path: items.*.state, equals: ready}]}
      - {required_call: ops__inspect, result_checks: [{required_call_result_path: labels, has_item: reviewed}]}
      - {required_call: ops__inspect, result_checks: [{required_call_result_path: owner}]}
      # Five separate facts on one call, each met or unmet by itself. One of
      # them binds an argument, so the policy has to say that a different
      # result may meet it: without `any_result` this does not load.
      - {required_call: ops__inspect, arg_binding: [{required_call_result_path: items.*.id, gated_call_arg: id}], any_result: true}
"""
GOOD = {"items": [{"id": "a", "state": "ready"}], "labels": ["reviewed"],
        "owner": "sam"}
# Each clause, by words its description is sure to hold.
CLAUSES = {"count": "2 prior successful calls", "state": "items.*.state ==",
           "labels": "in the list at labels", "owner": "the path 'owner'",
           "id": "argument 'id'"}


def unmet_clauses(refusal) -> list[str]:
    """Which of the five clauses a refusal lists, each named once. All five
    are the rule's, on ops__inspect, at execution scope; what tells them
    apart is the description each carries."""
    rule = {"kind": "rule", "rule": APPLY}
    assert refusal.facts["source"] == rule
    found = []
    for entry in refusal.facts["unmet"]:
        assert (entry["source"], entry["tools"], entry["scope"]) == (
            rule, [INSPECT], "execution")
        [name] = [n for n, words in CLAUSES.items() if words in entry["requires"]]
        found.append(name)
    assert len(found) == len(set(found))
    return sorted(found)


@pytest.mark.covers("D02.1")
@pytest.mark.parametrize("reads,unmet", [
    (0, ["count", "id", "labels", "owner", "state"]),
    (1, ["count"]),
], ids=["no read", "one read"])
async def test_too_few_qualifying_reads_hold_the_apply(reads, unmet):
    bench = Bench(D02)
    eid = bench.start("work")
    for n in range(reads):
        await bench.call(eid, INSPECT, GOOD, n=n)
    held = await bench.refused(eid, APPLY, "PREREQ_UNMET", id="a")
    assert unmet_clauses(held) == unmet


@pytest.mark.covers("D02.1")
@pytest.mark.parametrize("fault,result,apply_id", [
    ("owner", {k: v for k, v in GOOD.items() if k != "owner"}, "a"),     # a path left out
    ("state", {**GOOD, "items": [{"id": "a", "state": "pending"}]}, "a"),  # a value changed
    ("labels", {**GOOD, "labels": []}, "a"),                              # an empty collection
    ("labels", {**GOOD, "labels": ["draft"]}, "a"),                       # one without the value
    ("id", GOOD, "never-seen"),                                           # an unobserved id
])
async def test_one_fault_leaves_only_its_own_clause_unmet(fault, result, apply_id):
    bench = Bench(D02)
    eid = bench.start("work")
    for n in range(2):                         # two reads, so the count is met
        await bench.call(eid, INSPECT, result, n=n)
    held = await bench.refused(eid, APPLY, "PREREQ_UNMET", id=apply_id)
    assert unmet_clauses(held) == [fault]


@pytest.mark.covers("D02.1")
async def test_a_failed_read_does_not_count_toward_the_two():
    from tmspl.gate import CallContext, failed
    bench = Bench(D02)
    eid = bench.start("work")
    await bench.call(eid, INSPECT, GOOD, n=1)
    begun = bench.gate.begin_call(INSPECT, {"n": 2}, CallContext(eid, "r"))
    done = await bench.gate.finish_call(begun, failed("down"))
    assert done.outcome == "failed" and done.refusal is None
    held = await bench.refused(eid, APPLY, "PREREQ_UNMET", id="a")
    assert unmet_clauses(held) == ["count"]


@pytest.mark.covers("D02.1", "D02.2")
async def test_two_reads_with_evidence_for_every_clause_allow_the_apply():
    bench = Bench(D02)
    eid = bench.start("work")
    for n in range(2):
        await bench.call(eid, INSPECT, GOOD, n=n)
    await bench.call(eid, APPLY, id="a")


# Scopes. Three clause shapes (was called; a value; a binding), each looked
# for at each scope, with the evidence just inside and just outside it.

SHAPES = {
    "called": "{required_call: ops__inspect, scope: %s}",
    "value": ("{required_call: ops__inspect, result_checks: "
              "[{required_call_result_path: state, equals: ready}], scope: %s}"),
    "binding": ("{required_call: ops__inspect, arg_binding: "
                "[{required_call_result_path: id, gated_call_arg: id}], scope: %s}"),
}
SEEN = {"state": "ready", "id": "a"}           # what every inspect returns
each_shape = pytest.mark.parametrize("shape", list(SHAPES))


def scoped(scope: str, shape: str, patterns: str, rest: str = "") -> str:
    return f"""
patterns:
{patterns}
rules:
  ops__apply:
    requires: [{SHAPES[shape] % scope}]
{rest}"""


FLAT = """\
  - name: work
    steps:
      - tools: [ops__inspect, ops__apply]
"""
LOOPED = """\
  - name: top
    steps:
      - {tools: [ops__inspect], min_calls: 0}
      - {loop: {patterns: [mid]}, min_calls: 0}
      - {tools: [ops__apply], min_calls: 0}
  - name: mid
    steps:
      - {tools: [ops__inspect], min_calls: 0}
      - {loop: {patterns: [leaf]}, min_calls: 0}
      - {tools: [ops__apply], min_calls: 0}
  - name: leaf
    steps:
      - tools: [ops__inspect, ops__apply]
"""
STAGED = """\
  - {name: look, steps: [{tools: [ops__inspect]}]}
  - {name: idle, steps: [{tools: [ops__noop]}]}
  - {name: act, steps: [{tools: [ops__apply]}]}
"""
TWO_STAGES = """
superflows:
  - name: round
    stages:
      - {name: one, patterns: [look, idle], next: [two]}
      - {name: two, patterns: [look, idle, act], next: [one]}
"""


async def inspect(bench, eid):
    await bench.call(eid, INSPECT, SEEN)


async def applies(bench, eid):
    await bench.call(eid, APPLY, id="a")


async def held_at(bench, eid, scope: str):
    held = await bench.refused(eid, APPLY, "PREREQ_UNMET", id="a")
    [entry] = held.facts["unmet"]
    assert (entry["scope"], entry["tools"]) == (scope, [INSPECT])
    assert held.facts["source"] == {"kind": "rule", "rule": APPLY}


@pytest.mark.covers("D02.2")
@each_shape
@pytest.mark.parametrize("scope,where,inside", [
    ("execution", "this execution", True),
    ("execution", "an earlier execution", False),
    ("session", "an earlier execution", True),
    ("session", "another session", False),
    # outside a superflow, stage and cycle mean the session
    ("stage", "an earlier execution", True), ("stage", "another session", False),
    ("cycle", "an earlier execution", True), ("cycle", "another session", False),
])
async def test_execution_and_session_scope(shape, scope, where, inside):
    bench = Bench(scoped(scope, shape, FLAT))
    if where != "this execution":
        sid = bench.open() if where == "another session" else bench.sid
        earlier = bench.start("work", sid=sid)
        await inspect(bench, earlier)
        bench.recount(earlier)
    eid = bench.start("work")
    if where == "this execution":
        await inspect(bench, eid)
    if inside:
        await applies(bench, eid)
    else:
        await held_at(bench, eid, scope)


@pytest.mark.covers("D02.2")
@each_shape
@pytest.mark.parametrize("where,inside", [("its parent", True), ("its grandparent", True),
                                          ("a sibling", False)])
async def test_ancestors_scope(shape, where, inside):
    bench = Bench(scoped("ancestors", shape, LOOPED))
    top = bench.start("top")
    if where == "its grandparent":
        await inspect(bench, top)
    mid = bench.start("mid", parent=top)
    if where == "its parent":
        await inspect(bench, mid)
    if where == "a sibling":                   # an earlier iteration of the same loop
        sibling = bench.start("leaf", parent=mid)
        await inspect(bench, sibling)
        bench.recount(sibling)
    leaf = bench.start("leaf", parent=mid)
    if inside:
        await applies(bench, leaf)
    else:
        await held_at(bench, leaf, "ancestors")


@pytest.mark.covers("D02.2")
@each_shape
@pytest.mark.parametrize("where,inside", [("its own child", True), ("its parent", False),
                                          ("an earlier execution", False)])
async def test_subtree_scope(shape, where, inside):
    bench = Bench(scoped("subtree", shape, LOOPED))
    if where == "an earlier execution":
        earlier = bench.start("top")
        await inspect(bench, earlier)
        bench.recount(earlier)
    top = bench.start("top")
    if where == "its parent":                  # above the consumer, not under it
        await inspect(bench, top)
    mid = bench.start("mid", parent=top)       # the consumer: not a root
    if where == "its own child":
        leaf = bench.start("leaf", parent=mid)
        await inspect(bench, leaf)
        bench.recount(leaf, "close")
    if inside:
        await applies(bench, mid)
    else:
        await held_at(bench, mid, "subtree")


@pytest.mark.covers("D02.2")
@each_shape
@pytest.mark.parametrize("where,inside", [
    ("this visit to the stage", True), ("the stage before", False),
    ("an earlier visit to the same stage", False)])
async def test_stage_scope(shape, where, inside):
    bench = Bench(scoped("stage", shape, STAGED, TWO_STAGES), superflow="round")
    if where == "the stage before":
        await bench.one("look", (INSPECT, SEEN), stage="one")
    elif where == "this visit to the stage":
        await bench.one("idle", ("ops__noop", {}), stage="one")
        await bench.one("look", (INSPECT, SEEN), stage="two")
    else:                                      # stage two, a cycle ago
        await bench.one("idle", ("ops__noop", {}), stage="one")
        await bench.one("look", (INSPECT, SEEN), stage="two")
        await bench.one("idle", ("ops__noop", {}), stage="one")     # cycle 2
        await bench.one("idle", ("ops__noop", {}), stage="two")     # stage two again
    eid = bench.start("act")
    assert bench.gate.session(bench.sid)["superflow"]["stage"] == "two"
    if inside:
        await applies(bench, eid)
    else:
        await held_at(bench, eid, "stage")


@pytest.mark.covers("D02.2")
@each_shape
@pytest.mark.parametrize("where,inside", [("this cycle", True),
                                          ("the cycle before", False)])
async def test_cycle_scope(shape, where, inside):
    bench = Bench(scoped("cycle", shape, STAGED, TWO_STAGES), superflow="round")
    await bench.one("look", (INSPECT, SEEN), stage="one")          # cycle 1, stage one
    if where == "the cycle before":
        await bench.one("idle", ("ops__noop", {}), stage="two")    # cycle 1, stage two
        await bench.one("idle", ("ops__noop", {}), stage="one")    # cycle 2, stage one
    eid = bench.start("act")
    flow = bench.gate.session(bench.sid)["superflow"]
    assert (flow["stage"], flow["cycle"]) == ("two", 2 if where == "the cycle before" else 1)
    if inside:
        await applies(bench, eid)
    else:
        await held_at(bench, eid, "cycle")


# ---- D03. a loop counts child executions -------------------------------------

def d03(loop: str = "{patterns: [inspect-item], count: satisfied}",
        bounds: str = "min_calls: 1\n        max_calls: 3",
        second_child: bool = False) -> str:
    extra = """
  - name: list-item
    steps:
      - tools: [ops__list]
""" if second_child else ""
    return f"""
max_loop_depth: 2
patterns:
  - name: survey
    steps:
      - loop: {loop}
        {bounds}
      - tools: [ops__summarize]
  - name: inspect-item
    steps:
      - tools: [ops__inspect]
{extra}"""


SUMMARIZE = "ops__summarize"


async def child(bench, parent, decision, satisfied=True, pattern="inspect-item"):
    """One child iteration, recounted; returns its recap."""
    eid = bench.start(pattern, parent=parent)
    if satisfied:
        await bench.call(eid, "ops__inspect" if pattern == "inspect-item" else "ops__list")
    recap = bench.recount(eid, decision)
    assert recap["pattern_satisfied"] is satisfied
    return recap


@pytest.mark.covers("D03.1")
async def test_the_parent_waits_for_a_running_child_then_may_summarize():
    bench = Bench(d03())
    parent = bench.start("survey")
    running = bench.start("inspect-item", parent=parent)
    await bench.refused(parent, SUMMARIZE, "PARENT_IN_LOOP")
    await bench.call(running, INSPECT)
    recap = bench.recount(running, "close")
    assert recap["counted"] is True and recap["loop"]["iterations_counted"] == 1
    await bench.call(parent, SUMMARIZE)


@pytest.mark.covers("D03.1")
async def test_the_parent_waits_even_when_the_loop_s_minimum_is_already_met():
    bench = Bench(d03())
    parent = bench.start("survey")
    assert (await child(bench, parent, "continue"))["loop"]["satisfied"] is True
    running = bench.start("inspect-item", parent=parent)   # a second one, still open
    await bench.refused(parent, SUMMARIZE, "PARENT_IN_LOOP")
    bench.recount(running, "close")
    await bench.call(parent, SUMMARIZE)


@pytest.mark.covers("D03.1")
async def test_an_unsatisfied_child_uses_a_start_and_counts_for_nothing():
    bench = Bench(d03())
    parent = bench.start("survey")
    for started in (1, 2, 3):
        recap = await child(bench, parent, "continue", satisfied=False)
        assert recap["counted"] is False
        assert (recap["loop"]["iterations_started"],
                recap["loop"]["iterations_counted"]) == (started, 0)
    # the three starts the loop allows are used, and none of them counted
    assert bench.try_start("inspect-item", parent=parent).code == "LOOP_NOT_HERE"
    assert held_by_step(await bench.refused(parent, SUMMARIZE, "STEP_UNMET"), 1)


@pytest.mark.covers("D03.2")
@pytest.mark.parametrize("count,summarizes", [("satisfied", False), ("any", True)])
async def test_count_any_counts_an_unsatisfied_child(count, summarizes):
    bench = Bench(d03("{patterns: [inspect-item], count: %s}" % count))
    parent = bench.start("survey")
    recap = await child(bench, parent, "close", satisfied=False)
    assert recap["counted"] is summarizes
    if summarizes:
        await bench.call(parent, SUMMARIZE)
    else:
        assert held_by_step(await bench.refused(parent, SUMMARIZE, "STEP_UNMET"), 1)


@pytest.mark.covers("D03.2")
@pytest.mark.parametrize("decision,loop_open", [("continue", True), ("close", False)])
async def test_a_child_s_continue_keeps_the_loop_open_and_close_ends_it(decision, loop_open):
    bench = Bench(d03())
    parent = bench.start("survey")
    recap = await child(bench, parent, decision)
    assert recap["loop"]["open"] is loop_open
    exits = [t["event"] for t in recap.get("transitions", [])]
    assert exits == ([] if loop_open else ["loop_exit"])
    # the parent's next call: it ends a loop still open, and finds a closed one closed
    done = await bench.call(parent, SUMMARIZE)
    ended_now = [t["event"] for t in done.status.get("transitions", [])]
    assert ended_now == (["loop_exit"] if loop_open else [])


@pytest.mark.covers("D03.2")
@pytest.mark.parametrize("names,pattern,enters", [
    ("[inspect-item]", "inspect-item", True),
    ("[inspect-item]", "list-item", False),
    ("[inspect-item, list-item]", "inspect-item", True),
    ("[inspect-item, list-item]", "list-item", True),
])
async def test_a_loop_runs_each_child_it_names(names, pattern, enters):
    bench = Bench(d03("{patterns: %s}" % names, second_child=True))
    parent = bench.start("survey")
    reply = bench.try_start(pattern, parent=parent)
    if not enters:
        assert reply.code == "LOOP_NOT_HERE"
        return
    await bench.call(reply["execution_id"], "ops__inspect" if pattern == "inspect-item" else "ops__list")
    assert bench.recount(reply["execution_id"], "close")["counted"] is True
    await bench.call(parent, SUMMARIZE)


@pytest.mark.covers("D03.2")
@pytest.mark.parametrize("bounds,children,skippable", [
    ("min_calls: 0\n        max_calls: 3", 0, True),      # optional: none needed
    ("min_calls: 1\n        max_calls: 3", 0, False),
    ("min_calls: 1", 5, False),                           # no maximum: more than three
])
async def test_optional_and_unbounded_loops(bounds, children, skippable):
    bench = Bench(d03(bounds=bounds))
    parent = bench.start("survey")
    for started in range(1, children + 1):
        recap = await child(bench, parent, "continue")
        assert recap["loop"]["iterations_started"] == started
    if children or skippable:
        await bench.call(parent, SUMMARIZE)
    else:
        assert held_by_step(await bench.refused(parent, SUMMARIZE, "STEP_UNMET"), 1)


# ---- D04. choose a stage and the work it allows ------------------------------

def d04(sessions: str = "sessions:\n  default_superflow: campaign",
        adhoc_plans: str = "adhoc_plans: {enabled: true}") -> str:
    return f"""
patterns:
  - {{name: plan, steps: [{{tools: [ops__plan]}}]}}
  - {{name: work, steps: [{{tools: [ops__apply]}}]}}
{sessions}
{adhoc_plans}
superflows:
  - name: campaign
    stages:
      - {{name: prepare, patterns: [plan], next: [execute]}}
      - name: execute
        patterns: [work]
        adhoc: {{allow: true, allowed_tools: [ops__apply], max_steps: 2}}
"""


def bound_to(bench):
    """The superflow the session is on, or None."""
    view = bench.gate.session(bench.sid)
    assert view.ok, view.error
    flow = view.data.get("superflow")
    return flow["name"] if flow else None


@pytest.mark.covers("D04.1")
async def test_a_defaulted_session_starts_its_first_pattern_in_prepare():
    bench = Bench(d04())
    assert bound_to(bench) is None
    # a first start that is refused does not put the session on the default
    assert bench.try_start("work").code == "STAGE_INCOMPLETE"
    assert bound_to(bench) is None
    reply = bench.try_start("plan")
    assert reply.ok
    flow = reply["superflow"]
    assert (flow["name"], flow["stage"], flow["defaulted"]) == ("campaign", "prepare", True)
    assert bound_to(bench) == "campaign"


@pytest.mark.covers("D04.1")
async def test_without_a_default_the_superflow_is_optional():
    bench = Bench(d04(sessions=""))
    reply = bench.try_start("work")            # execute's pattern, straight away
    assert reply.ok and "superflow" not in reply.data
    await bench.call(reply["execution_id"], APPLY)


@pytest.mark.covers("D04.1")
async def test_a_required_superflow_holds_work_until_it_is_declared():
    bench = Bench(d04(sessions="sessions:\n  require_superflow: true"))
    assert bench.try_start("plan").code == "SUPERFLOW_REQUIRED"
    assert bench.try_plan([{"tools": [APPLY]}]).code == "SUPERFLOW_REQUIRED"
    declared = bench.gate.declare_superflow(bench.sid, "campaign", "r")
    assert declared.ok
    reply = bench.try_start("plan")
    assert reply.ok and reply["superflow"]["stage"] == "prepare"


@pytest.mark.covers("D04.2")
async def test_work_starts_in_execute_once_prepare_is_complete():
    bench = Bench(d04())
    eid = bench.start("plan")
    bench.recount(eid)                         # nothing done: prepare is not complete
    assert bench.try_start("work").code == "STAGE_INCOMPLETE"
    await bench.one("plan", ("ops__plan", {}))
    reply = bench.try_start("work")
    assert reply.ok and reply["superflow"]["stage"] == "execute"
    assert [t["event"] for t in reply["transitions"]] == ["stage_enter"]


def rejected_by(reply) -> str:
    """Which layer rejected a plan: the stage's own terms, or the policy's."""
    assert reply.code == "PLAN_REJECTED"
    return "stage" if "stage_adhoc" in reply.error.facts else "policy"


@pytest.mark.covers("D04.2")
async def test_only_execute_takes_an_adhoc_plan_and_on_its_own_terms():
    bench = Bench(d04())
    one_apply = [{"tools": [APPLY]}]
    await bench.one("plan", ("ops__plan", {}))             # prepare is complete
    # prepare itself takes no plan, complete or not
    assert bench.try_plan(one_apply, stage="prepare").code == "STAGE_PATTERN_NOT_ALLOWED"
    # execute's own terms: its tools, and at most two steps
    assert rejected_by(bench.try_plan([{"tools": ["ops__plan"]}])) == "stage"
    assert rejected_by(bench.try_plan(one_apply * 3)) == "stage"
    accepted = bench.try_plan(one_apply * 2)
    assert accepted.ok and accepted["superflow"]["stage"] == "execute"


@pytest.mark.covers("D04.2")
@pytest.mark.parametrize("policy_wide,steps", [
    ("adhoc_plans: {enabled: true, max_steps: 1}", [{"tools": [APPLY]}] * 2),         # the stage would take two
    ("adhoc_plans: {enabled: true, allowed_tools: [ops__plan]}", [{"tools": [APPLY]}]),  # the stage would take apply
], ids=["max_steps", "allowed_tools"])
async def test_the_policy_wide_plan_limits_apply_in_the_stage_too(policy_wide, steps):
    bench = Bench(d04(adhoc_plans=policy_wide))
    await bench.one("plan", ("ops__plan", {}))
    assert rejected_by(bench.try_plan(steps)) == "policy"


@pytest.mark.covers("D04.2")
async def test_execute_has_no_successor():
    bench = Bench(d04())
    await bench.one("plan", ("ops__plan", {}))
    _eid, recap = await bench.one("work", (APPLY, {}))
    flow = recap["superflow"]
    assert flow["stage"] == "execute" and flow["stage_complete"] is True
    assert [(a["stage"], a["move"]) for a in flow["allowed_next"]] == [("execute", "stay")]
    assert bench.try_start("plan").code == "STAGE_PATTERN_NOT_ALLOWED"
    assert bench.try_start("work").ok          # staying is still open


# ---- D05. does moving to the next stage need completion? ---------------------

def d05(strict: str = "true", complete_when: bool = True,
        successors: str = "[ship]", more_stages: str = "") -> str:
    conditions = """
        complete_when:
          - {required_call: ops__inspect, result_checks: [{required_call_result_path: ready, equals: true}]}
          - {required_call: ops__inspect, result_checks: [{required_call_result_path: reviewed, equals: true}]}""" if complete_when else ""
    return f"""
patterns:
  - {{name: inspect, steps: [{{tools: [ops__inspect]}}]}}
  - {{name: apply, steps: [{{tools: [ops__apply]}}]}}
  - {{name: file, steps: [{{tools: [ops__file]}}]}}
  - {{name: wander, steps: [{{tools: [ops__wander]}}]}}
superflows:
  - name: release
    strict: {strict}
    stages:
      - name: review
        patterns: [inspect]
        iterations: {{min: 2}}{conditions}
        next: {successors}
{more_stages or "      - {name: ship, patterns: [apply]}"}
"""


ARCHIVE = """      - {name: ship, patterns: [apply]}
      - {name: archive, patterns: [file]}"""
# `beyond` can be reached, but only by way of ship: it is not review's successor.
BEYOND = """      - {name: ship, patterns: [apply], next: [beyond]}
      - {name: beyond, patterns: [wander]}"""


async def reviewed(bench, iterations: int, ready: bool = True, reviewed_: bool = True):
    """`iterations` counted inspect iterations, the last of them showing the
    two completion conditions as given. Returns the superflow's status."""
    for n in range(iterations):
        _eid, recap = await bench.one("inspect", (INSPECT, {"ready": ready,
                                                            "reviewed": reviewed_}))
        assert recap["counted"] is True
    return recap["superflow"]


@pytest.mark.covers("D05.1")
@pytest.mark.parametrize("iterations", [1, 2], ids=["below count", "at count"])
@pytest.mark.parametrize("ready,reviewed_", [(False, False), (True, False),
                                             (False, True), (True, True)],
                         ids=["neither", "ready only", "reviewed only", "both"])
async def test_strict_ship_needs_the_count_and_both_conditions(iterations, ready, reviewed_):
    bench = Bench(d05(), superflow="release")
    flow = await reviewed(bench, iterations, ready, reviewed_)
    complete = iterations == 2 and ready and reviewed_
    assert flow["stage_complete"] is complete
    reply = bench.try_start("apply")
    if complete:
        assert reply.ok and reply["superflow"]["stage"] == "ship"
    else:
        assert reply.code == "STAGE_INCOMPLETE"


@pytest.mark.covers("D05.1")
async def test_an_iteration_that_started_but_did_not_count_is_not_one_of_the_two():
    bench = Bench(d05(), superflow="release")
    await reviewed(bench, 1)                   # one counted, both conditions shown
    eid = bench.start("inspect")               # a second start, with nothing done in it
    recap = bench.recount(eid)
    assert recap["counted"] is False
    flow = recap["superflow"]
    assert (flow["iterations_started"], flow["iterations_counted"]) == (2, 1)
    assert bench.try_start("apply").code == "STAGE_INCOMPLETE"


@pytest.mark.covers("D05.2")
async def test_not_strict_ship_may_start_early():
    bench = Bench(d05(strict="false"), superflow="release")
    eid = bench.start("inspect")               # one start, nothing reviewed
    flow = bench.recount(eid)["superflow"]
    assert flow["stage_complete"] is False     # the stage knows it is not complete
    reply = bench.try_start("apply")           # and lets the move happen anyway
    assert reply.ok and reply["superflow"]["stage"] == "ship"


@pytest.mark.covers("D05.2")
async def test_with_no_completion_clauses_the_count_alone_completes():
    bench = Bench(d05(complete_when=False), superflow="release")
    assert (await reviewed(bench, 1, False, False))["stage_complete"] is False
    assert bench.try_start("apply").code == "STAGE_INCOMPLETE"
    assert (await reviewed(bench, 1, False, False))["stage_complete"] is True
    assert bench.try_start("apply").ok


@pytest.mark.covers("D05.2")
@pytest.mark.parametrize("pattern,stage", [("apply", "ship"), ("file", "archive")])
async def test_either_of_two_successors_can_open(pattern, stage):
    bench = Bench(d05(successors="[ship, archive]", more_stages=ARCHIVE),
                  superflow="release")
    assert (await reviewed(bench, 2))["stage_complete"] is True
    reply = bench.try_start(pattern)
    assert reply.ok and reply["superflow"]["stage"] == stage


@pytest.mark.covers("D05.2")
@pytest.mark.parametrize("strict", ["true", "false"])
async def test_a_stage_not_listed_as_a_successor_never_opens(strict):
    bench = Bench(d05(strict=strict, more_stages=BEYOND), superflow="release")
    assert (await reviewed(bench, 2))["stage_complete"] is True     # complete either way
    assert bench.try_start("wander").code == "STAGE_PATTERN_NOT_ALLOWED"
    assert bench.try_start("wander", stage="beyond").code == "STAGE_PATTERN_NOT_ALLOWED"
    assert bench.try_start("apply").ok         # the listed one does
    bench.recount(bench.gate.session(bench.sid)["active_execution"]["execution_id"])


# ---- D06. evidence sets the number of work iterations ------------------------

def d06(min_from: str | None = "{tools: [ops__plan], path: items, measure: length, "
                                "scope: cycle, select: latest}",
        count: str = "satisfied") -> str:
    line = f"\n        min_from: {min_from}" if min_from else ""
    return f"""
patterns:
  - {{name: plan, steps: [{{tools: [ops__plan]}}]}}
  - {{name: work, steps: [{{tools: [ops__apply]}}]}}
superflows:
  - name: batches
    max_cycles: 2
    stages:
      - {{name: prepare, patterns: [plan], next: [execute]}}
      - name: execute
        patterns: [work]
        iterations: {{min: 1, max: 3}}{line}
        count: {count}
        rollup: true
        next: [prepare]
"""


async def target(bench) -> int:
    """How many counted work iterations execute asks for: read on entering
    it, then done, seeing the stage complete after exactly that many."""
    eid = bench.start("work")
    wanted = bench.gate.session(bench.sid)["superflow"]["iterations_min"]
    for done in range(1, wanted + 1):
        await bench.call(eid, APPLY)
        flow = bench.recount(eid)["superflow"]
        assert flow["stage"] == "execute" and flow["iterations_min"] == wanted
        assert flow["stage_complete"] is (done == wanted)
        if done < wanted:
            eid = bench.start("work")
    return wanted


@pytest.mark.covers("D06.1")
@pytest.mark.parametrize("plan_result,wanted", [
    ({"items": []}, 1), ({"items": ["a", "b"]}, 2), ({"items": list("abcde")}, 3),
    ({}, 1), ({"items": 7}, 1),
], ids=["0 items", "2 items", "5 items", "no items key", "items not a list"])
async def test_the_plan_s_items_set_the_work_target(plan_result, wanted):
    bench = Bench(d06(), superflow="batches")
    await bench.one("plan", ("ops__plan", plan_result))
    assert await target(bench) == wanted


@pytest.mark.covers("D06.1")
async def test_prepare_opens_again_only_once_the_target_is_met():
    bench = Bench(d06(), superflow="batches")
    await bench.one("plan", ("ops__plan", {"items": ["a", "b"]}))
    await bench.one("work", (APPLY, {}))
    assert bench.try_start("plan").code == "STAGE_INCOMPLETE"      # one of two
    await bench.one("work", (APPLY, {}))
    back = bench.try_start("plan")
    assert back.ok and back["superflow"]["stage"] == "prepare"


@pytest.mark.covers("D06.1")
async def test_without_min_from_the_target_is_the_fixed_minimum():
    bench = Bench(d06(min_from=None), superflow="batches")
    await bench.one("plan", ("ops__plan", {"items": list("abcde")}))
    assert await target(bench) == 1


@pytest.mark.covers("D06.2")
@pytest.mark.parametrize("measure,items,wanted", [("length", ["a", "b"], 2),
                                                  ("value", 2, 2),
                                                  ("value", ["a", "b"], 1)],
                         ids=["length of a list", "value of a number",
                              "value of a list"])
async def test_min_from_measures_a_length_or_takes_a_value(measure, items, wanted):
    bench = Bench(d06("{tools: [ops__plan], path: items, measure: %s}" % measure),
                  superflow="batches")
    await bench.one("plan", ("ops__plan", {"items": items}))
    assert await target(bench) == wanted


@pytest.mark.covers("D06.2")
@pytest.mark.parametrize("select,wanted", [("earliest", 2), ("latest", 3)])
async def test_min_from_takes_the_earliest_or_the_latest_evidence(select, wanted):
    bench = Bench(d06("{tools: [ops__plan], path: items, select: %s}" % select),
                  superflow="batches")
    await bench.one("plan", ("ops__plan", {"items": ["a", "b"]}))
    await bench.one("plan", ("ops__plan", {"items": ["a", "b", "c"]}))
    assert await target(bench) == wanted       # neither is the fallback of 1


@pytest.mark.covers("D06.2")
@pytest.mark.parametrize("scope,first,second", [
    ("stage", 1, 1),       # the plan is made in prepare, outside execute's own stage
    ("cycle", 3, 1),       # the second cycle's plan lists nothing
    ("session", 3, 3),     # the first cycle's plan is still in reach
])
async def test_min_from_reads_only_its_scope(scope, first, second):
    bench = Bench(d06("{tools: [ops__plan], path: items, scope: %s}" % scope),
                  superflow="batches")
    await bench.one("plan", ("ops__plan", {"items": ["a", "b", "c"]}))
    assert await target(bench) == first
    # another session plans two items in the meantime: never this session's evidence
    other = bench.open("batches")
    theirs = bench.start("plan", sid=other)
    await bench.call(theirs, "ops__plan", {"items": ["x", "y"]})
    bench.recount(theirs)
    _eid, recap = await bench.one("plan", ("ops__plan", {}))   # cycle 2 lists no items
    assert recap["superflow"]["cycle"] == 2
    assert await target(bench) == second


@pytest.mark.covers("D06.2")
async def test_stage_scope_reads_evidence_made_inside_the_stage():
    bench = Bench(d06("{tools: [ops__apply], path: left, scope: stage}"),
                  superflow="batches")
    await bench.one("plan", ("ops__plan", {"items": ["a", "b", "c"]}))
    eid = bench.start("work")
    assert bench.gate.session(bench.sid)["superflow"]["iterations_min"] == 1   # nothing yet
    await bench.call(eid, APPLY, {"left": ["x", "y"]})     # made in execute itself
    flow = bench.recount(eid)["superflow"]
    assert (flow["iterations_min"], flow["stage_complete"]) == (2, False)


@pytest.mark.covers("D06.2")
@pytest.mark.parametrize("count,counted", [("satisfied", False), ("any", True)])
async def test_started_iterations_use_the_cap_and_any_counts_them(count, counted):
    bench = Bench(d06(count=count), superflow="batches")
    await bench.one("plan", ("ops__plan", {"items": ["a"]}))
    for started in (1, 2, 3):                  # three starts, nothing done in any
        eid = bench.start("work")
        recap = bench.recount(eid)
        assert recap["pattern_satisfied"] is False         # unsatisfied either way
        assert recap["counted"] is counted
        assert recap["superflow"]["iterations_started"] == started
    assert bench.try_start("work").code == "STAGE_MAX_REACHED"
    assert recap["superflow"]["stage_complete"] is counted


@pytest.mark.covers("D06.3")
async def test_two_cycles_and_no_third_and_the_last_work_is_the_rollup():
    bench = Bench(d06(), superflow="batches")
    for cycle in (1, 2):
        _eid, recap = await bench.one("plan", ("ops__plan", {"items": ["a", "b"]}))
        assert recap["superflow"]["cycle"] == cycle
        await bench.one("work", (APPLY, {}), summary=f"cycle {cycle} first")
        await bench.one("work", (APPLY, {}), summary=f"cycle {cycle} last")
        back = bench.try_start("plan")
        if cycle == 1:                         # returning to prepare opens cycle 2
            assert [t["event"] for t in back["transitions"]] == [
                "cycle_complete", "stage_enter"]
            assert back["transitions"][0]["summary"] == "cycle 1 last"
            assert back["superflow"]["cycle"] == 2
            bench.recount(back["execution_id"])
        else:
            assert back.code == "MAX_CYCLES"
    cycles = bench.gate.session(bench.sid)["cycles"]
    assert [(c["cycle"], c["summary"]) for c in cycles] == [
        (1, "cycle 1 last"), (2, "cycle 2 last")]
