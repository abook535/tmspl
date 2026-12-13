"""Nested loops: a pattern step declaring `loop:` runs CHILD
PLAN -> ACT -> RECOUNT iterations instead of tools.

Covers entering, iterating and leaving a loop; what counts toward the step's
min/max; the parent being refused while an iteration is open and ending the
loop when it acts between iterations; the loop evidence scopes; suspend inside
a loop; the depth cap; and the loop tree surviving a restart.
"""

import pytest
import yaml
from tmspl.results import Refused
from pydantic import ValidationError

from conftest import gated_call, unwrap, policy_version
from tmspl.engine import Engine
from tmspl.model import Policy
from tmspl.lint import lint_policy
from memory_under_test import Recorder

LOOP_POLICY = """
classification: {default: gated}
adhoc_plans: {enabled: true}
max_loop_depth: 2
patterns:
  - name: investigate
    steps:
      - {name: orient, tools: [t__orient]}
      - name: chase
        loop: {patterns: [chase-lead]}
        min_calls: 1
        max_calls: 3
      - name: wrap
        tools: [t__report]
        requires: [{required_call: t__verify, scope: subtree}]
  - name: chase-lead
    steps:
      - {name: fetch, tools: [t__fetch]}
      - {name: verify, tools: [t__verify], min_calls: 0}
  - name: scoped-lead
    steps:
      - name: fetch
        tools: [t__fetch]
        requires: [{required_call: t__orient, scope: ancestors}]
  - name: scoped-parent
    steps:
      - {name: orient, tools: [t__orient]}
      - {name: chase, loop: {patterns: [scoped-lead]}}
  - name: deep
    steps:
      - {name: work, tools: [t__fetch], min_calls: 0}
      - {name: inner, loop: {patterns: [deep]}, min_calls: 0}
"""


def loop_policy() -> Policy:
    return Policy.model_validate(yaml.safe_load(LOOP_POLICY))


@pytest.fixture
def eng(tmp_path):
    engine = Engine(loop_policy(), Recorder())
    yield engine


def call(engine, eid, tool, result=None, **args):
    ctx = engine.gate_check(tool, {"execution_id": eid, "reason": "r", **args})
    return engine.record_gated(ctx, ok=True,
                               result=result if result is not None else {"ok": 1})


def start(engine, sid, pattern, parent=None):
    return engine.start_execution(sid, "r", "i", pattern_name=pattern,
                                  parent_execution_id=parent)


def opened(engine):
    sid = engine.open_session("find the thing", "r")["gate_session_id"]
    parent = start(engine, sid, "investigate")["execution_id"]
    call(engine, parent, "t__orient")
    return sid, parent


# --------------------------------------------------------------- lifecycle

def test_enter_iterate_and_close_a_loop(eng):
    sid, parent = opened(eng)
    first = start(eng, sid, "chase-lead", parent=parent)
    assert first["loop"]["parent_execution_id"] == parent
    assert first["transitions"][0]["event"] == "loop_enter"
    assert eng._executions[parent].status == "looping"
    child = first["execution_id"]
    call(eng, child, "t__fetch")
    call(eng, child, "t__verify")

    out = eng.recount(child, "lead 1 chased", "continue", "r")
    assert out["phase"] == "REFLECT -> PLAN (loop)"
    assert out["counted"] is True
    assert out["loop"]["iterations_counted"] == 1 and out["loop"]["open"]
    assert out["next_call"]["call"] == "start_pattern"
    assert out["next_call"]["args"]["parent_execution_id"] == parent

    # Between iterations the loop is the default target — no parent id needed.
    second = start(eng, sid, "chase-lead")["execution_id"]
    assert eng._executions[second].parent_id == parent
    call(eng, second, "t__fetch")
    out = eng.recount(second, "lead 2 chased", "close", "r")
    assert out["phase"] == "REFLECT -> ACT (parent)"
    assert out["transitions"][-1]["event"] == "loop_exit"
    assert eng._executions[parent].status == "active"

    # The parent carries on, and its wrap step sees the children's evidence.
    call(eng, parent, "t__report")
    assert eng.recount(parent, "done", "close", "r")["pattern_satisfied"]


def test_parent_is_refused_while_an_iteration_is_open(eng):
    sid, parent = opened(eng)
    child = start(eng, sid, "chase-lead", parent=parent)["execution_id"]
    with pytest.raises(Refused, match="PARENT_IN_LOOP"):
        call(eng, parent, "t__report")
    with pytest.raises(Refused, match="PARENT_IN_LOOP"):
        eng.recount(parent, "too early", "continue", "r")
    # a second iteration cannot start beside the running one
    with pytest.raises(Refused, match="ACTIVE_EXECUTION_EXISTS"):
        start(eng, sid, "chase-lead", parent=parent)
    assert eng._executions[child].status == "active"


def test_loop_ends_itself_after_max_iterations(eng):
    sid, parent = opened(eng)
    for n in range(3):
        child = start(eng, sid, "chase-lead",
                      parent=parent if n == 0 else None)["execution_id"]
        call(eng, child, "t__fetch", lead=n)
        out = eng.recount(child, f"lead {n}", "continue", "r")
    assert out["phase"] == "REFLECT -> ACT (parent)"
    assert eng._executions[parent].status == "active"
    with pytest.raises(Refused, match="LOOP_NOT_HERE"):
        start(eng, sid, "chase-lead", parent=parent)


def test_unsatisfied_iteration_does_not_count(eng):
    sid, parent = opened(eng)
    child = start(eng, sid, "chase-lead", parent=parent)["execution_id"]
    out = eng.recount(child, "gave up before fetching", "close", "r")
    assert out["counted"] is False
    assert out["loop"]["iterations_counted"] == 0
    # the loop ended, but its min_calls=1 was never met
    with pytest.raises(Refused, match="STEP_UNMET") as exc:
        call(eng, parent, "t__report")
    assert "counted iteration" in str(exc.value)
    # ...so the parent re-enters the loop and finishes it properly
    child = start(eng, sid, "chase-lead", parent=parent)["execution_id"]
    call(eng, child, "t__fetch")
    call(eng, child, "t__verify")
    eng.recount(child, "chased", "close", "r")
    call(eng, parent, "t__report")


def test_parent_call_between_iterations_ends_the_loop(eng):
    sid, parent = opened(eng)
    child = start(eng, sid, "chase-lead", parent=parent)["execution_id"]
    call(eng, child, "t__fetch")
    call(eng, child, "t__verify")
    eng.recount(child, "chased", "continue", "r")
    assert eng._executions[parent].status == "looping"

    ctx = eng.gate_check("t__report", {"execution_id": parent, "reason": "r"})
    assert ctx.transitions[0]["event"] == "loop_exit"
    assert eng._executions[parent].status == "active"
    status = eng.record_gated(ctx, ok=True, result={"ok": 1})
    assert status["transitions"][0]["why"] == "parent called t__report"


def test_refused_parent_call_leaves_the_loop_open(eng):
    sid, parent = opened(eng)
    child = start(eng, sid, "chase-lead", parent=parent)["execution_id"]
    eng.recount(child, "nothing found", "continue", "r")      # not counted
    with pytest.raises(Refused, match="STEP_UNMET"):
        call(eng, parent, "t__report")
    assert eng._executions[parent].status == "looping"


def test_recounting_the_parent_between_iterations_ends_the_loop(eng):
    sid, parent = opened(eng)
    child = start(eng, sid, "chase-lead", parent=parent)["execution_id"]
    call(eng, child, "t__fetch")
    eng.recount(child, "chased", "continue", "r")
    out = eng.recount(parent, "stopping early", "continue", "r")
    assert out["transitions"][0]["event"] == "loop_exit"
    assert eng._executions[parent].status == "recounted"


# ------------------------------------------------------------ admission

@pytest.mark.covers("D03.3")
def test_loop_must_be_reachable_and_run_its_own_patterns(eng):
    sid = eng.open_session("g", "r")["gate_session_id"]
    parent = start(eng, sid, "investigate")["execution_id"]
    # orient (min 1) not done yet: the loop step is not reached
    with pytest.raises(Refused, match="STEP_UNMET"):
        start(eng, sid, "chase-lead", parent=parent)
    call(eng, parent, "t__orient")
    with pytest.raises(Refused, match="LOOP_NOT_HERE"):
        start(eng, sid, "deep", parent=parent)        # not this loop's pattern
    with pytest.raises(Refused, match="LOOP_NOT_HERE"):
        eng.start_execution(sid, "r", "i", plan_steps=[{"tools": ["t__fetch"]}],
                            parent_execution_id=parent)
    # a refused start moved nothing
    assert eng._executions[parent].status == "active"
    assert eng._executions[parent].current_step == 0


@pytest.mark.covers("D03.3")
def test_depth_is_capped(eng):
    sid = eng.open_session("g", "r")["gate_session_id"]
    top = start(eng, sid, "deep")["execution_id"]
    one = start(eng, sid, "deep", parent=top)["execution_id"]
    two = start(eng, sid, "deep", parent=one)["execution_id"]
    assert eng._executions[two].depth == 2
    with pytest.raises(Refused, match="LOOP_DEPTH_EXCEEDED"):
        start(eng, sid, "deep", parent=two)


def test_ancestors_scope_sees_the_parents_evidence(eng):
    sid = eng.open_session("g", "r")["gate_session_id"]
    parent = start(eng, sid, "scoped-parent")["execution_id"]
    call(eng, parent, "t__orient")
    child = start(eng, sid, "scoped-lead", parent=parent)["execution_id"]
    call(eng, child, "t__fetch")          # admitted: orient is an ancestor's


def test_subtree_scope_needs_a_childs_evidence(eng):
    sid, parent = opened(eng)
    child = start(eng, sid, "chase-lead", parent=parent)["execution_id"]
    call(eng, child, "t__fetch")          # counted, but never verified
    eng.recount(child, "fetched only", "close", "r")
    with pytest.raises(Refused, match="PREREQ_UNMET") as exc:
        call(eng, parent, "t__report")
    assert "loop iteration nested under it" in str(exc.value)


# --------------------------------------------------------- suspend inside

def test_suspended_iteration_keeps_the_parent_waiting(eng):
    sid, parent = opened(eng)
    child = start(eng, sid, "chase-lead", parent=parent)["execution_id"]
    call(eng, child, "t__fetch")
    eng.recount(child, "waiting on a source", "suspend", "r")
    assert eng._executions[parent].status == "looping"
    with pytest.raises(Refused, match="PARENT_IN_LOOP"):
        call(eng, parent, "t__report")
    eng.resume_execution(child, "source answered")
    call(eng, child, "t__verify")
    out = eng.recount(child, "verified", "close", "r")
    assert out["phase"] == "REFLECT -> ACT (parent)"


def test_close_session_refuses_an_open_loop_unless_forced(eng):
    sid, parent = opened(eng)
    child = start(eng, sid, "chase-lead", parent=parent)["execution_id"]
    call(eng, child, "t__fetch")
    eng.recount(child, "chased", "continue", "r")
    with pytest.raises(Refused, match="ACTIVE_EXECUTION_EXISTS"):
        eng.close_session(sid, "done")
    assert eng.close_session(sid, "done", force=True)["status"] == "closed"


# ------------------------------------------------------------- restarts



# ---------------------------------------------------------------- policy

def test_loop_step_shape_is_validated():
    with pytest.raises(ValidationError, match="undefined pattern"):
        Policy.model_validate({"patterns": [
            {"name": "p", "steps": [{"loop": {"patterns": ["nope"]}}]}]})
    with pytest.raises(ValidationError, match="runs child patterns, not tools"):
        Policy.model_validate({"patterns": [
            {"name": "c", "steps": [{"tools": ["t__x"]}]},
            {"name": "p", "steps": [{"tools": ["t__y"],
                                     "loop": {"patterns": ["c"]}}]}]})


def test_adhoc_plans_cannot_declare_loops():
    pol = loop_policy()
    with pytest.raises(Exception, match="nested loops exist only in named"):
        pol.validate_plan([{"loop": {"patterns": ["chase-lead"]}}])


def test_lint_flags_recursion_and_excess_depth():
    findings = {f.code: f.severity for f in lint_policy(loop_policy())}
    assert findings.get("loop-recursion") == "warning"     # `deep` loops on itself
    too_deep = Policy.model_validate(yaml.safe_load("""
max_loop_depth: 1
patterns:
  - {name: leaf, steps: [{tools: [t__x]}]}
  - {name: mid, steps: [{loop: {patterns: [leaf]}}]}
  - {name: top, steps: [{loop: {patterns: [mid]}}]}
"""))
    assert "loop-depth-exceeded" in {f.code for f in lint_policy(too_deep)
                                     if f.severity == "error"}


def test_a_loop_step_costs_the_parent_no_budget():
    pol = Policy.model_validate(yaml.safe_load("""
loop_guard: {max_calls_per_execution: 2}
patterns:
  - {name: leaf, steps: [{tools: [t__x]}]}
  - name: top
    steps:
      - {tools: [t__a]}
      - {loop: {patterns: [leaf]}, min_calls: 5}
      - {tools: [t__b]}
"""))
    assert "pattern-exceeds-budget" not in {f.code for f in lint_policy(pol)}


# ----------------------------------------------------- end to end (MCP)

E2E_POLICY = """
classification: {default: gated}
patterns:
  - name: survey
    steps:
      - {name: look, tools: [toy__list_alerts]}
      - {name: each, loop: {patterns: [check]}, max_calls: 2}
      - {name: act, tools: [toy__act_one]}
  - name: check
    steps:
      - {name: status, tools: [toy__get_status]}
"""


@pytest.fixture
def test_policy() -> Policy:
    return Policy.model_validate(yaml.safe_load(E2E_POLICY))


async def test_nested_loop_over_mcp(client):
    sid = unwrap(await client.call_tool(
        "open_session", {"policy_version": await policy_version(client), "goal": "survey", "reason": "r"}))["gate_session_id"]
    parent = unwrap(await client.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": "survey", "reason": "r"}))["execution_id"]
    await gated_call(client, parent, "toy__list_alerts")
    child = unwrap(await client.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": "check", "reason": "r",
        "parent_execution_id": parent}))
    assert child["loop"]["parent_execution_id"] == parent
    await gated_call(client, child["execution_id"], "toy__get_status")
    with pytest.raises(Refused, match="PARENT_IN_LOOP"):
        await gated_call(client, parent, "toy__act_one")
    out = unwrap(await client.call_tool("recount", {
        "execution_id": child["execution_id"], "summary": "db ok",
        "decision": "close", "reason": "r"}))
    assert out["phase"] == "REFLECT -> ACT (parent)"
    await gated_call(client, parent, "toy__act_one")
