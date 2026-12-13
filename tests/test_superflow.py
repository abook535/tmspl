"""Superflows: a session-level graph of stages linking
patterns, A -> B -> C -> A, for long-running work.

Covers stage admission and advancement, what counts toward a stage
(satisfied iterations, min_from, complete_when), cycles and max_cycles,
choosing between overlapping stages, the stage / cycle evidence scopes,
cycle rollups in the recap, composition with nested loops, restarts, the
linkage triggers, and that policies not using the new constructs keep their
fingerprint.
"""

import json

import pytest
import yaml
from tmspl.results import Refused
from pydantic import ValidationError

from host import Host, TestClient
from conftest import gated_call, unwrap, policy_version
from tmspl.engine import Engine
from tmspl.model import Policy, StepDef
from tmspl.lint import lint_policy
from memory_under_test import Recorder

FLOW_POLICY = """
classification: {default: gated}
adhoc_plans: {enabled: true}
patterns:
  - {name: strategy, steps: [{name: plan, tools: [t__commit_plan]}]}
  - name: do_thing
    steps:
      - {name: work, tools: [t__work]}
      - {name: mark, tools: [t__mark_done], min_calls: 0}
  - {name: debrief, steps: [{name: review, tools: [t__review]}]}
  - name: do_many
    steps:
      - {name: each, loop: {patterns: [do_thing]}}
rules:
  t__work:
    inject_args:
      plan_id: {tools: [t__commit_plan], path: plan_id, scope: cycle,
                select: earliest, required: false}
  t__review:
    requires: [{required_call: t__work, scope: cycle}]
superflows:
  - name: campaign
    max_cycles: 2
    stages:
      - name: plan
        patterns: [strategy]
        iterations: {min: 1, max: 1}
        next: [work]
      - name: work
        patterns: [do_thing, do_many]
        iterations: {min: 1, max: 4}
        min_from: {tools: [t__commit_plan], path: items, measure: length}
        next: [review]
      - name: review
        patterns: [debrief]
        iterations: {min: 1, max: 1}
        rollup: true
        next: [plan]
  - name: gated-finish
    stages:
      - name: build
        patterns: [do_thing]
        iterations: {min: 1}
        complete_when: [{required_call: t__mark_done}]
        next: [wrap]
      - {name: wrap, patterns: [debrief]}
  - name: proven
    stages:
      - name: build
        patterns: [do_thing]
        complete_when:
          - {required_call: t__work, result_checks: [{required_call_result_path: status, equals: ok}]}
          - {required_call: t__mark_done, result_checks: [{required_call_result_path: checks.*.name, equals: lint}]}
        next: [wrap]
      - {name: wrap, patterns: [debrief]}
  - name: loose
    strict: false
    stages:
      - name: build
        patterns: [do_thing]
        complete_when: [{required_call: t__mark_done}]
        next: [wrap]
      - {name: wrap, patterns: [debrief], next: [build]}
      - {name: elsewhere, patterns: [strategy]}
  - name: overlap
    stages:
      - {name: a, patterns: [do_thing], iterations: {min: 1, max: 3}, next: [b]}
      - {name: b, patterns: [do_thing, debrief]}
  - name: rhythm
    stages:
      - {name: a, patterns: [strategy], iterations: {min: 1, max: 1}, next: [b]}
      - name: b
        patterns: [do_thing]
        iterations: {min: 1, max: 3}
        adhoc:
          allow: true
          guidance: work one item; finish by marking it done
          allowed_tools: [t__work, t__mark_done]
          max_steps: 2
        next: [a]
"""


def flow_policy() -> Policy:
    return Policy.model_validate(yaml.safe_load(FLOW_POLICY))


@pytest.fixture
def eng(tmp_path):
    engine = Engine(flow_policy(), Recorder())
    yield engine


def call(engine, eid, tool, result=None, **args):
    ctx = engine.gate_check(tool, {"execution_id": eid, "reason": "r", **args})
    engine.record_gated(ctx, ok=True,
                        result=result if result is not None else {"ok": 1})
    return ctx


def run(engine, sid, pattern, *calls, summary="done", decision="continue",
        stage=None):
    """One whole top-level iteration: start, make `calls`, recount."""
    eid = engine.start_execution(sid, "r", "i", pattern_name=pattern,
                                 stage=stage)["execution_id"]
    for n, (tool, result) in enumerate(calls):
        call(engine, eid, tool, result, n=n)
    return eid, engine.recount(eid, summary, decision, "r")


def plan(engine, sid, plan_id="p1", items=("a", "b")):
    return run(engine, sid, "strategy",
               ("t__commit_plan", {"plan_id": plan_id, "items": list(items)}))


def campaign(engine):
    return engine.open_session("map the market", "r",
                               superflow="campaign")["gate_session_id"]


# --------------------------------------------------------------- admission

def test_open_session_starts_at_the_first_stage(eng):
    out = eng.open_session("g", "r", superflow="campaign")
    assert out["superflow"]["stage"] == "plan"
    assert out["superflow"]["cycle"] == 1
    assert out["patterns_available"] == ["strategy"]
    with pytest.raises(Refused, match="UNKNOWN_SUPERFLOW"):
        eng.open_session("g", "r", superflow="nope")


def test_full_cycle_and_return_to_start(eng):
    sid = campaign(eng)
    with pytest.raises(Refused, match="STAGE_INCOMPLETE"):
        eng.start_execution(sid, "r", "i", pattern_name="do_thing")
    _, out = plan(eng, sid)
    flow = out["superflow"]
    assert flow["stage_complete"] and flow["allowed_next"] == [
        {"stage": "work", "patterns": ["do_thing", "do_many"], "move": "advance"}]
    with pytest.raises(Refused, match="STAGE_MAX_REACHED"):
        eng.start_execution(sid, "r", "i", pattern_name="strategy")

    # work: the plan listed two items, so two counted iterations are needed
    started = eng.start_execution(sid, "r", "i", pattern_name="do_thing")
    assert started["transitions"][0]["event"] == "stage_enter"
    assert started["superflow"]["iterations_min"] == 2
    call(eng, started["execution_id"], "t__work")
    eng.recount(started["execution_id"], "item a", "continue", "r")
    with pytest.raises(Refused, match="STAGE_INCOMPLETE") as exc:
        eng.start_execution(sid, "r", "i", pattern_name="debrief")
    assert "1 of 2" in str(exc.value)
    run(eng, sid, "do_thing", ("t__work", None))

    _, out = run(eng, sid, "debrief", ("t__review", None),
                 summary="cycle 1: both items mapped")
    assert out["superflow"]["allowed_next"][0]["move"] == "new cycle"

    again = eng.start_execution(sid, "r", "i", pattern_name="strategy")
    events = [t["event"] for t in again["transitions"]]
    assert events == ["cycle_complete", "stage_enter"]
    assert again["transitions"][0]["summary"] == "cycle 1: both items mapped"
    assert again["superflow"]["cycle"] == 2


def test_unsatisfied_iteration_does_not_count(eng):
    sid = campaign(eng)
    plan(eng, sid, items=["only"])
    _, out = run(eng, sid, "do_thing")            # recounted without working
    assert out["counted"] is False
    assert out["superflow"]["stage_complete"] is False
    with pytest.raises(Refused, match="STAGE_INCOMPLETE"):
        eng.start_execution(sid, "r", "i", pattern_name="debrief")


def test_min_from_is_clamped_to_the_stage_bounds(eng):
    sid = campaign(eng)
    plan(eng, sid, items=["a", "b", "c", "d", "e", "f", "g"])   # 7 > max 4
    eid = eng.start_execution(sid, "r", "i", pattern_name="do_thing")
    assert eid["superflow"]["iterations_min"] == 4


def test_complete_when_must_hold_besides_the_count(eng):
    sid = eng.open_session("g", "r", superflow="gated-finish")["gate_session_id"]
    run(eng, sid, "do_thing", ("t__work", None))
    with pytest.raises(Refused, match="STAGE_INCOMPLETE") as exc:
        eng.start_execution(sid, "r", "i", pattern_name="debrief")
    assert "complete_when" in str(exc.value)
    run(eng, sid, "do_thing", ("t__work", None), ("t__mark_done", None))
    run(eng, sid, "debrief", ("t__review", None))


def test_every_clause_of_the_condition_must_hold(eng):
    """The condition names calls and what their results must show; all of it
    has to be true before the stage is complete."""
    sid = eng.open_session("g", "r", superflow="proven")["gate_session_id"]
    good_mark = {"checks": [{"name": "lint"}, {"name": "tests"}]}
    # the first clause holds, the second does not
    run(eng, sid, "do_thing", ("t__work", {"status": "ok"}),
        ("t__mark_done", {"checks": [{"name": "tests"}]}))
    with pytest.raises(Refused, match="STAGE_INCOMPLETE") as exc:
        eng.start_execution(sid, "r", "i", pattern_name="debrief")
    assert "t__mark_done" in str(exc.value)
    # the second holds in this run; the first already held in this stage
    run(eng, sid, "do_thing", ("t__work", {"status": "failed"}),
        ("t__mark_done", good_mark))
    assert eng.get_session(sid)["superflow"]["stage_complete"] is True
    run(eng, sid, "debrief", ("t__review", None))


def test_a_superflow_is_strict_unless_it_says_otherwise():
    flows = {f.name: f for f in flow_policy().superflows}
    assert flows["campaign"].strict is True and flows["loose"].strict is False


@pytest.mark.covers("D04.3")
def test_a_superflow_that_is_not_strict_lets_the_next_stage_start_early(eng):
    sid = eng.open_session("g", "r", superflow="loose")["gate_session_id"]
    status = eng.get_session(sid)["superflow"]
    # completion is still worked out and reported; it holds nothing back
    assert status["strict"] is False and status["stage_complete"] is False
    assert [a["stage"] for a in status["allowed_next"]] == ["build", "wrap"]
    started = eng.start_execution(sid, "r", "i", pattern_name="debrief")
    assert started["superflow"]["stage"] == "wrap"
    # only the stages in `next` are open, strict or not
    eng.recount(started["execution_id"], "s", "continue", "r")
    with pytest.raises(Refused, match="STAGE_PATTERN_NOT_ALLOWED"):
        eng.start_execution(sid, "r", "i", pattern_name="strategy")


def test_max_cycles_stops_a_third_cycle(eng):
    sid = campaign(eng)
    for cycle in (1, 2):
        plan(eng, sid, plan_id=f"p{cycle}", items=["a"])
        run(eng, sid, "do_thing", ("t__work", None))
        run(eng, sid, "debrief", ("t__review", None))
    with pytest.raises(Refused, match="MAX_CYCLES"):
        eng.start_execution(sid, "r", "i", pattern_name="strategy")


@pytest.mark.covers("D04.3")
def test_overlapping_stages_need_an_explicit_stage(eng):
    sid = eng.open_session("g", "r", superflow="overlap")["gate_session_id"]
    run(eng, sid, "do_thing", ("t__work", None))
    with pytest.raises(Refused, match="STAGE_AMBIGUOUS") as exc:
        eng.start_execution(sid, "r", "i", pattern_name="do_thing")
    choices = exc.value.refusal.facts["next_calls"]
    assert {c["args"]["stage"] for c in choices} >= {"b"}
    assert all(c["call"] == "start_pattern" and c["args"]["pattern"] == "do_thing"
               for c in choices)
    out = eng.start_execution(sid, "r", "i", pattern_name="do_thing", stage="b")
    assert out["superflow"]["stage"] == "b"


def test_plain_sessions_and_adhoc_plans(eng):
    plain = eng.open_session("g", "r")["gate_session_id"]
    with pytest.raises(Refused, match="BAD_REQUEST"):
        eng.start_execution(plain, "r", "i", pattern_name="do_thing", stage="work")
    eng.start_execution(plain, "r", "i", pattern_name="do_thing")   # unconstrained
    sid = campaign(eng)
    with pytest.raises(Refused, match="STAGE_PATTERN_NOT_ALLOWED"):
        eng.start_execution(sid, "r", "i", plan_steps=[{"tools": ["t__work"]}])


# --------------------------------------------------------------- ad-hoc stages

def adhoc(engine, sid, *steps, stage=None):
    return engine.start_execution(sid, "r", "i", plan_steps=list(steps),
                                  stage=stage)


def test_a_stage_may_also_run_adhoc_plans(eng):
    """A (patterns only) -> B (pattern or ad-hoc plan) -> A, cycle after cycle."""
    sid = eng.open_session("g", "r", superflow="rhythm")["gate_session_id"]
    with pytest.raises(Refused, match="STAGE_INCOMPLETE") as exc:
        adhoc(eng, sid, {"tools": ["t__work"]})     # B takes plans; A not done
    assert "an ad-hoc plan runs in stage 'b'" in str(exc.value)

    _, out = plan(eng, sid)
    offered = out["superflow"]["allowed_next"]
    assert offered == [{"stage": "b", "patterns": ["do_thing"], "move": "advance",
                        "adhoc": {"guidance": "work one item; finish by marking it done",
                                  "allowed_tools": ["t__work", "t__mark_done"],
                                  "max_steps": 2}}]

    started = adhoc(eng, sid, {"tools": ["t__work"]})     # enters B
    assert started["transitions"][0]["event"] == "stage_enter"
    assert started["superflow"]["stage"] == "b"
    call(eng, started["execution_id"], "t__work")
    done = eng.recount(started["execution_id"], "item a", "continue", "r")
    assert done["counted"] is True
    assert done["superflow"]["stage_complete"] is True

    run(eng, sid, "do_thing", ("t__work", None))           # a named B iteration
    again = eng.start_execution(sid, "r", "i", pattern_name="strategy")
    assert [t["event"] for t in again["transitions"]] == \
        ["cycle_complete", "stage_enter"]
    assert again["superflow"]["cycle"] == 2
    assert again["superflow"]["stage"] == "a"


def test_stage_adhoc_terms_narrow_the_plan(eng):
    sid = eng.open_session("g", "r", superflow="rhythm")["gate_session_id"]
    plan(eng, sid)
    with pytest.raises(Refused, match="PLAN_REJECTED") as exc:
        adhoc(eng, sid, {"tools": ["t__review"]})
    assert "stage 'b' allows" in str(exc.value)
    with pytest.raises(Refused, match="PLAN_REJECTED") as exc:
        adhoc(eng, sid, *[{"tools": ["t__work"]}] * 3)
    assert "at most 2" in str(exc.value)
    # a rejected plan moves nothing: the session is still at A, so the first
    # acceptable plan is the one that enters B
    out = adhoc(eng, sid, {"tools": ["t__work"]}, {"tools": ["t__mark_done"]})
    assert out["transitions"][0]["event"] == "stage_enter"


def test_policy_wide_adhoc_switch_still_wins(tmp_path):
    raw = yaml.safe_load(FLOW_POLICY)
    raw["adhoc_plans"] = {"enabled": False}
    pol = Policy.model_validate(raw)
    assert "stage-adhoc-disabled" in {f.code for f in lint_policy(pol)}
    engine = Engine(pol, Recorder())
    sid = engine.open_session("g", "r", superflow="rhythm")["gate_session_id"]
    _, out = plan(engine, sid)
    assert "adhoc" not in out["superflow"]["allowed_next"][0]
    with pytest.raises(Refused, match="PLAN_REJECTED"):
        adhoc(engine, sid, {"tools": ["t__work"]})


# --------------------------------------------------------------- binding

def engine_with(tmp_path, db="bind.db", **sessions):
    raw = dict(yaml.safe_load(FLOW_POLICY), sessions=sessions)
    return Engine(Policy.model_validate(raw), Recorder())


def test_superflows_are_opt_in_by_default(eng):
    out = eng.open_session("g", "r")
    assert "superflow" not in out
    assert "rhythm" in out["superflows_available"]
    eng.start_execution(out["gate_session_id"], "r", "i",
                        pattern_name="do_thing")              # runs free


def test_declare_superflow_binds_before_the_first_iteration(tmp_path):
    engine = engine_with(tmp_path, db="declare.db")
    sid = engine.open_session("g", "r")["gate_session_id"]
    with pytest.raises(Refused, match="UNKNOWN_SUPERFLOW"):
        engine.declare_superflow(sid, "nope", "r")
    out = engine.declare_superflow(sid, "rhythm", "plan, then work items")
    assert out["superflow"]["stage"] == "a"
    assert out["patterns_available"] == ["strategy"]
    with pytest.raises(Refused, match="SUPERFLOW_LOCKED"):
        engine.declare_superflow(sid, "campaign", "r")
    with pytest.raises(Refused, match="STAGE_INCOMPLETE"):
        engine.start_execution(sid, "r", "i", pattern_name="do_thing")

    free = engine.open_session("g", "r")["gate_session_id"]
    run(engine, free, "do_thing", ("t__work", None))
    with pytest.raises(Refused, match="SUPERFLOW_LOCKED") as exc:
        engine.declare_superflow(free, "rhythm", "r")
    assert "before the first iteration" in str(exc.value)


def test_required_superflow_refuses_undeclared_iterations(tmp_path):
    engine = engine_with(tmp_path, require_superflow=True)
    out = engine.open_session("g", "r")
    sid = out["gate_session_id"]
    assert out["next_call"]["call"] == "declare_superflow"
    assert "rhythm" in out["next_call"]["choices"]["superflow"]
    with pytest.raises(Refused, match="SUPERFLOW_REQUIRED") as exc:
        engine.start_execution(sid, "r", "i", pattern_name="strategy")
    refusal = json.loads(str(exc.value))
    assert "rhythm" in refusal["superflows_available"]
    assert refusal["next_call"]["call"] == "declare_superflow"
    with pytest.raises(Refused, match="SUPERFLOW_REQUIRED"):
        adhoc(engine, sid, {"tools": ["t__work"]})
    engine.declare_superflow(sid, "rhythm", "r")
    _, done = plan(engine, sid)
    assert done["superflow"]["stage_complete"] is True
    # open_session(superflow=) still declares in one step
    direct = engine.open_session("g", "r", superflow="rhythm")
    assert direct["superflow"]["stage"] == "a"


def test_default_superflow_applies_at_the_first_iteration(tmp_path):
    engine = engine_with(tmp_path, default_superflow="rhythm")
    out = engine.open_session("g", "r")
    assert "'rhythm'" in out["directive"]
    sid = out["gate_session_id"]
    # a refused first start leaves the session unbound...
    with pytest.raises(Refused, match="STAGE_INCOMPLETE"):
        engine.start_execution(sid, "r", "i", pattern_name="do_thing")
    assert "superflow" not in engine.get_session(sid)
    # ...so it can still declare another superflow
    assert engine.declare_superflow(sid, "campaign", "r")[
        "superflow"]["name"] == "campaign"

    other = engine.open_session("g", "r")["gate_session_id"]
    started = engine.start_execution(other, "r", "i", pattern_name="strategy")
    assert started["superflow"]["name"] == "rhythm"
    assert started["superflow"]["defaulted"] is True
    with pytest.raises(Refused, match="SUPERFLOW_LOCKED"):
        engine.declare_superflow(other, "campaign", "r")


def test_session_binding_references_are_validated():
    base = yaml.safe_load(FLOW_POLICY)
    with pytest.raises(ValidationError, match="default_superflow 'nope'"):
        Policy.model_validate(dict(base, sessions={"default_superflow": "nope"}))
    no_flows = {k: v for k, v in base.items() if k != "superflows"}
    with pytest.raises(ValidationError, match="defines no superflows"):
        Policy.model_validate(dict(no_flows,
                                   sessions={"require_superflow": True}))
    assert "sessions" not in json.loads(flow_policy().model_dump_json())


def test_stage_adhoc_tools_expand_tags():
    base = yaml.safe_load(FLOW_POLICY)
    raw = dict(base, tags={"work": ["t__work"]}, superflows=[{
        "name": "x", "stages": [{"name": "a", "patterns": ["do_thing"],
                                 "adhoc": {"allow": True,
                                           "allowed_tools": ["tag:work"]}}]}])
    stage = Policy.model_validate(raw).superflow("x").stage("a")
    assert stage.adhoc.allowed_tools == ["t__work"]


# --------------------------------------------------------------- evidence

def test_cycle_scope_reads_only_this_cycles_evidence(eng):
    sid = campaign(eng)
    plan(eng, sid, plan_id="p1", items=["a"])
    eid, _ = run(eng, sid, "do_thing", ("t__work", None))
    first = eng._executions[eid].calls[0].args["plan_id"]
    run(eng, sid, "debrief", ("t__review", None))
    plan(eng, sid, plan_id="p2", items=["a"])
    eid, _ = run(eng, sid, "do_thing", ("t__work", None))
    second = eng._executions[eid].calls[0].args["plan_id"]
    # `select: earliest` over a CYCLE: each cycle injects its own plan,
    # where session scope would keep injecting p1 forever.
    assert (first, second) == ("p1", "p2")


def test_cycle_scope_requires_this_cycles_work(eng):
    sid = eng.open_session("g", "r")["gate_session_id"]      # no superflow:
    eid = eng.start_execution(sid, "r", "i", pattern_name="debrief")["execution_id"]
    with pytest.raises(Refused, match="PREREQ_UNMET") as exc:
        call(eng, eid, "t__review")                # cycle falls back to session
    assert "anywhere in the current superflow cycle" in str(exc.value)


# -------------------------------------------------------------- recaps

def test_recap_keeps_one_rollup_line_per_cycle(eng):
    sid = campaign(eng)
    plan(eng, sid, items=["a"])
    run(eng, sid, "do_thing", ("t__work", None))
    run(eng, sid, "debrief", ("t__review", None), summary="cycle 1 lessons")
    eng.start_execution(sid, "r", "i", pattern_name="strategy")
    view = eng.get_session(sid)
    assert view["cycles"][0] == {"cycle": 1,
                                 "stages": ["plan", "work", "review"],
                                 "summary": "cycle 1 lessons"}
    assert view["superflow"]["stage"] == "plan"
    assert view["superflow"]["cycle"] == 2


# ------------------------------------------------- composition with loops

def test_a_stage_pattern_may_contain_a_loop(eng):
    sid = campaign(eng)
    plan(eng, sid, items=["a"])
    parent = eng.start_execution(sid, "r", "i",
                                 pattern_name="do_many")["execution_id"]
    child = eng.start_execution(sid, "r", "i", pattern_name="do_thing",
                                parent_execution_id=parent)
    assert "superflow" not in child          # loop iterations sit below the flow
    assert eng._executions[child["execution_id"]].stage == "work"
    call(eng, child["execution_id"], "t__work")
    eng.recount(child["execution_id"], "item", "close", "r")
    # the child did not count toward the stage; the parent does
    status = eng.get_session(sid)["superflow"]
    assert status["iterations_counted"] == 0
    out = eng.recount(parent, "loop done", "continue", "r")
    assert out["counted"] is True
    assert out["superflow"]["stage_complete"] is True


# ------------------------------------------------------------- restarts



# ---------------------------------------------------------------- policy

def test_superflow_references_are_validated():
    base = yaml.safe_load(FLOW_POLICY)
    for bad, match in (
        ({"name": "x", "stages": [{"name": "a", "patterns": ["nope"]}]},
         "undefined pattern"),
        ({"name": "x", "stages": [{"name": "a", "patterns": ["debrief"],
                                   "next": ["zz"]}]}, "unknown stage"),
        ({"name": "x", "start": "zz",
          "stages": [{"name": "a", "patterns": ["debrief"]}]}, "start"),
    ):
        raw = dict(base, superflows=[bad])
        with pytest.raises(ValidationError, match=match):
            Policy.model_validate(raw)


def test_lint_flags_unreachable_stages_and_overlap():
    findings = {f.code for f in lint_policy(flow_policy())}
    assert "stage-pattern-overlap" in findings          # `overlap` a -> b
    pol = Policy.model_validate(yaml.safe_load("""
patterns: [{name: p, steps: [{tools: [t__x]}]}]
superflows:
  - name: f
    stages:
      - {name: a, patterns: [p]}
      - {name: orphan, patterns: [p]}
"""))
    assert "stage-unreachable" in {f.code for f in lint_policy(pol)}


def test_shipped_superflow_example_loads_and_lints_clean():
    from pathlib import Path

    from tmspl.load import load_policy
    pol = load_policy(Path(__file__).resolve().parent.parent
                      / "examples" / "policy.superflow.example.yaml")      # fails on lint errors
    assert pol.superflow("investigation").start_stage == "plan"
    assert [f for f in lint_policy(pol) if f.severity == "warning"] == []


def test_unused_new_fields_leave_dumps_and_fingerprints_alone():
    """A policy that uses neither loops nor superflows must
    serialize exactly as before, or every gate upgrade would mint new policy
    versions and write pattern rows an older engine cannot read."""
    pol = Policy.model_validate({"patterns": [
        {"name": "p", "steps": [{"tools": ["t__x"]}]}]})
    dumped = json.loads(pol.model_dump_json())
    assert "superflows" not in dumped and "max_loop_depth" not in dumped
    assert "loop" not in dumped["patterns"][0]["steps"][0]
    assert "loop" in json.loads(StepDef.model_validate(
        {"loop": {"patterns": ["p"]}}).model_dump_json())
    stage = json.loads(flow_policy().model_dump_json())["superflows"][0]["stages"][0]
    assert "adhoc" not in stage                      # stage.adhoc came later


# ----------------------------------------------- end to end (plain host)

async def test_superflow_over_host_reports_stage_transitions(tmp_path):
    """The engine reports a stage_enter event when the session moves to the
    next stage. Carrying that event to a real tool through a linkage, and the
    argument mapping that goes with it, is the host's job and is tested in the
    gateway (test_superflow_over_mcp_fires_stage_linkages)."""
    pol = Policy.model_validate(yaml.safe_load("""
classification: {default: gated}
patterns:
  - {name: look, steps: [{tools: [toy__list_alerts]}]}
  - {name: fix, steps: [{tools: [toy__get_status]}]}
superflows:
  - name: ops
    stages:
      - {name: triage, patterns: [look], next: [repair]}
      - {name: repair, patterns: [fix], next: [triage]}
"""))
    store = Recorder()
    engine = Engine(pol, store)
    host = Host(engine)
    c = TestClient(host)
    sid = (await c.call_tool("open_session", {
        "policy_version": await policy_version(c),
        "goal": "keep it up", "reason": "r"}))["gate_session_id"]
    declared = await c.call_tool("declare_superflow", {
        "gate_session_id": sid, "superflow": "ops", "reason": "r"})
    assert declared["superflow"]["stage"] == "triage"
    with pytest.raises(Refused, match="STAGE_INCOMPLETE"):
        await c.call_tool("execute_pattern", {
            "gate_session_id": sid, "pattern": "fix", "reason": "r"})
    eid = (await c.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": "look",
        "reason": "r"}))["execution_id"]
    await gated_call(c, eid, "toy__list_alerts")
    await c.call_tool("recount", {"execution_id": eid, "summary": "triaged",
                                  "decision": "continue", "reason": "r"})
    out = await c.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": "fix", "reason": "r"})
    assert out["superflow"]["stage"] == "repair"
    entered = [e for e in host.events if e.get("event") == "stage_enter"]
    assert [(e["gate_session_id"], e["stage"], e["cycle"]) for e in entered][-1] \
        == (sid, "repair", 1)
