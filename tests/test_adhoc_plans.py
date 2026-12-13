"""Ad-hoc plans (stage 4 of the open-issues work plan; design issue 5).

Your direction: for a model to submit a plan, it first asks for the schema to
write one; then it can submit one; and the submitted plan is linted.

Decided with it: the model asks once per session; a plan states no
requirements of its own; its limits stay within what the policy allows.
"""

import pytest
import yaml

from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.lint import lint_policy
from tmspl.model import Policy

POLICY = """
classification:
  default: gated
  open: [t__ping]
  blocked: [t__drop]
tags:
  readers: [t__look, t__scan]
patterns:
  - name: named
    steps: [{name: s, tools: [t__look]}]
bootstrap:
  steps: [{name: scope, tools: [t__scope], min_calls: 0}]
rules:
  t__once: {max_calls_per_execution: 1}
  t__act:
    requires: [{required_call: t__look, arg_binding: [{required_call_result_path: id, gated_call_arg: id}]}]
adhoc_plans:
  enabled: true
  allowed_tools: ["t__*"]
  max_steps: 3
  max_calls_per_step: 4
loop_guard: {max_calls_per_execution: 6, max_repeat_identical: 2}
"""

TOOLS = ["t__ping", "t__drop", "t__look", "t__scan", "t__act", "t__once",
         "t__scope", "t__bundled", "u__other"]


def _policy(text: str = POLICY) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


def _gate(text: str = POLICY, memory=None, tools=TOOLS) -> Gate:
    return Gate(_policy(text), memory, tools=tools)


def _open(gate) -> str:
    return gate.open_session("g", "r", gate.policy_version)["gate_session_id"]


def _submit(gate, sid, steps, **kw):
    token = gate.plan_schema(sid)["plan_token"]
    return gate.submit_plan(sid, steps, "r", plan_token=token, **kw)


# ---- the schema comes first --------------------------------------------------

@pytest.mark.covers("P01.1")
def test_a_plan_without_the_schema_token_is_refused():
    gate = _gate()
    sid = _open(gate)
    reply = gate.submit_plan(sid, [{"tools": ["t__look"]}], "r")
    assert reply.code == "PLAN_SCHEMA_NOT_READ"
    assert reply.error.facts["next_call"] == {
        "call": "plan_schema", "args": {"session_id": sid}, "needs": {}}
    assert gate.session(sid)["active_execution"] is None      # nothing started


def test_asking_for_the_schema_gives_a_token_that_submitting_accepts():
    gate = _gate()
    sid = _open(gate)
    asked = gate.plan_schema(sid)
    assert asked.ok and asked["plan_token"].startswith("plan-")
    started = gate.submit_plan(sid, [{"tools": ["t__look"]}], "r",
                               plan_token=asked["plan_token"])
    assert started.ok and started["pattern"]["name"] == "adhoc"


def test_the_suggested_next_call_can_be_made_as_given():
    gate = _gate()
    sid = _open(gate)
    suggestion = gate.plan_schema(sid)["next_call"]
    assert suggestion["call"] == "submit_plan"
    assert set(suggestion["needs"]) == {"steps", "intent", "reason"}
    reply = gate.submit_plan(**suggestion["args"],
                             steps=[{"tools": ["t__look"]}],
                             intent="look", reason="why")
    assert reply.ok


@pytest.mark.covers("P01.1")
def test_once_per_session_the_same_token_serves_every_plan_in_it():
    gate = _gate()
    sid = _open(gate)
    token = gate.plan_schema(sid)["plan_token"]
    for _ in range(2):
        started = gate.submit_plan(sid, [{"tools": ["t__look"]}], "r",
                                   plan_token=token)
        assert started.ok
        assert gate.recount(started["execution_id"], "s", "continue", "r").ok
    assert gate.plan_schema(sid)["plan_token"] == token       # asking again: same


@pytest.mark.covers("P01.1")
def test_a_token_from_another_session_or_a_made_up_one_is_refused():
    gate = _gate()
    one, two = _open(gate), _open(gate)
    other = gate.plan_schema(two)["plan_token"]
    for token in (other, "plan-0000000000000000", "x"):
        reply = gate.submit_plan(one, [{"tools": ["t__look"]}], "r",
                                 plan_token=token)
        assert reply.code == "PLAN_SCHEMA_STALE"




def test_asking_for_the_schema_is_recorded():
    gate = _gate()
    sid = _open(gate)
    gate.plan_schema(sid)
    tools = [e["tool"] for e in gate.ledger(sid, page_size=50)["entries"]]
    assert "stratigate.plan_schema" in tools


def test_a_named_pattern_needs_no_token():
    gate = _gate()
    sid = _open(gate)
    assert gate.start_pattern(sid, "named", "r").ok


def test_the_schema_is_refused_when_the_policy_has_plans_off():
    gate = _gate(POLICY.replace("enabled: true\n  allowed_tools", "enabled: false\n  allowed_tools"))
    sid = _open(gate)
    reply = gate.plan_schema(sid)
    assert reply.code == "PLAN_REJECTED"
    assert reply.error.facts["patterns"] == ["named"]


# ---- what the schema says ----------------------------------------------------

def test_the_schema_is_this_policy_s_not_the_general_one():
    gate = _gate()
    asked = gate.plan_schema(_open(gate))
    schema = asked["schema"]
    assert schema["type"] == "array" and schema["maxItems"] == 3
    step = schema["items"]
    assert step["additionalProperties"] is False and step["required"] == ["tools"]
    assert set(step["properties"]) == {"name", "tools", "min_calls", "max_calls"}
    assert "requires" not in step["properties"] and "loop" not in step["properties"]
    assert step["properties"]["max_calls"]["maximum"] == 4
    # only tools a plan may actually use: gated, allowed by adhoc_plans, and
    # not a bootstrap tool. Not the open one, the blocked one, or u__other.
    assert step["properties"]["tools"]["items"]["enum"] == [
        "t__act", "t__bundled", "t__look", "t__once", "t__scan"]
    assert asked["rules"]["max_calls_per_execution"] == 6


def test_every_plan_the_schema_s_tool_list_allows_is_accepted_tool_by_tool():
    gate = _gate()
    sid = _open(gate)
    asked = gate.plan_schema(sid)
    for tool in asked["schema"]["items"]["properties"]["tools"]["items"]["enum"]:
        started = gate.submit_plan(sid, [{"tools": [tool]}], "r",
                                   plan_token=asked["plan_token"])
        assert started.ok, (tool, started.error)
        assert gate.recount(started["execution_id"], "s", "continue", "r").ok


def test_with_no_tools_registered_the_schema_gives_the_patterns_instead():
    gate = _gate(tools=UNCHECKED)
    asked = gate.plan_schema(_open(gate))
    assert "enum" not in asked["schema"]["items"]["properties"]["tools"]["items"]
    assert asked["rules"]["tools"] is None
    assert asked["rules"]["allowed_tools"] == ["t__*"]


# ---- a submitted plan is linted ----------------------------------------------

def test_a_plan_that_needs_more_calls_than_the_budget_is_refused_at_submit():
    gate = _gate()
    sid = _open(gate)
    reply = _submit(gate, sid, [{"tools": ["t__look"], "min_calls": 4},
                                {"tools": ["t__scan"], "min_calls": 3}])
    assert reply.code == "PLAN_REJECTED"
    assert "[pattern-exceeds-budget]" in reply.error.message
    assert "needs at least 7 calls" in reply.error.message
    assert gate.session(sid)["active_execution"] is None


def test_a_step_that_asks_for_more_than_a_rule_allows_is_refused_at_submit():
    gate = _gate()
    reply = _submit(gate, _open(gate), [{"tools": ["t__once"], "min_calls": 2}])
    assert reply.code == "PLAN_REJECTED"
    assert "[min-calls-exceeds-rule]" in reply.error.message


def test_every_problem_is_listed_not_only_the_first():
    gate = _gate()
    reply = _submit(gate, _open(gate), [
        {"name": "a", "tools": ["t__once"], "min_calls": 2},
        {"name": "b", "tools": ["t__ping"]},
        {"name": "c", "tools": ["t__drop"], "min_calls": 4}])
    message = reply.error.message
    for code in ("min-calls-exceeds-rule", "ungated-in-pattern",
                 "blocked-in-pattern", "pattern-exceeds-budget"):
        assert f"[{code}]" in message, code


def test_a_plan_gets_exactly_the_findings_the_same_named_pattern_gets():
    """One set of checks. Write the plan as a named pattern in the policy and
    the linter reports the same codes."""
    steps = [{"name": "a", "tools": ["t__once"], "min_calls": 2},
             {"name": "b", "tools": ["t__look"], "min_calls": 4},
             {"name": "c", "tools": ["t__scan"], "min_calls": 2}]
    as_named = yaml.safe_load(POLICY)
    as_named["patterns"].append({"name": "same", "steps": steps})
    named_codes = sorted(f.code for f in lint_policy(Policy.model_validate(as_named))
                         if f.severity == "error")
    gate = _gate()
    reply = _submit(gate, _open(gate), steps)
    plan_codes = sorted(c for c in ("min-calls-exceeds-rule", "ungated-in-pattern",
                                    "blocked-in-pattern", "pattern-exceeds-budget",
                                    "max-below-min")
                        if f"[{c}]" in reply.error.message)
    assert plan_codes == named_codes == ["min-calls-exceeds-rule",
                                         "pattern-exceeds-budget"]


def test_a_clean_plan_carries_no_warnings():
    gate = _gate()
    started = _submit(gate, _open(gate), [{"tools": ["t__look"]}])
    assert started.ok and "plan_warnings" not in started


# ---- what a plan may not say -------------------------------------------------

def test_a_plan_may_not_state_requirements():
    gate = _gate()
    reply = _submit(gate, _open(gate), [
        {"tools": ["t__act"], "requires": [{"tools": ["t__look"]}]}])
    assert reply.code == "PLAN_REJECTED" and "may not" in reply.error.message


async def test_the_policy_s_rules_apply_inside_a_plan_whatever_it_says():
    """The plan lists t__act with no mention of looking first. The rule on
    t__act still requires it."""
    gate = _gate()
    sid = _open(gate)
    started = _submit(gate, sid, [{"name": "look", "tools": ["t__look"], "min_calls": 0},
                                  {"name": "act", "tools": ["t__act"]}])
    ctx = CallContext(started["execution_id"], "r")
    refused = gate.begin_call("t__act", {"id": 7}, ctx).refusal
    assert refused.code == "PREREQ_UNMET"
    assert refused.facts["source"] == {"kind": "rule", "rule": "t__act"}
    await gate.finish_call(gate.begin_call("t__look", {}, ctx), succeeded({"id": 7}))
    assert gate.begin_call("t__act", {"id": 7}, ctx).decision == "allow"


def test_a_plan_s_limits_stay_within_what_the_policy_allows():
    gate = _gate()
    sid = _open(gate)
    over = _submit(gate, sid, [{"tools": ["t__look"], "max_calls": 5}])
    assert over.code == "PLAN_REJECTED" and "at most 4" in over.error.message
    under = _submit(gate, sid, [{"tools": ["t__look"], "max_calls": 2}])
    assert under.ok and under["pattern"]["steps"][0]["max_calls"] == 2


def test_a_step_that_states_no_maximum_gets_the_policy_s():
    gate = _gate()
    started = _submit(gate, _open(gate), [{"tools": ["t__look"]}])
    assert started["pattern"]["steps"][0]["max_calls"] == 4


@pytest.mark.parametrize("steps,why", [
    ([], "at least one step"),
    ([{"tools": ["t__look"]}] * 4, "at most 3"),
    ([{"tools": ["t__scope"]}], "bootstrap tool"),
    ([{"tools": ["u__other"]}], "outside the tools"),
    ([{"tools": ["t__look"], "loop": {"patterns": ["named"]}}], ""),
    ([{"tools": ["t__look"], "surprise": 1}], "schema invalid"),
])
def test_the_other_things_a_plan_may_not_do(steps, why):
    gate = _gate()
    reply = _submit(gate, _open(gate), steps)
    assert reply.code == "PLAN_REJECTED"
    assert why in reply.error.message


def test_a_refused_plan_points_back_to_the_schema():
    gate = _gate()
    sid = _open(gate)
    reply = _submit(gate, sid, [])
    assert reply.error.facts["next_call"]["call"] == "plan_schema"
    assert reply.error.facts["adhoc_rules"]["max_steps"] == 3
