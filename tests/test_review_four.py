"""What the fourth code review (2026-11-23, of ad-hoc plans and tool
marriage) found, each pinned by a test. Numbers are that review's; the report
is kept as notes/STAGE-4-5-REVIEW-codex.md."""

import json

import pytest
import yaml

from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.lint import lint_plan, lint_policy
from tmspl.model import Policy, PolicyError, fingerprint
from tmspl.results import HostError
from memory_under_test import logged_calls

POLICY = """
classification:
  default: gated
  blocked: [t__drop]
tags:
  readers: [t__look, t__scan]
patterns:
  - name: named
    steps: [{name: s, tools: [t__look]}]
rules:
  t__once: {max_calls_per_execution: 1}
  t__secret: {hide_params: [token]}
adhoc_plans:
  enabled: true
  allowed_tools: ["t__a?", "t__look", "t__scan", "t__once", "t__drop", "t__secret"]
  max_steps: 3
  max_calls_per_step: 4
loop_guard: {max_calls_per_execution: 9, max_repeat_identical: 2}
"""

TOOLS = ["t__a1", "t__a22", "t__look", "t__scan", "t__once", "t__drop",
         "t__secret"]


def _policy(text: str = POLICY) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


def _gate(text: str = POLICY, memory=None, tools=TOOLS, **kw) -> Gate:
    return Gate(_policy(text), memory, tools=tools, **kw)


def _open(gate) -> str:
    return gate.open_session("g", "r", gate.policy_version)["gate_session_id"]


def _submit(gate, sid, steps, **kw):
    token = gate.plan_schema(sid)["plan_token"]
    return gate.submit_plan(sid, steps, "r", plan_token=token, **kw)


# ---- 1. a plan names its tools exactly ---------------------------------------

@pytest.mark.parametrize("tool", ["t__a*", "t__a?", "t__[al]*", "t__*"])
def test_a_plan_may_not_use_a_wildcard(tool):
    """The policy allows "t__a?" (one more character). A plan that wrote
    "t__a*" matched that TEXT, and would then have matched t__a22 at call
    time, which the policy does not allow."""
    gate = _gate()
    reply = _submit(gate, _open(gate), [{"tools": [tool]}])
    assert reply.code == "PLAN_REJECTED"
    assert "without wildcards" in reply.error.message


async def test_a_plan_cannot_reach_a_tool_outside_the_allow_list():
    gate = _gate()
    sid = _open(gate)
    assert _submit(gate, sid, [{"tools": ["t__a22"]}]).code == "PLAN_REJECTED"
    started = _submit(gate, sid, [{"tools": ["t__a1"]}])
    assert started.ok
    ctx = CallContext(started["execution_id"], "r")
    assert gate.begin_call("t__a22", {}, ctx).refusal.code == "NOT_IN_PATTERN"


def test_tags_still_work_in_a_plan_and_expand_to_names():
    gate = _gate()
    started = _submit(gate, _open(gate), [{"tags": ["readers"]}])
    assert started.ok
    assert started["pattern"]["steps"][0]["tools"] == ["t__look", "t__scan"]


# ---- 2. a reply is not a handle on the policy --------------------------------

def test_changing_a_schema_reply_does_not_change_the_policy():
    gate = _gate(tools=UNCHECKED)
    sid = _open(gate)
    reply = gate.plan_schema(sid)
    reply["rules"]["allowed_tools"].clear()
    reply["schema"]["maxItems"] = 99
    assert gate.engine.policy.adhoc_plans.allowed_tools[0] == "t__a?"
    assert gate.plan_schema(sid)["schema"]["maxItems"] == 3
    assert _submit(gate, sid, [{"tools": ["t__nope"]}]).code == "PLAN_REJECTED"


# ---- 3. asking is what is checked, not knowing the token ---------------------

def test_the_right_token_without_a_recorded_request_is_refused():
    """The token can be worked out from the session's id and the policy
    version, both of which a model has seen. So the REQUEST is what counts."""
    gate = _gate()
    sid = _open(gate)
    worked_out = gate.engine._plan_token(gate.engine._sessions[sid])
    reply = gate.submit_plan(sid, [{"tools": ["t__look"]}], "r",
                             plan_token=worked_out)
    assert reply.code == "PLAN_SCHEMA_NOT_READ"
    assert gate.plan_schema(sid)["plan_token"] == worked_out
    assert gate.submit_plan(sid, [{"tools": ["t__look"]}], "r",
                            plan_token=worked_out).ok


def test_after_the_session_is_moved_to_a_new_policy_it_must_ask_again():
    gate = _gate()
    sid = _open(gate)
    old = gate.plan_schema(sid)["plan_token"]
    gate.operator.load_policy(_policy(POLICY.replace("max_steps: 3", "max_steps: 2")))
    assert gate.operator.repin_session(sid).ok
    assert gate.submit_plan(sid, [{"tools": ["t__look"]}], "r",
                            plan_token=old).code == "PLAN_SCHEMA_STALE"
    new = gate.engine._plan_token(gate.engine._sessions[sid])
    assert gate.submit_plan(sid, [{"tools": ["t__look"]}], "r",
                            plan_token=new).code == "PLAN_SCHEMA_NOT_READ"
    asked = gate.plan_schema(sid)
    assert asked["schema"]["maxItems"] == 2
    assert gate.submit_plan(sid, [{"tools": ["t__look"]}], "r",
                            plan_token=asked["plan_token"]).ok


# ---- 4. nothing hidden is offered --------------------------------------------

def test_the_schema_never_lists_a_blocked_tool():
    gate = _gate()
    asked = gate.plan_schema(_open(gate))
    offered = asked["schema"]["items"]["properties"]["tools"]["items"]["enum"]
    assert "t__drop" not in offered and "t__a22" not in offered
    assert "t__drop" not in json.dumps(asked.data)
    unchecked = _gate(tools=UNCHECKED)
    patterns = unchecked.plan_schema(_open(unchecked))["rules"]["allowed_tools"]
    assert "t__drop" not in patterns and "t__a?" in patterns


def test_a_tool_blocked_and_hidden_since_the_session_opened_is_not_offered():
    """The session keeps its own policy, under which the tool is plannable.
    The host has since been told to hide it. It must not reach the model
    through the list."""
    gate = _gate()
    sid = _open(gate)
    hidden = POLICY.replace("blocked: [t__drop]",
                            "blocked: [t__drop, t__scan]\n  hide_blocked: true")
    gate.operator.load_policy(_policy(hidden))
    assert not gate.describe_tool("t__scan").visible
    assert "t__scan" not in json.dumps(gate.plan_schema(sid).data)


# ---- 5. reachability ----------------------------------------------------------

PHASES = """
classification: {default: gated}
patterns:
  - name: work
    steps: [{name: s, tools: [w__do]}]
bootstrap:
  steps: [{name: scope, tools: [b__scope], min_calls: 1}]
finalize:
  steps: [{name: handoff, tools: [f__handoff], min_calls: 1}]
"""


def test_a_session_whose_bootstrap_cannot_be_done_is_not_opened():
    gate = Gate(_policy(PHASES), tools=["w__do", "f__handoff"])
    gate.operator.register_prefix("b", ["b__scope"], status="unavailable")
    reply = gate.open_session("g", "r", gate.policy_version)
    assert reply.code == "TOOLS_UNAVAILABLE" and "bootstrap" in reply.error.message
    assert gate.operator.sessions() == []                    # nothing was opened
    gate.operator.register_prefix("b", ["b__scope"])
    assert gate.open_session("g", "r", gate.policy_version).ok


async def test_a_finalize_that_cannot_be_done_is_not_opened():
    gate = Gate(_policy(PHASES), tools=["w__do", "b__scope", "f__handoff"])
    sid = gate.open_session("g", "r", gate.policy_version)
    boot = sid["bootstrap"]["execution_id"]
    sid = sid["gate_session_id"]
    await gate.finish_call(gate.begin_call("b__scope", {}, CallContext(boot, "r")),
                           succeeded({}))
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    await gate.finish_call(gate.begin_call("w__do", {}, CallContext(eid, "r")),
                           succeeded({}))
    assert gate.recount(eid, "s", "close", "r").ok
    gate.operator.register_prefix("f", ["f__handoff"], status="unavailable")
    reply = gate.finalize_session(sid, "r")
    assert reply.code == "TOOLS_UNAVAILABLE" and "finalize" in reply.error.message
    assert gate.session(sid)["finalize"] == {"status": "not_started"}   # unchanged
    gate.operator.register_prefix("f", ["f__handoff"])
    assert gate.finalize_session(sid, "r").ok


# ---- 6. every problem, and capacity shared between steps ----------------------

def test_two_steps_that_need_the_same_capped_tool_are_caught():
    gate = _gate()
    reply = _submit(gate, _open(gate), [{"name": "a", "tools": ["t__once"]},
                                        {"name": "b", "tools": ["t__once"]}])
    assert reply.code == "PLAN_REJECTED"
    assert "between them need 2 calls" in reply.error.message


def test_the_same_holds_for_a_named_pattern_when_a_policy_loads():
    raw = yaml.safe_load(POLICY)
    raw["patterns"].append({"name": "twice", "steps": [
        {"name": "a", "tools": ["t__once"]}, {"name": "b", "tools": ["t__once"]}]})
    codes = [f.code for f in lint_policy(Policy.model_validate(raw))
             if f.severity == "error"]
    assert codes == ["min-calls-exceeds-rule"]


def test_a_problem_in_one_step_does_not_hide_a_problem_in_another():
    gate = _gate()
    reply = _submit(gate, _open(gate), [
        {"name": "a", "tools": ["t__look"], "max_calls": 9},        # over the cap
        {"name": "b", "tools": ["t__look"], "requires": []},         # may not say it
        {"name": "c", "tools": ["t__drop"]}])                        # blocked
    message = reply.error.message
    assert "step 1 asks for max_calls=9" in message
    assert "step 2 states its own `requires`" in message
    assert "[blocked-in-pattern]" in message and "step 3" in message


def test_validate_plan_refuses_a_blocked_tool_again():
    with pytest.raises(PolicyError, match="blocked"):
        _policy().validate_plan([{"tools": ["t__drop"]}])
    with pytest.raises(PolicyError, match="blocked"):
        lint_plan(_policy(), [{"tools": ["t__drop"]}])


# ---- 7. what the schema allows and what is accepted agree ---------------------

@pytest.mark.parametrize("step,why", [
    ({"tools": ["t__look"], "requires": []}, "requires"),
    ({"tools": ["t__look"], "loop": None}, "loop"),
    ({"tools": ["t__look"], "min_calls": "2"}, "whole number"),
    ({"tools": ["t__look"], "max_calls": True}, "whole number"),
    ({"tools": "t__look"}, "list of names"),
    ({"tools": ["t__look"], "name": 7}, "text"),
    ({"tools": ["not a tool"]}, "not a tool name"),
    ({"tools": ["t__look"], "min_calls": 3, "max_calls": 2}, "schema invalid"),
])
def test_what_the_schema_forbids_is_refused(step, why):
    gate = _gate()
    reply = _submit(gate, _open(gate), [step])
    assert reply.code == "PLAN_REJECTED" and why in reply.error.message


def test_the_schema_bounds_min_calls_too():
    gate = _gate()
    props = gate.plan_schema(_open(gate))["schema"]["items"]["properties"]
    assert props["min_calls"]["maximum"] == 4 and props["max_calls"]["maximum"] == 4


def test_a_plan_uses_only_tools_the_schema_offered():
    """A name under a prefix that MAY hold more tools is not in the list the
    model was given, so a plan may not use it."""
    gate = _gate(POLICY.replace('"t__a?", ', '"t__a?", "w__*", '))
    gate.operator.register_prefix("w", ["w__known"], status="partial")
    sid = _open(gate)
    offered = gate.plan_schema(sid)["schema"]["items"]["properties"]["tools"][
        "items"]["enum"]
    assert "w__known" in offered
    assert _submit(gate, sid, [{"tools": ["w__known"]}]).ok
    sid2 = _open(gate)
    reply = _submit(gate, sid2, [{"tools": ["w__guessed"]}])
    assert reply.code == "PLAN_REJECTED" and "not listed" in reply.error.message


# ---- 8. a stage the plan does not fit is not offered --------------------------

STAGES = """
classification: {default: gated}
patterns:
  - name: p
    steps: [{name: s, tools: [t__x]}]
adhoc_plans: {enabled: true}
superflows:
  - name: flow
    start: first
    stages:
      - name: first
        patterns: [p]
        adhoc: {allow: true, allowed_tools: [t__x]}
        next: [second, third]
      - name: second
        patterns: [p]
        adhoc: {allow: true, allowed_tools: [t__x]}
        next: []
      - name: third
        patterns: [p]
        adhoc: {allow: true, allowed_tools: [t__y]}
        next: []
"""


async def test_a_plan_is_not_asked_to_choose_a_stage_it_cannot_run_in():
    gate = Gate(_policy(STAGES), tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version,
                            superflow="flow")["gate_session_id"]
    eid = gate.start_pattern(sid, "p", "r")["execution_id"]
    await gate.finish_call(gate.begin_call("t__x", {}, CallContext(eid, "r")),
                           succeeded({}))
    assert gate.recount(eid, "s", "continue", "r").ok
    # a plan using t__y fits only the third stage; first and second allow t__x
    reply = _submit(gate, sid, [{"tools": ["t__y"]}])
    if reply.code == "STAGE_AMBIGUOUS":
        offered = {c["args"]["stage"] for c in reply.error.facts["next_calls"]}
        assert offered == {"third"}
    else:
        assert reply.ok and reply["superflow"]["stage"] == "third", reply.error


# ---- 9. what is recorded for a refused attempt --------------------------------

def test_a_name_that_is_not_a_tool_name_is_recorded_too():
    gate = _gate()
    sid = _open(gate)
    eid = gate.start_pattern(sid, "named", "r")["execution_id"]
    gate.begin_call("garbled", {"x": 1}, CallContext(eid, "r"))
    rows = [r for r in gate.ledger(sid, eid, page_size=50)["entries"]
            if r["tool"] == "garbled"]
    assert len(rows) == 1 and rows[0]["error"].startswith("TOOL_NOT_REGISTERED")


def test_a_refused_attempt_with_no_session_is_recorded():
    gate = _gate()
    gate.begin_call("t__ghost", {"x": 1})                    # no context at all
    rows, total = logged_calls(gate.engine, tool="t__ghost")
    assert total == 1 and rows[0]["verdict"] == "blocked"
    assert rows[0]["session_id"] is None


def test_a_hidden_argument_is_not_written_into_a_refused_attempt():
    gate = _gate(tools=[t for t in TOOLS if t != "t__secret"])   # so it is refused
    sid = _open(gate)
    eid = gate.start_pattern(sid, "named", "r")["execution_id"]
    gate.begin_call("t__secret", {"token": "hunter2", "q": 1}, CallContext(eid, "r"))
    rows, _ = logged_calls(gate.engine, tool="t__secret")
    assert "hunter2" not in json.dumps(rows, default=str)
    assert rows[0]["args"] == {"q": 1}


# ---- 10. the report covers every place a policy names a tool ------------------

EVERYWHERE = """
classification: {default: gated}
tags:
  group: [a__in_tag]
patterns:
  - name: p
    steps:
      - {name: s, tools: [a__step], requires: [{tools: [a__in_step_requires]}]}
rules:
  a__step:
    requires: [{tools: [a__in_rule_requires]}]
    inject_args: {token: {tools: [a__in_inject], path: t}}
adhoc_plans: {enabled: true, allowed_tools: [a__in_plans, "a__wild*"]}
linkages:
  - {name: l, trigger: open_session, call: {mcp: a__in_linkage}}
"""


def test_a_tool_named_anywhere_in_the_policy_is_in_the_report():
    gate = Gate(_policy(EVERYWHERE), tools=["a__step"])
    missing = set(gate.operator.tool_report()["missing"])
    assert missing == {"a__in_tag", "a__in_step_requires", "a__in_rule_requires",
                       "a__in_inject", "a__in_plans", "a__in_linkage"}
    with pytest.raises(HostError, match="a__in_inject"):
        Gate(_policy(EVERYWHERE), tools=["a__step"], strict_tools=True)


def test_strict_and_unchecked_together_make_no_sense():
    with pytest.raises(HostError, match="Choose one"):
        Gate(_policy(), tools=UNCHECKED, strict_tools=True)


def test_strict_mode_checks_a_replacement_policy_before_installing_it():
    clean = POLICY.replace('"t__drop", ', "").replace("blocked: [t__drop]", "blocked: []")
    gate = Gate(_policy(clean), tools=TOOLS, strict_tools=True)
    before = gate.policy_version
    with pytest.raises(HostError, match="t__brand_new"):
        gate.operator.load_policy(_policy(clean.replace(
            "t__once: {max_calls_per_execution: 1}",
            "t__once: {max_calls_per_execution: 1}\n  t__brand_new: {repeatable: true}")))
    assert gate.policy_version == before                     # not installed


# ---- 11. an unused new key changes no policy's identity -----------------------

def test_a_policy_that_does_not_use_the_new_key_keeps_its_version_id():
    without = _policy(POLICY.replace("  max_calls_per_step: 4\n", ""))
    assert "max_calls_per_step" not in without.adhoc_plans.model_dump()
    assert "max_calls_per_step" in _policy().adhoc_plans.model_dump()
    assert fingerprint(without) != fingerprint(_policy())


# ---- 12. registration ----------------------------------------------------------

def test_a_prefix_that_would_be_split_differently_is_refused():
    gate = _gate()
    with pytest.raises(HostError, match="cannot be a prefix"):
        gate.operator.register_prefix("a__b", status="partial")


@pytest.mark.parametrize("name", ["x__read[1]", "x__all*", "x__one?"])
def test_a_tool_whose_name_reads_as_a_pattern_cannot_be_registered(name):
    with pytest.raises(HostError, match="could never be named exactly"):
        Gate(_policy(), tools=[name])
    gate = _gate()
    with pytest.raises(HostError, match="could never be named exactly"):
        gate.operator.register_prefix("x", [name])
