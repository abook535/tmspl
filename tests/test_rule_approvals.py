"""Approvals on rules, several approvals for one declaration, and who decides.

A rule can name an approval: a call of that tool is then declared and approved
before it runs, however the tool is reached. One declaration can need several
approvals, the block's own and one for each declared tool whose rule names an
approval the others do not cover. The policy's `approval_mode` says whether a
reviewer's word counts. A plan a model submits can group steps to be approved
together; it cannot name an approval.
"""

import json

import pytest
import yaml
from pydantic import ValidationError

from memory_under_test import Recorder
from tmspl.gate import CallContext, Gate, succeeded
from tmspl.model import Policy, PolicyError

POLICY = """
classification: {default: gated}
loop_guard: {max_repeat_identical: 9}
adhoc_plans: {enabled: true}
approvals:
  change:   {max_actions: 4}
  security: {max_actions: 3, description: "security reviews this", expires: 60}
  deploy:   {}
  dba:      {}
patterns:
  - name: plain            # no approval written anywhere in the pattern
    steps:
      - {name: look, tools: [ops__status], min_calls: 0}
      - {name: act, tools: [ops__drain, ops__note], max_calls: 6}
      - {name: after, tools: [ops__update], min_calls: 0}
  - name: wild             # the step lists its tools by a wildcard
    steps:
      - {name: act, tools: ["ops__*"], max_calls: 6}
  - name: under-security
    steps:
      - approved_by: security
        steps: [{name: act, tools: [ops__drain]}]
  - name: under-change
    steps:
      - approved_by: change
        steps: [{name: act, tools: [ops__drain, ops__restart]}]
  - name: under-deploy
    steps:
      - approved_by: deploy
        steps:
          - {name: act, tools: [ops__drain, ops__restart, ops__migrate],
             max_calls: 6}
  - name: two-steps
    steps:
      - {name: drain, tools: [ops__drain]}
      - {name: migrate, tools: [ops__migrate]}
rules:
  ops__drain:   {approval: security, or_approved_under: [change]}
  ops__migrate: {approval: dba}
  ops__restart: {hide_params: [token]}
"""

TOOLS = ["ops__status", "ops__drain", "ops__note", "ops__update",
         "ops__restart", "ops__migrate"]


def drain(node: str = "n7") -> dict:
    return {"tool": "ops__drain", "args": {"node": node}}


RESTART = {"tool": "ops__restart", "args": {"service": "api"}}
MIGRATE = {"tool": "ops__migrate", "args": {"name": "m1"}}


def _policy(text: str = POLICY) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


def _started(pattern: str = "plain", text: str = POLICY):
    memory = Recorder()
    gate = Gate(_policy(text), memory, tools=TOOLS)
    sid = gate.open_session("the goal", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, pattern, "r", "fix it")["execution_id"]
    return gate, memory, sid, CallContext(eid, "r")


def _planned(steps, text: str = POLICY):
    memory = Recorder()
    gate = Gate(_policy(text), memory, tools=TOOLS)
    sid = gate.open_session("the goal", "r", gate.policy_version)["gate_session_id"]
    token = gate.plan_schema(sid)["plan_token"]
    reply = gate.submit_plan(sid, steps, "r", plan_token=token)
    return gate, memory, sid, reply


async def _call(gate, ctx, tool, args=None, result=None):
    begun = gate.begin_call(tool, args or {}, ctx)
    assert begun.refusal is None, begun.refusal
    return begun, await gate.finish_call(begun, succeeded(result or {"ok": True}))


def _code(gate, ctx, tool, args=None):
    return gate.begin_call(tool, args or {}, ctx).refusal.code


def _needs(reply) -> list[str]:
    return [a["approval"] for a in reply["approvals"]]


def _approve_all(gate, reply, **kw):
    for request in reply["approvals"]:
        gate.report_approval(request["request_id"], True, **kw)


# ---- what loads ------------------------------------------------------------------

@pytest.mark.covers("D13.5")
@pytest.mark.parametrize("old,new,message", [
    ("approval: security, or_approved_under: [change]", "approval: nobody",
     "not defined under approvals"),
    ("or_approved_under: [change]", "or_approved_under: [nobody]",
     "not defined under approvals"),
    ("{approval: security, or_approved_under: [change]}",
     "{or_approved_under: [change]}", "set `approval` too"),
    ("{name: look, tools: [ops__status], min_calls: 0}",
     "{name: look, tools: [ops__status], min_calls: 0, together: 1}",
     "TMSPL sets itself"),
    ("approval_mode", "approval_mode", None),            # placeholder, see below
])
def test_what_does_not_load(old, new, message):
    if message is None:
        with pytest.raises(ValidationError):
            _policy(POLICY + "approval_mode: sometimes\n")
        return
    assert old in POLICY
    with pytest.raises((ValueError, PolicyError), match=message):
        _policy(POLICY.replace(old, new, 1))


@pytest.mark.covers("D15.1")
def test_a_person_is_in_the_loop_unless_the_policy_says_otherwise():
    assert _policy().approval_mode == "hitl"
    assert _policy(POLICY + "approval_mode: hotl\n").approval_mode == "hotl"


@pytest.mark.covers("D16.1")
def test_plans_are_off_unless_the_policy_turns_them_on():
    text = POLICY.replace("adhoc_plans: {enabled: true}\n", "")
    gate = Gate(_policy(text), Recorder(), tools=TOOLS)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    refused = gate.plan_schema(sid)
    assert refused.code == "PLAN_REJECTED"
    assert "not enabled" in refused.error.message
    # with no schema to ask for there is no token, so no plan gets in
    assert not gate.submit_plan(sid, [{"tools": ["ops__status"]}], "r",
                                plan_token="plan-x").ok


# ---- a rule's approval, in a step under none --------------------------------------

@pytest.mark.covers("D13.1")
async def test_a_tool_whose_rule_names_an_approval_is_held_until_declared():
    gate, memory, sid, ctx = _started()
    assert _code(gate, ctx, "ops__drain", {"node": "n7"}) == "NOT_IN_BUNDLE"
    # the step's other tool needs none, and runs undeclared
    await _call(gate, ctx, "ops__note", {"text": "about to drain"})

    reply = gate.declare_bundle(ctx.execution_id, [drain()], "drain it")
    assert reply.ok and _needs(reply) == ["security"]
    [due] = reply.due
    assert (due.kind, due.linkage) == ("approval", "security")
    assert (due.arguments["description"], due.arguments["expires"]) == (
        "security reviews this", 60)
    # awaited: nothing is let through, the unprotected tool included
    for tool in ("ops__drain", "ops__note"):
        assert _code(gate, ctx, tool) == "BUNDLE_UNAPPROVED"

    gate.report_approval(due.id, True, by="sam")
    begun, _ = await _call(gate, ctx, "ops__drain", {"node": "HACKED"})
    assert begun.arguments == {"node": "n7"}          # the declared arguments
    # the rest of the step was never bundled
    await _call(gate, ctx, "ops__note", {"text": "drained"})


@pytest.mark.covers("D13.2")
async def test_a_step_is_declared_for_once_with_every_call_that_needs_approval():
    gate, _, _, ctx = _started()
    reply = gate.declare_bundle(
        ctx.execution_id, [drain("n7"), drain("n8"), drain("n9")], "r")
    assert _needs(reply) == ["security"]               # one request for all three
    _approve_all(gate, reply)
    seen = []
    for _ in range(3):
        begun, _done = await _call(gate, ctx, "ops__drain")
        seen.append(begun.arguments["node"])
    assert seen == ["n7", "n8", "n9"]                  # each as declared, in order
    # a further call that needs approval, and a second declaration, are refused
    assert _code(gate, ctx, "ops__drain", {"node": "n10"}) == "NOT_IN_BUNDLE"
    again = gate.declare_bundle(ctx.execution_id, [drain("n10")], "r")
    assert again.code == "ALREADY_DECLARED"


@pytest.mark.covers("D13.1")
async def test_a_second_declaration_is_refused_while_the_first_is_awaited():
    gate, _, _, ctx = _started()
    gate.declare_bundle(ctx.execution_id, [drain()], "r")
    assert gate.declare_bundle(ctx.execution_id, [drain("n8")], "r").code \
        == "BUNDLE_UNAPPROVED"


@pytest.mark.covers("D13.2")
async def test_only_tools_that_need_approval_are_declared_for_such_a_step():
    gate, _, _, ctx = _started()
    reply = gate.declare_bundle(
        ctx.execution_id, [drain(), {"tool": "ops__note", "args": {}}], "r")
    assert reply.code == "TOOL_NOT_BUNDLEABLE"
    assert "needs no approval" in reply.error.message
    # and where nothing needs approval there is nothing to declare
    only_note = gate.declare_bundle(
        ctx.execution_id, [{"tool": "ops__note", "args": {}}], "r")
    assert only_note.code == "NO_APPROVAL_BLOCK"


@pytest.mark.covers("D13.1")
async def test_a_denial_holds_the_protected_calls_and_not_the_rest_of_the_step():
    gate, _, _, ctx = _started()
    reply = gate.declare_bundle(ctx.execution_id, [drain()], "r")
    verdict = gate.report_approval(reply["approvals"][0]["request_id"], False,
                                   note="not now")
    assert (verdict["verdict"], verdict["bundle"]) == ("denied", "denied")
    assert _code(gate, ctx, "ops__drain") == "APPROVAL_DENIED"
    await _call(gate, ctx, "ops__note")


@pytest.mark.covers("D13.3")
async def test_a_wildcard_in_the_step_does_not_let_the_tool_through():
    gate, _, _, ctx = _started("wild")
    await _call(gate, ctx, "ops__status")
    assert _code(gate, ctx, "ops__drain", {"node": "n7"}) == "NOT_IN_BUNDLE"
    reply = gate.declare_bundle(ctx.execution_id, [drain()], "r")
    assert _needs(reply) == ["security"]
    _approve_all(gate, reply)
    await _call(gate, ctx, "ops__drain")


@pytest.mark.covers("D13.3")
async def test_each_of_two_steps_has_its_own_declaration():
    """The second step's arguments may come from what the first returned."""
    gate, _, _, ctx = _started("two-steps")
    # the later step cannot be declared for before the earlier one is done
    assert gate.declare_bundle(ctx.execution_id, [MIGRATE], "r").code == "STEP_UNMET"
    first = gate.declare_bundle(ctx.execution_id, [drain()], "r")
    _approve_all(gate, first)
    _, done = await _call(gate, ctx, "ops__drain", result={"freed": "m7"})
    second = gate.declare_bundle(
        ctx.execution_id,
        [{"tool": "ops__migrate", "args": {"name": done.result["freed"]}}], "r")
    assert second.ok and _needs(second) == ["dba"]
    assert second["bundle_id"] != first["bundle_id"]
    _approve_all(gate, second)
    begun, _ = await _call(gate, ctx, "ops__migrate")
    assert begun.arguments == {"name": "m7"}


def test_starting_a_pattern_says_what_will_need_declaring():
    gate, _, _, _ = _started()
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    reply = gate.start_pattern(sid, "plain", "r")
    assert reply["needs_declaring"] == [{
        "steps": [2, 2], "names": ["act"], "tools": ["ops__drain"],
        "declare": reply["needs_declaring"][0]["declare"]}]
    [act] = [e for e in reply["allowed_now"] if e["name"] == "act"]
    assert act["needs_declaring"] == ["ops__drain"]


# ---- what one declaration needs ------------------------------------------------------

@pytest.mark.covers("D14.1")
@pytest.mark.parametrize("pattern,needed", [
    ("under-security", ["security"]),      # the block is under the rule's own
    ("under-change", ["change"]),          # the block is under one it accepts
    ("under-deploy", ["deploy", "security"]),   # neither: both are required
    ("plain", ["security"]),               # no block: the rule's
])
async def test_the_approvals_a_declared_drain_needs(pattern, needed):
    gate, _, _, ctx = _started(pattern)
    reply = gate.declare_bundle(ctx.execution_id, [drain()], "r")
    assert reply.ok and _needs(reply) == needed
    assert [d.linkage for d in reply.due] == needed


@pytest.mark.covers("D14.1")
async def test_only_what_is_declared_counts():
    """The block could call the drain, but this declaration does not."""
    gate, _, _, ctx = _started("under-deploy")
    reply = gate.declare_bundle(ctx.execution_id, [RESTART], "r")
    assert _needs(reply) == ["deploy"]


@pytest.mark.covers("D14.2")
async def test_both_are_required_before_anything_in_the_block_runs():
    gate, memory, sid, ctx = _started("under-deploy")
    reply = gate.declare_bundle(ctx.execution_id, [drain(), RESTART], "r")
    deploy, security = (a["request_id"] for a in reply["approvals"])
    assert [d.id for d in gate.due_calls(sid)] == [deploy, security]

    first = gate.report_approval(deploy, True, by="dee")
    assert (first["verdict"], first["bundle"]) == ("approved", "pending")
    for tool in ("ops__drain", "ops__restart"):         # one of two is not enough
        assert _code(gate, ctx, tool) == "BUNDLE_UNAPPROVED"
    assert [d.id for d in gate.due_calls(sid)] == [security]

    second = gate.report_approval(security, True, by="sam")
    assert (second["verdict"], second["bundle"]) == ("approved", "approved")
    await _call(gate, ctx, "ops__drain")
    await _call(gate, ctx, "ops__restart")
    saved = memory.docs["bundle"][reply["bundle_id"]]
    assert [(r["approval"], r["status"], r["decided_by"])
            for r in saved["requests"]] == [
        ("deploy", "approved", "dee"), ("security", "approved", "sam")]


@pytest.mark.covers("D14.2")
async def test_one_denial_closes_the_declaration_and_withdraws_the_rest():
    gate, _, sid, ctx = _started("under-deploy")
    reply = gate.declare_bundle(ctx.execution_id, [drain(), RESTART], "r")
    deploy, security = (a["request_id"] for a in reply["approvals"])
    verdict = gate.report_approval(security, False, note="no drains today")
    assert verdict["verdict"] == "denied" and verdict["bundle"] == "denied"
    assert verdict["withdrawn"] == [deploy]
    assert gate.due_calls(sid) == []                    # nothing is left to ask
    with pytest.raises(Exception, match="already decided or withdrawn"):
        gate.report_approval(deploy, True)
    for tool in ("ops__drain", "ops__restart"):
        assert _code(gate, ctx, tool) == "APPROVAL_DENIED"


@pytest.mark.covers("D14.3")
async def test_each_approver_sees_the_whole_declaration_and_which_calls_are_theirs():
    gate, _, _, ctx = _started("under-deploy")
    reply = gate.declare_bundle(ctx.execution_id, [drain(), RESTART, MIGRATE], "r")
    assert _needs(reply) == ["deploy", "security", "dba"]
    shown = {d.linkage: d.arguments for d in reply.due}
    for name, doc in shown.items():
        assert [a["tool"] for a in doc["actions"]] == [
            "ops__drain", "ops__restart", "ops__migrate"]
        assert sorted(doc["also_needs"]) == sorted(set(shown) - {name})
        assert doc["bundle_id"] == reply["bundle_id"] and doc["mode"] == "hitl"
    mine = {name: [a["tool"] for a in doc["actions"] if a["for_this_approval"]]
            for name, doc in shown.items()}
    assert mine == {
        "deploy": ["ops__drain", "ops__restart", "ops__migrate"],   # the block's
        "security": ["ops__drain"], "dba": ["ops__migrate"]}


@pytest.mark.covers("D14.3")
async def test_an_approval_another_declared_tool_brought_in_is_accepted_too():
    """ops__scan accepts `dba`, which the declared migrate already needs."""
    text = POLICY.replace(
        "  ops__restart: {hide_params: [token]}",
        "  ops__restart: {approval: security, or_approved_under: [dba]}")
    gate, _, _, ctx = _started("under-deploy", text)
    reply = gate.declare_bundle(ctx.execution_id, [MIGRATE, RESTART], "r")
    assert _needs(reply) == ["deploy", "dba"]
    # declared the other way round, the restart's own approval comes in first
    gate, _, _, ctx = _started("under-deploy", text)
    reply = gate.declare_bundle(ctx.execution_id, [RESTART, MIGRATE], "r")
    assert _needs(reply) == ["deploy", "security", "dba"]


@pytest.mark.covers("D14.3")
async def test_a_rule_approval_limits_the_calls_that_need_it():
    gate, _, _, ctx = _started("under-deploy")
    four = gate.declare_bundle(
        ctx.execution_id, [drain("a"), drain("b"), drain("c"), drain("d")], "r")
    assert four.code == "BUNDLE_SIZE" and "'security'" in four.error.message
    # the restart is not security's to count
    three = gate.declare_bundle(
        ctx.execution_id, [drain("a"), drain("b"), drain("c"), RESTART], "r")
    assert three.ok


@pytest.mark.covers("D14.2")
async def test_a_declaration_needing_several_is_not_decided_by_its_bundle_id():
    gate, _, _, ctx = _started("under-deploy")
    reply = gate.declare_bundle(ctx.execution_id, [drain()], "r")
    with pytest.raises(Exception, match="needs 2 approvals"):
        gate.report_approval(reply["bundle_id"], True)


# ---- what the gate manages is not the model's to declare ------------------------------

@pytest.mark.covers("D13.4")
async def test_a_hidden_argument_is_dropped_from_a_declaration():
    gate, _, _, ctx = _started("under-change")
    reply = gate.declare_bundle(
        ctx.execution_id,
        [{"tool": "ops__restart", "args": {"service": "api", "token": "MINE"}}], "r")
    assert reply["discarded_args"] == ["ops__restart.token"]
    assert reply["declared_actions"] == [RESTART]
    [due] = reply.due
    assert "MINE" not in json.dumps(due.arguments)      # the approver never saw it
    gate.report_approval(due.id, True)
    begun, _ = await _call(gate, ctx, "ops__restart", {"token": "AGAIN"})
    assert begun.arguments == {"service": "api"}         # and it is not put back


# ---- who decides ------------------------------------------------------------------------

HOTL = POLICY + "approval_mode: hotl\n"


@pytest.mark.covers("D15.1")
async def test_with_a_person_in_the_loop_a_reviewer_s_word_is_not_taken():
    gate, _, sid, ctx = _started()
    [request] = gate.declare_bundle(ctx.execution_id, [drain()], "r")["approvals"]
    rid = request["request_id"]
    for approved in (True, False):
        verdict = gate.report_approval(rid, approved, by="bot", who="reviewer")
        assert verdict["verdict"] == "refused" and "hitl" in verdict["message"]
    assert _code(gate, ctx, "ops__drain") == "BUNDLE_UNAPPROVED"
    assert [d.id for d in gate.due_calls(sid)] == [rid]   # still waiting
    assert gate.report_approval(rid, True, by="sam")["verdict"] == "approved"
    await _call(gate, ctx, "ops__drain")


@pytest.mark.covers("D15.2")
async def test_with_a_person_on_the_loop_a_reviewer_s_approval_stands():
    gate, memory, _, ctx = _started(text=HOTL)
    reply = gate.declare_bundle(ctx.execution_id, [drain()], "r")
    assert reply.due[0].arguments["mode"] == "hotl"
    rid = reply["approvals"][0]["request_id"]
    verdict = gate.report_approval(rid, True, by="bot", who="reviewer")
    assert (verdict["verdict"], verdict["bundle"]) == ("approved", "approved")
    await _call(gate, ctx, "ops__drain")
    [request] = memory.docs["bundle"][reply["bundle_id"]]["requests"]
    assert (request["decided_as"], request["decided_by"]) == ("reviewer", "bot")


@pytest.mark.covers("D15.2")
@pytest.mark.parametrize("person_approves", [True, False])
async def test_what_a_reviewer_refuses_goes_to_a_person(person_approves):
    gate, memory, sid, ctx = _started(text=HOTL)
    reply = gate.declare_bundle(ctx.execution_id, [drain()], "r")
    rid = reply["approvals"][0]["request_id"]
    verdict = gate.report_approval(rid, False, by="bot", note="looks risky",
                                   who="reviewer")
    assert verdict["verdict"] == "needs_person"
    assert _code(gate, ctx, "ops__drain") == "BUNDLE_UNAPPROVED"   # it still waits
    assert [d.id for d in gate.due_calls(sid)] == [rid]
    [request] = memory.docs["bundle"][reply["bundle_id"]]["requests"]
    assert (request["status"], request["needs_person"],
            request["reviewer_note"]) == ("pending", True, "looks risky")
    # the reviewer has had its say
    again = gate.report_approval(rid, True, by="bot", who="reviewer")
    assert again["verdict"] == "refused" and "person" in again["message"]

    final = gate.report_approval(rid, person_approves, by="sam")
    if person_approves:
        assert final["verdict"] == "approved"
        await _call(gate, ctx, "ops__drain")
    else:
        assert final["verdict"] == "denied"
        assert _code(gate, ctx, "ops__drain") == "APPROVAL_DENIED"


@pytest.mark.covers("D15.2")
async def test_a_person_may_decide_before_the_reviewer_does():
    gate, _, _, ctx = _started(text=HOTL)
    rid = gate.declare_bundle(ctx.execution_id, [drain()], "r")["approvals"][0]["request_id"]
    assert gate.report_approval(rid, False, by="sam")["verdict"] == "denied"
    with pytest.raises(Exception, match="already decided"):
        gate.report_approval(rid, True, by="bot", who="reviewer")


@pytest.mark.covers("D15.3")
async def test_each_of_several_requests_goes_through_the_mode_on_its_own():
    gate, _, _, ctx = _started("under-deploy", HOTL)
    reply = gate.declare_bundle(ctx.execution_id, [drain()], "r")
    deploy, security = (a["request_id"] for a in reply["approvals"])
    assert gate.report_approval(deploy, True, who="reviewer")["bundle"] == "pending"
    assert gate.report_approval(security, False, who="reviewer")["verdict"] \
        == "needs_person"
    assert _code(gate, ctx, "ops__drain") == "BUNDLE_UNAPPROVED"
    assert gate.report_approval(security, True, by="sam")["bundle"] == "approved"
    await _call(gate, ctx, "ops__drain")


@pytest.mark.covers("D15.3")
def test_who_decided_is_a_person_or_a_reviewer():
    gate, _, _, ctx = _started()
    rid = gate.declare_bundle(ctx.execution_id, [drain()], "r")["approvals"][0]["request_id"]
    with pytest.raises(Exception, match='"human" or "reviewer"'):
        gate.report_approval(rid, True, who="robot")


# ---- plans a model submits --------------------------------------------------------------

@pytest.mark.covers("D16.1")
def test_the_plan_schema_says_which_tools_need_approval_and_how_to_plan_for_it():
    gate = Gate(_policy(), Recorder(), tools=TOOLS)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    schema = gate.plan_schema(sid)
    guide = schema["rules"]["approval"]
    assert guide["tools_needing_approval"] == ["ops__drain", "ops__migrate"]
    assert set(guide) >= {"how", "one_declaration_per_step", "look_first",
                          "when_to_group", "when_not_to_group", "why"}
    # the schema takes a step, or a group of steps
    kinds = schema["schema"]["items"]["oneOf"]
    assert [sorted(k["required"]) for k in kinds] == [["tools"], ["approve_together"]]


@pytest.mark.covers("D16.1")
def test_with_nothing_to_approve_the_schema_says_nothing_about_it():
    text = POLICY[:POLICY.index("rules:")]
    gate = Gate(_policy(text), Recorder(), tools=TOOLS)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    schema = gate.plan_schema(sid)
    assert "approval" not in schema["rules"]
    assert "oneOf" not in schema["schema"]["items"]


@pytest.mark.covers("D16.2")
async def test_a_plan_step_is_declared_for_when_it_is_reached():
    gate, _, _, reply = _planned([
        {"name": "look", "tools": ["ops__status"]},
        {"name": "drain", "tools": ["ops__drain"]},
        {"name": "migrate", "tools": ["ops__migrate"]},
    ])
    assert reply.ok
    assert [(d["names"], d["tools"]) for d in reply["needs_declaring"]] == [
        (["drain"], ["ops__drain"]), (["migrate"], ["ops__migrate"])]
    ctx = CallContext(reply["execution_id"], "r")
    await _call(gate, ctx, "ops__status")
    assert _code(gate, ctx, "ops__drain") == "NOT_IN_BUNDLE"
    first = gate.declare_bundle(ctx.execution_id, [drain()], "r")
    assert _needs(first) == ["security"]
    _approve_all(gate, first)
    _, done = await _call(gate, ctx, "ops__drain", result={"freed": "m7"})
    # the later step is declared for with what the earlier one returned
    second = gate.declare_bundle(
        ctx.execution_id,
        [{"tool": "ops__migrate", "args": {"name": done.result["freed"]}}], "r")
    assert _needs(second) == ["dba"]
    _approve_all(gate, second)
    await _call(gate, ctx, "ops__migrate")


@pytest.mark.covers("D16.3")
async def test_steps_a_plan_groups_are_declared_and_approved_as_one():
    gate, _, _, reply = _planned([
        {"name": "look", "tools": ["ops__status"]},
        {"approve_together": [
            {"name": "drain", "tools": ["ops__drain"]},
            {"name": "restart", "tools": ["ops__restart"]},
        ]},
        {"name": "after", "tools": ["ops__update"], "min_calls": 0},
    ])
    assert reply.ok
    [group] = reply["needs_declaring"]
    assert (group["steps"], group["names"], group["approve_together"]) == (
        [2, 3], ["drain", "restart"], 1)
    ctx = CallContext(reply["execution_id"], "r")
    await _call(gate, ctx, "ops__status")
    assert _code(gate, ctx, "ops__drain") == "NOT_IN_BUNDLE"
    # everything in the group is declared, the unprotected restart too:
    # declaring the drain alone leaves the restart out
    declared = gate.declare_bundle(ctx.execution_id, [drain(), RESTART], "r")
    assert _needs(declared) == ["security"]             # one request, for both steps
    [due] = declared.due
    assert due.arguments["steps"] == ["drain", "restart"]
    assert [s["name"] for s in due.arguments["plan"]] == [
        "look", "drain", "restart", "after"]
    gate.report_approval(due.id, True)
    await _call(gate, ctx, "ops__drain")
    begun, _ = await _call(gate, ctx, "ops__restart", {"service": "OTHER"})
    assert begun.arguments == {"service": "api"}        # frozen, like the drain
    assert _code(gate, ctx, "ops__restart") == "NOT_IN_BUNDLE"   # declared once
    await _call(gate, ctx, "ops__update")               # after the group: ordinary


@pytest.mark.covers("D16.3")
async def test_a_group_whose_declaration_holds_nothing_protected_needs_no_sign_off():
    gate, _, sid, reply = _planned([
        {"approve_together": [
            {"name": "a", "tools": ["ops__drain", "ops__restart"]},
        ]},
    ])
    ctx = CallContext(reply["execution_id"], "r")
    declared = gate.declare_bundle(ctx.execution_id, [RESTART], "r")
    assert declared.ok and declared["approvals"] == []
    assert declared["status"] == "declared: no approval needed"
    assert gate.due_calls(sid) == []
    await _call(gate, ctx, "ops__restart")
    assert _code(gate, ctx, "ops__drain") == "NOT_IN_BUNDLE"   # it was not declared


@pytest.mark.covers("D16.3")
async def test_two_groups_in_a_plan_are_declared_in_turn():
    gate, _, _, reply = _planned([
        {"approve_together": [{"name": "one", "tools": ["ops__drain"]}]},
        {"approve_together": [{"name": "two", "tools": ["ops__migrate"]}]},
    ])
    assert [g["approve_together"] for g in reply["needs_declaring"]] == [1, 2]
    ctx = CallContext(reply["execution_id"], "r")
    first = gate.declare_bundle(ctx.execution_id, [drain()], "r")
    _approve_all(gate, first)
    await _call(gate, ctx, "ops__drain")
    second = gate.declare_bundle(ctx.execution_id, [MIGRATE], "r")
    assert second["bundle_id"] != first["bundle_id"] and _needs(second) == ["dba"]
    _approve_all(gate, second)
    await _call(gate, ctx, "ops__migrate")


@pytest.mark.covers("D16.4")
@pytest.mark.parametrize("steps,message", [
    ([{"approve_together": [{"tools": ["ops__status"]}]}],
     "nothing to approve"),
    ([{"approve_together": []}], "at least one step"),
    ([{"approve_together": [{"tools": ["ops__drain"]}], "name": "x"}],
     "nothing else"),
    ([{"approve_together": [{"approve_together": [{"tools": ["ops__drain"]}]}]}],
     "do not nest"),
    ([{"tools": ["ops__drain"], "approval": "security"}], "unknown key"),
    ([{"tools": ["ops__drain"], "together": 1}], "unknown key"),
])
def test_what_a_plan_may_not_say_about_approval(steps, message):
    _, _, _, reply = _planned(steps)
    assert reply.code == "PLAN_REJECTED" and message in reply.error.message
