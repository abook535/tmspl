"""Approvals. A step, or a block of steps, of a pattern is put under a named
approval. Before any tool in it may run, the model declares the exact calls
it means to make there; TMSPL freezes them and hands the host an approval
request showing them. The host gets the decision and gives it back. Once
approved, only the declared calls run, with the frozen arguments. Steps
outside the block are ordinary.
"""

import json

import pytest
import yaml

from memory_under_test import Recorder
from tmspl.gate import CallContext, Gate, deliver, succeeded
from tmspl.model import Policy
from tmspl.results import HostError

POLICY = """
classification: {default: gated}
adhoc_plans: {enabled: true}
loop_guard: {max_repeat_identical: 5}
approvals:
  change:
    max_actions: 3
    expires: 600
    description: a change to production
patterns:
  - name: remediate
    steps:
      - {name: look, tools: [ops__status]}
      - approved_by: change
        steps:
          - {name: drain, tools: [ops__drain]}
          - {name: fix, tools: [ops__restart, ops__scale], min_calls: 0, max_calls: 4}
      - {name: reopen, tools: [ops__update], min_calls: 0}
  - name: one-step
    steps:
      - {name: fix, tools: [ops__restart], approval: change}
      - {name: reopen, tools: [ops__update], min_calls: 0}
  - name: two-blocks
    steps:
      - {name: drain, tools: [ops__drain], approval: change}
      - {name: look, tools: [ops__status]}
      - {name: fix, tools: [ops__restart], approval: change}
rules:
  ops__status: {redact_result: [secret]}
"""

TOOLS = ["ops__status", "ops__drain", "ops__restart", "ops__scale", "ops__update"]
DRAIN = {"tool": "ops__drain", "args": {"node": "n7"}}
RESTART = {"tool": "ops__restart", "args": {"service": "api"}}


def _policy(text: str = POLICY) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


def _started(pattern: str = "remediate", text: str = POLICY):
    memory = Recorder()
    gate = Gate(_policy(text), memory, tools=TOOLS)
    sid = gate.open_session("the goal", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, pattern, "r", "fix the api")["execution_id"]
    return gate, memory, sid, CallContext(eid, "r")


async def _call(gate, ctx, tool, args=None, result=None):
    begun = gate.begin_call(tool, args or {}, ctx)
    assert begun.refusal is None, begun.refusal
    return begun, await gate.finish_call(begun, succeeded(result or {"ok": True}))


def _code(gate, ctx, tool, args=None):
    return gate.begin_call(tool, args or {}, ctx).refusal.code


async def _looked(pattern="remediate"):
    gate, memory, sid, ctx = _started(pattern)
    await _call(gate, ctx, "ops__status", {"service": "api"},
                {"health": "degraded", "secret": "s3cr3t"})
    return gate, memory, sid, ctx


# ---- the block form is the flat form -------------------------------------------

def test_a_block_is_its_steps_each_under_the_approval():
    steps = _policy().pattern("remediate").steps
    assert [(s.name, s.approval) for s in steps] == [
        ("look", None), ("drain", "change"), ("fix", "change"), ("reopen", None)]
    assert _policy().pattern("remediate").block_at(2) == ("change", 1, 2)
    assert _policy().pattern("remediate").block_at(3) is None


@pytest.mark.parametrize("old,new,message", [
    ("approved_by: change\n", "approved_by: nobody\n", "not defined under approvals"),
    ("{name: fix, tools: [ops__restart], approval: change}\n      - {name: reopen",
     "{name: fix, tools: [ops__restart], approval: nobody}\n      - {name: reopen",
     "not defined under approvals"),
    ("{name: drain, tools: [ops__drain]}\n",
     "{name: drain, tools: [ops__drain], approval: change}\n", "drop its own"),
    ("approved_by: change\n", "approved_by: change\n        name: x\n",
     "nothing else"),
])
def test_what_does_not_load(old, new, message):
    assert old in POLICY
    with pytest.raises(ValueError, match=message):
        _policy(POLICY.replace(old, new, 1))


# ---- declare, approve, trigger ----------------------------------------------------

async def test_steps_before_the_block_are_ordinary_and_the_block_needs_declaring():
    gate, _, _, ctx = _started()
    assert _code(gate, ctx, "ops__drain") == "STEP_UNMET"
    refused = gate.declare_bundle(ctx.execution_id, [DRAIN], "r")
    assert refused.error.code == "STEP_UNMET"          # the look comes first
    await _call(gate, ctx, "ops__status")
    assert _code(gate, ctx, "ops__drain", {"node": "n7"}) == "NOT_IN_BUNDLE"


async def test_declaring_hands_the_host_the_request_the_approver_is_shown():
    gate, memory, sid, ctx = await _looked()
    reply = gate.declare_bundle(ctx.execution_id, [DRAIN, RESTART], "drain then restart")
    assert reply.ok and reply["status"].startswith("declared")
    [due] = reply.due
    # one request, for the block's approval; its id is the request's own
    assert reply["approvals"] == [{"request_id": due.id, "approval": "change"}]
    assert (due.kind, due.linkage, due.id) == (
        "approval", "change", reply["bundle_id"] + ".1")
    assert due.session_id == sid and due.execution_id == ctx.execution_id
    shown = due.arguments
    assert [{"tool": a["tool"], "args": a["args"]}
            for a in shown["actions"]] == [DRAIN, RESTART]
    assert all(a["for_this_approval"] for a in shown["actions"])
    assert (shown["mode"], shown["also_needs"]) == ("hitl", [])
    assert shown["steps"] == ["drain", "fix"]
    assert (shown["pattern"], shown["intent"], shown["reason"]) == (
        "remediate", "fix the api", "drain then restart")
    assert (shown["expires"], shown["description"]) == (600, "a change to production")
    assert shown["session_goal"] == "the goal"
    # what was found so far, as the model may see it
    [seen] = shown["calls_so_far"]
    assert seen["tool"] == "ops__status" and seen["result"]["health"] == "degraded"
    assert "s3cr3t" not in json.dumps(shown)
    assert [d.id for d in gate.due_calls(sid)] == [due.id]
    # it is not a call for deliver to make
    assert await deliver(gate, reply.due) == []
    assert [d.id for d in gate.due_calls(sid)] == [due.id]


async def test_nothing_is_let_through_while_the_approval_is_awaited():
    gate, _, _, ctx = await _looked()
    gate.declare_bundle(ctx.execution_id, [DRAIN], "r")
    for tool in ("ops__drain", "ops__status"):
        assert _code(gate, ctx, tool) == "BUNDLE_UNAPPROVED"
    again = gate.declare_bundle(ctx.execution_id, [DRAIN], "r")
    assert again.error.code == "BUNDLE_UNAPPROVED"


async def test_once_approved_only_what_was_declared_runs_as_declared():
    gate, memory, sid, ctx = await _looked()
    bundle = gate.declare_bundle(ctx.execution_id, [DRAIN, RESTART], "r")["bundle_id"]
    verdict = gate.report_approval(bundle, True, by="sam", note="go ahead")
    assert verdict == {"request_id": bundle + ".1", "bundle_id": bundle,
                       "approval": "change", "verdict": "approved",
                       "bundle": "approved"}
    assert gate.due_calls(sid) == []
    # the frozen arguments are used, whatever is passed now
    begun, done = await _call(gate, ctx, "ops__drain", {"node": "HACKED"})
    assert begun.arguments == {"node": "n7"}
    assert done.status["bundle"]["triggered"] == 1
    # a tool of the block that was not declared
    assert _code(gate, ctx, "ops__scale", {"n": 9}) == "NOT_IN_BUNDLE"
    await _call(gate, ctx, "ops__restart")
    # each declared call is made once
    assert _code(gate, ctx, "ops__restart") == "NOT_IN_BUNDLE"
    # after the block the steps are ordinary again: called directly, own args
    begun, _ = await _call(gate, ctx, "ops__update", {"incident": "i-1"})
    assert begun.arguments == {"incident": "i-1"}
    saved = memory.docs["bundle"][bundle]
    assert (saved["status"], saved["decided_by"], saved["approval"]) == (
        "approved", "sam", "change")
    assert [r["ok"] for r in memory.calls(session_id=sid, tool="approval:change")] \
        == [False, True]


async def test_a_denial_closes_the_block_for_the_execution():
    gate, _, _, ctx = await _looked()
    bundle = gate.declare_bundle(ctx.execution_id, [DRAIN], "r")["bundle_id"]
    assert gate.report_approval(bundle, False, note="not today")["verdict"] == "denied"
    refused = gate.begin_call("ops__drain", {}, ctx).refusal
    assert refused.code == "APPROVAL_DENIED" and "not today" in refused.message
    # and it cannot be asked for again in this execution
    assert gate.declare_bundle(ctx.execution_id, [DRAIN], "r").error.code \
        == "NO_APPROVAL_BLOCK"
    assert gate.recount(ctx.execution_id, "denied", "close", "r").ok


async def test_what_may_be_declared():
    gate, _, _, ctx = await _looked()
    eid = ctx.execution_id
    outside = gate.declare_bundle(eid, [{"tool": "ops__update"}], "r")
    assert outside.error.code == "TOOL_NOT_BUNDLEABLE"
    many = gate.declare_bundle(eid, [DRAIN] * 4, "r")
    assert many.error.code == "BUNDLE_SIZE"
    assert gate.declare_bundle(eid, [], "r").error.code == "BAD_REQUEST"
    assert gate.declare_bundle(eid, [DRAIN], "r").ok


async def test_a_single_step_can_be_under_an_approval():
    gate, _, _, ctx = _started("one-step")
    bundle = gate.declare_bundle(ctx.execution_id, [RESTART], "r")["bundle_id"]
    gate.report_approval(bundle, True)
    await _call(gate, ctx, "ops__restart")
    assert gate.begin_call("ops__update", {}, ctx).refusal is None


async def test_steps_apart_are_separate_blocks_each_declared_in_turn():
    gate, _, _, ctx = _started("two-blocks")
    eid = ctx.execution_id
    # the second block cannot be declared for before the first is done
    assert gate.declare_bundle(eid, [RESTART], "r").error.code == "STEP_UNMET"
    first = gate.declare_bundle(eid, [DRAIN], "r")["bundle_id"]
    gate.report_approval(first, True)
    await _call(gate, ctx, "ops__drain")
    assert gate.declare_bundle(eid, [RESTART], "r").error.code == "STEP_UNMET"
    await _call(gate, ctx, "ops__status")
    assert _code(gate, ctx, "ops__restart") == "NOT_IN_BUNDLE"
    second = gate.declare_bundle(eid, [RESTART], "r")["bundle_id"]
    assert second != first
    gate.report_approval(second, True)
    await _call(gate, ctx, "ops__restart")


async def test_with_no_block_left_there_is_nothing_to_declare():
    gate, _, _, ctx = _started("one-step")
    bundle = gate.declare_bundle(ctx.execution_id, [RESTART], "r")["bundle_id"]
    gate.report_approval(bundle, True)
    assert gate.declare_bundle(ctx.execution_id, [RESTART], "r").error.code \
        == "NO_APPROVAL_BLOCK"


async def test_a_decision_is_reported_once_for_a_request_that_was_made():
    gate, _, _, ctx = await _looked()
    bundle = gate.declare_bundle(ctx.execution_id, [DRAIN], "r")["bundle_id"]
    with pytest.raises(HostError):
        gate.report_approval(bundle, "yes")
    gate.report_approval(bundle, True)
    with pytest.raises(HostError):
        gate.report_approval(bundle, True)
    with pytest.raises(HostError):
        gate.report_approval("bundle-nope", False)


def test_a_plan_a_model_submits_cannot_put_a_step_under_an_approval():
    gate, _, sid, _ = _started()
    other = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    token = gate.plan_schema(other)["plan_token"]
    reply = gate.submit_plan(other, [{"tools": ["ops__status"], "approval": "change"}],
                             "r", "", None, token)
    assert not reply.ok and "approval" in reply.error.message
