"""What the second code review (2026-11-23, of the stage 1 and 2 changes)
found still wrong, each pinned by a test. Numbers are that review's.

Not covered here because it needs the memory interface to change (stage 6):
a settlement whose later writes fail (1), and calls open across a rebuild (5).
"""

import asyncio
import copy
import json
import threading

import pytest
import yaml

from tmspl.callpath import Outcome
from tmspl.engine import Engine, strip_paths
from tmspl.gate import UNCHECKED, CallContext, Gate, failed, not_run, succeeded, unknown
from tmspl.lint import lint_policy
from tmspl.load import parse_policy_text
from tmspl.model import Policy
from tmspl.results import AdapterError, HostError, Refused
from memory_under_test import Recorder, logged_calls

POLICY = """
classification:
  default: gated
  logged: [t__note]
patterns:
  - name: work
    steps:
      - {name: look, tools: [t__look], min_calls: 0, max_calls: 9}
      - {name: act, tools: [t__act, t__mint], max_calls: 9}
rules:
  t__mint: {}
loop_guard: {max_calls_per_execution: 30, max_repeat_identical: 1}
"""


def _policy(text: str = POLICY) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


def _start(gate, pattern="work"):
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, pattern, "r")["execution_id"]
    return sid, CallContext(eid, "r")


def _rows(gate, sid, tool):
    rows = gate.ledger(sid, tool=tool, page_size=50)["entries"]
    for row in rows:
        if isinstance(row["args"], str):
            row["args"] = json.loads(row["args"])
    return rows


# ---- 3. two finishers; ids that collide --------------------------------------

class SlowWrites(Recorder):
    """Holds every writer of a chosen tool at the door until released."""

    def __init__(self):
        super().__init__()
        self.inside = threading.Event()
        self.release = threading.Event()
        self.slow_tool = None

    def save_call(self, doc):
        if doc["tool"] == self.slow_tool and doc["verdict"] != "blocked":
            self.inside.set()
            self.release.wait(5)
        super().save_call(doc)


@pytest.mark.parametrize("tool", ["t__act", "t__note"])
def test_two_threads_finishing_one_call_write_one_row(tool):
    memory = SlowWrites()
    gate = Gate(_policy(), memory, tools=UNCHECKED)
    sid, ctx = _start(gate)
    begun = gate.begin_call(tool, {"n": 1}, ctx)
    twin = copy.copy(begun)
    memory.slow_tool = tool
    errors: list = []

    def finish(handle):
        try:
            asyncio.run(gate.finish_call(handle, succeeded({"ok": True})))
        except HostError as exc:
            errors.append(exc)

    first = threading.Thread(target=finish, args=(begun,))
    first.start()
    assert memory.inside.wait(5)             # the first is in the write
    second = threading.Thread(target=finish, args=(twin,))
    second.start()
    second.join(5)                           # the second is turned away at once
    memory.release.set()
    first.join(5)
    assert len(errors) == 1
    assert len(_rows(gate, sid, tool)) == 1


def test_a_handle_from_another_gate_is_refused_even_if_the_ids_match():
    def ids():
        n = iter(range(1000))
        return lambda prefix: f"{prefix}-{next(n)}"

    one = Gate(_policy(), ids=ids(), tools=UNCHECKED)
    two = Gate(_policy(), ids=ids(), tools=UNCHECKED)
    sid1, ctx1 = _start(one)
    sid2, ctx2 = _start(two)
    for tool in ("t__note", "t__act"):
        mine = one.begin_call(tool, {"n": 1}, ctx1)
        theirs = two.begin_call(tool, {"n": 1}, ctx2)
        assert mine.id == theirs.id                       # the ids do collide
        with pytest.raises(HostError):
            asyncio.run(two.finish_call(mine, succeeded({})))
        asyncio.run(two.finish_call(theirs, succeeded({})))    # still its own
        asyncio.run(one.finish_call(mine, succeeded({})))


def test_an_id_source_that_repeats_is_caught():
    gate = Gate(_policy(), ids=lambda prefix: f"{prefix}-same", tools=UNCHECKED)
    with pytest.raises((HostError, Refused, Exception)):
        _, ctx = _start(gate)
        gate.begin_call("t__note", {}, ctx)
        gate.begin_call("t__note", {}, ctx)


# ---- 4. reservations follow the admission rules ------------------------------

async def test_an_earlier_step_is_not_open_while_a_later_one_is_running():
    gate = Gate(_policy(), tools=UNCHECKED)
    _, ctx = _start(gate)
    acting = gate.begin_call("t__act", {"n": 1}, ctx)             # step 2, running
    early = gate.begin_call("t__look", {"n": 1}, ctx)
    assert early.refusal.code == "CALL_IN_PROGRESS"
    assert early.refusal.facts["source"]["step"] == "act"
    gate.abort_call(acting)                                       # given back
    assert gate.begin_call("t__look", {"n": 1}, ctx).decision == "allow"


SCOPED = POLICY.replace("scope: session, key_arg: ticket",
                        "scope: execution")


ORDERED = """
classification: {default: gated}
patterns:
  - name: work
    steps: [{name: fix, tools: [t__a, t__b], max_calls: 9, approval: change}]
approvals: {change: {max_actions: 3}}
loop_guard: {max_calls_per_execution: 30, max_repeat_identical: 5}
"""


async def test_a_declared_call_let_through_is_not_open_again_until_it_ends():
    gate = Gate(_policy(ORDERED), tools=UNCHECKED)
    _, ctx = _start(gate)
    declared = gate.declare_bundle(
        ctx.execution_id, [{"tool": "t__a", "args": {"n": 1}},
                           {"tool": "t__b", "args": {"n": 2}}], "r")
    gate.report_approval(declared["bundle_id"], True)
    first = gate.begin_call("t__a", {}, ctx)
    early = gate.begin_call("t__a", {}, ctx)
    assert early.refusal.code == "NOT_IN_BUNDLE"
    assert "has not finished" in early.refusal.message
    gate.abort_call(first)                                 # given back: open again
    await gate.finish_call(gate.begin_call("t__a", {}, ctx), succeeded({}))
    assert gate.begin_call("t__a", {}, ctx).refusal.code == "NOT_IN_BUNDLE"
    assert gate.begin_call("t__b", {}, ctx).decision == "allow"


# ---- 5. recount and close with a call still open -----------------------------

async def test_recount_is_refused_while_a_call_is_open():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, ctx = _start(gate)
    begun = gate.begin_call("t__act", {"n": 1}, ctx)
    for decision in ("continue", "close", "suspend"):
        reply = gate.recount(ctx.execution_id, "s", decision, "r")
        assert reply.code == "CALL_IN_PROGRESS"
        assert reply.error.facts["open_calls"] == [
            {"id": begun.id, "tool": "t__act"}]
    await gate.finish_call(begun, succeeded({}))
    assert gate.recount(ctx.execution_id, "s", "continue", "r").ok


async def test_a_host_that_lost_the_handle_settles_the_call_by_id():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, ctx = _start(gate)
    lost = gate.begin_call("t__act", {"n": 1}, ctx).id
    with pytest.raises(HostError):
        gate.settle_open_call(lost, succeeded({}))          # a success needs the handle
    gate.settle_open_call(lost, unknown("the worker died"))
    assert gate.open_calls(sid) == []
    assert _rows(gate, sid, "t__act")[0]["verdict"] == "unknown"
    assert gate.recount(ctx.execution_id, "s", "continue", "r").ok


async def test_closing_is_refused_with_a_call_open_and_forcing_settles_it():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, ctx = _start(gate)
    begun = gate.begin_call("t__act", {"n": 1}, ctx)
    assert gate.close_session(sid, "done").code == "CALL_IN_PROGRESS"
    assert gate.close_session(sid, "abandon", force=True).ok
    row = _rows(gate, sid, "t__act")[0]
    assert row["verdict"] == "unknown" and "session was closed" in row["error"]
    with pytest.raises(HostError):                          # a late report changes nothing
        await gate.finish_call(begun, succeeded({"ok": True}))
    assert len(_rows(gate, sid, "t__act")) == 1


# ---- 6. no shared objects, and one result ------------------------------------

async def test_a_declared_bundle_is_frozen_against_its_own_declaration():
    gate = Gate(_policy(ORDERED), tools=UNCHECKED)
    _, ctx = _start(gate)
    actions = [{"tool": "t__a", "args": {"target": {"group": "alpha"}}}]
    declared = gate.declare_bundle(ctx.execution_id, actions, "r")
    [request] = declared.due
    actions[0]["args"]["target"]["group"] = "changed-after"
    declared["declared_actions"][0]["args"]["target"]["group"] = "changed-view"
    request.arguments["actions"][0]["args"]["target"]["group"] = "changed-request"
    gate.report_approval(declared["bundle_id"], True)
    begun = gate.begin_call("t__a", {}, ctx)
    assert begun.arguments == {"target": {"group": "alpha"}}


# ---- 7. hiding paths ---------------------------------------------------------

def test_a_path_with_an_empty_key_still_hides():
    assert strip_paths({"": {"secret": 1}, "ok": 2}, [""]) == {"ok": 2}
    assert strip_paths({"a": {"": "s", "b": 1}}, ["a."]) == {"a": {"b": 1}}


def test_the_same_object_in_two_places_is_hidden_once_without_error():
    shared = {"token": "s"}
    assert strip_paths({"a": shared, "b": shared}, ["*.token"]) == {"a": {}, "b": {}}
    row = {"token": "s"}
    assert strip_paths([row, row], ["token"]) == [{}, {}]


BOTH = """
classification: {default: gated}
patterns:
  - name: work
    steps:
      - {name: list, tools: [t__list]}
      - {name: use, tools: [t__use], max_calls: 3}
rules:
  t__list:
    redact_result: ["item.secret", {path: item, alias: item, redeem_at: [t__use.item]}]
"""


async def test_a_token_can_be_turned_back_when_a_child_is_stripped_too():
    gate = Gate(_policy(BOTH), tools=UNCHECKED)
    _, ctx = _start(gate)
    begun = gate.begin_call("t__list", {}, ctx)
    listed = await gate.finish_call(
        begun, succeeded({"item": {"id": 7, "secret": "s3"}}))
    token = listed.result["item"]
    assert isinstance(token, str) and token.startswith("item-")
    use = gate.begin_call("t__use", {"item": token}, ctx)
    assert use.arguments == {"item": {"id": 7, "secret": "s3"}}   # the real, whole value


# ---- 8. run_call, and outcomes that contradict themselves --------------------

@pytest.mark.parametrize("bad", [
    Outcome(False, kind="succeeded"), Outcome(True, kind="failed"),
    Outcome(True, kind="nonsense"), {"ok": True}, None, "done"])
async def test_a_malformed_outcome_is_refused_and_the_call_stays_open(bad):
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, ctx = _start(gate)
    begun = gate.begin_call("t__act", {"n": 1}, ctx)
    with pytest.raises(HostError):
        await gate.finish_call(begun, bad)
    assert [c["id"] for c in gate.open_calls(sid)] == [begun.id]
    assert _rows(gate, sid, "t__act") == []


async def test_run_call_does_not_strand_a_call_on_a_malformed_outcome():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, ctx = _start(gate)

    async def invoke(arguments):
        return Outcome(False, kind="succeeded")

    with pytest.raises(HostError):
        await gate.run_call("t__act", {"n": 1}, invoke, ctx)
    assert gate.open_calls(sid) == []
    assert _rows(gate, sid, "t__act")[0]["verdict"] == "unknown"


async def test_run_call_does_not_strand_a_call_on_a_result_it_cannot_copy():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, ctx = _start(gate)

    async def invoke(arguments):
        return succeeded({"lock": threading.Lock()})

    done = await gate.run_call("t__act", {"n": 1}, invoke, ctx)
    assert done.broken and done.refusal.code == "SESSION_FAULT"
    assert done.refusal.facts["still_open"] is False
    assert done.refusal.facts["settled_as"] == "unknown"
    assert gate.open_calls(sid) == []
    assert _rows(gate, sid, "t__act")[0]["verdict"] == "unknown"


LATEST = """
classification: {default: gated}
patterns:
  - name: work
    steps:
      - {name: mint, tools: [t__mint], max_calls: 9}
      - {name: use, tools: [t__use], max_calls: 9}
rules:
  t__use:
    inject_args:
      token: {tools: [t__mint], path: token, scope: session, select: %s}
loop_guard: {max_calls_per_execution: 30, max_repeat_identical: 1}
"""


def test_every_record_made_live_carries_its_stored_sequence():
    engine = Engine(_policy(), Recorder())
    sid = engine.open_session("g", "r")["gate_session_id"]
    eid = engine.start_execution(sid, "r", "i", pattern_name="work")["execution_id"]
    with pytest.raises(Refused):
        engine.admit("t__nope", {}, eid, "r")                    # a refusal
    ctx = engine.admit("t__act", {"n": 1}, eid, "r")
    engine.record_gated(ctx, ok=True, result={})
    live = engine._executions[eid].calls
    stored, _ = logged_calls(engine, execution_id=eid)
    stored = [r for r in stored if r["kind"] != "control"]
    assert [c.seq for c in live] == [r["seq"] for r in stored]
    assert all(c.seq > 0 for c in live)


# ---- 11. a logged call is recorded as it was let through ---------------------

async def test_a_logged_call_s_record_does_not_follow_the_handle():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, _ = _start(gate)
    eid = gate.session(sid)["active_execution"]["execution_id"]
    context = CallContext(eid, "the real reason")
    begun = gate.begin_call("t__note", {"text": {"body": "original"}}, context)
    context.reason = "rewritten afterwards"
    begun.arguments["text"]["body"] = "rewritten afterwards"
    await gate.finish_call(begun, succeeded({}))
    row = _rows(gate, sid, "t__note")[0]
    assert row["reason"] == "the real reason"
    assert row["args"] == {"text": {"body": "original"}}


@pytest.mark.parametrize("outcome,verdict", [
    (succeeded({}), "allowed"), (failed("x"), "allowed"),
    (unknown("lost"), "unknown"), (not_run("never sent"), "not_run")])
async def test_every_outcome_of_a_logged_call_leaves_a_row(outcome, verdict):
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, ctx = _start(gate)
    await gate.finish_call(gate.begin_call("t__note", {"n": 1}, ctx), outcome)
    rows = _rows(gate, sid, "t__note")
    assert len(rows) == 1 and rows[0]["verdict"] == verdict
    assert rows[0]["ok"] is (outcome.kind == "succeeded")


# ---- 13. refusal sources --------------------------------------------------------

@pytest.mark.covers("A.1")
async def test_step_order_refusals_name_their_step():
    text = POLICY.replace("min_calls: 0", "min_calls: 1")
    gate = Gate(_policy(text), tools=UNCHECKED)
    _, ctx = _start(gate)
    unmet = gate.begin_call("t__act", {"n": 1}, ctx).refusal
    assert unmet.code == "STEP_UNMET"
    assert unmet.facts["source"] == {"kind": "step", "pattern": "work",
                                     "step": "look", "index": 1}
    await gate.finish_call(gate.begin_call("t__look", {}, ctx), succeeded({}))
    await gate.finish_call(gate.begin_call("t__act", {"n": 1}, ctx), succeeded({}))
    passed = gate.begin_call("t__look", {"n": 2}, ctx).refusal
    assert passed.code == "STEP_PASSED"
    assert passed.facts["source"]["step"] == "look"


# ---- 14. lint and policy text ------------------------------------------------

ECHO = """
classification: {default: gated}
patterns:
  - name: work
    steps: [{name: a, tools: [a__request]}, {name: b, tools: [a__check]}]
rules:
  a__request: {redact_result: [uuid]}
  a__check:
    %s
    inject_args: {uuid: {tools: [a__request], path: uuid}}
  %s
"""


def _warned(policy_text: str) -> bool:
    return any(f.code == "INJECTED_SECRET_MAY_ECHO"
               for f in lint_policy(_policy(policy_text)))


def test_an_unrelated_wildcard_redaction_does_not_silence_the_warning():
    assert _warned(ECHO % ("redact_result: [\"other.*\"]", ""))


def test_a_covering_redaction_under_another_matching_rule_counts():
    assert not _warned(ECHO % ("repeatable: true",
                               "\"a__*\": {redact_result: [uuid]}"))
    assert not _warned(ECHO % ("redact_result: [\"*\"]", ""))


@pytest.mark.parametrize("text,suffix", [("null", ".json"), ("", ".yaml"),
                                         ("   \n", ".yaml"), ("~", ".yaml")])
def test_empty_policy_text_is_treated_as_an_empty_file_is(text, suffix, tmp_path):
    from tmspl.load import load_policy
    file = tmp_path / f"p{suffix}"
    file.write_text(text)
    try:
        expected = load_policy(file).model_dump()
    except Exception as exc:                    # whatever a file does, text does
        with pytest.raises(type(exc)):
            parse_policy_text(text)
        return
    assert parse_policy_text(text)[0].model_dump() == expected


# ---- stage 3: every unmet requirement; handlers for pinned policies ----------

MANY = """
classification: {default: gated}
patterns:
  - name: work
    steps:
      - {name: look, tools: [t__look, t__scan, t__ask], min_calls: 0, max_calls: 9}
      - name: act
        tools: [t__act]
        requires:
          - {required_call: t__look, arg_binding: [{required_call_result_path: id, gated_call_arg: id}]}
          - t__scan
rules:
  t__act:
    requires: [{required_call: t__ask, result_checks: [{required_call_result_path: approved, equals: true}], scope: session}]
loop_guard: {max_calls_per_execution: 30, max_repeat_identical: 1}
"""


async def test_a_refusal_lists_every_unmet_requirement():
    gate = Gate(_policy(MANY), tools=UNCHECKED)
    _, ctx = _start(gate)
    refusal = gate.begin_call("t__act", {"id": 7}, ctx).refusal
    assert refusal.code == "PREREQ_UNMET"
    unmet = refusal.facts["unmet"]
    assert [u["tools"] for u in unmet] == [["t__look"], ["t__scan"], ["t__ask"]]
    assert [u["source"]["kind"] for u in unmet] == ["step", "step", "rule"]
    assert unmet[2]["source"] == {"kind": "rule", "rule": "t__act"}
    assert unmet[2]["scope"] == "session"
    assert all(u["detail"] and u["requires"] for u in unmet)
    assert refusal.facts["source"] == unmet[0]["source"]        # the first, as before
    assert "2 more unmet" in refusal.message


async def test_the_list_shrinks_as_requirements_are_met():
    gate = Gate(_policy(MANY), tools=UNCHECKED)
    _, ctx = _start(gate)

    async def do(tool, result, **args):
        await gate.finish_call(gate.begin_call(tool, args, ctx), succeeded(result))

    await do("t__scan", {})
    left = gate.begin_call("t__act", {"id": 7}, ctx).refusal.facts["unmet"]
    assert [u["tools"] for u in left] == [["t__look"], ["t__ask"]]
    await do("t__look", {"id": 7})
    left = gate.begin_call("t__act", {"id": 7}, ctx).refusal
    assert [u["tools"] for u in left.facts["unmet"]] == [["t__ask"]]
    assert "more unmet" not in left.message
    await do("t__ask", {"approved": True})
    assert gate.begin_call("t__act", {"id": 7}, ctx).decision == "allow"


