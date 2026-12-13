"""http_check: an outside HTTP check of a tool's result. TMSPL builds the
request when the tool succeeds, records that a verdict is awaited, and hands
the request to the host on the finished call. The host makes it and gives the
reply back; TMSPL judges the reply and records the verdict. What the check
gates is refused until every checked call has passed.
"""

import json

import pytest
import yaml

from memory_under_test import Recorder
from tmspl.gate import CallContext, Gate, deliver, failed, succeeded, unknown
from tmspl.lint import lint_policy
from tmspl.model import Policy
from tmspl.results import HostError

POLICY = """
classification: {default: gated}
outbound: {allowlist: ["https://checks.test"]}
loop_guard: {max_repeat_identical: 5}
http_checks:
  migration-ok:
    url: "https://checks.test/validate"
    headers: {X-Source: "tests"}
    timeout: 5
    send: {args: [name]}
    expect: {path: verdict, equals: pass}
patterns:
  - name: work
    steps:
      - {name: change, tools: [db__migrate]}
      - {name: land, tools: [db__commit, db__look], min_calls: 0}
  - name: stepwise
    steps:
      - {name: read, tools: [db__look], http_check: migration-ok}
      - {name: land, tools: [db__commit, db__note], min_calls: 0}
rules:
  db__migrate:
    redact_result: [secret]
    http_check: {check: migration-ok, gates: [db__commit]}
"""

TOOLS = ["db__migrate", "db__commit", "db__look", "db__note"]


def _policy(text: str = POLICY) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


def _started(text: str = POLICY, pattern: str = "work", **kw):
    memory = Recorder()
    gate = Gate(_policy(text), memory, tools=TOOLS, **kw)
    sid = gate.open_session("the goal", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, pattern, "r")["execution_id"]
    return gate, memory, sid, CallContext(eid, "r")


async def _migrate(gate, ctx, name="a"):
    return await gate.finish_call(
        gate.begin_call("db__migrate", {"name": name, "other": 1}, ctx),
        succeeded({"rows": 3, "secret": "s3cr3t"}))


async def test_a_checked_call_hands_the_host_the_request_to_make():
    gate, memory, sid, ctx = _started()
    done = await _migrate(gate, ctx)
    [due] = done.due
    assert due.kind == "http" and due.check == "db__migrate"
    assert due.linkage == "migration-ok"
    assert due.id.startswith("check-") and due.session_id == sid
    assert due.http == {"method": "POST", "url": "https://checks.test/validate",
                        "headers": {"X-Source": "tests"},
                        "send": "json", "timeout": 5}
    # the body is what the model may see: redacted, and only the named args
    assert due.arguments["tool"] == "db__migrate"
    assert due.arguments["args"] == {"name": "a"}
    assert due.arguments["result"]["rows"] == 3
    assert "s3cr3t" not in json.dumps(due.arguments)
    # it is for the host: the model's result does not carry it
    assert "check-" not in json.dumps([done.result, done.status])
    assert [d.id for d in gate.due_calls(sid)] == [due.id]
    [row] = memory.calls(session_id=sid, tool="validate:db__migrate")
    assert row["kind"] == "validation" and row["ok"] is False
    assert row["result"]["verdict"] == "pending"


async def test_what_it_gates_is_refused_until_the_verdict_passes():
    gate, memory, sid, ctx = _started()
    [due] = (await _migrate(gate, ctx)).due
    refused = gate.begin_call("db__commit", {}, ctx).refusal
    assert refused.code == "PREREQ_UNMET" and "still awaited" in refused.message
    # a tool it does not gate is not held up
    assert gate.begin_call("db__look", {}, ctx).refusal is None

    verdict = gate.report_check(due.id, succeeded({"verdict": "pass", "n": 1}))
    assert verdict == {"check_id": due.id, "check": "migration-ok",
                       "for_tool": "db__migrate",
                       "verdict": "pass", "gates": ["db__commit"]}
    assert gate.due_calls(sid) == []
    assert gate.begin_call("db__commit", {}, ctx).refusal is None
    rows = memory.calls(session_id=sid, tool="validate:db__migrate")
    assert [r["ok"] for r in rows] == [False, True]
    assert rows[1]["result"] == {"verdict": "pass", "n": 1}


async def test_the_model_is_never_shown_a_checkers_reply():
    """The reply is recorded under "validate:<tool>", a name no hiding rule
    is written for. The model sees that the check ran and how it went."""
    gate, memory, sid, ctx = _started()
    [due] = (await _migrate(gate, ctx)).due
    gate.report_check(due.id, succeeded(
        {"verdict": "pass", "private": "CHECK-REPLY-SECRET"}))
    [second] = (await _migrate(gate, ctx, name="b")).due
    gate.report_check(second.id, failed("HTTP 500: CHECK-ERROR-SECRET"))

    ledger = gate.ledger(sid).data
    rows = [e for e in ledger["entries"] if e["tool"] == "validate:db__migrate"]
    assert [r["ok"] for r in rows] == [False, True, False, False]
    assert rows[1]["result"].startswith("[not shown")
    assert rows[3]["error"].startswith("[not shown")
    recap = gate.recount(ctx.execution_id, "what happened", "continue", "r").data
    assert "validate:db__migrate" in json.dumps(recap)
    for shown in (ledger, recap):
        text = json.dumps(shown, default=str)
        assert "CHECK-REPLY-SECRET" not in text
        assert "CHECK-ERROR-SECRET" not in text
    # the operator's record keeps both
    kept = json.dumps(memory.calls(session_id=sid, tool="validate:db__migrate"))
    assert "CHECK-REPLY-SECRET" in kept and "CHECK-ERROR-SECRET" in kept


@pytest.mark.parametrize("outcome,detail", [
    (succeeded({"verdict": "fail"}), "not 'pass'"),
    (succeeded({"other": 1}), "nothing at 'verdict'"),
    (failed("connection refused"), "connection refused"),
    (unknown("timed out"), "outcome unknown: timed out"),
])
async def test_anything_but_a_passing_reply_keeps_it_refused(outcome, detail):
    gate, _, _, ctx = _started()
    [due] = (await _migrate(gate, ctx)).due
    verdict = gate.report_check(due.id, outcome)
    assert verdict["verdict"] == "fail" and detail in verdict["detail"]
    refused = gate.begin_call("db__commit", {}, ctx).refusal
    assert refused.code == "PREREQ_UNMET" and "did not pass" in refused.message


@pytest.mark.covers("D09.2")
async def test_each_checked_call_needs_its_own_pass():
    gate, _, _, ctx = _started()
    [first] = (await _migrate(gate, ctx, "a")).due
    [second] = (await _migrate(gate, ctx, "b")).due
    gate.report_check(first.id, succeeded({"verdict": "pass"}))
    assert gate.begin_call("db__commit", {}, ctx).refusal is not None
    gate.report_check(second.id, succeeded({"verdict": "pass"}))
    assert gate.begin_call("db__commit", {}, ctx).refusal is None


async def test_verdicts_count_toward_no_step_or_budget():
    gate, _, sid, ctx = _started()
    [due] = (await _migrate(gate, ctx)).due
    gate.report_check(due.id, succeeded({"verdict": "pass"}))
    execution = gate.engine._executions[ctx.execution_id]
    assert execution.gated_call_count() == 1
    assert execution.step_call_count(0) == 1


async def test_a_tool_call_cannot_stand_in_for_a_verdict():
    text = POLICY + """
  db__look:
    requires: [{required_call: '*', result_checks: [{required_call_result_path: verdict, equals: pass}]}]
"""
    gate, _, _, ctx = _started(text)
    [due] = (await _migrate(gate, ctx)).due
    gate.report_check(due.id, succeeded({"verdict": "pass"}))
    # "*" is a requirement on tools: the verdict's reply does not meet it
    assert gate.begin_call("db__look", {}, ctx).refusal.code == "PREREQ_UNMET"


@pytest.mark.covers("D09.2")
async def test_a_check_is_reported_once_and_only_if_it_was_due():
    gate, _, _, ctx = _started()
    [due] = (await _migrate(gate, ctx)).due
    gate.report_check(due.id, succeeded({"verdict": "pass"}))
    with pytest.raises(HostError):
        gate.report_check(due.id, succeeded({"verdict": "pass"}))
    with pytest.raises(HostError):
        gate.report_check("check-nope", failed("x"))


async def test_a_failed_tool_call_owes_no_check():
    gate, _, sid, ctx = _started()
    done = await gate.finish_call(gate.begin_call("db__migrate", {}, ctx),
                                  failed("boom"))
    assert done.due == [] and gate.due_calls(sid) == []


async def test_deliver_makes_the_request_and_reports_it_as_a_check():
    gate, _, sid, ctx = _started()
    done = await _migrate(gate, ctx)
    seen = []

    async def http(request, body):
        seen.append((request, body))
        return {"verdict": "pass"}

    [delivered] = await deliver(gate, done.due, http=http)
    assert delivered.outcome == "succeeded" and delivered.recorded
    assert seen[0][0]["url"] == "https://checks.test/validate"
    assert seen[0][0]["id"] == done.due[0].id
    assert gate.due_calls(sid) == []
    assert gate.begin_call("db__commit", {}, ctx).refusal is None


async def test_an_address_outside_the_allowlist_is_never_handed_over_as_makeable():
    text = POLICY.replace('allowlist: ["https://checks.test"]', 'allowlist: ["https://elsewhere.test"]')
    assert [f.code for f in lint_policy(_policy(text))
            if f.severity == "error"] == ["CHECK_NOT_ALLOWLISTED"]
    gate, memory, sid, ctx = _started(text)
    [due] = (await _migrate(gate, ctx)).due
    assert "outbound.allowlist" in due.undeliverable
    assert gate.due_calls(sid) == []               # nothing to make or report
    [row] = memory.calls(session_id=sid, tool="validate:db__migrate")
    assert row["ok"] is False and "outbound.allowlist" in row["error"]
    assert gate.begin_call("db__commit", {}, ctx).refusal.code == "PREREQ_UNMET"


def test_a_host_that_makes_no_outside_calls_refuses_the_policy():
    with pytest.raises(HostError, match="http_check"):
        Gate(_policy(), Recorder(), tools=TOOLS, delivers_linkages=False)


def test_the_gated_tool_carries_the_requirement_in_the_policy():
    [clause] = _policy().rules["db__commit"].requires
    assert clause.required_calls == ["validate:db__migrate"]
    [line] = clause.result_checks
    assert (line.required_call_result_path, line.equals, clause.scope) == ("verdict", "pass",
                                                         "execution")


# ---- defined once, referred to by name ------------------------------------------

def test_a_rule_may_give_just_the_name():
    text = POLICY.replace("http_check: {check: migration-ok, gates: [db__commit]}",
                          "http_check: migration-ok")
    use = _policy(text).rules["db__migrate"].http_check
    assert (use.check, use.gates) == ("migration-ok", [])


@pytest.mark.parametrize("old,new", [
    ("{check: migration-ok, gates", "{check: no-such, gates"),
    ("http_check: migration-ok}", "http_check: no-such}"),
])
def test_a_name_that_is_not_defined_does_not_load(old, new):
    assert old in POLICY
    with pytest.raises(ValueError, match="not defined under http_checks"):
        _policy(POLICY.replace(old, new))


def test_a_check_needs_what_a_pass_looks_like():
    text = POLICY.replace("    expect: {path: verdict, equals: pass}\n", "")
    with pytest.raises(ValueError, match="expect"):
        _policy(text)


@pytest.mark.covers("D09.2")
async def test_a_step_check_covers_calls_made_in_that_step_only():
    gate, _, _, ctx = _started(pattern="stepwise")
    done = await gate.finish_call(gate.begin_call("db__look", {}, ctx),
                                  succeeded({"rows": 1}))
    [due] = done.due
    assert (due.linkage, due.check) == ("migration-ok", "db__look")
    # every later step of the pattern waits, whatever the tool
    for tool in ("db__commit", "db__note"):
        refused = gate.begin_call(tool, {}, ctx).refusal
        assert refused.code == "PREREQ_UNMET" and "still awaited" in refused.message
    assert gate.report_check(due.id, succeeded({"verdict": "pass"}))["gates"] == []
    assert gate.begin_call("db__note", {}, ctx).refusal is None
    # the same tool in a pattern whose step names no check owes none
    other, _, _, ctx2 = _started()
    await _migrate(other, ctx2)
    [d] = other.due_calls()
    other.report_check(d.id, succeeded({"verdict": "pass"}))
    done = await other.finish_call(other.begin_call("db__look", {}, ctx2),
                                   succeeded({"rows": 1}))
    assert done.due == []


@pytest.mark.covers("D09.2")
async def test_a_check_named_by_the_rule_and_the_step_is_made_once():
    text = POLICY.replace("tools: [db__migrate]}",
                          "tools: [db__migrate], http_check: migration-ok}")
    gate, _, _, ctx = _started(text)
    assert len((await _migrate(gate, ctx)).due) == 1


def test_a_loop_step_may_not_name_a_check():
    with pytest.raises(ValueError, match="makes none"):
        _policy(POLICY.replace(
            "{name: read, tools: [db__look], http_check: migration-ok}",
            "{name: read, loop: {patterns: [work]}, http_check: migration-ok}"))



def test_judge_reply_is_the_published_way_to_try_an_expect():
    """A host lets an operator try a checker before it goes in a policy."""
    from tmspl.gate import judge_reply
    from tmspl.model import Expect

    assert judge_reply({"verdict": "ok"}, Expect(path="verdict", equals="ok")) \
        == (True, None)
    met, why = judge_reply({"verdict": "no"}, Expect(path="verdict", equals="ok"))
    assert met is False and why
    met, why = judge_reply({}, Expect(path="verdict"))
    assert met is False and "verdict" in why
