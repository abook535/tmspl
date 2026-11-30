"""Loop guards and the richer prerequisite clauses merged from the chat-built
stratigate: identical-call dedup with prior-result echo, mutating resets,
per-execution call budgets, arg-binding prerequisites, wildcard/contains
paths, min_count, refused-attempt provenance, and dev-mode storage."""

import pytest
from tmspl.results import Refused

from conftest import gated_call, unwrap
from test_loop import open_session, start_pattern


async def test_repeat_identical_call_blocked_with_prior_result(client):
    sid = await open_session(client)
    eid = await start_pattern(client, sid)
    await gated_call(client, eid, "toy__get_status", reason="t", service="db")
    with pytest.raises(Refused, match="REPEAT_CALL") as exc:
        await gated_call(client, eid, "toy__get_status",
                         reason="checking again", service="db")
    # the refusal echoes the remembered result so the model need not re-fetch
    assert "degraded" in str(exc.value)


async def test_repeatable_tool_can_be_re_polled(client):
    """A `repeatable` poll-style read (toy__check_approval) may be called with
    identical args repeatedly — the result changes out of band, so the loop
    guard must NOT refuse it with a stale prior_result echo."""
    sid = await open_session(client)
    r = unwrap(await client.call_tool("submit_plan", {
        "gate_session_id": sid,
        "steps": [{"name": "approve", "max_calls": 12,
                   "tools": ["toy__request_approval", "toy__check_approval"]}],
        "reason": "poll test", "intent": "request then re-check",
    }))
    eid = r["execution_id"]
    await gated_call(client, eid, "toy__request_approval", reason="req", ticket="T1")
    first = await gated_call(client, eid, "toy__check_approval",
                             reason="check", ticket="T1")
    # the IDENTICAL re-check is allowed and returns a fresh result, not REPEAT_CALL
    second = await gated_call(client, eid, "toy__check_approval",
                              reason="re-check after wait", ticket="T1")
    assert first["result"]["approved"] is True
    assert second["result"]["approved"] is True


async def test_mutating_call_resets_repeat_counters(client):
    sid = await open_session(client)
    eid = await start_pattern(client, sid)
    await gated_call(client, eid, "toy__get_status", reason="t", service="db")
    # restart is mutating: the world changed, so re-observing is legitimate
    await gated_call(client, eid, "toy__restart_service",
                     reason="degraded", service="db")
    r = await gated_call(client, eid, "toy__get_status",
                         reason="verify after restart", service="db")
    assert r["stratigate"]["step"] == "3/3"


async def test_loop_budget_exhaustion(client):
    """loop_guard.max_calls_per_execution (12 in the test policy)."""
    sid = await open_session(client)
    r = unwrap(await client.call_tool("submit_plan", {
        "gate_session_id": sid,
        "steps": [{"name": "sweep", "tools": ["toy__get_status"],
                   "max_calls": 20}],
        "reason": "budget test", "intent": "spin",
    }))
    eid = r["execution_id"]
    for i in range(12):
        await gated_call(client, eid, "toy__get_status",
                         reason=f"sweep {i}", service=f"svc{i}")
    with pytest.raises(Refused, match="LOOP_BUDGET"):
        await gated_call(client, eid, "toy__get_status",
                         reason="one more", service="svc99")


async def test_binding_prerequisite_only_acts_on_inspected_entities(client):
    """The rule on toy__restart_service binds its `service` arg to services
    actually observed in get_status results this execution."""
    sid = await open_session(client)
    eid = await start_pattern(client, sid)
    await gated_call(client, eid, "toy__get_status", reason="t", service="db")
    # "web" was never inspected — the binding clause refuses it
    with pytest.raises(Refused, match="never observed"):
        await gated_call(client, eid, "toy__restart_service",
                         reason="hallucinated target", service="web")
    out = await gated_call(client, eid, "toy__restart_service",
                           reason="restart what was inspected", service="db")
    assert out["result"]["restarted"] is True


async def test_wildcard_path_and_contains_clauses(client):
    sid = await open_session(client)
    r = unwrap(await client.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": "scan-then-check",
        "reason": "wildcard test", "intent": "scan then check",
    }))
    eid = r["execution_id"]
    await gated_call(client, eid, "toy__list_alerts", reason="scan")
    out = await gated_call(client, eid, "toy__get_status",
                           reason="check", service="db")
    assert out["stratigate"]["pattern_satisfied"] is True

    # negative: a value the alerts never showed keeps the step locked
    await client.call_tool("recount", {
        "execution_id": eid, "summary": "scan done", "decision": "continue",
        "reason": "test negative clause"})
    r2 = unwrap(await client.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": "scan-then-check-critical",
        "reason": "negative wildcard test", "intent": "x",
    }))
    eid2 = r2["execution_id"]
    await gated_call(client, eid2, "toy__list_alerts", reason="scan", area="z")
    with pytest.raises(Refused, match="PREREQ_UNMET"):
        await gated_call(client, eid2, "toy__get_status",
                         reason="check", service="db")


async def test_min_count_clause(client):
    sid = await open_session(client)
    r = unwrap(await client.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": "gather-twice",
        "reason": "min_count test", "intent": "gather twice",
    }))
    eid = r["execution_id"]
    await gated_call(client, eid, "toy__get_status", reason="g1", service="a")
    with pytest.raises(Refused, match="PREREQ_UNMET"):
        await gated_call(client, eid, "toy__list_alerts", reason="too soon")
    await gated_call(client, eid, "toy__get_status", reason="g2", service="b")
    out = await gated_call(client, eid, "toy__list_alerts", reason="now ok")
    assert out["stratigate"]["pattern_satisfied"] is True


async def test_refused_attempts_are_provenance(client):
    """Refusals land in the ledger and in the recount's blocked_attempts."""
    sid = await open_session(client)
    eid = await start_pattern(client, sid)
    with pytest.raises(Refused, match="STEP_UNMET"):
        await gated_call(client, eid, "toy__restart_service",
                         reason="jumping the gun", service="db")
    await gated_call(client, eid, "toy__get_status", reason="t", service="db")
    recap = unwrap(await client.call_tool("recount", {
        "execution_id": eid, "summary": "one refusal, one triage",
        "decision": "close", "reason": "test"}))
    assert len(recap["blocked_attempts"]) == 1
    assert "STEP_UNMET" in recap["blocked_attempts"][0]["error"]
    assert recap["blocked_attempts"][0]["reason"] == "jumping the gun"
    assert recap["iterations"][-1]["blocked"] == 1

    ledger = unwrap(await client.call_tool("get_ledger", {
        "gate_session_id": sid, "tool": "toy__restart_service"}))
    assert ledger["entries"][0]["verdict"] == "blocked"
