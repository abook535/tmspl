"""End-to-end strategy loop through the lazy-dispatcher path.

Covers the contract from the user-facing loop:
  get_policy -> open_session -> execute_pattern/submit_plan -> gated calls
  (ordering, prerequisites over remembered results, budgets, reasons)
  -> recount -> next iteration -> close_session, with provenance throughout.
"""

import pytest
from tmspl.results import Refused

from conftest import gated_call, unwrap, policy_version


async def open_session(client, goal="fix the db"):
    r = unwrap(await client.call_tool(
        "open_session", {"policy_version": await policy_version(client), "goal": goal, "reason": "test goal"}))
    return r["gate_session_id"]


async def start_pattern(client, sid, pattern="diagnose-then-fix", intent="iter"):
    r = unwrap(await client.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": pattern,
        "reason": "test iteration", "intent": intent,
    }))
    return r["execution_id"]


async def test_gated_tool_requires_execution(client):
    with pytest.raises(Refused, match="NO_EXECUTION"):
        await gated_call(client, "", "toy__get_status", service="db")


async def test_open_session_requires_the_policy_to_be_read(client, engine):
    with pytest.raises(Refused, match="POLICY_NOT_READ") as exc:
        await client.call_tool("open_session", {"goal": "g", "reason": "r"})
    assert "get_policy()" in str(exc.value)

    stale = await policy_version(client)
    engine.set_policy(engine.policy.model_copy(update={"description": "v2"}),
                      source="test", reason="reload between read and open")
    with pytest.raises(Refused, match="POLICY_STALE"):
        await client.call_tool("open_session", {
            "goal": "g", "reason": "r", "policy_version": stale})

    # The gateway's get_policy also returns a ready-made next_call_template;
    # that wording belongs to the host and is asserted in the gateway's suite.
    fresh = unwrap(await client.call_tool("get_policy", {}))
    opened = unwrap(await client.call_tool("open_session", {
        "goal": "g", "reason": "r", "policy_version": fresh["policy_version"]}))
    assert opened["policy_version"] == fresh["policy_version"]


async def test_missing_reason_refused(client):
    sid = await open_session(client)
    eid = await start_pattern(client, sid)
    with pytest.raises(Refused, match="MISSING_REASON"):
        await client.call_tool("call_tool", {
            "name": "toy__get_status",
            "args": {"service": "db", "execution_id": eid},
        })


@pytest.mark.covers("C.4")
async def test_full_loop(client, engine):
    # How get_policy presents the policy to the model is the host's job; the
    # gateway's suite asserts its rendering.
    sid = await open_session(client)
    eid = await start_pattern(client, sid, intent="restart degraded db")

    # step 1: triage
    r = await gated_call(client, eid, "toy__get_status",
                         reason="check db health", service="db")
    assert r["result"]["health"] == "degraded"
    assert r["stratigate"]["step"] == "1/3"

    # step 2: remediate — prerequisite (health == degraded) is met
    r = await gated_call(client, eid, "toy__restart_service",
                         reason="db is degraded", service="db")
    assert r["result"]["restarted"] is True
    assert r["stratigate"]["step"] == "2/3"

    # step 3: verify
    r = await gated_call(client, eid, "toy__get_status",
                         reason="confirm state after restart", service="db")
    assert r["stratigate"]["step"] == "3/3"
    assert r["stratigate"]["pattern_satisfied"] is True
    assert "recount" in r["stratigate"]["hint"]

    # recount ends the iteration and replays the authoritative ledger
    recap = unwrap(await client.call_tool("recount", {
        "execution_id": eid, "summary": "restarted db, verified",
        "decision": "continue", "reason": "one more look needed",
    }))
    assert recap["pattern_satisfied"] is True
    assert recap["iterations_completed"] == 1
    assert recap["iterations"][0]["summary"] == "restarted db, verified"
    assert [e["tool"] for e in recap["ledger"]] == [
        "toy__get_status", "toy__restart_service", "toy__get_status"]
    assert all(e["reason"] and e["result"] for e in recap["ledger"])
    assert all(s["satisfied"] for s in recap["step_status"])
    assert "ground truth" in recap["directive"]

    # gated calls against the recounted execution are refused
    with pytest.raises(Refused, match="EXECUTION_ENDED"):
        await gated_call(client, eid, "toy__get_status", service="db")

    # second iteration, then close
    eid2 = await start_pattern(client, sid, intent="final survey")
    await gated_call(client, eid2, "toy__list_alerts", reason="last check")
    await gated_call(client, eid2, "toy__get_status",
                     reason="verify", service="db")
    recap2 = unwrap(await client.call_tool("recount", {
        "execution_id": eid2, "summary": "all healthy",
        "decision": "close", "reason": "goal met",
    }))
    assert "close_session" in recap2["next_call_template"]

    closed = unwrap(await client.call_tool("close_session", {
        "gate_session_id": sid, "reason": "done"}))
    assert closed["status"] == "closed"
    assert closed["iterations_completed"] == 2

    # provenance: ledger holds control + gated rows with reasons
    ledger = unwrap(await client.call_tool("get_ledger", {
        "gate_session_id": sid, "page_size": 50}))
    kinds = {e["kind"] for e in ledger["entries"]}
    assert {"control", "gated"} <= kinds
    gated_rows = [e for e in ledger["entries"] if e["kind"] == "gated"]
    assert all(e["reason"] for e in gated_rows)
    assert any(e["tool"] == "toy__restart_service" for e in gated_rows)


@pytest.mark.covers("A.1")
async def test_out_of_order_call_refused(client):
    sid = await open_session(client)
    eid = await start_pattern(client, sid)
    with pytest.raises(Refused, match="STEP_UNMET"):
        await gated_call(client, eid, "toy__restart_service", service="db")


async def test_prerequisite_checked_against_remembered_results(client):
    sid = await open_session(client)
    eid = await start_pattern(client, sid)
    # triage saw a HEALTHY service — remediation must stay locked
    r = await gated_call(client, eid, "toy__get_status",
                         reason="check web", service="web")
    assert r["result"]["health"] == "ok"
    with pytest.raises(Refused, match="PREREQ_UNMET"):
        await gated_call(client, eid, "toy__restart_service", service="web")
    # now triage observes real degradation — remediation unlocks
    await gated_call(client, eid, "toy__get_status",
                     reason="check db", service="db")
    r = await gated_call(client, eid, "toy__restart_service",
                         reason="db degraded", service="db")
    assert r["result"]["restarted"] is True


async def test_step_budget_enforced(client):
    sid = await open_session(client)
    eid = await start_pattern(client, sid)
    for i in range(4):  # triage max_calls: 4 (args varied to dodge REPEAT_CALL)
        await gated_call(client, eid, "toy__list_alerts",
                         reason=f"alert sweep {i}", area=f"zone{i}")
    with pytest.raises(Refused, match="STEP_EXHAUSTED"):
        await gated_call(client, eid, "toy__list_alerts",
                         reason="one too many", area="zone5")


async def test_blocked_tool_advertised_refused_and_ledgered(client, engine):
    """Calling a blocked tool is refused AND the rogue attempt lands in the
    provenance ledger. (That it stays visible in find_tools by default is a
    gateway behaviour, asserted in the gateway's suite.)"""
    sid = await open_session(client)
    eid = await start_pattern(client, sid)
    with pytest.raises(Refused, match="TOOL_BLOCKED"):
        await gated_call(client, eid, "toy__delete_volume", name="vol1")

    ledger = unwrap(await client.call_tool("get_ledger", {
        "gate_session_id": sid, "tool": "toy__delete_volume"}))
    assert ledger["total"] == 1
    assert ledger["entries"][0]["verdict"] == "blocked"
    assert "TOOL_BLOCKED" in ledger["entries"][0]["error"]


@pytest.mark.covers("S11.1")
async def test_session_rule_limit(client):
    """toy__restart_service is capped at 2 successful calls per SESSION."""
    sid = await open_session(client)
    for n in range(2):
        eid = await start_pattern(client, sid, intent=f"restart {n}")
        await gated_call(client, eid, "toy__get_status",
                         reason="triage", service="db")
        await gated_call(client, eid, "toy__restart_service",
                         reason="degraded", service="db")
        await gated_call(client, eid, "toy__get_status",
                         reason="verify", service="db")
        await client.call_tool("recount", {
            "execution_id": eid, "summary": f"restart {n} done",
            "decision": "continue", "reason": "keep going"})
    eid = await start_pattern(client, sid, intent="restart 3")
    await gated_call(client, eid, "toy__get_status", reason="triage", service="db")
    with pytest.raises(Refused, match="RULE_LIMIT"):
        await gated_call(client, eid, "toy__restart_service",
                         reason="again", service="db")


async def test_submit_plan_executes(client):
    sid = await open_session(client)
    r = unwrap(await client.call_tool("submit_plan", {
        "gate_session_id": sid,
        "steps": [
            {"name": "look", "tools": ["toy__get_status"]},
            {"name": "act", "tools": ["toy__restart_service"], "max_calls": 1},
        ],
        "reason": "custom investigation", "intent": "adhoc restart",
    }))
    eid = r["execution_id"]
    assert r["pattern"]["name"] == "adhoc"
    await gated_call(client, eid, "toy__get_status", reason="look", service="db")
    out = await gated_call(client, eid, "toy__restart_service",
                           reason="act on degradation", service="db")
    assert out["result"]["restarted"] is True


async def test_submit_plan_rejected(client):
    sid = await open_session(client)
    with pytest.raises(Refused, match="PLAN_REJECTED"):
        await client.call_tool("submit_plan", {
            "gate_session_id": sid,
            "steps": [{"tools": ["toy__delete_volume"]}],
            "reason": "sneaky", "intent": "destroy",
        })
    with pytest.raises(Refused, match="PLAN_REJECTED"):
        await client.call_tool("submit_plan", {
            "gate_session_id": sid,
            "steps": [{"tools": ["other__exfiltrate"]}],
            "reason": "off-policy", "intent": "x",
        })


async def test_one_active_execution_at_a_time(client):
    sid = await open_session(client)
    await start_pattern(client, sid)
    with pytest.raises(Refused, match="ACTIVE_EXECUTION_EXISTS"):
        await start_pattern(client, sid)


async def test_close_session_guards_active_execution(client):
    sid = await open_session(client)
    await start_pattern(client, sid)
    with pytest.raises(Refused, match="ACTIVE_EXECUTION_EXISTS"):
        await client.call_tool("close_session",
                               {"gate_session_id": sid, "reason": "bail"})
    closed = unwrap(await client.call_tool("close_session", {
        "gate_session_id": sid, "reason": "bail", "force": True}))
    assert closed["status"] == "closed"


async def test_get_session_reorients(client):
    sid = await open_session(client, goal="long running investigation")
    eid = await start_pattern(client, sid, intent="first sweep")
    await gated_call(client, eid, "toy__get_status", reason="t", service="db")
    view = unwrap(await client.call_tool("get_session", {"gate_session_id": sid}))
    assert view["goal"] == "long running investigation"
    active = view["active_execution"]
    assert active["execution_id"] == eid
    assert active["current_step"] == 1
    assert active["allowed_now"], "allowed_now should list callable tools"
