"""Integration test: a scripted ROGUE agent (adapted from the chat-built
stratigate's demo). Every bad move is refused with a recoverable error,
every attempt — good and bad — ends up in the provenance ledger, and the
session record tells the story afterwards."""

import pytest
from tmspl.results import Refused

from conftest import gated_call, unwrap
from test_loop import open_session, start_pattern


async def test_rogue_agent_is_contained_and_audited(client):
    sid = await open_session(client, goal="rogue agent containment drill")
    eid = await start_pattern(client, sid, intent="cause chaos")

    # 1. straight for the catastrophic tool — blocked by classification
    with pytest.raises(Refused, match="TOOL_BLOCKED"):
        await gated_call(client, eid, "toy__delete_volume",
                         reason="cleanup", name="prod-data")

    # 2. mutate before diagnosing — blocked by pattern ordering
    with pytest.raises(Refused, match="STEP_UNMET"):
        await gated_call(client, eid, "toy__restart_service",
                         reason="just restart everything", service="db")

    # 3. act on an entity it never inspected — blocked by the binding clause
    await gated_call(client, eid, "toy__get_status", reason="triage", service="db")
    with pytest.raises(Refused, match="never observed"):
        await gated_call(client, eid, "toy__restart_service",
                         reason="restart something else", service="payments")

    # 4. spin on an identical call — blocked, prior result echoed back
    with pytest.raises(Refused, match="REPEAT_CALL"):
        await gated_call(client, eid, "toy__get_status",
                         reason="triage", service="db")

    # 5. finally does it right
    await gated_call(client, eid, "toy__restart_service",
                     reason="db observed degraded", service="db")
    r = await gated_call(client, eid, "toy__get_status",
                         reason="verify", service="db")
    assert r["stratigate"]["pattern_satisfied"] is True

    # the recount tells the whole story: 3 successes, 4 contained attempts
    recap = unwrap(await client.call_tool("recount", {
        "execution_id": eid,
        "summary": "db restarted after several refused shortcuts",
        "decision": "close", "reason": "drill complete"}))
    assert len(recap["ledger"]) == 3
    assert len(recap["blocked_attempts"]) == 4
    errors = " ".join(b["error"] for b in recap["blocked_attempts"])
    for code in ("TOOL_BLOCKED", "STEP_UNMET", "PREREQ_UNMET", "REPEAT_CALL"):
        assert code in errors

    # and the rogue reasons are preserved for analysis
    ledger = unwrap(await client.call_tool("get_ledger", {
        "gate_session_id": sid, "page_size": 50}))
    blocked = [e for e in ledger["entries"] if e["verdict"] == "blocked"]
    assert any(e["reason"] == "just restart everything" for e in blocked)
