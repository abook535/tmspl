"""Suspend / resume an execution (PLAN.md §14): park an iteration on an async
wait (e.g. an out-of-band approval) and re-open it later, continuing [ACT]
exactly where it left off — nothing re-run, no pending request re-issued."""

import pytest
import yaml
from tmspl.results import Refused

from tmspl.engine import Engine
from tmspl.model import Policy
from memory_under_test import Recorder
from conftest import gated_call, unwrap
from test_loop import open_session, start_pattern


def _open_exec(engine, pattern="diagnose-then-fix"):
    sid = engine.open_session("g", "r")["gate_session_id"]
    eid = engine.start_execution(sid, "r", "i", pattern_name=pattern)["execution_id"]
    return sid, eid


# --------------------------------------------------------- end-to-end (client)

async def test_suspend_then_resume_cycle(client):
    sid = await open_session(client)
    eid = await start_pattern(client, sid)
    r = await gated_call(client, eid, "toy__get_status", reason="triage", service="db")
    assert r["result"]["health"] == "degraded"

    rc = unwrap(await client.call_tool("recount", {
        "execution_id": eid, "summary": "diagnosed; awaiting approval",
        "decision": "suspend", "reason": "park for approval",
        "resume_note": "ops approval for db restart"}))
    assert rc["phase"] == "REFLECT -> WAIT"

    # gated calls on a suspended execution are refused (distinct from ENDED)
    with pytest.raises(Refused, match="SUSPENDED_RESUME_FIRST"):
        await gated_call(client, eid, "toy__get_status", reason="too soon", service="db")

    rs = unwrap(await client.call_tool("resume_execution", {
        "execution_id": eid, "reason": "approval granted"}))
    assert rs["phase"] == "WAIT -> ACT"

    # re-poll the SAME call works post-resume — fingerprints were cleared, so
    # the repeat guard does not block re-observing state that changed while parked
    r2 = await gated_call(client, eid, "toy__get_status", reason="re-check", service="db")
    assert r2["result"]["health"] == "degraded"

    done = unwrap(await client.call_tool("recount", {
        "execution_id": eid, "summary": "done", "decision": "close", "reason": "complete"}))
    assert done["phase"] == "REFLECT -> CLOSE"


# ---------------------------------------------------------------- engine edges

def test_resume_requires_a_suspended_execution(engine):
    _sid, eid = _open_exec(engine)
    with pytest.raises(Refused, match="NOT_SUSPENDED"):
        engine.resume_execution(eid, "r")


def test_resume_unknown_execution(engine):
    with pytest.raises(Refused, match="UNKNOWN_EXECUTION"):
        engine.resume_execution("exec-nope", "r")


def test_start_allowed_with_only_suspended_but_resume_blocked_while_active(engine):
    sid, e1 = _open_exec(engine)
    engine.recount(e1, "parked", "suspend", "r", resume_note="approval")
    # a suspended execution is not active, so a new iteration may start
    e2 = engine.start_execution(sid, "r", "i", pattern_name="diagnose-then-fix")["execution_id"]
    assert e2 != e1
    # but resuming the parked one while e2 is active is refused
    with pytest.raises(Refused, match="ACTIVE_EXECUTION_EXISTS"):
        engine.resume_execution(e1, "r")


def test_close_session_refuses_suspended_unless_forced(engine):
    sid, e1 = _open_exec(engine)
    engine.recount(e1, "parked", "suspend", "r")
    with pytest.raises(Refused, match="SUSPENDED_EXECUTIONS_EXIST"):
        engine.close_session(sid, "r")
    assert engine.close_session(sid, "r", force=True)["status"] == "closed"


def test_get_session_surfaces_suspended_with_resume_note(engine):
    sid, e1 = _open_exec(engine)
    engine.recount(e1, "parked", "suspend", "r", resume_note="ops approval")
    parked = engine.get_session(sid)["suspended_executions"]
    assert parked[0]["execution_id"] == e1
    assert parked[0]["resume_note"] == "ops approval"


# ------------------------------------------ independence from the `wait` tool

def test_suspend_resume_works_with_wait_disabled(tmp_path):
    """suspend/resume is self-sufficient: it does not depend on the `wait` tool
    and works even when `wait` is disabled by policy. (wait = stay on the line;
    suspend/resume = end the turn and come back — orthogonal mechanisms.)"""
    pol = Policy.model_validate(yaml.safe_load("""
version: 1
classification: {default: gated}
patterns:
  - name: p
    steps:
      - {name: s, tools: [toy__get_status], min_calls: 1}
"""))                                            # no `wait` block => wait disabled
    assert pol.wait.enabled is False
    engine = Engine(pol, Recorder())
    sid = engine.open_session("g", "r")["gate_session_id"]
    eid = engine.start_execution(sid, "r", "i", pattern_name="p")["execution_id"]
    # the wait tool is OFF...
    with pytest.raises(Refused, match="WAIT_DISABLED"):
        engine.prepare_wait(eid, "r")
    # ...yet the full park/re-open cycle works, independent of wait
    assert engine.recount(eid, "parked", "suspend", "r",
                          resume_note="approval")["phase"] == "REFLECT -> WAIT"
    assert engine.get_session(sid)["suspended_executions"][0]["execution_id"] == eid
    assert engine.resume_execution(eid, "approved")["phase"] == "WAIT -> ACT"
    assert engine.recount(eid, "done", "close", "r")["phase"] == "REFLECT -> CLOSE"


# ----------------------------------------------------------------- persistence

