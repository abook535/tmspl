"""The native `wait` tool: a DSL-gated, ledgered server-side park (up to
wait.max_seconds) so the LLM has somewhere to sit while an out-of-band approval
is granted, instead of busy-polling. The test policy sets max_seconds=0.05."""

import pytest
from tmspl.results import Refused

from tmspl.engine import Engine
from tmspl.model import Policy
from memory_under_test import Recorder
from conftest import unwrap
from test_loop import open_session, start_pattern
from memory_under_test import logged_calls


def _active_exec(engine):
    sid = engine.open_session("g", "r")["gate_session_id"]
    return engine.start_execution(sid, "r", "i",
                                  pattern_name="diagnose-then-fix")["execution_id"]


def test_wait_clamps_request_to_policy_max(engine):
    eid = _active_exec(engine)
    assert engine.prepare_wait(eid, "awaiting approval", seconds=10)["seconds"] == 0.05
    assert engine.prepare_wait(eid, "awaiting approval", seconds=0.01)["seconds"] == 0.01


def test_wait_defaults_to_max(engine):
    eid = _active_exec(engine)
    assert engine.prepare_wait(eid, "awaiting approval")["seconds"] == 0.05


def test_wait_requires_reason(engine):
    eid = _active_exec(engine)
    with pytest.raises(Refused, match="MISSING_REASON"):
        engine.prepare_wait(eid, "")


def test_wait_unknown_execution(engine):
    with pytest.raises(Refused, match="UNKNOWN_EXECUTION"):
        engine.prepare_wait("exec-nope", "r")


def test_wait_is_ledgered_as_a_control_event(engine):
    eid = _active_exec(engine)
    engine.prepare_wait(eid, "awaiting approval", seconds=0.02)
    rows, _ = logged_calls(engine, execution_id=eid, tool="stratigate.wait")
    assert rows and rows[-1]["kind"] == "control"


def test_wait_disabled_by_default(tmp_path):
    # No `wait` block => disabled. The check reads the SESSION-PINNED policy
    # (§17), so it needs a real execution — an unknown execution id is now
    # refused as UNKNOWN_EXECUTION before wait config is even consulted.
    pol = Policy.model_validate({
        "version": 1,
        "patterns": [{"name": "p", "steps": [{"name": "s", "tools": ["x__y"]}]}],
    })
    engine = Engine(pol, Recorder())
    sid = engine.open_session("g", "r")["gate_session_id"]
    eid = engine.start_execution(sid, "r", pattern_name="p")["execution_id"]
    with pytest.raises(Refused, match="WAIT_DISABLED"):
        engine.prepare_wait(eid, "r")
    with pytest.raises(Refused, match="UNKNOWN_EXECUTION"):
        engine.prepare_wait("exec-nope", "r")


async def test_wait_tool_returns_after_the_max(client):
    sid = await open_session(client)
    eid = await start_pattern(client, sid)
    out = unwrap(await client.call_tool(
        "wait", {"execution_id": eid, "reason": "awaiting approval"}))
    assert out["status"] == "max_wait_reached"
    assert out["waited_seconds"] == 0.05
