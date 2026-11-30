"""Behavioral coverage for the shipped 'gather-checkpoint-remediate-close'
example pattern: it is driven through a real Engine (no upstream needed —
gate_check/record_gated only decide and record) to prove the four-phase
shape enforces exactly what its comments promise."""

import json
from pathlib import Path

import pytest
from tmspl.results import Refused

from tmspl.engine import Engine
from tmspl.load import load_policy
from memory_under_test import Recorder

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def shape_engine():
    policy = load_policy(ROOT / "examples" / "policy.example.yaml")
    engine = Engine(policy, Recorder())
    yield engine


def _start(engine):
    sid = engine.open_session("shape demo", "r")["gate_session_id"]
    eid = engine.start_execution(
        sid, "r", "i", pattern_name="gather-checkpoint-remediate-close",
    )["execution_id"]
    return sid, eid


def _call(engine, eid, tool, **kw):
    """Return the step string on success, or the refusal code on a block."""
    try:
        ctx = engine.gate_check(f"ops__{tool}",
                                {"execution_id": eid, "reason": "t", **kw})
    except Refused as exc:
        return json.loads(str(exc))["stratigate_refusal"]
    return engine.record_gated(ctx, ok=True, result={"ok": True})["step"]


def test_happy_path_all_four_phases(shape_engine):
    _, eid = _start(shape_engine)
    # gather: at least one, any order, repeatable (args varied vs repeat guard)
    assert _call(shape_engine, eid, "get_status", svc="a") == "1/4"
    assert _call(shape_engine, eid, "list_alerts") == "1/4"
    assert _call(shape_engine, eid, "read_logs", svc="a") == "1/4"
    # checkpoint, then optional remediate, then optional close
    assert _call(shape_engine, eid, "open_change") == "2/4"
    assert _call(shape_engine, eid, "rollback") == "3/4"
    assert _call(shape_engine, eid, "close_change") == "4/4"


@pytest.mark.covers("A.4")
def test_checkpoint_blocked_until_gather(shape_engine):
    _, eid = _start(shape_engine)
    assert _call(shape_engine, eid, "open_change") == "STEP_UNMET"
    assert _call(shape_engine, eid, "get_status", svc="a") == "1/4"
    assert _call(shape_engine, eid, "open_change") == "2/4"


def test_remediate_blocked_until_checkpoint(shape_engine):
    _, eid = _start(shape_engine)
    _call(shape_engine, eid, "get_status", svc="a")
    assert _call(shape_engine, eid, "rollback") == "STEP_UNMET"


def test_remediate_is_skippable(shape_engine):
    _, eid = _start(shape_engine)
    _call(shape_engine, eid, "list_alerts")
    assert _call(shape_engine, eid, "open_change") == "2/4"
    assert _call(shape_engine, eid, "close_change") == "4/4"  # jumps past remediate


def test_no_return_to_gather_after_checkpoint(shape_engine):
    _, eid = _start(shape_engine)
    _call(shape_engine, eid, "get_status", svc="a")
    _call(shape_engine, eid, "open_change")
    assert _call(shape_engine, eid, "get_status", svc="b") == "STEP_PASSED"


def test_recount_flags_unmet_mandatory_steps(shape_engine):
    _, eid = _start(shape_engine)
    recap = shape_engine.recount(eid, "did nothing", "close", "r")
    assert recap["pattern_satisfied"] is False
    assert recap["step_status"][0] == {
        "step": 1, "name": "gather", "calls": 0, "min_calls": 1,
        "satisfied": False}
