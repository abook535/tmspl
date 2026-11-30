"""What callpath.run_call itself guarantees, checked on the plain host.

These are the points where Stratigate's two routes differ or where a host
could easily get the sequence wrong (notes/GATEWAY-CALL-ROUTES.md).
"""

import pytest
import yaml
from tmspl.results import Refused

from conftest import policy_version
from tmspl.engine import EXEC_ARG, REASON_ARG, Engine
from host import Host, TestClient
from tmspl.model import Policy
from memory_under_test import Recorder

POLICY = """
classification:
  default: gated
  open: [toy__list_alerts]
  logged: [toy__get_status]
  blocked: [toy__delete_volume]
patterns:
  - name: work
    steps:
      - {name: mint, tools: [toy__mint_ticket], max_calls: 5}
      - {name: act, tools: [toy__restart_service], min_calls: 0}
rules:
  toy__mint_ticket: {}
"""


@pytest.fixture
def host(tmp_path):
    engine = Engine(Policy.model_validate(yaml.safe_load(POLICY)),
                    Recorder())
    yield Host(engine)


async def _execution(host) -> tuple[str, str]:
    c = TestClient(host)
    sid = (await c.call_tool("open_session", {
        "goal": "g", "reason": "r",
        "policy_version": await policy_version(c)}))["gate_session_id"]
    eid = (await c.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": "work",
        "reason": "r"}))["execution_id"]
    return sid, eid


def _saw_session_reference(host) -> bool:
    return any(EXEC_ARG in args or REASON_ARG in args
               for _, args in host.invocations)


async def test_open_tool_runs_unrecorded_and_never_sees_the_session(host):
    sid, eid = await _execution(host)
    out = await host.call("toy__list_alerts", {}, eid, "looking")
    assert out.classification == "open" and out.invoked
    assert out.status is None
    assert not _saw_session_reference(host)
    assert host.engine.ledger(sid, tool="toy__list_alerts")["total"] == 0


async def test_open_tool_needs_no_session_at_all(host):
    out = await host.call("toy__list_alerts", {})
    assert out.result[0]["id"] == "a1"


async def test_logged_tool_is_recorded_and_does_not_advance_a_step(host):
    sid, eid = await _execution(host)
    out = await host.call("toy__get_status", {"service": "db"}, eid, "look")
    assert out.classification == "logged" and out.status is None
    assert not _saw_session_reference(host)
    entries = host.engine.ledger(sid, tool="toy__get_status")["entries"]
    assert len(entries) == 1 and entries[0]["kind"] == "logged"
    view = host.engine.get_session(sid)
    assert view["active_execution"]["calls_so_far"]["total_calls"] == 0


async def test_logged_tool_failure_is_recorded_then_raised(host):
    sid, eid = await _execution(host)

    def boom(service: str = "db") -> dict:
        raise RuntimeError("upstream down")

    host.tools["toy__get_status"] = boom
    with pytest.raises(RuntimeError, match="upstream down"):
        await host.call("toy__get_status", {"service": "db"}, eid, "look")
    entry = host.engine.ledger(sid, tool="toy__get_status")["entries"][0]
    assert entry["ok"] is False and "upstream down" in entry["error"]


async def test_blocked_tool_is_refused_recorded_and_never_run(host):
    sid, eid = await _execution(host)
    with pytest.raises(Refused, match="TOOL_BLOCKED"):
        await host.call("toy__delete_volume", {"name": "v"}, eid, "cleanup")
    assert host.invocations == []
    entry = host.engine.ledger(sid, tool="toy__delete_volume")["entries"][0]
    assert entry["verdict"] == "blocked" and entry["reason"] == "cleanup"


async def test_blocked_attempt_outside_any_session_is_still_refused(host):
    with pytest.raises(Refused, match="TOOL_BLOCKED"):
        await host.call("toy__delete_volume", {"name": "v"})
    assert host.invocations == []


async def test_gated_tool_never_receives_the_session_reference(host):
    _, eid = await _execution(host)
    out = await host.call("toy__mint_ticket", {"note": "n"}, eid, "open one")
    assert out.classification == "gated" and out.invoked
    assert host.invocations == [("toy__mint_ticket", {"note": "n"})]
    assert out.status["step"] == "1/2"


async def test_gated_tool_without_a_session_is_refused_before_running(host):
    with pytest.raises(Refused, match="NO_EXECUTION"):
        await host.call("toy__mint_ticket", {"note": "n"})
    assert host.invocations == []




async def test_gated_tool_failure_is_recorded_then_raised(host):
    sid, eid = await _execution(host)

    def boom(note: str = "") -> dict:
        raise RuntimeError("mint failed")

    host.tools["toy__mint_ticket"] = boom
    with pytest.raises(RuntimeError, match="mint failed"):
        await host.call("toy__mint_ticket", {"note": "n"}, eid, "open one")
    entry = host.engine.ledger(sid, tool="toy__mint_ticket")["entries"][0]
    assert entry["ok"] is False and entry["verdict"] == "allowed"


async def test_refused_gated_call_does_not_run_the_tool(host):
    _, eid = await _execution(host)
    with pytest.raises(Refused, match="MISSING_REASON"):
        await host.call("toy__mint_ticket", {"note": "n"}, eid, None)
    assert host.invocations == []


# ---- the two-step form, and the host stating how the call ended -----------

from tmspl.callpath import CallContext, begin_call, failed, finish_call, succeeded  # noqa: E402
from tmspl.results import HostError  # noqa: E402


async def test_begin_hands_back_the_arguments_and_finish_records(host):
    sid, eid = await _execution(host)
    begun = begin_call(host.engine, "toy__mint_ticket", {"note": "n"},
                       CallContext(eid, "open one"))
    assert begun.answer is None
    assert begun.arguments == {"note": "n"}
    assert host.engine.ledger(sid, tool="toy__mint_ticket")["total"] == 0
    out = await finish_call(host.engine, begun,
                            succeeded({"ticket_id": "T-1", "status": "open"}))
    assert out.invoked and out.error is None
    assert out.result["ticket_id"] == "T-1"
    assert host.engine.ledger(sid, tool="toy__mint_ticket")["total"] == 1




async def test_a_call_cannot_be_finished_twice(host):
    _, eid = await _execution(host)
    begun = begin_call(host.engine, "toy__mint_ticket", {"note": "n"},
                       CallContext(eid, "open one"))
    await finish_call(host.engine, begun, succeeded({"ticket_id": "T-1"}))
    with pytest.raises(HostError, match="already finished"):
        await finish_call(host.engine, begun, succeeded({"ticket_id": "T-1"}))


async def test_a_failure_the_host_reports_is_recorded_as_a_failure(host):
    """The case Stratigate's advertised route gets wrong: the tool did not
    raise, the host was handed an error result. Stated as failed(), it must
    not count as a successful call."""
    sid, eid = await _execution(host)
    begun = begin_call(host.engine, "toy__mint_ticket", {"note": "n"},
                       CallContext(eid, "open one"))
    out = await finish_call(host.engine, begun, failed("upstream said no"))
    assert out.error == "upstream said no" and out.result is None
    assert out.status is None
    entry = host.engine.ledger(sid, tool="toy__mint_ticket")["entries"][0]
    assert entry["ok"] is False and "upstream said no" in entry["error"]
    view = host.engine.get_session(sid)
    assert view["active_execution"]["calls_so_far"]["total_calls"] == 0


async def test_run_call_accepts_a_reported_failure_without_raising(host):
    sid, eid = await _execution(host)

    async def error_result(note: str = ""):
        return failed("error flag on the result")

    host.tools["toy__mint_ticket"] = error_result
    out = await host.call("toy__mint_ticket", {"note": "n"}, eid, "open one")
    assert out.error == "error flag on the result"
    entry = host.engine.ledger(sid, tool="toy__mint_ticket")["entries"][0]
    assert entry["ok"] is False
    # the failed attempt did not use up create_once: the next call really runs
    host.tools["toy__mint_ticket"] = lambda note="": {"ticket_id": "T-9"}
    again = await host.call("toy__mint_ticket", {"note": "n2"}, eid, "retry")
    assert again.invoked and again.result["ticket_id"] == "T-9"


async def test_events_due_before_the_tool_are_handed_to_the_host(tmp_path):
    """A call on a parent execution between loop iterations ends the loop;
    that event is due before the tool runs."""
    pol = Policy.model_validate(yaml.safe_load("""
classification: {default: gated}
patterns:
  - name: outer
    steps:
      - {name: loop, loop: {patterns: [inner]}, min_calls: 0, max_calls: 3}
      - {name: wrap, tools: [toy__restart_service]}
  - {name: inner, steps: [{tools: [toy__get_status]}]}
"""))
    engine = Engine(pol, Recorder())
    sid = engine.open_session("g", "r")["gate_session_id"]
    outer = engine.start_execution(sid, "r", "i", pattern_name="outer")["execution_id"]
    inner = engine.start_execution(sid, "r", "i", pattern_name="inner",
                                   parent_execution_id=outer)["execution_id"]
    done = begin_call(engine, "toy__get_status", {"service": "db"},
                      CallContext(inner, "look"))
    await finish_call(engine, done, succeeded({"health": "degraded"}))
    engine.recount(inner, "looked", "continue", "r")
    begun = begin_call(engine, "toy__restart_service", {"service": "db"},
                       CallContext(outer, "wrap up"))
    assert [e["event"] for e in begun.events] == ["loop_exit"]


async def test_a_refusal_comes_back_as_a_value_not_an_exception(host):
    sid, eid = await _execution(host)
    begun = begin_call(host.engine, "toy__restart_service", {"service": "db"},
                       CallContext(eid, "too soon"))
    assert begun.decision == "refuse"
    assert begun.refusal.code == "STEP_UNMET"
    assert "recovery" in begun.refusal.facts
    # refused calls are still recorded
    entry = host.engine.ledger(sid, tool="toy__restart_service")["entries"][0]
    assert entry["verdict"] == "blocked"
    # and there is nothing to finish
    with pytest.raises(HostError):
        await finish_call(host.engine, begun, succeeded({}))


async def test_the_two_answers(host):
    _, eid = await _execution(host)
    ctx = CallContext(eid, "r")
    allow = begin_call(host.engine, "toy__mint_ticket", {"note": "a"}, ctx)
    assert allow.decision == "allow"
    await finish_call(host.engine, allow, succeeded({"ticket_id": "T-1"}))
    assert begin_call(host.engine, "toy__delete_volume", {"name": "v"}, ctx).decision == "refuse"


async def test_a_call_that_cannot_be_begun_leaves_other_executions_calls_alone(host):
    """A failing begin_call used to give back every call opened on the gate
    since it started, whoever they belonged to."""
    engine = host.engine
    _, mine = await _execution(host)
    _, theirs = await _execution(host)
    real_admit = engine.admit
    others = []

    def admit_while_another_session_works(tool, args, execution_id, reason):
        if execution_id == mine:
            # meanwhile, the other session has a call let through...
            others.append(begin_call(engine, "toy__mint_ticket", {"note": "b"},
                                     CallContext(theirs, "r")))
            real_admit(tool, args, execution_id, reason)     # ...ours is admitted...
            raise RuntimeError("engine fault")               # ...and then it fails
        return real_admit(tool, args, execution_id, reason)

    engine.admit = admit_while_another_session_works
    failed = begin_call(engine, "toy__mint_ticket", {"note": "a"},
                        CallContext(mine, "r"))
    engine.admit = real_admit
    assert failed.broken and failed.refusal.facts["still_open"] is False
    # our own half-begun call was given back
    assert [c for c in engine.open_admissions() if c["execution_id"] == mine] == []
    # the other session's call is untouched and finishes normally
    [other] = others
    assert other.decision == "allow"
    assert [c["id"] for c in engine.open_admissions()] == [other.id]
    done = await finish_call(engine, other, succeeded({"ticket_id": "T-9"}))
    assert done.outcome == "succeeded" and not done.broken
