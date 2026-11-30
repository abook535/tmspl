"""Session calls return a Reply; they do not raise (your decision of
2026-11-23, replacing the earlier B7). A refusal and a broken session are both
reported as data, with different kinds of code.

    refused   the session's rules say no; the session is intact
    broken    SESSION_MEMORY_FAILED, SESSION_FAULT: stop using the session
    misused   SESSION_MISUSED: the host's mistake; nothing changed
"""

import pytest
import yaml

from tmspl.gate import UNCHECKED, CallContext, Gate, Reply, succeeded
from tmspl.model import Policy
from tmspl.refusals import REFUSALS
from tmspl.results import BREAKAGES, AdapterError, HostError

POLICY = """
classification: {default: gated}
patterns:
  - name: work
    steps: [{name: s, tools: [t__a], max_calls: 3}]
wait: {enabled: true, max_seconds: 5}
"""


def _policy() -> Policy:
    return Policy.model_validate(yaml.safe_load(POLICY))


def _open(gate):
    return gate.open_session("g", "r", gate.policy_version)["gate_session_id"]


# ---- a Reply ------------------------------------------------------------------

def test_a_successful_call_reads_like_its_result():
    gate = Gate(_policy(), tools=UNCHECKED)
    reply = gate.open_session("g", "r", gate.policy_version)
    assert isinstance(reply, Reply) and reply.ok and bool(reply)
    assert reply.code is None and reply.error is None and not reply.broken
    sid = reply["gate_session_id"]
    assert reply.get("gate_session_id") == sid and "gate_session_id" in reply
    assert reply.data["gate_session_id"] == sid
    assert dict(reply.items()) == reply.data and list(reply) == list(reply.data)


def test_a_refused_call_returns_its_code_and_does_not_raise():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid = _open(gate)
    assert gate.start_pattern(sid, "work", "r").ok
    reply = gate.start_pattern(sid, "work", "r")              # one at a time
    assert not reply.ok and not bool(reply)
    assert reply.code == "ACTIVE_EXECUTION_EXISTS"
    assert not reply.broken                                   # the session is fine
    assert reply.error.message and reply.error.facts["recovery"]
    assert reply.data == {} and "execution_id" not in reply


def test_reading_a_result_from_a_failed_reply_is_a_host_error():
    """A failed call must never pass for a successful one that happened to
    lack a key."""
    gate = Gate(_policy(), tools=UNCHECKED)
    reply = gate.start_pattern("sess-nope", "work", "r")
    for read in (lambda: reply["execution_id"], lambda: reply.get("execution_id"),
                 lambda: list(reply), lambda: reply.keys(), lambda: reply.items()):
        with pytest.raises(HostError, match="did not succeed"):
            read()


# ---- every session call, refused, returns ------------------------------------

def _refusals(gate, sid, eid):
    return {
        "open_session": gate.open_session("g", "r", "pv-wrong"),
        "declare_superflow": gate.declare_superflow(sid, "nope", "r"),
        "start_pattern": gate.start_pattern(sid, "no-such-pattern", "r"),
        "submit_plan": gate.submit_plan(sid, [], "r"),
        "recount": gate.recount("exec-nope", "s", "close", "r"),
        "resume": gate.resume(eid, "r"),
        "declare_bundle": gate.declare_bundle(eid, [{"tool": "t__a"}], "r"),
        "prepare_wait": gate.prepare_wait("exec-nope", "r"),
        "finalize_session": gate.finalize_session("sess-nope", "r"),
        "close_session": gate.close_session("sess-nope", "r"),
        "session": gate.session("sess-nope"),
        "ledger": gate.ledger("sess-nope"),
        "repin_session": gate.operator.repin_session("sess-nope"),
    }


def test_no_session_call_raises_when_refused():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid = _open(gate)
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    replies = _refusals(gate, sid, eid)
    for name, reply in replies.items():
        assert isinstance(reply, Reply), name
        assert not reply.ok, f"{name} unexpectedly succeeded: {reply!r}"
        assert reply.code in REFUSALS, (name, reply.code)
        assert not reply.broken, (name, reply.code)
    # the session they were refused in is untouched and still usable
    assert gate.session(sid)["active_execution"]["execution_id"] == eid
    assert gate.recount(eid, "s", "close", "r").ok


# ---- a broken session has its own codes --------------------------------------

def test_an_engine_fault_is_reported_as_a_fault_not_as_a_refusal(monkeypatch):
    gate = Gate(_policy(), tools=UNCHECKED)
    sid = _open(gate)

    def boom(*a, **kw):
        raise ZeroDivisionError("a defect")

    monkeypatch.setattr(gate.engine, "start_execution", boom)
    reply = gate.start_pattern(sid, "work", "r")
    assert reply.code == "SESSION_FAULT" and reply.broken
    assert isinstance(reply.exception, ZeroDivisionError)


def test_a_call_made_wrongly_by_the_host_is_reported_as_misuse():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid = _open(gate)
    cases = [
        gate.open_session(None, "r", gate.policy_version),     # goal is not text
        gate.recount(12345, "s", "close", "r"),                 # an id is text
        gate.submit_plan(sid, "not-a-list", "r"),
        gate.start_pattern(sid, "work"),                        # reason left out
        gate.close_session(sid, "r", force="yes"),
        gate.ledger(sid, page="2"),
    ]
    for reply in cases:
        assert reply.code == "SESSION_MISUSED" and reply.misused
        assert not reply.broken                    # the session is intact
        assert isinstance(reply.exception, TypeError)
    # none of them touched the session
    assert gate.session(sid)["status"] == "open"
    assert gate.start_pattern(sid, "work", "r").ok


def test_every_breakage_code_is_catalogued_with_what_to_do():
    assert BREAKAGES == {"SESSION_MEMORY_FAILED", "SESSION_FAULT"}
    for code in BREAKAGES | {"SESSION_MISUSED"}:
        entry = REFUSALS[code]
        assert entry.meaning and entry.recovery


async def test_tool_calls_are_unchanged_by_this():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid = _open(gate)
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    begun = gate.begin_call("t__a", {}, CallContext(eid, "r"))
    done = await gate.finish_call(begun, succeeded({"ok": True}))
    assert done.refusal is None and done.result == {"ok": True}


# ---- tool calls report a broken session the same way -------------------------

async def test_a_handle_used_wrongly_is_still_a_host_error():
    """Finishing a call twice, or with something that is not an outcome, is a
    mistake in the host's code about a handle it holds. That stays an
    exception; it is not a state of the session."""
    gate = Gate(_policy(), tools=UNCHECKED)
    sid = _open(gate)
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    begun = gate.begin_call("t__a", {}, CallContext(eid, "r"))
    with pytest.raises(HostError):
        await gate.finish_call(begun, {"ok": True})
    await gate.finish_call(begun, succeeded({}))
    with pytest.raises(HostError):
        await gate.finish_call(begun, succeeded({}))


def test_an_engine_fault_is_reported_on_its_call_and_the_session_carries_on(monkeypatch):
    """A fault is a defect in TMSPL. It fails the call that hit it; it does
    not lock the session, which can still be read, worked in and closed."""
    gate = Gate(_policy(), tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, gate.engine.policy.patterns[0].name, "r")["execution_id"]
    real = gate.engine.recount

    def faulty(*args, **kwargs):
        raise ArithmeticError("a defect")

    monkeypatch.setattr(gate.engine, "recount", faulty)
    broke = gate.recount(eid, "s", "continue", "r")
    assert broke.broken and broke.code == "SESSION_FAULT"
    assert isinstance(broke.exception, ArithmeticError)
    assert "still open" in broke.error.facts["recovery"]
    monkeypatch.setattr(gate.engine, "recount", real)
    # nothing is locked: every kind of call still works on that session
    assert gate.session(sid).ok
    assert gate.recount(eid, "s", "continue", "r").ok
    assert gate.start_pattern(sid, gate.engine.policy.patterns[0].name, "r").ok
    assert gate.close_session(sid, "r", force=True).ok
    assert not hasattr(gate, "broken_sessions")


def test_an_id_the_id_source_gives_twice_is_refused_not_overwritten():
    gate = Gate(_policy(), tools=UNCHECKED, ids=lambda prefix: f"{prefix}-same")
    first = gate.open_session("first", "r", gate.policy_version)
    again = gate.open_session("second", "r", gate.policy_version)
    assert again.code == "SESSION_MEMORY_FAILED" and again.broken
    assert "already exists" in again.error.message
    assert gate.session(first["gate_session_id"])["goal"] == "first"
