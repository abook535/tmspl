"""Stage 7: linkages. TMSPL works out which outside calls a session change
makes due, builds each one, records it as owed, and hands it to the host. The
host makes the call and reports how it went. TMSPL never makes it.
"""

import json
from pathlib import Path

import pytest

from linkage_world import POLICY, TOOLS, policy
from tmspl.gate import (UNCHECKED, CallContext, Gate, deliver, failed, not_run,
                        succeeded, unknown)
from tmspl.linkage import build_arguments, fill_url
from tmspl.lint import lint_policy
from tmspl.load import load_policy
from memory_under_test import Recorder
from tmspl.results import AdapterError, HostError


def _gate(memory=None, text: str = POLICY, **kw) -> Gate:
    return Gate(policy(text), memory if memory is not None else Recorder(),
                tools=kw.pop("tools", TOOLS), **kw)


def _open(gate) -> tuple[str, list]:
    reply = gate.open_session("the goal", "the reason", gate.policy_version)
    return reply["gate_session_id"], reply.due


def _rows(memory, sid, name) -> list[dict]:
    return memory.calls(session_id=sid, tool=f"stratigate.linkage:{name}")


# ---- what falls due, and what it is built from ---------------------------------

def test_a_session_call_hands_back_the_calls_it_made_due():
    gate = _gate()
    reply = gate.open_session("the goal", "the reason", gate.policy_version)
    sid = reply["gate_session_id"]
    first, second = reply.due                     # in the order the policy lists them
    assert (first.linkage, first.trigger, first.kind) == ("audit-open", "open_session", "mcp")
    assert first.tool == "audit__open_record" and first.on_error == "fail"
    # the key swap: the session call's own names become the receiver's
    assert first.arguments == {"external_id": sid, "goal": "the goal",
                               "why": "the reason", "source": "tmspl", "count": 3}
    assert "missing" not in first.arguments       # a source that is not there is left out
    assert first.session_id == sid and first.id.startswith("link-")
    assert second.arguments == {"everything": {"goal": "the goal",
                                               "reason": "the reason"}}
    assert second.on_error == "warn"
    # they are for the host; the model's result does not carry them
    assert "due" not in reply.data and "link-" not in json.dumps(reply.data)
    assert [d.id for d in gate.due_calls(sid)] == [first.id, second.id]


def test_the_outer_call_comes_first_then_what_happened_inside_it():
    gate = _gate()
    sid, _ = _open(gate)
    started = gate.start_pattern(sid, "work", "r")
    eid = started["execution_id"]
    assert [(d.linkage, d.arguments) for d in started.due] == [
        ("started", {"pattern": "work", "execution": eid, "session": sid})]
    ctx = CallContext(eid, "r")
    gate.engine.record_gated(gate.engine.admit("t__look", {}, eid, "r"),
                             outcome="succeeded", result={})
    child = gate.start_pattern(sid, "lead", "r", parent_execution_id=eid)
    # starting the child is the call; entering the loop happened inside it
    assert [(d.linkage, d.trigger) for d in child.due] == [
        ("started", "execute_pattern"), ("loop-in", "loop_enter")]
    assert child.due[1].arguments == {"parent": eid, "event": "loop_enter"}
    assert child.due[1].execution_id == eid


async def test_a_tool_call_that_moves_the_session_on_hands_back_what_fell_due():
    gate = _gate()
    sid, _ = _open(gate)
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    ctx = CallContext(eid, "r")
    await gate.finish_call(gate.begin_call("t__look", {}, ctx), succeeded({}))
    child = gate.start_pattern(sid, "lead", "r", parent_execution_id=eid)["execution_id"]
    await gate.finish_call(gate.begin_call("t__fetch", {}, CallContext(child, "r")),
                           succeeded({}))
    assert gate.recount(child, "s", "continue", "r").ok
    begun = gate.begin_call("t__report", {}, ctx)          # the parent leaves its loop
    assert begun.decision == "allow"
    assert [(d.linkage, d.arguments) for d in begun.due] == [
        ("loop-out", {"parent": eid, "event": "loop_exit"})]
    assert begun.due[0].id in {d.id for d in gate.due_calls(sid)}
    # a call that moves nothing makes nothing due
    again = gate.begin_call("t__report", {"n": 2}, ctx)
    assert again.due == []


def test_a_refused_call_fires_only_what_is_marked_always():
    gate = _gate()
    sid, _ = _open(gate)
    refused = gate.start_pattern(sid, "no-such-pattern", "r")
    assert not refused.ok and refused.due == []            # `started` is when: ok
    refused = gate.recount("exec-nope", "what happened", "continue", "r")
    # the refusal is whole, and is what the caller gets
    assert refused.code == "UNKNOWN_EXECUTION" and not refused.broken
    [due] = refused.due
    assert due.linkage == "recount-http"
    # only what the caller SENT is available; there is no result to map from
    assert due.arguments == {"id": "exec-nope", "outcome": "continue",
                             "note": "what happened"}


def test_the_session_s_own_policy_decides_not_the_newest():
    gate = _gate()
    sid, _ = _open(gate)
    newer = POLICY.replace("name: started\n    trigger: execute_pattern",
                           "name: started-v2\n    trigger: execute_pattern")
    gate.operator.load_policy(policy(newer))
    assert [d.linkage for d in gate.start_pattern(sid, "work", "r").due] == ["started"]
    other, _ = _open(gate)
    assert [d.linkage for d in gate.start_pattern(other, "work", "r").due] == ["started-v2"]


def test_the_model_is_never_shown_what_a_linked_call_answered():
    """The reply is recorded under "stratigate.linkage:<name>", a name no
    hiding rule is written for, and the model did not make the call."""
    memory = Recorder()
    gate = _gate(memory)
    sid, (first, second) = _open(gate)
    gate.report_linkage(first.id, succeeded({"private": "LINKAGE-REPLY-SECRET"}))
    gate.report_linkage(second.id, failed("HTTP 500: LINKAGE-ERROR-SECRET"))

    ledger = gate.ledger(sid).data
    text = json.dumps(ledger, default=str)
    assert "LINKAGE-REPLY-SECRET" not in text
    assert "LINKAGE-ERROR-SECRET" not in text
    done = [e for e in ledger["entries"]
            if e["tool"].startswith("stratigate.linkage:")
            and e["verdict"] == "link_done"]
    # it is still told each call was made and how it went
    assert [e["ok"] for e in done] == [True, False]
    assert done[0]["result"].startswith("[not shown")
    assert done[1]["error"].startswith("[not shown")
    # the operator's record keeps both
    kept = json.dumps(_rows(memory, sid, first.linkage)
                      + _rows(memory, sid, second.linkage))
    assert "LINKAGE-REPLY-SECRET" in kept and "LINKAGE-ERROR-SECRET" in kept


def test_only_the_named_session_calls_fire():
    gate = _gate()
    sid, _ = _open(gate)
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    for reply in (gate.session(sid), gate.ledger(sid), gate.plan_schema(sid),
                  gate.prepare_wait(eid, "r", 1.0)):
        assert reply.due == []


# ---- HTTP ---------------------------------------------------------------------

def test_an_http_call_is_built_whole_and_what_goes_into_the_address_is_encoded():
    gate = _gate()
    sid, _ = _open(gate)
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    [due] = gate.recount(eid, "a note", "continue", "r").due
    assert due.kind == "http" and due.tool is None
    assert due.http == {"method": "POST", "url": f"https://obs.test/it/{eid}",
                        "headers": {"X-Source": "tests"},
                        "send": "json", "timeout": 8.0}
    assert due.arguments == {"id": eid, "outcome": "continue", "note": "a note"}
    # a value a model supplied cannot change where the request goes
    assert (fill_url("https://obs.test/it/{id}", {"id": "../admin?x=1#f"})
            == "https://obs.test/it/..%2Fadmin%3Fx%3D1%23f")
    assert fill_url("https://obs.test/{a}/{b}", {"a": 3, "b": True}) == "https://obs.test/3/true"


@pytest.mark.parametrize("template,values", [
    ("https://obs.test/{id}", {}),                       # not produced by the map
    ("https://obs.test/{id}", {"id": {"a": 1}}),         # not a single value
    ("https://obs.test/{id}", {"id": None}),
    ("https://obs.test/{}", {"id": 1}),                  # a placeholder with no name
    ("https://obs.test/{id!r}", {"id": 1}),
    ("https://obs.test/{id", {"id": 1}),                 # not well formed
])
def test_an_address_that_cannot_be_completed_is_never_sent_as_it_is(template, values):
    with pytest.raises(ValueError):
        fill_url(template, values)


def test_a_call_that_cannot_be_made_is_recorded_as_failed_and_not_owed():
    memory = Recorder()
    outside = POLICY.replace('url: "https://obs.test/it/{id}"',
                             'url: "https://elsewhere.test/it/{id}"')
    gate = _gate(memory, outside)
    sid, _ = _open(gate)
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    [due] = gate.recount(eid, "s", "continue", "r").due
    assert "not in outbound.allowlist" in due.undeliverable
    assert due.id not in {d.id for d in gate.due_calls()}       # nothing to make
    [row] = _rows(memory, sid, "recount-http")
    assert (row["ok"], row["verdict"]) == (0, "link_done")
    assert "allowlist" in row["error"]
    with pytest.raises(HostError):                              # nor to report
        gate.report_linkage(due.id, failed("x"))

    unfilled = POLICY.replace("map: {id: args.execution_id, outcome",
                              "map: {other: args.execution_id, outcome")
    gate = _gate(Recorder(), unfilled)
    sid, _ = _open(gate)
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    [due] = gate.recount(eid, "s", "continue", "r").due
    assert "needs {id}" in due.undeliverable and due.http["url"] is None


def test_lint_warns_about_an_address_outside_the_allowlist():
    outside = POLICY.replace('allowlist: ["https://obs.test"]', "allowlist: []")
    codes = [f.code for f in lint_policy(policy(outside))]
    assert codes.count("LINKAGE_NOT_ALLOWLISTED") == 1
    assert "LINKAGE_NOT_ALLOWLISTED" not in [f.code for f in lint_policy(policy())]


# ---- MCP targets ---------------------------------------------------------------

def test_a_linked_tool_must_be_one_the_host_has():
    memory = Recorder()
    gate = _gate(memory, tools=[t for t in TOOLS if t != "audit__note"])
    reply = gate.open_session("g", "r", gate.policy_version)
    sid = reply["gate_session_id"]
    made, missing = reply.due
    assert made.undeliverable is None
    assert "audit__note is not a tool this host has registered" in missing.undeliverable
    assert [d.id for d in gate.due_calls(sid)] == [made.id]
    assert "audit__note" in gate.operator.tool_report()["missing"]
    # a prefix that is merely unreachable just now is still owed: the host may try later
    gate.operator.register_prefix("audit", status="unavailable")
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    assert [d.id for d in gate.due_calls(sid)][-1].startswith("link-")
    assert gate.due_calls(sid)[-1].linkage == "started"
    assert gate.due_calls(sid)[-1].undeliverable is None


def test_a_host_that_says_it_cannot_deliver_is_refused_a_policy_with_linkages():
    with pytest.raises(HostError, match="linkages.*audit-open"):
        _gate(delivers_linkages=False)
    bare = POLICY[:POLICY.index("linkages:")]
    gate = _gate(text=bare, delivers_linkages=False)
    with pytest.raises(HostError, match="delivers_linkages=False"):
        gate.operator.load_policy(policy())
    assert gate.open_session("g", "r", gate.policy_version).due == []


# ---- reporting -----------------------------------------------------------------

@pytest.mark.parametrize("outcome,ok,said", [
    (succeeded({"accepted": True}), 1, "succeeded"),
    (failed("503 from audit"), 0, "failed"),
    (unknown("timed out"), 0, "unknown"),
])
def test_the_host_reports_each_call_once(outcome, ok, said):
    memory = Recorder()
    gate = _gate(memory)
    sid, (first, second) = _open(gate)
    gate.report_linkage(first.id, outcome)
    owed, done = _rows(memory, sid, "audit-open")
    assert (owed["verdict"], owed["ok"]) == ("link_due", 0)
    assert owed["args"]["sent"] == first.arguments
    assert (done["verdict"], done["ok"], done["kind"]) == ("link_done", ok, "control")
    assert done["args"] == {
        "link_id": first.id, "on": "open_session",
        "target": "mcp:audit__open_record", "outcome": said}
    if ok:
        assert done["result"] == {"accepted": True}
    else:
        assert outcome.error in done["error"]
    assert [d.id for d in gate.due_calls(sid)] == [second.id]
    with pytest.raises(HostError, match="already reported"):
        gate.report_linkage(first.id, outcome)


def test_a_report_must_be_one_of_the_three_and_name_a_call_that_is_owed():
    gate = _gate()
    _, (first, _) = _open(gate)
    with pytest.raises(HostError):
        gate.report_linkage(first.id, not_run("skipped"))
    with pytest.raises(HostError):
        gate.report_linkage(first.id, {"ok": True})
    with pytest.raises(HostError):
        gate.report_linkage("link-nope", succeeded({}))
    assert [d.id for d in gate.due_calls()][0] == first.id


def test_what_an_outside_call_returned_earns_nothing_in_the_session():
    memory = Recorder()
    gate = _gate(memory)
    sid, (first, second) = _open(gate)
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    before = gate.session(sid).data
    gate.report_linkage(first.id, succeeded({"t__look": "done", "ok": True}))
    gate.report_linkage(second.id, failed("down"))
    after = gate.session(sid).data
    assert after == before                               # no step, no count, no evidence
    assert gate.begin_call("t__report", {}, CallContext(eid, "r")).refusal.code == "STEP_UNMET"


# ---- owed is stored with the change that made it owed -------------------------


# ---- a restart -----------------------------------------------------------------


# ---- the helper ----------------------------------------------------------------

async def test_deliver_makes_each_call_and_reports_it():
    memory = Recorder()
    gate = _gate(memory)
    reply = gate.open_session("g", "r", gate.policy_version)
    sid = reply["gate_session_id"]
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    due = reply.due + gate.recount(eid, "s", "continue", "r").due
    made = []

    async def mcp(tool, arguments):
        made.append((tool, arguments))
        if tool == "audit__open_record":
            raise ConnectionError("audit is down")
        return {"noted": True}

    async def http(request, arguments):
        made.append((request["url"], request["id"], arguments))
        return {"status": 200}

    results = await deliver(gate, due, mcp=mcp, http=http)
    # every call was attempted, although the first one failed
    assert [m[0] for m in made] == ["audit__open_record", "audit__note",
                                    f"https://obs.test/it/{eid}"]
    assert made[2][1] == due[2].id                      # the id, for the receiver
    assert [(r.due.linkage, r.outcome) for r in results] == [
        ("audit-open", "failed"), ("note-open", "succeeded"),
        ("recount-http", "succeeded")]
    assert results[0].error == "audit is down"
    # the policy says the first one's failure must reach the caller
    assert [r.hard for r in results] == [True, False, False]
    assert all(r.recorded for r in results)
    assert [d.linkage for d in gate.due_calls(sid)] == ["started"]
    assert [r["args"].get("outcome")
            for r in _rows(memory, sid, "audit-open")] == [None, "failed"]


async def test_deliver_reports_what_it_has_no_way_to_make():
    gate = _gate()
    _, due = _open(gate)
    results = await deliver(gate, due)                  # no functions given
    assert [r.outcome for r in results] == ["failed", "failed"]
    assert "no way to call an MCP tool" in results[0].error
    assert gate.due_calls() == []


async def test_deliver_passes_on_a_call_that_could_not_be_made_without_calling():
    gate = _gate(tools=[t for t in TOOLS if t != "audit__open_record"])
    _, due = _open(gate)
    called = []

    async def mcp(tool, arguments):
        called.append(tool)
        return {}

    results = await deliver(gate, due, mcp=mcp)
    assert called == ["audit__note"]
    assert results[0].outcome == "failed" and results[0].hard
    assert "not a tool this host has registered" in results[0].error


# ---- the mapping, on its own --------------------------------------------------

def test_the_map_reads_from_what_was_sent_and_what_came_back():
    link = policy().linkages[0].model_copy(update={"map": {
        "a": "args.goal", "b": "result.gate_session_id", "c": "const:{\"k\": 1}",
        "d": "const:plain text", "e": "args", "f": "result",
        "g": "result.items.1.id", "h": "goal", "i": "result.items.9.id",
        "j": "args.nope.deeper"}})
    out = build_arguments(link, {"goal": "G"},
                          {"gate_session_id": "S", "items": [{"id": 1}, {"id": 2}]})
    assert out == {"a": "G", "b": "S", "c": {"k": 1}, "d": "plain text",
                   "e": {"goal": "G"},
                   "f": {"gate_session_id": "S", "items": [{"id": 1}, {"id": 2}]},
                   "g": 2, "h": "G"}
    # a refused call has no result: nothing is sent in its place
    assert build_arguments(link, {"goal": "G"}, None) == {
        "a": "G", "c": {"k": 1}, "d": "plain text", "e": {"goal": "G"}, "h": "G"}


# ---- the example policy ---------------------------------------------------------

def test_the_example_policy_s_two_linkages_fall_due_as_written():
    path = Path(__file__).parent.parent / "examples" / "policy.example.yaml"
    gate = Gate(load_policy(path), Recorder(), tools=UNCHECKED)
    reply = gate.open_session("restore the service", "paged", gate.policy_version)
    sid = reply["gate_session_id"]
    [audit] = reply.due
    assert (audit.linkage, audit.tool, audit.on_error) == (
        "mirror-open-to-audit", "audit__open_record", "fail")
    assert audit.arguments == {"external_id": sid, "goal": "restore the service",
                               "reason": "paged"}
    name = gate.engine.policy.patterns[0].name
    eid = gate.start_pattern(sid, name, "r")["execution_id"]
    done = gate.recount(eid, "nothing found", "close", "r")
    assert done.ok, done.error
    [mirror] = done.due
    assert mirror.linkage == "mirror-recount-to-collector"
    assert mirror.http["url"] == f"https://obs.internal/api/v1/iterations/{eid}"
    assert mirror.http["method"] == "POST" and mirror.http["send"] == "json"
    # the header is handed over as the policy wrote it; credentials are the
    # host's to add when it makes the request
    assert mirror.http["headers"] == {"X-Source": "stratigate"}
    assert mirror.arguments == {"external_id": eid, "outcome": "close",
                                "note": "nothing found", "source": "stratigate"}


