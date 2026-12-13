"""Session finalize: calls that finish a session's work, before it closes.

The closing bracket to the bootstrap. A policy `finalize` runs once per
session, after its last flow: finalize_session opens it (no execute_pattern),
close_session completes it (no recount). No flow may start once it is open,
close_session is refused until its steps are met, its tools are callable only
inside it, and it reads everything the session did as session evidence.
close_session(force=true) still closes without it, recorded as such.
"""

import json

import pytest
import yaml
from tmspl.results import Refused
from pydantic import ValidationError

from host import Host, TestClient
from conftest import policy_version, unwrap
from tmspl.engine import Engine
from tmspl.model import Policy
from tmspl.lint import lint_policy
from memory_under_test import Recorder

FIN_POLICY = """
classification: {default: gated}
adhoc_plans: {enabled: true}
bootstrap:
  steps: [{name: scope, tools: [t__set_scope]}]
finalize:
  description: hand the work off before the session ends
  steps:
    - {name: handoff, tools: [t__handoff]}
    - {name: notify, tools: [t__notify], min_calls: 0}
patterns:
  - {name: work, steps: [{tools: [t__work]}]}
rules:
  t__handoff:
    requires: [{required_call: t__work, scope: session}]
    inject_args:
      scope_id: {tools: [t__set_scope], path: scope_id, scope: session}
superflows:
  - name: loop
    stages:
      - {name: a, patterns: [work], iterations: {min: 1, max: 1}, next: [a]}
"""


def fin_policy(**extra) -> Policy:
    return Policy.model_validate({**yaml.safe_load(FIN_POLICY), **extra})


@pytest.fixture
def eng(tmp_path):
    engine = Engine(fin_policy(), Recorder())
    yield engine


def call(engine, eid, tool, result=None, **args):
    ctx = engine.gate_check(tool, {"execution_id": eid, "reason": "r", **args})
    engine.record_gated(ctx, ok=True,
                        result=result if result is not None else {"ok": 1})
    return ctx


def worked(engine):
    """A session past its bootstrap with one recounted flow."""
    out = engine.open_session("investigate ACME", "r")
    sid, boot = out["gate_session_id"], out["bootstrap"]["execution_id"]
    call(engine, boot, "t__set_scope", {"scope_id": "acme-1"})
    eid = engine.start_execution(sid, "r", "i", pattern_name="work")["execution_id"]
    call(engine, eid, "t__work")
    return sid, eid


def finalizing(engine):
    sid, eid = worked(engine)
    engine.recount(eid, "worked", "close", "r")
    out = engine.finalize_session(sid, "done")
    return sid, out["finalize"]["execution_id"], out


# --------------------------------------------------------------- lifecycle

@pytest.mark.covers("D07.2")
def test_close_is_refused_until_the_session_is_finalized(eng):
    sid, eid = worked(eng)
    recap = eng.recount(eid, "worked", "close", "r")
    assert recap["phase"] == "REFLECT -> FINALIZE"
    assert recap["next_call"] == {"call": "finalize_session",
                                  "args": {"session_id": sid},
                                  "needs": {"reason": "..."}}
    with pytest.raises(Refused, match="FINALIZE_REQUIRED") as exc:
        eng.close_session(sid, "done")
    assert exc.value.refusal.facts["next_call"]["call"] == "finalize_session"
    assert eng.get_session(sid)["finalize"] == {"status": "not_started"}


def test_finalize_waits_for_the_last_flow(eng):
    sid, eid = worked(eng)
    with pytest.raises(Refused, match="ACTIVE_EXECUTION_EXISTS"):
        eng.finalize_session(sid, "done")
    eng.recount(eid, "worked", "close", "r")
    assert eng.finalize_session(sid, "done")["phase"] == "PLAN -> FINALIZE"


@pytest.mark.covers("D07.2")
def test_finalize_opens_and_close_completes_it(eng):
    sid, fin, out = finalizing(eng)
    assert [s["name"] for s in out["finalize"]["steps"]] == ["handoff", "notify"]
    assert "t__handoff" in out["next_call"]["tools"]
    assert out["next_call"]["context"] == {"execution_id": fin}
    assert eng.get_session(sid)["phase"] == "FINALIZE"
    assert eng.finalize_session(sid, "again")["finalize"]["execution_id"] == fin

    with pytest.raises(Refused, match="FINALIZE_INCOMPLETE") as exc:
        eng.close_session(sid, "done")
    assert "'handoff' needs 1 call" in json.loads(str(exc.value))["message"]
    call(eng, fin, "t__handoff")
    closed = eng.close_session(sid, "done")
    assert closed["finalize"] == "complete"
    assert closed["transitions"] == [{
        "event": "finalize_complete", "gate_session_id": sid,
        "execution_id": fin}]
    assert closed["iterations_completed"] == 1        # bootstrap/finalize aren't
    assert eng.get_session(sid)["finalize"] == {"status": "complete",
                                                "execution_id": fin}


def test_no_flow_starts_once_finalizing(tmp_path):
    raw = yaml.safe_load(FIN_POLICY)
    raw.pop("bootstrap")
    raw["rules"] = {}
    engine = Engine(Policy.model_validate(raw), Recorder())
    sid = engine.open_session("g", "r")["gate_session_id"]
    engine.finalize_session(sid, "nothing to do")    # no flow is fine too
    for start in (
        lambda: engine.start_execution(sid, "r", "i", pattern_name="work"),
        lambda: engine.start_execution(sid, "r", "i",
                                       plan_steps=[{"tools": ["t__work"]}]),
        lambda: engine.declare_superflow(sid, "loop", "r"),
    ):
        with pytest.raises(Refused, match="SESSION_FINALIZING"):
            start()


def test_finalize_tools_work_only_in_the_finalize(eng):
    sid, eid = worked(eng)
    with pytest.raises(Refused, match="FINALIZE_ONLY"):
        call(eng, eid, "t__handoff")
    eng.recount(eid, "worked", "continue", "r")
    with pytest.raises(Refused, match="PLAN_REJECTED") as exc:
        eng.start_execution(sid, "r", "i", plan_steps=[{"tools": ["t__handoff"]}])
    assert "finalize tool" in str(exc.value)
    fin = eng.finalize_session(sid, "done")["finalize"]["execution_id"]
    with pytest.raises(Refused):                    # flow tools aren't its own
        call(eng, fin, "t__work")
    with pytest.raises(Refused, match="BOOTSTRAP_ONLY"):
        call(eng, fin, "t__set_scope")


def test_finalize_is_never_recounted(eng):
    _, fin, _ = finalizing(eng)
    with pytest.raises(Refused, match="FINALIZE_NOT_RECOUNTED"):
        eng.recount(fin, "done", "close", "r")


def test_finalize_reads_the_whole_session(eng):
    sid, fin, _ = finalizing(eng)
    ctx = call(eng, fin, "t__handoff")                # requires t__work: held
    assert eng._executions[fin].calls[0].args["scope_id"] == "acme-1"
    assert ctx is not None


def test_finalize_needs_its_evidence(tmp_path):
    engine = Engine(fin_policy(), Recorder())
    out = engine.open_session("g", "r")
    sid, boot = out["gate_session_id"], out["bootstrap"]["execution_id"]
    call(engine, boot, "t__set_scope", {"scope_id": "acme-1"})
    started = engine.finalize_session(sid, "nothing worked")
    assert started["transitions"][0]["event"] == "bootstrap_complete"
    with pytest.raises(Refused, match="PREREQ_UNMET"):  # no t__work this session
        call(engine, started["finalize"]["execution_id"], "t__handoff")


def test_finalize_waits_for_the_bootstrap(eng):
    sid = eng.open_session("g", "r")["gate_session_id"]
    with pytest.raises(Refused, match="BOOTSTRAP_INCOMPLETE"):
        eng.finalize_session(sid, "done")


@pytest.mark.covers("D07.2")
def test_force_closes_without_the_finalize(eng):
    sid, eid = worked(eng)
    eng.recount(eid, "worked", "close", "r")
    closed = eng.close_session(sid, "giving up", force=True)
    assert closed["finalize"] == "skipped" and "transitions" not in closed
    assert eng.get_session(sid)["finalize"] == {"status": "skipped"}

    sid2, fin, _ = finalizing(eng)
    closed = eng.close_session(sid2, "giving up", force=True)
    assert closed["finalize"] == "abandoned" and "transitions" not in closed




def test_sessions_without_a_finalize_are_unchanged(tmp_path):
    raw = yaml.safe_load(FIN_POLICY)
    for key in ("bootstrap", "finalize"):
        raw.pop(key)
    raw["rules"] = {}
    engine = Engine(Policy.model_validate(raw), Recorder())
    sid = engine.open_session("g", "r")["gate_session_id"]
    eid = engine.start_execution(sid, "r", "i", pattern_name="work")["execution_id"]
    assert engine.recount(eid, "w", "close", "r")["phase"] == "REFLECT -> CLOSE"
    with pytest.raises(Refused, match="NO_FINALIZE"):
        engine.finalize_session(sid, "r")
    closed = engine.close_session(sid, "done")
    assert "finalize" not in closed and "finalize" not in engine.get_session(sid)


# ---------------------------------------------------------------- policy

def test_finalize_policy_checks():
    with pytest.raises(ValidationError, match="finalize steps call tools"):
        fin_policy(finalize={"steps": [{"loop": {"patterns": ["work"]}}]})
    in_pattern = fin_policy(patterns=[
        {"name": "work", "steps": [{"tools": ["t__work", "t__handoff"]}]}])
    assert "finalize-tool-in-pattern" in {f.code for f in lint_policy(in_pattern)}
    both = fin_policy(finalize={"steps": [{"tools": ["t__set_scope"]}]})
    assert "tool-in-bootstrap-and-finalize" in {f.code for f in lint_policy(both)}
    assert lint_policy(fin_policy()) == []
    raw = yaml.safe_load(FIN_POLICY)
    raw.pop("finalize")
    dumped = json.loads(Policy.model_validate(raw).model_dump_json())
    assert "finalize" not in dumped                 # fingerprints unchanged


# ----------------------------------------------- end to end (plain host)

async def test_finalize_over_host(tmp_path):
    engine = Engine(Policy.model_validate(yaml.safe_load("""
classification: {default: gated}
finalize:
  steps: [{name: report, tools: [toy__list_alerts]}]
patterns:
  - {name: fix, steps: [{tools: [toy__get_status]}]}
""")), Recorder())
    if True:
        c = TestClient(Host(engine))
        sid = unwrap(await c.call_tool("open_session", {
            "goal": "g", "reason": "r",
            "policy_version": await policy_version(c)}))["gate_session_id"]
        with pytest.raises(Refused, match="FINALIZE_REQUIRED"):
            await c.call_tool("close_session", {
                "gate_session_id": sid, "reason": "done"})
        fin = unwrap(await c.call_tool("finalize_session", {
            "gate_session_id": sid, "reason": "done"}))
        await c.call_tool("call_tool", {"name": "toy__list_alerts", "args": {
            "execution_id": fin["finalize"]["execution_id"],
            "reason": "report before closing"}})
        closed = unwrap(await c.call_tool("close_session", {
            "gate_session_id": sid, "reason": "done"}))
        assert closed["finalize"] == "complete"
