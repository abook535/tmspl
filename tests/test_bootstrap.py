"""Session bootstrap: calls that set a session up before any work.

A policy `bootstrap` runs once per session, right after open_session: the gate
opens it (no execute_pattern) and closes it when the first flow starts or a
superflow is declared (no recount). Nothing may start while it is incomplete,
its tools are callable only inside it, and its results are session evidence
for every later flow.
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

BOOT_POLICY = """
classification: {default: gated}
adhoc_plans: {enabled: true}
bootstrap:
  description: fix the investigation's scope before any work
  steps:
    - {name: scope, tools: [t__set_scope]}
    - {name: extras, tools: [t__set_budget], min_calls: 0}
patterns:
  - {name: work, steps: [{tools: [t__work]}]}
rules:
  t__work:
    requires: [{required_call: t__set_scope, scope: session}]
    inject_args:
      scope_id: {tools: [t__set_scope], path: scope_id, scope: session}
superflows:
  - name: loop
    stages:
      - {name: a, patterns: [work], iterations: {min: 1, max: 1}, next: [a]}
"""


def boot_policy(**extra) -> Policy:
    return Policy.model_validate({**yaml.safe_load(BOOT_POLICY), **extra})


@pytest.fixture
def eng(tmp_path):
    engine = Engine(boot_policy(), Recorder())
    yield engine


def call(engine, eid, tool, result=None, **args):
    ctx = engine.gate_check(tool, {"execution_id": eid, "reason": "r", **args})
    engine.record_gated(ctx, ok=True,
                        result=result if result is not None else {"ok": 1})
    return ctx


def opened(engine, **kw):
    out = engine.open_session("investigate ACME", "r", **kw)
    return out["gate_session_id"], out["bootstrap"]["execution_id"], out


# --------------------------------------------------------------- lifecycle

def test_open_session_opens_the_bootstrap(eng):
    sid, boot, out = opened(eng)
    assert out["phase"] == "OPEN -> BOOTSTRAP"
    assert [s["name"] for s in out["bootstrap"]["steps"]] == ["scope", "extras"]
    # the suggested next step is data: a tool call, inside the bootstrap
    assert out["next_call"]["call"] == "tool"
    assert "t__set_scope" in out["next_call"]["tools"]
    assert out["next_call"]["context"] == {"execution_id": boot}
    assert eng.get_session(sid)["phase"] == "BOOTSTRAP"


@pytest.mark.covers("D07.1")
def test_nothing_starts_until_the_bootstrap_is_complete(eng):
    sid, boot, _ = opened(eng)
    for start in (
        lambda: eng.start_execution(sid, "r", "i", pattern_name="work"),
        lambda: eng.start_execution(sid, "r", "i",
                                    plan_steps=[{"tools": ["t__work"]}]),
        lambda: eng.declare_superflow(sid, "loop", "r"),
    ):
        with pytest.raises(Refused, match="BOOTSTRAP_INCOMPLETE") as exc:
            start()
        refusal = json.loads(str(exc.value))
        assert "'scope' needs 1 call" in refusal["message"]
        assert refusal["bootstrap"]["execution_id"] == boot

    call(eng, boot, "t__set_scope", {"scope_id": "acme-1"})
    call(eng, boot, "t__set_budget")                  # optional step, still open
    started = eng.start_execution(sid, "r", "i", pattern_name="work")
    assert started["transitions"][0] == {
        "event": "bootstrap_complete", "gate_session_id": sid,
        "execution_id": boot}
    assert started["iteration"] == 1                  # bootstrap is no flow
    assert eng.get_session(sid)["bootstrap"]["status"] == "complete"


def test_bootstrap_tools_work_only_in_the_bootstrap(eng):
    sid, boot, _ = opened(eng)
    call(eng, boot, "t__set_scope", {"scope_id": "acme-1"})
    eid = eng.start_execution(sid, "r", "i", pattern_name="work")["execution_id"]
    with pytest.raises(Refused, match="BOOTSTRAP_ONLY"):
        call(eng, eid, "t__set_scope")
    with pytest.raises(Refused, match="BOOTSTRAP_CLOSED"):
        call(eng, boot, "t__set_budget")
    eng.recount(eid, "done", "continue", "r")
    with pytest.raises(Refused, match="PLAN_REJECTED") as exc:
        eng.start_execution(sid, "r", "i", plan_steps=[{"tools": ["t__set_scope"]}])
    assert "bootstrap tool" in str(exc.value)


def test_bootstrap_is_never_recounted(eng):
    _, boot, _ = opened(eng)
    with pytest.raises(Refused, match="BOOTSTRAP_NOT_RECOUNTED"):
        eng.recount(boot, "set up", "continue", "r")


def test_bootstrap_results_parameterise_later_flows(eng):
    sid, boot, _ = opened(eng)
    call(eng, boot, "t__set_scope", {"scope_id": "acme-1"})
    eid = eng.start_execution(sid, "r", "i", pattern_name="work")["execution_id"]
    call(eng, eid, "t__work")                         # requires holds
    assert eng._executions[eid].calls[0].args["scope_id"] == "acme-1"


@pytest.mark.covers("D07.1")
def test_declaring_a_superflow_closes_the_bootstrap(eng):
    sid, boot, _ = opened(eng)
    call(eng, boot, "t__set_scope", {"scope_id": "acme-1"})
    out = eng.declare_superflow(sid, "loop", "r")
    assert out["transitions"][0]["event"] == "bootstrap_complete"
    eid = eng.start_execution(sid, "r", "i", pattern_name="work")["execution_id"]
    call(eng, eid, "t__work")
    done = eng.recount(eid, "worked", "continue", "r")
    assert done["superflow"]["iterations_counted"] == 1   # bootstrap not counted


def test_bootstrap_does_not_use_up_session_limits(tmp_path):
    engine = Engine(boot_policy(max_executions_per_session=1,
                                sessions={"default_superflow": "loop"}),
                    Recorder())
    sid, boot, _ = opened(engine)
    call(engine, boot, "t__set_scope", {"scope_id": "acme-1"})
    started = engine.start_execution(sid, "r", "i", pattern_name="work")
    assert started["superflow"]["defaulted"] is True  # still the first flow


def test_close_session_ends_an_open_bootstrap(eng):
    sid, _, _ = opened(eng)
    assert eng.close_session(sid, "abandoned")["status"] == "closed"




def test_sessions_without_a_bootstrap_are_unchanged(tmp_path):
    raw = yaml.safe_load(BOOT_POLICY)
    raw.pop("bootstrap")
    raw["rules"] = {}
    engine = Engine(Policy.model_validate(raw), Recorder())
    out = engine.open_session("g", "r")
    assert "bootstrap" not in out and out["phase"] == "OPEN -> PLAN"
    engine.start_execution(out["gate_session_id"], "r", "i",
                           pattern_name="work")


# ---------------------------------------------------------------- policy

def test_bootstrap_policy_checks():
    with pytest.raises(ValidationError, match="loop step belongs"):
        boot_policy(bootstrap={"steps": [{"loop": {"patterns": ["work"]}}]})
    shared = boot_policy(patterns=[
        {"name": "work", "steps": [{"tools": ["t__work", "t__set_scope"]}]}])
    assert "bootstrap-tool-in-pattern" in {f.code for f in lint_policy(shared)}
    ungated = boot_policy(classification={"default": "gated",
                                          "open": ["t__set_scope"]})
    assert "ungated-in-pattern" in {f.code for f in lint_policy(ungated)}
    assert lint_policy(boot_policy()) == []
    raw = yaml.safe_load(BOOT_POLICY)
    raw.pop("bootstrap")
    dumped = json.loads(Policy.model_validate(raw).model_dump_json())
    assert "bootstrap" not in dumped                # fingerprints unchanged


# ----------------------------------------------- end to end (plain host)

async def test_bootstrap_over_host(tmp_path):
    engine = Engine(Policy.model_validate(yaml.safe_load("""
classification: {default: gated}
bootstrap:
  steps: [{name: survey, tools: [toy__list_alerts]}]
patterns:
  - {name: fix, steps: [{tools: [toy__get_status]}]}
""")), Recorder())
    if True:
        c = TestClient(Host(engine))
        out = unwrap(await c.call_tool("open_session", {
            "goal": "g", "reason": "r",
            "policy_version": await policy_version(c)}))
        boot, sid = out["bootstrap"]["execution_id"], out["gate_session_id"]
        with pytest.raises(Refused, match="BOOTSTRAP_INCOMPLETE"):
            await c.call_tool("execute_pattern", {
                "gate_session_id": sid, "pattern": "fix", "reason": "r"})
        await c.call_tool("call_tool", {"name": "toy__list_alerts", "args": {
            "execution_id": boot, "reason": "survey first"}})
        started = unwrap(await c.call_tool("execute_pattern", {
            "gate_session_id": sid, "pattern": "fix", "reason": "r"}))
        assert started["transitions"][0]["event"] == "bootstrap_complete"
