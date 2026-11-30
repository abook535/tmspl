"""The value vault: result redaction, hidden params, and server-side arg
injection.

The approval workflow under test: toy__request_approval returns an
approval_id which the policy REDACTS from everything the LLM sees, while the
full result stays in session storage. toy__check_approval needs that id —
but its advertised schema hides the param, and the gate resolves the real
value from the vault (correlated by ticket) and injects it upstream. The toy
upstream only returns approved=true for the REAL id, so a passing check
proves the injection. The LLM never possessed the value, so it cannot fake
the call with data obtained elsewhere."""

import pytest
from tmspl.results import Refused

from conftest import gated_call, unwrap
from test_loop import open_session


async def start_approval_plan(client, sid, intent="approval flow"):
    r = unwrap(await client.call_tool("submit_plan", {
        "gate_session_id": sid,
        "steps": [
            {"name": "request", "tools": ["toy__request_approval"],
             "min_calls": 0, "max_calls": 3},
            {"name": "check", "tools": ["toy__check_approval"], "max_calls": 3},
        ],
        "reason": "approval workflow", "intent": intent,
    }))
    return r["execution_id"]


async def test_result_redaction_everywhere(client):
    sid = await open_session(client, goal="approval redaction")
    eid = await start_approval_plan(client, sid)

    # 1. the returned result is stripped
    r = await gated_call(client, eid, "toy__request_approval",
                         reason="need approval", ticket="T-1")
    assert r["result"] == {"ticket": "T-1", "status": "pending"}
    assert "approval_id" not in r["result"]

    # 2. the repeat-call echo is stripped
    with pytest.raises(Refused, match="REPEAT_CALL") as exc:
        await gated_call(client, eid, "toy__request_approval",
                         reason="need approval", ticket="T-1")
    assert "ap-T-1" not in str(exc.value)

    # 3. get_ledger previews are stripped (full value stays in the DB)
    ledger = unwrap(await client.call_tool("get_ledger", {
        "gate_session_id": sid, "tool": "toy__request_approval"}))
    allowed = [e for e in ledger["entries"] if e["verdict"] == "allowed"]
    assert allowed and "ap-T-1" not in (allowed[0]["result"] or "")

    # 4. the recount ledger replay is stripped
    recap = unwrap(await client.call_tool("recount", {
        "execution_id": eid, "summary": "requested approval",
        "decision": "close", "reason": "test"}))
    assert "ap-T-1" not in str(recap["ledger"])


def test_hidden_param_is_reported_as_hidden(engine):
    """The engine names the parameters a host must leave out of what it shows
    the model. Actually removing them from an advertised schema is the host's
    job (the gateway's suite asserts it through describe_tool)."""
    assert engine.hidden_params_for("toy__check_approval") == {"approval_id"}


async def test_vault_injection_makes_the_real_call(client):
    sid = await open_session(client, goal="approve and verify")
    eid = await start_approval_plan(client, sid)
    await gated_call(client, eid, "toy__request_approval",
                     reason="need approval", ticket="T-1")
    # the LLM calls check WITHOUT the approval_id — the gate injects it
    out = await gated_call(client, eid, "toy__check_approval",
                           reason="is it approved?", ticket="T-1")
    assert out["result"]["approved"] is True
    assert out["stratigate"]["injected_args"] == ["approval_id"]


async def test_injection_disambiguates_by_correlation(client):
    """Multiple stored approvals: match_arg/match_path picks the right one."""
    sid = await open_session(client, goal="two tickets")
    eid = await start_approval_plan(client, sid)
    await gated_call(client, eid, "toy__request_approval",
                     reason="first", ticket="T-1")
    await gated_call(client, eid, "toy__request_approval",
                     reason="second", ticket="T-2")
    out2 = await gated_call(client, eid, "toy__check_approval",
                            reason="check second", ticket="T-2")
    assert out2["result"]["approved"] is True
    out1 = await gated_call(client, eid, "toy__check_approval",
                            reason="check first", ticket="T-1")
    assert out1["result"]["approved"] is True


async def test_injection_spans_iterations(client):
    """scope: session (default) — approval requested in iteration 1 is
    injectable in iteration 2."""
    sid = await open_session(client, goal="cross-iteration approval")
    eid1 = await start_approval_plan(client, sid, intent="request")
    await gated_call(client, eid1, "toy__request_approval",
                     reason="need approval", ticket="T-7")
    await client.call_tool("recount", {
        "execution_id": eid1, "summary": "approval requested",
        "decision": "continue", "reason": "wait for it"})
    eid2 = await start_approval_plan(client, sid, intent="verify")
    out = await gated_call(client, eid2, "toy__check_approval",
                           reason="verify now", ticket="T-7")
    assert out["result"]["approved"] is True


async def test_unresolvable_injection_refused(client):
    sid = await open_session(client, goal="no approval yet")
    eid = await start_approval_plan(client, sid)
    with pytest.raises(Refused, match="INJECTION_UNRESOLVED"):
        await gated_call(client, eid, "toy__check_approval",
                         reason="premature", ticket="T-9")


async def test_llm_supplied_hidden_arg_is_discarded(client):
    sid = await open_session(client, goal="forgery attempt")
    eid = await start_approval_plan(client, sid)

    # no vaulted value: a guessed id cannot be pushed through
    with pytest.raises(Refused, match="INJECTION_UNRESOLVED"):
        await gated_call(client, eid, "toy__check_approval",
                         reason="forged", ticket="T-9",
                         approval_id="ap-T-9-7f3a")

    # with a vaulted value: the supplied (wrong) id is discarded, vault wins
    await gated_call(client, eid, "toy__request_approval",
                     reason="legit", ticket="T-3")
    out = await gated_call(client, eid, "toy__check_approval",
                           reason="check, but trying to inject",
                           ticket="T-3", approval_id="ap-FAKE")
    assert out["result"]["approved"] is True  # real id used, not "ap-FAKE"
    assert out["stratigate"]["discarded_args"] == ["approval_id"]
    assert "discarded" in out["stratigate"]["warning"]
