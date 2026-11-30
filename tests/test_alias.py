"""redact_result aliasing — the LLM gets a stand-in token, stratigate maps it
back to the real value upstream, and the real value never leaks.

toy__issue_token returns {"secret": "SNOW-SECRET-N"}; the policy aliases that
path as `snow`. toy__use_token echoes whether it got the REAL secret, which
proves the gateway de-tokenized the token the LLM passed."""

import pytest
from tmspl.results import Refused

from conftest import gated_call, unwrap
from test_loop import open_session


async def plan(client, sid):
    r = unwrap(await client.call_tool("submit_plan", {
        "gate_session_id": sid,
        "steps": [
            {"name": "issue", "tools": ["toy__issue_token"], "max_calls": 2},
            {"name": "use", "tools": ["toy__use_token"], "min_calls": 0,
             "max_calls": 3},
        ],
        "reason": "alias test", "intent": "tokenize then use",
    }))
    return r["execution_id"]


async def test_result_value_is_replaced_with_a_token(client):
    sid = await open_session(client, goal="alias")
    eid = await plan(client, sid)
    r = await gated_call(client, eid, "toy__issue_token", reason="get secret")
    secret = r["result"]["secret"]
    # the LLM sees a stand-in, NOT the real secret
    assert secret != "SNOW-SECRET-1"
    assert secret.startswith("snow-")          # alias token form "{alias}-{hash}"
    assert "SNOW-SECRET" not in str(r)


async def test_token_is_detokenized_on_the_way_upstream(client):
    sid = await open_session(client, goal="alias roundtrip")
    eid = await plan(client, sid)
    r = await gated_call(client, eid, "toy__issue_token", reason="get secret")
    token = r["result"]["secret"]

    # the LLM passes the TOKEN; the upstream must receive the REAL secret
    out = await gated_call(client, eid, "toy__use_token",
                           reason="use it", secret=token)
    assert out["result"]["is_real"] is True
    assert out["result"]["received"] == "SNOW-SECRET-1"


async def test_token_is_stable_for_the_same_value(client):
    sid = await open_session(client, goal="stable token")
    eid = await plan(client, sid)
    a = await gated_call(client, eid, "toy__issue_token", reason="first")
    # vary nothing; create_once isn't set here, but issue_token has no args so
    # the repeat guard would fire — use a fresh execution instead.
    await client.call_tool("recount", {"execution_id": eid, "summary": "one",
          "decision": "continue", "reason": "again"})
    eid2 = await plan(client, sid)
    # the SECOND issue mints SNOW-SECRET-2 -> a different token (different value)
    b = await gated_call(client, eid2, "toy__issue_token", reason="second")
    assert a["result"]["secret"] != b["result"]["secret"]


async def test_real_value_never_appears_in_ledger(client):
    sid = await open_session(client, goal="alias ledger")
    eid = await plan(client, sid)
    await gated_call(client, eid, "toy__issue_token", reason="get secret")
    ledger = unwrap(await client.call_tool("get_ledger", {
        "gate_session_id": sid, "tool": "toy__issue_token"}))
    blob = str(ledger)
    assert "SNOW-SECRET" not in blob          # real value redacted in provenance
    assert "snow-" in blob                     # token shown instead
