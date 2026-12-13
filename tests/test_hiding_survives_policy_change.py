"""Loosening a hiding rule.

What a session is shown was hidden by the CURRENT policy's rules alone, so
removing or narrowing a rule brought back into view what a session had
recorded while the rule was in force. A session is now shown things through
the rules of the current policy AND of the policy it opened under: hiding
only ever grows for a session.
"""

import json

import pytest
import yaml

from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.model import Policy

RULE = "{redact_result: [ssn], hide_params: [token]}"
TEXT = """
classification: {default: gated}
loop_guard: {max_repeat_identical: 9}
patterns:
  - name: work
    steps:
      - {tools: ["crm__*"], max_calls: 20}
rules:
  crm__lookup: %s
"""
PERSON = {"name": "ann", "ssn": "123-45-6789"}


def policy(rule: str = RULE) -> Policy:
    return Policy.model_validate(yaml.safe_load(TEXT % rule))


def opened(gate):
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    return sid, CallContext(eid, "r")


async def lookup(gate, ctx, n=1):
    begun = gate.begin_call("crm__lookup", {"name": "ann", "n": n}, ctx)
    assert begun.refusal is None, begun.refusal
    return (await gate.finish_call(begun, succeeded(dict(PERSON)))).result


def recorded(gate, sid) -> str:
    """Everything the model can read back about its calls, as text."""
    rows = [e for e in gate.ledger(sid, page_size=100)["entries"]
            if e["tool"] == "crm__lookup"]
    assert rows
    return json.dumps(rows) + json.dumps(gate.session(sid), default=str)


@pytest.mark.covers("D20.1")
@pytest.mark.parametrize("looser", ["{}", "{redact_result: [other]}",
                                    "{hide_params: [token]}"])
async def test_removing_or_narrowing_a_rule_does_not_reveal_what_was_recorded(looser):
    gate = Gate(policy(), None, tools=UNCHECKED)
    sid, ctx = opened(gate)
    assert await lookup(gate, ctx) == {"name": "ann"}
    assert "123-45" not in recorded(gate, sid)
    gate.operator.load_policy(policy(looser))
    assert "123-45" not in recorded(gate, sid)


@pytest.mark.covers("D20.1")
async def test_a_session_keeps_its_own_hiding_for_calls_after_the_change_too():
    gate = Gate(policy(), None, tools=UNCHECKED)
    sid, ctx = opened(gate)
    gate.operator.load_policy(policy("{}"))
    assert await lookup(gate, ctx) == {"name": "ann"}
    assert "123-45" not in recorded(gate, sid)


@pytest.mark.covers("D20.2")
async def test_a_session_opened_after_the_change_is_shown_what_the_new_policy_shows():
    gate = Gate(policy(), None, tools=UNCHECKED)
    old, old_ctx = opened(gate)
    await lookup(gate, old_ctx)
    gate.operator.load_policy(policy("{}"))
    new, new_ctx = opened(gate)
    assert await lookup(gate, new_ctx) == PERSON
    assert "123-45" in recorded(gate, new)
    assert "123-45" not in recorded(gate, old)


@pytest.mark.covers("D20.3")
async def test_a_rule_added_later_still_hides_at_once_in_an_open_session():
    """The reason the current policy is consulted at all."""
    gate = Gate(policy("{}"), None, tools=UNCHECKED)
    sid, ctx = opened(gate)
    assert await lookup(gate, ctx) == PERSON
    gate.operator.load_policy(policy())
    assert "123-45" not in recorded(gate, sid)
    assert await lookup(gate, ctx, n=2) == {"name": "ann"}


@pytest.mark.covers("D20.4")
async def test_an_argument_the_session_s_policy_hides_stays_out_of_its_record():
    inject = """{inject_args: {token: {tools: [crm__login], path: token}}}"""
    gate = Gate(policy(inject), None, tools=UNCHECKED)
    sid, ctx = opened(gate)
    begun = gate.begin_call("crm__login", {}, ctx)
    await gate.finish_call(begun, succeeded({"token": "TOP-SECRET"}))
    begun = gate.begin_call("crm__lookup", {"name": "ann"}, ctx)
    assert begun.arguments["token"] == "TOP-SECRET"          # sent upstream
    await gate.finish_call(begun, succeeded({"name": "ann"}))
    row = [e for e in gate.ledger(sid)["entries"] if e["tool"] == "crm__lookup"][0]
    assert "TOP-SECRET" not in row["args"]
    gate.operator.load_policy(policy("{}"))
    row = [e for e in gate.ledger(sid)["entries"] if e["tool"] == "crm__lookup"][0]
    assert "TOP-SECRET" not in row["args"]


@pytest.mark.covers("D20.5")
async def test_a_stand_in_stays_a_stand_in_after_its_rule_is_removed():
    alias = "{redact_result: [{path: ssn, alias: person, redeem_at: [crm__pay.who]}]}"
    gate = Gate(policy(alias), None, tools=UNCHECKED)
    sid, ctx = opened(gate)
    token = (await lookup(gate, ctx))["ssn"]
    assert token.startswith("person-")
    gate.operator.load_policy(policy("{}"))
    text = recorded(gate, sid)
    assert token in text and "123-45" not in text


async def test_known_limit_a_rule_added_and_removed_within_one_session():
    """Not covered, by decision: the session opened
    under a policy without the rule, so once the rule is gone again neither
    its own policy nor the current one hides the value. Written down here so
    a change to this is noticed."""
    gate = Gate(policy("{}"), None, tools=UNCHECKED)
    sid, ctx = opened(gate)
    gate.operator.load_policy(policy())
    assert await lookup(gate, ctx) == {"name": "ann"}
    gate.operator.load_policy(policy("{redact_result: [other]}"))
    assert "123-45" in recorded(gate, sid)
