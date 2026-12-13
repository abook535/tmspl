"""Where a stand-in for a hidden value is turned back, and how it is made.

A stand-in used to be redeemed by every gated tool, anywhere in its
arguments, so a tool that stores or echoes what it is given could be used to
read the hidden value back. It was also a short digest of the value alone,
the same in every session, which could be checked against a guess.
"""

import hashlib
import json

import pytest
import yaml
from pydantic import ValidationError

from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.model import Policy

POLICY = """
classification: {default: gated}
loop_guard: {max_repeat_identical: 9}
patterns:
  - name: work
    steps:
      - {name: all, tools: ["t__*"], max_calls: 20}
rules:
  t__lookup:
    redact_result:
      - {path: account, alias: acct, redeem_at: [t__transfer.account, "t__pay_*.to.account"]}
      - {path: label, alias: tag}
"""

REAL = "4471-2209-8830"


def _gate(text: str = POLICY):
    gate = Gate(Policy.model_validate(yaml.safe_load(text)), None, tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    return gate, sid, CallContext(eid, "r")


async def _lookup(gate, ctx, account=REAL):
    begun = gate.begin_call("t__lookup", {"who": "dana" + account[:1]}, ctx)
    done = await gate.finish_call(
        begun, succeeded({"account": account, "label": "vip"}))
    return done.result["account"], done.result["label"]


@pytest.mark.covers("D17.1")
async def test_a_stand_in_is_turned_back_at_the_arguments_its_rule_names():
    gate, _, ctx = _gate()
    token, _ = await _lookup(gate, ctx)
    assert token.startswith("acct-") and REAL not in token
    begun = gate.begin_call("t__transfer", {"account": token, "amount": 50}, ctx)
    assert begun.arguments == {"account": REAL, "amount": 50}
    await gate.finish_call(begun, succeeded({}))
    # a tool pattern and a nested argument
    begun = gate.begin_call("t__pay_now", {"to": {"account": token}}, ctx)
    assert begun.arguments == {"to": {"account": REAL}}


@pytest.mark.covers("D17.1")
@pytest.mark.parametrize("tool,args", [
    ("t__note", {"text": "TOKEN"}),                    # another tool
    ("t__transfer", {"memo": "TOKEN", "amount": 1}),   # the tool, another argument
    ("t__transfer", {"account": ["TOKEN"]}),           # not the place named
    ("t__search", {"filters": {"any": ["x", "TOKEN"]}}),   # deep inside
])
async def test_anywhere_else_the_call_is_refused_and_nothing_is_sent(tool, args):
    gate, sid, ctx = _gate()
    token, _ = await _lookup(gate, ctx)
    sent = json.loads(json.dumps(args).replace("TOKEN", token))
    begun = gate.begin_call(tool, sent, ctx)
    assert begun.refusal.code == "ALIAS_NOT_REDEEMABLE"
    assert begun.refusal.facts["redeem_at"] == [
        "t__pay_*.to.account", "t__transfer.account"]
    assert REAL not in json.dumps(begun.refusal.facts) + begun.refusal.message
    assert REAL not in str(gate.ledger(sid).data)


@pytest.mark.covers("D17.1")
async def test_a_stand_in_with_no_redeem_at_is_a_label_and_is_redeemed_nowhere():
    gate, _, ctx = _gate()
    _, label = await _lookup(gate, ctx)
    assert label.startswith("tag-")
    begun = gate.begin_call("t__transfer", {"account": label}, ctx)
    assert begun.refusal.code == "ALIAS_NOT_REDEEMABLE"
    assert begun.refusal.facts["redeem_at"] == []
    assert "no tool" in begun.refusal.facts["hint"]


@pytest.mark.covers("D17.1")
async def test_one_stand_in_is_not_redeemed_where_only_another_may_be():
    """`tag` may go nowhere, even to the argument `acct` is redeemed at."""
    gate, _, ctx = _gate()
    token, label = await _lookup(gate, ctx)
    mixed = gate.begin_call("t__pay_now", {"to": {"account": label}}, ctx)
    assert mixed.refusal.code == "ALIAS_NOT_REDEEMABLE"
    ok = gate.begin_call("t__pay_now", {"to": {"account": token}}, ctx)
    assert ok.refusal is None


@pytest.mark.covers("D17.2")
async def test_text_that_only_looks_like_a_stand_in_is_passed_as_written():
    gate, _, ctx = _gate()
    await _lookup(gate, ctx)
    begun = gate.begin_call("t__note", {"text": "acct-0000000000000000"}, ctx)
    assert begun.refusal is None
    assert begun.arguments == {"text": "acct-0000000000000000"}


@pytest.mark.covers("D17.2")
async def test_a_stand_in_cannot_be_worked_out_from_the_value():
    """The same value gives the same stand-in within a session and another
    one in the next; neither is a digest of the value alone."""
    gate, _, ctx = _gate()
    first, _ = await _lookup(gate, ctx)
    again, _ = await _lookup(gate, ctx)
    other, _ = await _lookup(gate, ctx, "9999-0000-1111")
    assert first == again != other

    elsewhere, _, ctx2 = _gate()
    second, _ = await _lookup(elsewhere, ctx2)
    assert second != first                       # per session
    # and within one engine, between two sessions
    sid2 = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    ctx3 = CallContext(gate.start_pattern(sid2, "work", "r")["execution_id"], "r")
    third, _ = await _lookup(gate, ctx3)
    assert third != first
    # a stand-in from one session is plain text in another
    begun = gate.begin_call("t__transfer", {"account": first}, ctx3)
    assert begun.refusal is None and begun.arguments == {"account": first}

    plain = json.dumps(REAL, sort_keys=True).encode()
    digests = [h(plain).hexdigest() for h in (hashlib.sha1, hashlib.sha256,
                                              hashlib.md5)]
    body = first.split("-", 1)[1]
    assert len(body) == 16
    assert not any(d.startswith(body) or body in d for d in digests)


@pytest.mark.covers("D17.3")
@pytest.mark.parametrize("rule,message", [
    ("{path: a, redeem_at: [t__x.a]}", "set `alias` too"),
    ("{path: a, alias: k, redeem_at: [t__x]}", "<tool>.<argument>"),
    ("{path: a, alias: k, redeem_at: [.a]}", "<tool>.<argument>"),
    ("{path: a, alias: k, redeem_at: [t__x.a..b]}", "<tool>.<argument>"),
])
def test_what_redeem_at_may_not_say(rule, message):
    text = POLICY[:POLICY.index("rules:")] + f"""rules:
  t__lookup:
    redact_result: [{rule}]
"""
    with pytest.raises(ValidationError, match=message):
        Policy.model_validate(yaml.safe_load(text))
