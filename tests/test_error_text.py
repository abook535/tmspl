"""A failed call's error text.

An upstream's error is its own words and may repeat what it was sent. The
exact values a call hid from the model are cut out of it; `hide_errors` on
the tool's rule withholds all of it.
"""

import pytest
import yaml

from tmspl.engine import ERROR_WITHHELD
from tmspl.gate import UNCHECKED, CallContext, Gate, failed, succeeded
from tmspl.model import Policy

KEY = "sk-live-SECRET99"
POLICY = """
classification: {default: gated}
loop_guard: {max_repeat_identical: 9}
patterns:
  - name: work
    steps:
      - {tools: ["pay__*"], max_calls: 30}
rules:
  pay__vault: {redact_result: [key, parts]}
  pay__charge:
    inject_args:
      api_key: {tools: [pay__vault], path: key}
      parts: {tools: [pay__vault], path: parts}
  pay__lookup:
    redact_result: [{path: ssn, alias: person, redeem_at: [pay__check.who]}]
  pay__strict: {hide_errors: true}
"""


def opened(text: str = POLICY):
    gate = Gate(Policy.model_validate(yaml.safe_load(text)), None, tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    return gate, sid, CallContext(eid, "r")


async def ok(gate, ctx, tool, args, result):
    begun = gate.begin_call(tool, args, ctx)
    assert begun.refusal is None, begun.refusal
    return await gate.finish_call(begun, succeeded(result))


async def fails(gate, ctx, tool, args, says):
    """`says` is given the arguments the tool was run with, as an upstream
    would have them."""
    begun = gate.begin_call(tool, args, ctx)
    assert begun.refusal is None, begun.refusal
    return await gate.finish_call(begun, failed(says(begun.arguments)))


def ledger_error(gate, sid, tool) -> str:
    return [e["error"] for e in gate.ledger(sid, page_size=100)["entries"]
            if e["tool"] == tool][-1]


VAULT = {"key": KEY, "parts": {"user": "svc-billing", "pin": 90210, "on": True}}


@pytest.mark.covers("D21.1")
async def test_an_injected_value_is_cut_out_and_the_rest_is_kept():
    gate, sid, ctx = opened()
    await ok(gate, ctx, "pay__vault", {}, VAULT)
    done = await fails(gate, ctx, "pay__charge", {"amount": 40},
                       lambda a: f"bad api_key={a['api_key']} for amount 40")
    assert done.error == "bad api_key=[hidden] for amount 40"
    assert done.outcome == "failed" and done.hides
    assert ledger_error(gate, sid, "pay__charge") == done.error


@pytest.mark.covers("D21.1")
async def test_every_piece_of_a_hidden_value_is_cut_out():
    gate, sid, ctx = opened()
    await ok(gate, ctx, "pay__vault", {}, VAULT)
    done = await fails(gate, ctx, "pay__charge", {"amount": 40},
                       lambda a: f"user {a['parts']['user']} pin {a['parts']['pin']} "
                                 f"twice {a['api_key']}{a['api_key']}")
    assert done.error == "user [hidden] pin [hidden] twice [hidden][hidden]"


@pytest.mark.covers("D21.1")
async def test_a_short_value_is_not_looked_for():
    """A value under four characters would be found by chance in ordinary
    words; `hide_errors` is the answer for a tool that holds one."""
    gate, sid, ctx = opened()
    await ok(gate, ctx, "pay__vault", {}, {"key": "ab", "parts": {}})
    done = await fails(gate, ctx, "pay__charge", {"amount": 1},
                       lambda a: "unable to grab the table")
    assert done.error == "unable to grab the table"


@pytest.mark.covers("D21.2")
async def test_a_value_behind_a_stand_in_comes_back_as_the_stand_in():
    gate, sid, ctx = opened()
    token = (await ok(gate, ctx, "pay__lookup", {}, {"ssn": "123-45-6789"})).result["ssn"]
    done = await fails(gate, ctx, "pay__check", {"who": token},
                       lambda a: f"no record for {a['who']}")
    assert done.error == f"no record for {token}"
    assert "123-45" not in ledger_error(gate, sid, "pay__check")


@pytest.mark.covers("D21.3")
async def test_hide_errors_withholds_all_of_it():
    gate, sid, ctx = opened()
    done = await fails(gate, ctx, "pay__strict", {},
                       lambda a: "backend /etc/db.conf refused")
    assert done.error == ERROR_WITHHELD
    assert ledger_error(gate, sid, "pay__strict") == ERROR_WITHHELD
    assert done.outcome == "failed"


@pytest.mark.covers("D21.4")
async def test_an_error_with_nothing_hidden_is_shown_as_it_was_said():
    gate, sid, ctx = opened()
    done = await fails(gate, ctx, "pay__plain", {"x": 1}, lambda a: "no such thing")
    assert done.error == "no such thing"
    assert ledger_error(gate, sid, "pay__plain") == "no such thing"


@pytest.mark.covers("D21.5")
async def test_a_result_says_whether_the_policy_hides_anything_about_its_tool():
    """The host shows nothing but `result` when this is set: no other content
    the tool handed back."""
    gate, sid, ctx = opened()
    assert (await ok(gate, ctx, "pay__vault", {}, VAULT)).hides          # redact_result
    assert (await ok(gate, ctx, "pay__charge", {"amount": 1}, {})).hides  # inject_args
    assert (await ok(gate, ctx, "pay__lookup", {}, {"n": 1})).hides       # nothing to hide this time
    assert not (await ok(gate, ctx, "pay__plain", {}, {"n": 1})).hides


@pytest.mark.covers("D21.3")
async def test_hide_errors_keeps_holding_after_the_rule_is_removed():
    gate, sid, ctx = opened()
    await fails(gate, ctx, "pay__strict", {}, lambda a: "backend /etc/db.conf")
    gate.operator.load_policy(Policy.model_validate(yaml.safe_load(
        POLICY.replace("  pay__strict: {hide_errors: true}\n", ""))))
    assert ledger_error(gate, sid, "pay__strict") == ERROR_WITHHELD
