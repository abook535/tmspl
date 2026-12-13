"""Stage 2, step 3 of the open-issues work plan: what the engine records is
its own, is ordered once, and is never decided on when it is incomplete.

Code review findings covered here:

  F5   a host could change recorded evidence after the call
  F1   a tool name could contain a colon
  F12  the policy-read check could be skipped through gate.engine
"""

import json

import pytest
import yaml

from tmspl.engine import Engine
from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from memory_under_test import Recorder
from tmspl.model import Policy
from tmspl.results import AdapterError, HostError, Refused

POLICY = """
classification: {default: gated}
patterns:
  - name: work
    steps:
      - {name: look, tools: [t__look, t__list], max_calls: 9}
      - name: act
        tools: [t__act]
        max_calls: 9
        requires: [{required_call: t__look, arg_binding: [{required_call_result_path: info.id, gated_call_arg: id}]}]
rules:
  t__list: {redact_result: [{path: items.id, alias: item}]}
loop_guard: {max_calls_per_execution: 30, max_repeat_identical: 1}
"""


def _policy(text: str = POLICY) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


def _start(gate, pattern="work"):
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, pattern, "r")["execution_id"]
    return sid, CallContext(eid, "r")


async def _look(gate, ctx, result, **args):
    begun = gate.begin_call("t__look", args, ctx)
    assert begun.refusal is None, begun.refusal
    return await gate.finish_call(begun, succeeded(result))


# ---- F5: the record is the engine's own --------------------------------------

async def test_changing_a_result_after_the_call_does_not_change_the_evidence():
    gate = Gate(_policy(), tools=UNCHECKED)
    _, ctx = _start(gate)
    result = {"info": {"id": "db-1"}}
    done = await _look(gate, ctx, result)
    result["info"]["id"] = "db-999"             # the host's own object
    done.result["info"]["id"] = "db-999"        # what the model was shown
    assert gate.begin_call("t__act", {"id": "db-1"}, ctx).decision == "allow"
    assert gate.begin_call("t__act", {"id": "db-999"}, ctx).refusal.code == "PREREQ_UNMET"


async def test_changing_the_arguments_after_begin_does_not_change_the_record():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, ctx = _start(gate)
    sent = {"filter": {"zone": "a"}}
    begun = gate.begin_call("t__look", sent, ctx)
    sent["filter"]["zone"] = "changed-by-caller"
    begun.arguments["filter"]["zone"] = "changed-by-host"
    await gate.finish_call(begun, succeeded({"info": {"id": 1}}))
    row = gate.ledger(sid, tool="t__look")["entries"][0]
    assert json.loads(row["args"]) == {"filter": {"zone": "a"}}


# ---- F1: a tool name has no colon --------------------------------------------

def test_a_name_with_a_colon_cannot_be_registered_or_called():
    with pytest.raises(HostError, match="colon"):
        Gate(_policy(), tools=["validate:x__deploy"])
    gate = Gate(_policy(), tools=UNCHECKED)
    assert gate.begin_call("validate:x__deploy", {}).refusal.code \
        == "TOOL_NOT_REGISTERED"


# ---- F12: the policy-read check cannot be gone round -------------------------

def test_opening_a_session_through_gate_dot_engine_is_checked_too():
    gate = Gate(_policy(), tools=UNCHECKED)
    with pytest.raises(Refused, match="POLICY_NOT_READ"):
        gate.engine.open_session("g", "r")
    with pytest.raises(Refused, match="POLICY_STALE"):
        gate.engine.open_session("g", "r", policy_version="pv-other")
    assert gate.engine.open_session(
        "g", "r", policy_version=gate.policy_version)["gate_session_id"]
