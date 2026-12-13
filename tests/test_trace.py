"""The debug trace.

`TMSPL_TRACE=false` used to turn tracing ON, and a trace line carried the
first 300 characters of every saved record: real arguments and results,
hidden ones included, on stderr.
"""

import pytest
import yaml

from tmspl import memory
from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.model import Policy

POLICY = """
classification: {default: gated}
patterns: [{name: w, steps: [{tools: ["crm__*"], max_calls: 5}]}]
rules:
  crm__lookup:
    redact_result: [ssn]
    inject_args: {token: {tools: [crm__login], path: token}}
"""


@pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "on", " On "])
def test_values_that_turn_tracing_on(value):
    assert memory.trace_wanted(value)


@pytest.mark.parametrize("value", [None, "", "0", "false", "False", "no", "off",
                                   "disabled", "2", "none"])
def test_everything_else_leaves_it_off(value):
    assert not memory.trace_wanted(value)


class Kept:
    def save_call(self, doc): pass
    def save_session(self, doc): pass
    def save_execution(self, doc): pass
    def save_policy_version(self, doc): pass


async def _a_session_with_secrets():
    gate = Gate(Policy.model_validate(yaml.safe_load(POLICY)), Kept(),
                tools=UNCHECKED)
    sid = gate.open_session("the goal text", "r", gate.policy_version)["gate_session_id"]
    ctx = CallContext(gate.start_pattern(sid, "w", "r")["execution_id"], "r")
    begun = gate.begin_call("crm__login", {}, ctx)
    await gate.finish_call(begun, succeeded({"token": "TOP-SECRET"}))
    begun = gate.begin_call("crm__lookup", {"name": "ann-arg"}, ctx)
    await gate.finish_call(begun, succeeded({"ssn": "123-45-6789"}))
    return sid


async def test_a_trace_names_records_and_never_holds_what_is_in_them(
        monkeypatch, capsys):
    monkeypatch.setattr(memory, "TRACE", True)
    sid = await _a_session_with_secrets()
    err = capsys.readouterr().err
    assert f"[tmspl memory] save call" in err and f"session_id={sid}" in err
    assert "tool=crm__lookup" in err and "save policy_version id=pv-" in err
    assert "[tmspl engine] allowed crm__lookup" in err
    for value in ("TOP-SECRET", "123-45", "ann-arg", "the goal text",
                  "redact_result", "'args'", "'result'"):
        assert value not in err


async def test_nothing_is_printed_when_tracing_is_off(monkeypatch, capsys):
    monkeypatch.setattr(memory, "TRACE", False)
    await _a_session_with_secrets()
    assert "[tmspl" not in capsys.readouterr().err
