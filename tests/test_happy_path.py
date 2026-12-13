"""One happy path: a gate built by the factory, with a policy, runs a pattern
from opening a session to a recorded change."""

import yaml

from tmspl.gate import Adapters, CallContext, GateFactory, succeeded
from tmspl.model import Policy

POLICY = """
classification:
  default: gated
patterns:
  - name: look-then-change
    steps:
      - {name: look, tools: [srv__get_row], max_calls: 3}
      - name: change
        tools: [srv__update_row]
        requires: [{required_call: srv__get_row, arg_binding: [{required_call_result_path: id, gated_call_arg: id}]}]
"""

TOOLS = ["srv__get_row", "srv__update_row"]


async def test_a_gate_from_the_factory_runs_a_pattern_end_to_end():
    counter = iter(range(1000))
    factory = GateFactory()
    factory.seed_factory("mcp", Adapters(ids=lambda prefix: f"{prefix}-{next(counter)}",
                                         clock=lambda: 1000.0))
    gate = factory.render_gate(Policy.model_validate(yaml.safe_load(POLICY)),
                               tools=TOOLS, strict_tools=True)
    assert factory.kind == "mcp"

    sid = gate.open_session("fix row 1", "r", gate.policy_version)["gate_session_id"]
    assert sid == "sess-0"                         # the factory's ids were used
    ctx = CallContext(gate.start_pattern(sid, "look-then-change", "r")["execution_id"],
                      "fix it")

    looked = gate.begin_call("srv__get_row", {"id": 1}, ctx)
    assert looked.decision == "allow"
    await gate.finish_call(looked, succeeded({"id": 1, "value": "old"}))

    changed = gate.begin_call("srv__update_row", {"id": 1, "value": "new"}, ctx)
    assert changed.decision == "allow"
    done = await gate.finish_call(changed, succeeded({"id": 1, "value": "new"}))
    assert done.error is None and done.result == {"id": 1, "value": "new"}

    tools_called = [e["tool"] for e in gate.ledger(sid, page_size=50)["entries"]]
    assert "srv__get_row" in tools_called and "srv__update_row" in tools_called
