"""The published interface (tmspl.gate), a second kind of host built on it,
the example harness, and the no-exempt-names rule."""

import importlib.util
from pathlib import Path

import pytest
import yaml

from tmspl.gate import UNCHECKED, CallContext, Gate, failed, succeeded
from tmspl.model import Policy
from tmspl.results import HostError, Refused

ROOT = Path(__file__).resolve().parent.parent

POLICY = """
classification:
  default: gated
  open: [srv__ping]
  blocked: [srv__drop_table]
  hide_blocked: true
patterns:
  - name: look-then-change
    steps:
      - {name: look, tools: [srv__get_row], max_calls: 3}
      - name: change
        tools: [srv__update_row]
        requires: [{required_call: srv__get_row, arg_binding: [{required_call_result_path: id, gated_call_arg: id}]}]
rules:
  srv__update_row:
    hide_params: [audit_token]
"""

TOOLS = ["srv__ping", "srv__get_row", "srv__update_row", "srv__drop_table"]


def _gate(**kw) -> Gate:
    return Gate(Policy.model_validate(yaml.safe_load(POLICY)), tools=TOOLS, **kw)


# ---- sessions ---------------------------------------------------------------

@pytest.mark.covers("P05.1")
def test_opening_a_session_always_needs_the_policy_version_in_force():
    gate = _gate()
    assert gate.open_session("g", "r", policy_version="").code == "POLICY_NOT_READ"
    stale = gate.open_session("g", "r", policy_version="pv-something-else")
    assert not stale.ok and stale.code == "POLICY_STALE" and not stale.broken
    opened = gate.open_session("g", "r", policy_version=gate.policy_version)
    assert opened.ok and opened["gate_session_id"]


def test_the_gate_needs_no_memory_argument_and_no_other_setup():
    gate = _gate()
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, "look-then-change", "r")["execution_id"]
    assert gate.session(sid)["active_execution"]["execution_id"] == eid
    assert gate.ledger(sid)["total"] >= 2          # the two session calls


# ---- showing tools ----------------------------------------------------------

def test_describe_tools_says_what_to_show_and_what_to_leave_out():
    views = {v.name: v for v in _gate().describe_tools()}
    assert set(views) == set(TOOLS)
    assert views["srv__ping"].classification == "open"
    assert not views["srv__ping"].needs_session
    assert views["srv__get_row"].needs_session
    assert views["srv__update_row"].hidden_params == {"audit_token"}
    # blocked AND hide_blocked: the host must not show it at all
    assert views["srv__drop_table"].classification == "blocked"
    assert not views["srv__drop_table"].visible
    assert all(v.visible for n, v in views.items() if n != "srv__drop_table")


# ---- no exempt names (decision D5) ------------------------------------------

async def test_a_name_the_host_never_registered_is_refused_not_passed_through():
    gate = _gate()
    begun = gate.begin_call("srv__never_heard_of_it", {})
    assert begun.decision == "refuse"
    assert begun.refusal.code == "TOOL_NOT_REGISTERED"


async def test_a_name_with_no_prefix_is_refused_even_with_nothing_registered():
    gate = Gate(Policy.model_validate(yaml.safe_load(POLICY)), tools=UNCHECKED)   # no tools given
    assert gate.begin_call("ping", {}).refusal.code == "TOOL_NOT_REGISTERED"
    assert gate.begin_call("srv_ping", {}).refusal.code == "TOOL_NOT_REGISTERED"
    # a well-formed name is judged by the policy as before
    assert gate.begin_call("srv__ping", {}).decision == "allow"


async def test_registering_new_tools_later_makes_them_callable():
    gate = _gate()
    assert gate.begin_call("srv__new_tool", {}).decision == "refuse"
    gate.operator.register_tools(TOOLS + ["srv__new_tool"])
    assert gate.begin_call("srv__new_tool", {}).refusal.code == "NO_EXECUTION"


# ---- a second host: one guarded handler, shaped like an MCP server's --------

class TinyServer:
    """A server guarding its OWN tools. It has no model loop and no upstream:
    a request arrives naming a tool, with the session reference in a header
    (`meta`), and a result or an error goes back. Written against tmspl.gate
    only, separately from tests/host.py."""

    def __init__(self):
        self.rows = {1: "old"}
        self.gate = _gate()

    def _handler(self, tool):
        return {"srv__ping": lambda: {"pong": True},
                "srv__get_row": lambda id: {"id": id, "value": self.rows[id]},
                "srv__update_row": self._update}[tool]

    def _update(self, id, value):
        if value == "boom":
            return {"isError": True, "text": "constraint violated"}   # an error RESULT
        self.rows[id] = value
        return {"id": id, "value": value}

    async def handle(self, tool: str, args: dict, meta: dict | None = None) -> dict:
        meta = meta or {}
        begun = self.gate.begin_call(
            tool, args, CallContext(meta.get("execution"), meta.get("reason")))
        if begun.refusal is not None:
            return {"isError": True, "code": begun.refusal.code}
        if begun.answer is not None:
            return {"content": begun.answer.result}
        raw = self._handler(tool)(**begun.arguments)
        # This server's own convention for failure is a flag on the result.
        # It must be translated: TMSPL is TOLD how the call ended.
        outcome = (failed(raw["text"]) if raw.get("isError") else succeeded(raw))
        out = await self.gate.finish_call(begun, outcome)
        if out.error is not None:
            return {"isError": True, "text": out.error}
        return {"content": out.result}


async def test_a_server_guards_its_own_tools_through_the_same_interface():
    srv = TinyServer()
    g = srv.gate
    assert (await srv.handle("srv__ping", {}))["content"] == {"pong": True}
    assert (await srv.handle("srv__drop_table", {}))["code"] == "TOOL_BLOCKED"
    assert (await srv.handle("srv__get_row", {"id": 1}))["code"] == "NO_EXECUTION"

    sid = g.open_session("fix row 1", "r", g.policy_version)["gate_session_id"]
    meta = {"execution": g.start_pattern(sid, "look-then-change", "r")["execution_id"],
            "reason": "fix it"}
    assert (await srv.handle("srv__update_row", {"id": 1, "value": "new"}, meta))["code"] == "STEP_UNMET"
    assert (await srv.handle("srv__get_row", {"id": 1}, meta))["content"]["value"] == "old"
    assert (await srv.handle("srv__update_row", {"id": 2, "value": "new"}, meta))["code"] == "PREREQ_UNMET"

    # an error RESULT is reported as a failure and recorded as one
    assert (await srv.handle("srv__update_row", {"id": 1, "value": "boom"}, meta))["isError"]
    entries = g.ledger(sid, tool="srv__update_row", page_size=50)["entries"]
    assert [e["ok"] for e in entries if e["verdict"] == "allowed"] == [False]

    assert (await srv.handle("srv__update_row", {"id": 1, "value": "new"}, meta))["content"]["value"] == "new"
    assert srv.rows[1] == "new"


async def test_what_a_single_server_cannot_see():
    """Decision D6. A requirement on a tool this server does not own can never
    be met here: nothing ever records that tool being called."""
    pol = Policy.model_validate(yaml.safe_load("""
classification: {default: gated}
patterns:
  - name: change
    steps:
      - {name: change, tools: [srv__update_row],
         requires: [other__approve]}
"""))
    gate = Gate(pol, tools=["srv__update_row"])
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, "change", "r")["execution_id"]
    begun = gate.begin_call("srv__update_row", {"id": 1}, CallContext(eid, "r"))
    assert begun.refusal.code == "PREREQ_UNMET"
    # The report now says so up front: the policy requires a tool this host
    # has nothing registered for.
    assert gate.operator.unregistered_policy_tools() == ["other__approve"]
    assert gate.operator.tool_report()["no_source"] == ["other__approve"]
    assert gate.begin_call("other__approve", {}, CallContext(eid, "r")).refusal.code \
        == "TOOL_NOT_REGISTERED"


# ---- misuse -----------------------------------------------------------------

async def test_finishing_a_refused_call_is_a_host_error():
    gate = _gate()
    begun = gate.begin_call("srv__drop_table", {})
    with pytest.raises(HostError):
        await gate.finish_call(begun, succeeded({}))


# ---- the example harness ----------------------------------------------------

async def test_the_example_harness_runs_as_documented(capsys):
    spec = importlib.util.spec_from_file_location(
        "tmspl_example_harness", ROOT / "examples" / "harness.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    log = await module.run()
    assert log == [
        "REFUSED local__delete_everything: TOOL_BLOCKED",
        "REFUSED local__write_file: STEP_UNMET",
        "RAN local__read_file",
        "REFUSED local__write_file: PREREQ_UNMET",
        "RAN local__write_file",
        "SATISFIED True",
    ]
    assert module.FILES["notes.txt"] == "buy oat milk"
