"""Suggested next calls are DATA in TMSPL's own names; text is optional and
is written by tmspl.wording, in whatever names the host uses."""

import ast
from pathlib import Path

import pytest
import yaml

from tmspl.engine import ask, next_call, next_tool
from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.model import Policy
from tmspl.wording import GATEWAY, PLAIN, Names, call_text, with_text

SRC = Path(__file__).resolve().parent.parent / "src" / "tmspl"

POLICY = """
classification: {default: gated}
patterns:
  - name: work
    steps: [{name: s, tools: [t__a], max_calls: 3}]
"""


def _gate() -> Gate:
    return Gate(Policy.model_validate(yaml.safe_load(POLICY)), tools=UNCHECKED)


# ---- the data ----------------------------------------------------------------

def test_a_suggestion_separates_what_is_known_from_what_is_needed():
    s = next_call("recount", execution_id="exec-1", summary=ask("what happened"),
                  decision="close", reason=ask("why"))
    assert s == {"call": "recount",
                 "args": {"execution_id": "exec-1", "decision": "close"},
                 "needs": {"summary": "what happened", "reason": "why"}}


def test_a_suggestion_can_list_the_values_an_argument_may_take():
    s = next_call("start_pattern", session_id="sess-1",
                  pattern=ask("one of", one_of=["a", "b"]), reason=ask())
    assert s["choices"] == {"pattern": ["a", "b"]}
    assert s["needs"] == {"pattern": "one of", "reason": "..."}


def test_what_the_engine_returns_uses_tmspl_s_own_names():
    gate = _gate()
    reply = gate.open_session("g", "r", "")                 # no policy version
    assert reply.error.facts["next_call"] == {
        "call": "read_policy", "args": {}, "needs": {}}
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    busy = gate.start_pattern(sid, "work", "r")
    assert busy.error.facts["next_call"]["call"] == "recount"
    assert busy.error.facts["next_call"]["args"] == {
        "execution_id": eid, "decision": "continue"}
    assert set(busy.error.facts["next_call"]["needs"]) == {"summary", "reason"}


async def test_a_recap_s_suggestion_is_a_call_a_host_can_make_directly():
    """The names and arguments are Gate's own, so a host can do exactly what
    is suggested without translating anything."""
    gate = _gate()
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    await gate.finish_call(gate.begin_call("t__a", {}, CallContext(eid, "r")),
                           succeeded({}))
    suggestion = gate.recount(eid, "done", "close", "r")["next_call"]
    assert suggestion["call"] == "close_session"
    method = getattr(gate, suggestion["call"])
    reply = method(**suggestion["args"],
                   **{name: "supplied by the host" for name in suggestion["needs"]})
    assert reply.ok and gate.session(sid)["status"] == "closed"


def test_no_call_strings_are_left_in_the_engine():
    """No literal such as 'execute_pattern(gate_session_id=...)' is built in
    the engine any more, and the old key is gone from the package."""
    for path in SRC.glob("*.py"):
        if path.name == "wording.py":
            continue
        text = path.read_text()
        assert "next_call_template" not in text, path.name
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for name in ("execute_pattern(gate_session_id", "close_session(gate_",
                             "recount(execution_id=", "resume_execution(execution_id="):
                    if name in node.value and node.value.strip().startswith(name):
                        pytest.fail(f"{path.name}:{node.lineno} builds a call "
                                    f"string: {node.value[:60]!r}")


# ---- the text ----------------------------------------------------------------

RECOUNT = {"call": "recount",
           "args": {"execution_id": "exec-1", "decision": "close"},
           "needs": {"summary": "what happened", "reason": "why"}}


def test_text_in_tmspl_s_names():
    assert call_text(RECOUNT) == (
        'recount(execution_id="exec-1", summary="<what happened>", '
        'decision="close", reason="<why>")')


def test_text_in_the_gateway_s_names_is_what_the_gateway_has_always_shown():
    start = next_call("start_pattern", session_id="sess-1", pattern=ask("name"),
                      intent=ask(), reason=ask())
    assert call_text(start, GATEWAY) == (
        'execute_pattern(gate_session_id="sess-1", pattern="<name>", '
        'intent="...", reason="...")')
    assert call_text(next_call("resume", execution_id="exec-2", reason=ask()),
                     GATEWAY) == 'resume_execution(execution_id="exec-2", reason="...")'
    assert call_text(next_call("read_policy"), GATEWAY) == "get_policy()"
    assert call_text(next_call("close_session", session_id="sess-1", reason=ask()),
                     GATEWAY) == 'close_session(gate_session_id="sess-1", reason="...")'


def test_text_for_a_choice_a_plan_and_a_tool_call():
    choose = next_call("declare_superflow", session_id="s",
                       superflow=ask("x", one_of=["a", "b"]), reason=ask())
    assert "superflow=\"<one of ['a', 'b']>\"" in call_text(choose)
    plan = next_call("submit_plan", session_id="s", steps=ask("steps"),
                     stage="b", intent=ask(), reason=ask())
    assert call_text(plan, GATEWAY) == (
        'submit_plan(gate_session_id="s", steps=[...], stage="b", '
        'intent="...", reason="...")')
    tool = next_tool(["t__a"], "exec-1")
    assert call_text(tool, GATEWAY) == (
        't__a(<its own args>, execution_id="exec-1", reason="...")')
    # a host that carries the session reference some other way
    assert call_text(tool, PLAIN) == "t__a(<its own args>)"


def test_a_host_can_use_its_own_names():
    mine = Names(calls={"recount": "wrap_up"}, args={"execution_id": "run"})
    assert call_text(RECOUNT, mine).startswith('wrap_up(run="exec-1", ')


def test_with_text_adds_lines_and_changes_nothing_else():
    result = {"phase": "X", "next_call": RECOUNT,
              "next_calls": [RECOUNT, next_call("read_policy")]}
    out = with_text(result, GATEWAY)
    assert out["next_call_template"].startswith("recount(")
    assert out["next_call_templates"][1] == "get_policy()"
    assert out["next_call"] is RECOUNT and out["phase"] == "X"
    assert "next_call_template" not in result            # the original is untouched
    assert with_text("not a dict") == "not a dict"
