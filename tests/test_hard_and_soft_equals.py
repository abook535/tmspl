"""Exact and lenient comparison.

Every comparison used to ignore case, surrounding spaces and type, so
evidence about "Node-7" let through an action on "node-7", which the tool
behind it may treat as something else. `equals` (also written `hard_equals`)
and the argument match are now exact. Leniency is asked for by name:
`soft_equals`; `soft: true` on a line of `arg_binding`; and `soft_match`
beside an injected argument's `match_arg`.
"""

import pytest
import yaml
from pydantic import ValidationError

from tmspl.engine import _hard_equal, _soft_equal
from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.model import Policy

BASE = """
classification: {default: gated}
loop_guard: {max_repeat_identical: 9}
patterns:
  - name: work
    steps:
      - {name: all, tools: ["t__*"], max_calls: 30}
"""


def _gate(rules: str, extra: str = ""):
    text = BASE + extra + "rules:\n" + rules
    gate = Gate(Policy.model_validate(yaml.safe_load(text)), None, tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    return gate, CallContext(eid, "r")


async def _ran(gate, ctx, tool, args, result=None):
    begun = gate.begin_call(tool, args, ctx)
    assert begun.refusal is None, begun.refusal
    await gate.finish_call(begun, succeeded(result or {}))
    return begun


def _refused(gate, ctx, tool, args):
    refusal = gate.begin_call(tool, args, ctx).refusal
    return refusal.code if refusal else None


# ---- the two comparisons ---------------------------------------------------------

DIFFERENT_THINGS = [("Node-7", "node-7"), (" n7 ", "n7"), ("ID_ab", "id_AB"),
                    (1, "1"), ("True", True), (1, True), (0, False),
                    (1.5, "1.5"), ("", None)]


@pytest.mark.covers("D18.1")
@pytest.mark.parametrize("a,b", DIFFERENT_THINGS)
def test_exactly_equal_respects_case_spaces_and_type(a, b):
    assert not _hard_equal(a, b) and not _hard_equal(b, a)
    assert not _hard_equal({"k": [a]}, {"k": [b]})          # inside a value too


@pytest.mark.covers("D18.1")
@pytest.mark.parametrize("a,b", [("n7", "n7"), (7, 7), (1, 1.0), (True, True),
                                 (None, None), ({"a": [1, "x"]}, {"a": [1, "x"]})])
def test_exactly_equal_values_are_equal(a, b):
    assert _hard_equal(a, b)


@pytest.mark.covers("D18.1")
@pytest.mark.parametrize("a,b", DIFFERENT_THINGS[:-1])
def test_softly_equal_ignores_case_spaces_and_type(a, b):
    assert _soft_equal(a, b) and _soft_equal(b, a)


def test_softly_equal_is_still_not_anything_goes():
    assert not _soft_equal("n7", "n8") and not _soft_equal("", None)
    assert not _soft_equal([1], ["1"])                    # only plain values


# ---- an argument that must match what was returned -----------------------------------

MATCH = """  t__delete:
    requires:
      - {required_call: t__get, arg_binding: [{required_call_result_path: name, gated_call_arg: name%s}]}
"""


@pytest.mark.covers("D18.2")
@pytest.mark.parametrize("sent", ["API-Server", " api-server ", "Api-server"])
async def test_an_argument_match_is_exact(sent):
    """The finding: evidence about one thing let through an action on another."""
    gate, ctx = _gate(MATCH % "")
    await _ran(gate, ctx, "t__get", {"q": 1}, {"name": "api-server"})
    assert _refused(gate, ctx, "t__delete", {"name": sent}) == "PREREQ_UNMET"
    await _ran(gate, ctx, "t__delete", {"name": "api-server"})


@pytest.mark.covers("D18.2")
async def test_an_argument_match_respects_type():
    gate, ctx = _gate(MATCH % "")
    await _ran(gate, ctx, "t__get", {"q": 1}, {"name": 7})
    assert _refused(gate, ctx, "t__delete", {"name": "7"}) == "PREREQ_UNMET"
    assert _refused(gate, ctx, "t__delete", {"name": True}) == "PREREQ_UNMET"
    await _ran(gate, ctx, "t__delete", {"name": 7})


@pytest.mark.covers("D18.2")
@pytest.mark.parametrize("returned,sent", [("api-server", "API-Server"),
                                           ("api-server", " api-server "),
                                           (7, "7"), (True, "true")])
async def test_a_soft_binding_lets_an_argument_differ_in_case_and_type(returned, sent):
    gate, ctx = _gate(MATCH % ", soft: true")
    await _ran(gate, ctx, "t__get", {"q": 1}, {"name": returned})
    await _ran(gate, ctx, "t__delete", {"name": sent})
    assert _refused(gate, ctx, "t__delete", {"name": "another"}) == "PREREQ_UNMET"


# ---- a returned value that must equal one given -----------------------------------------

STATE = """  t__act:
    requires:
      - {required_call: t__status, result_checks: [{required_call_result_path: state, %s}]}
"""


@pytest.mark.covers("D18.3")
@pytest.mark.parametrize("key", ["equals", "hard_equals"])
@pytest.mark.parametrize("returned", ["Ready", " ready ", "READY"])
async def test_equals_and_hard_equals_are_exact(key, returned):
    gate, ctx = _gate(STATE % f"{key}: ready")
    await _ran(gate, ctx, "t__status", {"n": 1}, {"state": returned})
    assert _refused(gate, ctx, "t__act", {}) == "PREREQ_UNMET"
    await _ran(gate, ctx, "t__status", {"n": 2}, {"state": "ready"})
    await _ran(gate, ctx, "t__act", {})


@pytest.mark.covers("D18.3")
@pytest.mark.parametrize("wanted,returned,met", [
    ("true", True, False), ("7", 7, False), (1, True, False), (7, 7.0, True)])
async def test_equals_respects_type(wanted, returned, met):
    gate, ctx = _gate(STATE % f"equals: {wanted!r}")
    await _ran(gate, ctx, "t__status", {"n": 1}, {"state": returned})
    assert (_refused(gate, ctx, "t__act", {}) is None) is met


@pytest.mark.covers("D18.3")
@pytest.mark.parametrize("returned", ["Ready", " ready ", "READY", "ready"])
async def test_soft_equals_ignores_case_and_spaces(returned):
    gate, ctx = _gate(STATE % "soft_equals: ready")
    await _ran(gate, ctx, "t__status", {"n": 1}, {"state": returned})
    await _ran(gate, ctx, "t__act", {})


@pytest.mark.covers("D18.3")
async def test_soft_equals_ignores_type_and_still_tells_values_apart():
    gate, ctx = _gate(STATE % "soft_equals: 'true'")
    await _ran(gate, ctx, "t__status", {"n": 1}, {"state": False})
    assert _refused(gate, ctx, "t__act", {}) == "PREREQ_UNMET"
    await _ran(gate, ctx, "t__status", {"n": 2}, {"state": True})
    await _ran(gate, ctx, "t__act", {})


def test_hard_equals_is_written_back_as_equals():
    policy = Policy.model_validate(yaml.safe_load(
        BASE + "rules:\n" + STATE % "hard_equals: ready"))
    [clause] = policy.rules["t__act"].requires
    [line] = clause.result_checks
    assert line.equals == "ready" and line.soft_equals is None
    assert "hard_equals" not in str(policy.model_dump(mode="json"))


# ---- an http check's reply ----------------------------------------------------------------

CHECK = """outbound: {allowlist: ["https://c.test"]}
http_checks:
  ok:
    url: https://c.test/v
    expect: {path: verdict, %s}
"""
CHECKED = """  t__change:
    http_check: {check: ok, gates: [t__land]}
"""


async def _verdict(expect: str, reply) -> str:
    gate, ctx = _gate(CHECKED, CHECK % expect)
    begun = gate.begin_call("t__change", {}, ctx)
    done = await gate.finish_call(begun, succeeded({}))
    [due] = done.due
    return gate.report_check(due.id, succeeded(reply))["verdict"]


@pytest.mark.covers("D18.4")
@pytest.mark.parametrize("expect,reply,verdict", [
    ("equals: pass", {"verdict": "pass"}, "pass"),
    ("equals: pass", {"verdict": " PASS "}, "fail"),
    ("hard_equals: pass", {"verdict": "Pass"}, "fail"),
    ("equals: true", {"verdict": "true"}, "fail"),
    ("equals: true", {"verdict": 1}, "fail"),
    ("equals: true", {"verdict": True}, "pass"),
    ("soft_equals: pass", {"verdict": " PASS "}, "pass"),
    ("soft_equals: true", {"verdict": "True"}, "pass"),
    ("soft_equals: pass", {"verdict": "passed"}, "fail"),
])
async def test_a_check_s_reply_is_compared_as_its_expect_says(expect, reply, verdict):
    assert await _verdict(expect, reply) == verdict


# ---- choosing a stored value to inject ------------------------------------------------------

INJECT = """  t__check:
    inject_args:
      approval_id:
        tools: [t__request]
        path: id
        match_arg: ticket
        match_path: ticket%s
"""


@pytest.mark.covers("D18.5")
async def test_an_injected_value_is_chosen_by_an_exact_match():
    gate, ctx = _gate(INJECT % "")
    await _ran(gate, ctx, "t__request", {"n": 1}, {"id": "A1", "ticket": "T-9"})
    assert _refused(gate, ctx, "t__check", {"ticket": "t-9"}) == "INJECTION_UNRESOLVED"
    begun = await _ran(gate, ctx, "t__check", {"ticket": "T-9"})
    assert begun.arguments == {"ticket": "T-9", "approval_id": "A1"}


@pytest.mark.covers("D18.5")
async def test_soft_match_chooses_an_injected_value_ignoring_case():
    gate, ctx = _gate(INJECT % "\n        soft_match: true")
    await _ran(gate, ctx, "t__request", {"n": 1}, {"id": "A1", "ticket": "T-9"})
    begun = await _ran(gate, ctx, "t__check", {"ticket": "t-9"})
    assert begun.arguments["approval_id"] == "A1"


# ---- what does not load ---------------------------------------------------------------------

@pytest.mark.covers("D18.6")
@pytest.mark.parametrize("rules,message", [
    (STATE % "equals: a, soft_equals: a", "a line makes one comparison"),
    (STATE % "soft_equals: a, has_text: a", "a line makes one comparison"),
    (STATE % "equals: a, hard_equals: a", "mean the same"),
    ("""  t__act:
    requires:
      - {required_call: t__status, result_checks: [{required_call_result_path: state, soft: true}]}
""", "soft"),
    ("""  t__act:
    requires:
      - {required_call: t__status, arg_binding: [{required_call_result_path: s, gated_call_arg: s, soft_equals: a}]}
""", "soft_equals"),
    ("""  t__check:
    inject_args:
      k: {tools: [t__request], path: id, soft_match: true}
""", "set those too"),
])
def test_what_does_not_load(rules, message):
    with pytest.raises(ValidationError, match=message):
        Policy.model_validate(yaml.safe_load(BASE + "rules:\n" + rules))
