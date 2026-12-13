"""Tool marriage (stage 5 of the open-issues work plan; design issue 3):
matching the names a policy uses to the tools a host really has.

Decided: it is a REPORT, not a gate. The host says, per prefix, whether its
list is complete, partial or unavailable; TMSPL never connects or discovers.
Registering is mandatory, so that "nothing is checked" cannot happen by
leaving something out. A pattern that cannot be completed because its tools
are known to be down is refused when it is started.

Also code review finding F11: a refused unregistered name is recorded.
"""

import pytest
import yaml

from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.model import Policy
from tmspl.results import HostError

POLICY = """
classification:
  default: gated
  open: [docs__guide]
  logged: [docs__search]
patterns:
  - name: fix
    steps:
      - {name: look, tools: [ops__status], min_calls: 1}
      - {name: act, tools: [ops__restart, ops__rollback], min_calls: 1}
  - name: read
    steps: [{name: look, tools: [ops__status], min_calls: 1}]
  - name: optional
    steps:
      - {name: look, tools: [ops__status], min_calls: 1}
      - {name: note, tools: [wiki__append], min_calls: 0}
  - name: any-wiki
    steps: [{name: write, tools: ["wiki__*"], min_calls: 1}]
rules:
  ops__restrat: {max_calls_per_session: 1}
adhoc_plans: {enabled: true}
"""
# "ops__restrat" is a deliberate misspelling in the policy.

OPS = ["ops__status", "ops__restart", "ops__rollback"]
DOCS = ["docs__guide", "docs__search"]


def _policy(text: str = POLICY) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


def _open(gate) -> str:
    return gate.open_session("g", "r", gate.policy_version)["gate_session_id"]


# ---- registering is mandatory -------------------------------------------------

def test_a_gate_must_be_told_about_the_host_s_tools():
    with pytest.raises(HostError, match="tools="):
        Gate(_policy())
    with pytest.raises(HostError, match="UNCHECKED"):
        Gate(_policy(), tools=None)


def test_registering_none_has_to_be_said_out_loud_and_is_reported():
    gate = Gate(_policy(), tools=UNCHECKED)
    report = gate.operator.tool_report()
    assert report["checked"] is False and report["ok"] is True
    assert any("no name is checked" in w for w in report["warnings"])
    assert gate.engine.tool_state("anything__at_all") == "unchecked"


def test_an_empty_list_is_not_the_same_as_unchecked():
    """A host that says "I have no tools" has no tools: every name is
    refused. (This was the inconsistency in F11: nothing registered, yet
    names were let through.)"""
    gate = Gate(_policy(), tools=[])
    assert gate.describe_tools() == []
    assert gate.begin_call("ops__status", {}).refusal.code == "TOOL_NOT_REGISTERED"


# ---- the four states of a prefix ----------------------------------------------

def _gate() -> Gate:
    gate = Gate(_policy(), tools=OPS + DOCS)
    gate.operator.register_prefix("wiki", ["wiki__append"], status="partial")
    gate.operator.register_prefix("pager", ["pager__send"], status="unavailable")
    return gate


@pytest.mark.parametrize("tool,state", [
    ("ops__status", "ok"),
    ("ops__restrat", "missing"),          # complete prefix, not in it
    ("wiki__append", "ok"),
    ("wiki__delete", "unverified"),       # partial prefix: may exist
    ("pager__send", "down"),              # even though it was listed
    ("pager__other", "down"),
    ("mail__send", "no_source"),          # nothing said about "mail"
    ("not a tool name", "missing"),
])
def test_how_a_name_stands_against_what_the_host_registered(tool, state):
    assert _gate().engine.tool_state(tool) == state


def test_the_report_sorts_the_policy_s_names_by_state():
    raw = yaml.safe_load(POLICY)
    raw["rules"].update({"pager__send": {"max_calls_per_session": 3},
                         "mail__send": {"max_calls_per_session": 3},
                         "wiki__delete": {"max_calls_per_session": 1}})
    gate = Gate(Policy.model_validate(raw), tools=OPS + DOCS)
    gate.operator.register_prefix("wiki", ["wiki__append"], status="partial")
    gate.operator.register_prefix("pager", status="unavailable")
    report = gate.operator.tool_report()
    assert report["ok"] is False
    assert report["missing"] == ["ops__restrat"]              # the typo
    assert report["no_source"] == ["mail__send"]
    assert report["down"] == ["pager__send"]
    assert report["unverified"] == ["wiki__delete"]
    assert report["sources"] == {
        "docs": {"status": "complete", "tools": 2},
        "ops": {"status": "complete", "tools": 3},
        "pager": {"status": "unavailable", "tools": 0},
        "wiki": {"status": "partial", "tools": 1}}
    assert gate.operator.unregistered_policy_tools() == ["mail__send",
                                                         "ops__restrat"]


def test_the_gate_always_starts_and_strict_mode_is_for_tests():
    assert Gate(_policy(), tools=OPS + DOCS)                    # typo and all
    with pytest.raises(HostError, match="ops__restrat"):
        Gate(_policy(), tools=OPS + DOCS, strict_tools=True)
    clean = POLICY.replace("ops__restrat", "ops__restart")
    assert Gate(_policy(clean), tools=OPS + DOCS + ["wiki__append"],
                strict_tools=True)


def test_a_warning_when_more_tools_may_appear_and_the_default_is_not_gated():
    """A tool that turns up later, which the policy never named, takes the
    default classification. With `default: open` it could then be called
    outside any session."""
    # (without the rule: under `default: open` it would be a rule on an open
    # tool, and such a policy does not load)
    loose = POLICY.replace("default: gated", "default: open").replace(
        "  ops__restrat: {max_calls_per_session: 1}\n", "  {}\n")
    gate = Gate(_policy(loose), tools=OPS + DOCS)
    assert gate.operator.tool_report()["warnings"] == []        # all complete
    gate.operator.register_prefix("wiki", ["wiki__append"], status="partial")
    warnings = gate.operator.tool_report()["warnings"]
    assert len(warnings) == 1 and "default: gated" in warnings[0]
    safe = _gate()
    assert safe.operator.tool_report()["warnings"] == []        # default is gated


# ---- at call time --------------------------------------------------------------

async def test_what_happens_to_a_call_in_each_state():
    gate = _gate()
    sid = _open(gate)
    eid = gate.start_pattern(sid, "optional", "r")["execution_id"]
    ctx = CallContext(eid, "r")
    assert gate.begin_call("ops__restrat", {}, ctx).refusal.code == "TOOL_NOT_REGISTERED"
    assert gate.begin_call("mail__send", {}, ctx).refusal.code == "TOOL_NOT_REGISTERED"
    down = gate.begin_call("pager__send", {}, ctx).refusal
    assert down.code == "TOOLS_UNAVAILABLE" and down.facts["tool_state"] == "down"
    # unverified: let on, and judged by the policy (here: not in this pattern)
    assert gate.begin_call("wiki__delete", {}, ctx).refusal.code == "NOT_IN_PATTERN"
    await gate.finish_call(gate.begin_call("ops__status", {}, ctx), succeeded({}))
    assert gate.begin_call("wiki__append", {}, ctx).decision == "allow"


async def test_a_refused_unregistered_name_is_recorded():
    gate = _gate()
    sid = _open(gate)
    eid = gate.start_pattern(sid, "read", "r")["execution_id"]
    gate.begin_call("ops__restrat", {"service": "db"}, CallContext(eid, "typo"))
    gate.begin_call("pager__send", {}, CallContext(eid, "page"))
    rows = {r["tool"]: r for r in gate.ledger(sid, eid, page_size=50)["entries"]}
    assert rows["ops__restrat"]["verdict"] == "blocked"
    assert rows["ops__restrat"]["error"].startswith("TOOL_NOT_REGISTERED")
    assert rows["ops__restrat"]["reason"] == "typo"
    assert rows["pager__send"]["error"].startswith("TOOLS_UNAVAILABLE")


def test_what_is_shown_and_what_is_callable_agree():
    gate = _gate()
    shown = {v.name for v in gate.describe_tools()}
    assert shown == set(OPS + DOCS + ["wiki__append"])          # not the pager's
    for name in shown:
        assert gate.engine.tool_state(name) == "ok"


# ---- when a pattern is started -------------------------------------------------

def test_a_pattern_is_refused_when_a_step_it_must_do_has_no_tool_available():
    gate = Gate(_policy(), tools=DOCS)
    gate.operator.register_prefix("ops", OPS, status="unavailable")
    sid = _open(gate)
    reply = gate.start_pattern(sid, "fix", "r")
    assert reply.code == "TOOLS_UNAVAILABLE"
    assert reply.error.facts["steps"][0] == {
        "step": 1, "name": "look", "tools": {"ops__status": "down"}}
    assert gate.session(sid)["active_execution"] is None        # nothing started
    # the host says they are back: the same pattern starts
    gate.operator.register_prefix("ops", OPS, status="complete")
    assert gate.start_pattern(sid, "fix", "r").ok


def test_one_available_tool_in_a_required_step_is_enough():
    gate = Gate(_policy(), tools=["ops__status", "ops__rollback"] + DOCS)
    assert gate.start_pattern(_open(gate), "fix", "r").ok        # restart is missing


def test_an_optional_step_with_no_tool_does_not_stop_a_pattern():
    gate = Gate(_policy(), tools=OPS + DOCS)                     # no wiki at all
    assert gate.start_pattern(_open(gate), "optional", "r").ok


def test_a_wildcard_is_resolved_against_what_the_host_has():
    """A required step that names a pattern can be done if some listed tool
    matches it, or if a prefix that may hold more tools could match it. If
    the host's lists are complete and nothing matches, it cannot."""
    nothing = Gate(_policy(), tools=OPS + DOCS)             # no wiki tools at all
    reply = nothing.start_pattern(_open(nothing), "any-wiki", "r")
    assert reply.code == "TOOLS_UNAVAILABLE"
    assert reply.error.facts["steps"][0]["tools"] == {"wiki__*": "missing"}

    has_one = Gate(_policy(), tools=OPS + DOCS + ["wiki__append"])
    assert has_one.start_pattern(_open(has_one), "any-wiki", "r").ok

    maybe = Gate(_policy(), tools=OPS + DOCS)
    maybe.operator.register_prefix("wiki", status="partial")   # may hold some
    assert maybe.start_pattern(_open(maybe), "any-wiki", "r").ok

    unchecked = Gate(_policy(), tools=UNCHECKED)
    assert unchecked.start_pattern(_open(unchecked), "any-wiki", "r").ok


def test_a_plan_is_held_to_the_same_rule():
    gate = Gate(_policy(), tools=OPS + DOCS)
    gate.operator.register_prefix("pager", status="unavailable")
    sid = _open(gate)
    token = gate.plan_schema(sid)["plan_token"]
    reply = gate.submit_plan(sid, [{"tools": ["pager__send"]}], "r",
                             plan_token=token)
    assert reply.code == "TOOLS_UNAVAILABLE" and "the plan" in reply.error.message


def test_the_plan_schema_offers_only_tools_that_can_be_reached():
    gate = Gate(_policy(), tools=OPS + DOCS)
    gate.operator.register_prefix("pager", ["pager__send"], status="unavailable")
    offered = gate.plan_schema(_open(gate))["schema"]["items"]["properties"][
        "tools"]["items"]["enum"]
    assert offered == sorted(OPS)


# ---- tools that change ---------------------------------------------------------

async def test_a_tool_that_goes_away_mid_session_is_an_ordinary_refusal():
    gate = Gate(_policy(), tools=OPS + DOCS)
    sid = _open(gate)
    eid = gate.start_pattern(sid, "fix", "r")["execution_id"]
    ctx = CallContext(eid, "r")
    await gate.finish_call(gate.begin_call("ops__status", {}, ctx), succeeded({}))
    gate.operator.register_prefix("ops", OPS, status="unavailable")
    assert gate.begin_call("ops__restart", {}, ctx).refusal.code == "TOOLS_UNAVAILABLE"
    # the model is not trapped: it can recount out
    assert gate.recount(eid, "the tools went away", "close", "r").ok


def test_registering_prefix_by_prefix_and_forgetting_one():
    gate = Gate(_policy(), tools=[])
    gate.operator.register_prefix("ops", OPS)
    gate.operator.register_prefix("docs", DOCS)
    assert gate.engine.prefixes == {"ops", "docs"}
    gate.operator.forget_prefix("docs")
    assert gate.engine.tool_state("docs__guide") == "no_source"
    with pytest.raises(HostError, match="does not belong"):
        gate.operator.register_prefix("ops", ["docs__guide"])
    with pytest.raises(HostError, match="status"):
        gate.operator.register_prefix("ops", OPS, status="sleepy")
    assert gate.engine.tool_state("ops__status") == "ok"         # left as it was


def test_register_tools_replaces_everything_as_before():
    gate = _gate()
    gate.operator.register_tools(["ops__status"])
    assert gate.engine.prefixes == {"ops"}
    assert gate.engine.tool_state("wiki__append") == "no_source"
