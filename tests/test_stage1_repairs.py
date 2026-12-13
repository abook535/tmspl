"""Stage 1 of the open-issues work plan: small repairs, each with a test that
fails on the code as it was before.

  - a refusal says which step or rule refused, as data (issue 8)
  - every shipped example policy loads and lints (nothing loaded policy.yaml)
  - a hiding rule ending in a wildcard hides (code review F6)
  - an alias on a list of records can be turned back (F6)
  - JSON policy text is read as JSON (F15)
  - a hidden value injected into a tool that is not redacted for it is
    flagged (issue 9)
"""

import json
from pathlib import Path

import pytest
import yaml

from memory_under_test import Recorder
from tmspl.engine import _locations, _replace_path, strip_paths
from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.lint import lint_policy
from tmspl.load import load_policy, parse_policy_text
from tmspl.model import Policy

ROOT = Path(__file__).resolve().parent.parent


def _policy(text: str) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


@pytest.fixture
def memory():
    store = Recorder()
    yield store


def _begin(gate, pattern="work"):
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, pattern, "r")["execution_id"]
    return sid, CallContext(eid, "r")


async def _ok(gate, ctx, tool, result=None, **args):
    begun = gate.begin_call(tool, args, ctx)
    assert begun.refusal is None, begun.refusal
    if begun.answer is not None:
        return begun.answer
    return await gate.finish_call(begun, succeeded(result or {"ok": True}))


# ---- every shipped example ---------------------------------------------------

EXAMPLES = sorted(p for p in (ROOT / "examples").glob("*.yaml"))


def test_there_are_examples_to_check():
    assert len(EXAMPLES) >= 4


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_every_shipped_example_policy_loads_and_lints_clean(path, monkeypatch):
    monkeypatch.setenv("OBS_TOKEN", "x")
    policy = load_policy(path)
    assert [f for f in lint_policy(policy) if f.severity == "error"] == []


# ---- a refusal says what refused it ------------------------------------------

SOURCES = """
classification: {default: gated}
patterns:
  - name: work
    steps:
      - {name: look, tools: [t__look], max_calls: 1}
      - name: act
        tools: [t__act, t__other]
        requires: [{required_call: t__look, arg_binding: [{required_call_result_path: id, gated_call_arg: id}]}]
rules:
  t__act:
    max_calls_per_execution: 1
    requires: [{required_call: t__look, result_checks: [{required_call_result_path: kind, equals: safe}]}]
  t__other: {max_calls_per_session: 1}
loop_guard: {max_calls_per_execution: 4, max_repeat_identical: 5}
"""


async def test_an_unmet_step_requirement_names_the_step(memory):
    gate = Gate(_policy(SOURCES), memory, tools=UNCHECKED)
    _, ctx = _begin(gate)
    await _ok(gate, ctx, "t__look", {"id": 1, "kind": "safe"})
    refusal = gate.begin_call("t__act", {"id": 2}, ctx).refusal
    assert refusal.code == "PREREQ_UNMET"
    assert refusal.facts["source"] == {
        "kind": "step", "pattern": "work", "step": "act", "index": 2}


async def test_an_unmet_rule_requirement_names_the_rule(memory):
    gate = Gate(_policy(SOURCES), memory, tools=UNCHECKED)
    _, ctx = _begin(gate)
    await _ok(gate, ctx, "t__look", {"id": 1, "kind": "risky"})
    refusal = gate.begin_call("t__act", {"id": 1}, ctx).refusal
    assert refusal.code == "PREREQ_UNMET"
    assert refusal.facts["source"] == {"kind": "rule", "rule": "t__act"}


async def test_each_kind_of_limit_names_where_it_was_set(memory):
    gate = Gate(_policy(SOURCES), memory, tools=UNCHECKED)
    sid, ctx = _begin(gate)
    await _ok(gate, ctx, "t__look", {"id": 1, "kind": "safe"})

    step = gate.begin_call("t__look", {"again": True}, ctx).refusal
    assert step.code == "STEP_EXHAUSTED"
    assert step.facts["source"] == {"kind": "step", "pattern": "work",
                                    "step": "look", "index": 1,
                                    "limit": "max_calls"}

    await _ok(gate, ctx, "t__act", id=1)
    rule = gate.begin_call("t__act", {"id": 1, "n": 2}, ctx).refusal
    assert rule.code == "RULE_LIMIT"
    assert rule.facts["source"] == {"kind": "rule", "rule": "t__act",
                                    "limit": "max_calls_per_execution"}

    await _ok(gate, ctx, "t__other", id=1)
    session_cap = gate.begin_call("t__other", {"id": 1, "n": 2}, ctx).refusal
    assert session_cap.facts["source"] == {"kind": "rule", "rule": "t__other",
                                           "limit": "max_calls_per_session"}


async def test_the_loop_guard_names_itself(memory):
    gate = Gate(_policy(SOURCES.replace("max_calls: 1}", "max_calls: 9}")
                               .replace("max_calls_per_execution: 4",
                                        "max_calls_per_execution: 2")), memory,
                tools=UNCHECKED)
    _, ctx = _begin(gate)
    await _ok(gate, ctx, "t__look", {"id": 1, "kind": "safe"}, n=1)
    await _ok(gate, ctx, "t__look", {"id": 1, "kind": "safe"}, n=2)
    refusal = gate.begin_call("t__look", {"n": 3}, ctx).refusal
    assert refusal.code == "LOOP_BUDGET"
    assert refusal.facts["source"] == {"kind": "loop_guard",
                                       "limit": "max_calls_per_execution"}


# ---- one path walker (F6) ----------------------------------------------------

RECORDS = {"items": [{"id": "a1", "name": "x"}, {"id": "b2", "name": "y"}],
           "meta": {"token": "s3cret", "page": 1}}


def test_a_hiding_path_ending_in_a_wildcard_removes_everything_under_it():
    assert strip_paths(RECORDS, ["items.*"]) == {"items": [], "meta": RECORDS["meta"]}
    assert strip_paths(RECORDS, ["meta.*"]) == {"items": RECORDS["items"], "meta": {}}
    assert strip_paths(RECORDS, ["*"]) == {}


def test_hiding_does_not_change_the_original():
    before = json.dumps(RECORDS, sort_keys=True)
    strip_paths(RECORDS, ["items.*", "meta.token"])
    assert json.dumps(RECORDS, sort_keys=True) == before


@pytest.mark.parametrize("path,left", [
    ("items.id", [{"name": "x"}, {"name": "y"}]),          # bare key over records
    ("items.*.id", [{"name": "x"}, {"name": "y"}]),
    ("items.0", [{"id": "b2", "name": "y"}]),
    ("items.0.id", [{"name": "x"}, {"id": "b2", "name": "y"}]),
])
def test_the_other_path_forms_still_hide_what_they_did(path, left):
    assert strip_paths(RECORDS, [path])["items"] == left


EXPECTED_LOCATIONS = {
    "items.id": ["a1", "b2"],
    "items.*.id": ["a1", "b2"],
    "items.*": [{"id": "a1", "name": "x"}, {"id": "b2", "name": "y"}],
    "meta.token": ["s3cret"],
    "meta.*": ["s3cret", 1],
    "items.1.name": ["y"],
    "nope.x": [],
    "items.9": [],
}


@pytest.mark.parametrize("path", sorted(EXPECTED_LOCATIONS))
def test_hiding_replacing_and_finding_agree_on_every_path_form(path):
    """Checked against values written out here, not against each other: a
    walker that found nothing at all would otherwise agree with itself."""
    expected = EXPECTED_LOCATIONS[path]
    assert [c[k] for c, k in _locations(RECORDS, path)] == expected
    copy = json.loads(json.dumps(RECORDS))
    seen = []
    _replace_path(copy, path, lambda v: seen.append(v) or "X")
    assert seen == expected


ALIASES = """
classification: {default: gated}
patterns:
  - name: work
    steps:
      - {name: list, tools: [t__list]}
      - {name: use, tools: [t__use], max_calls: 5}
rules:
  t__list:
    redact_result: [{path: items.id, alias: item, redeem_at: [t__use.id]}]
"""


async def test_an_alias_on_a_list_of_records_can_be_turned_back(memory):
    """The model is shown a token for each record's id. When it passes a
    token to a later tool, that tool must receive the real id."""
    gate = Gate(_policy(ALIASES), memory, tools=UNCHECKED)
    _, ctx = _begin(gate)
    listed = await _ok(gate, ctx, "t__list", RECORDS)
    tokens = [item["id"] for item in listed.result["items"]]
    assert all(t.startswith("item-") for t in tokens)
    # (not "a1 is nowhere in the text": a token's random part may hold it)
    assert not {"a1", "b2"} & set(tokens)

    for token, real in zip(tokens, ["a1", "b2"]):
        begun = gate.begin_call("t__use", {"id": token}, ctx)
        assert begun.arguments == {"id": real}
        await gate.finish_call(begun, succeeded({}))


# ---- JSON policy text (F15) --------------------------------------------------

def test_json_policy_text_means_what_the_same_json_file_means(tmp_path):
    text = json.dumps({
        "classification": {"default": "gated"},
        "patterns": [{"name": "p", "steps": [{"name": "s", "tools": ["t__a"]}]}],
        "rules": {"t__a": {"requires": [
            {"required_call": "t__a", "result_checks": [
                {"required_call_result_path": "n", "equals": 1000.0}]}]}},
    }).replace("1000.0", "1e3")
    assert "1e3" in text
    from_text, _ = parse_policy_text(text)
    file = tmp_path / "policy.json"
    file.write_text(text)
    from_file = load_policy(file)
    clause = from_text.rules["t__a"].requires[0]
    [line] = clause.result_checks
    assert line.equals == 1000.0 and not isinstance(line.equals, str)
    assert from_text.model_dump() == from_file.model_dump()


def test_yaml_policy_text_still_loads():
    policy, _ = parse_policy_text(
        "classification: {default: gated}\n"
        "patterns:\n  - {name: p, steps: [{name: s, tools: [t__a]}]}\n")
    assert policy.patterns[0].name == "p"


# ---- a hidden value injected into an unredacted tool (issue 9) ---------------

ECHO = """
classification: {default: gated}
patterns:
  - name: work
    steps:
      - {name: ask, tools: [a__request]}
      - {name: check, tools: [a__check]}
rules:
  a__request: {redact_result: [uuid]}
  a__check:
    %s
    inject_args:
      uuid: {tools: [a__request], path: uuid}
"""


def _codes(policy) -> list[str]:
    return [f.code for f in lint_policy(policy)]


def test_the_linter_warns_when_a_hidden_value_may_be_echoed_back():
    findings = [f for f in lint_policy(_policy(ECHO % "repeatable: true"))
                if f.code == "INJECTED_SECRET_MAY_ECHO"]
    assert len(findings) == 1 and findings[0].severity == "warning"
    assert "a__check" in findings[0].message


def test_no_warning_once_the_receiving_tool_is_redacted_for_it():
    assert "INJECTED_SECRET_MAY_ECHO" not in _codes(
        _policy(ECHO % "redact_result: [uuid]"))


def test_no_warning_when_the_injected_value_was_never_hidden():
    text = (ECHO % "repeatable: true").replace(
        "a__request: {redact_result: [uuid]}", "a__request: {repeatable: true}")
    assert "INJECTED_SECRET_MAY_ECHO" not in _codes(_policy(text))


def test_the_shipped_color_status_policy_has_no_such_warning():
    assert "INJECTED_SECRET_MAY_ECHO" not in _codes(
        load_policy(ROOT / "examples" / "policy.yaml"))
