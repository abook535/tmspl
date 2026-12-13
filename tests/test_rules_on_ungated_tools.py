"""A rule on an open or a logged tool.

A rule is applied to a gated call only. An open or a logged tool is let
straight through, so `redact_result`, `hide_params` and everything else in
a rule did nothing for it, and nothing said so: the policy read as hiding a
value the model was shown. Such a policy now does not load.
"""

import pytest
import yaml
from pydantic import ValidationError

from tmspl.lint import lint_policy
from tmspl.load import parse_policy_text
from tmspl.model import Policy

BASE = """
classification:
  default: %s
  open: [%s]
  logged: [%s]
  blocked: [t__never]
tags:
  lookups: [t__free, t__work]
approvals:
  boss: {}
outbound: {allowlist: ["https://c.test"]}
http_checks:
  ok: {url: "https://c.test/v", expect: {path: verdict, equals: pass}}
patterns:
  - name: work
    steps:
      - {tools: [t__work, t__other], max_calls: 9}
rules:
"""


def text(rules: str, default="gated", open_="t__free", logged="t__noted") -> str:
    return BASE % (default, open_, logged) + rules


def load(rules: str, **kw) -> Policy:
    return Policy.model_validate(yaml.safe_load(text(rules, **kw)))


# Every field of a rule, each on its own.
FIELDS = {
    "redact_result": "redact_result: [secret]",
    "hide_params": "hide_params: [token]",
    "hide_errors": "hide_errors: true",
    "inject_args": "inject_args: {k: {tools: [t__work], path: id}}",
    "requires": "requires: [t__work]",
    "args": "args: {n: {at_most: 2}}",
    "approval": "approval: boss",
    "http_check": "http_check: {check: ok, gates: [t__other]}",
    "max_calls_per_execution": "max_calls_per_execution: 2",
    "max_calls_per_session": "max_calls_per_session: 2",
    "mutating": "mutating: true",
    "repeatable": "repeatable: true",
    "evidence_outdated_after": "mutating: true, evidence_outdated_after: [succeeded]",
}


def test_every_rule_field_is_tried_here():
    """A field added to a rule later must be tried here too."""
    from tmspl.model import ToolRule
    assert set(FIELDS) | {"or_approved_under"} == set(ToolRule.model_fields)


@pytest.mark.covers("D19.1")
@pytest.mark.parametrize("field", sorted(FIELDS))
@pytest.mark.parametrize("tool,cls", [("t__free", "open"), ("t__noted", "logged")])
def test_a_rule_on_an_open_or_logged_tool_does_not_load(field, tool, cls):
    with pytest.raises(ValidationError) as caught:
        load(f"  {tool}: {{{FIELDS[field]}}}\n")
    message = str(caught.value)
    assert f"the rule on {tool!r} sets {field}" in message
    assert f"classed {cls!r}" in message and "class the tool as gated" in message


@pytest.mark.covers("D19.1")
def test_the_error_names_everything_the_rule_sets():
    with pytest.raises(ValidationError, match="sets hide_params, redact_result, "
                                              "but 't__free' is classed 'open'"):
        load("  t__free: {redact_result: [secret], hide_params: [token]}\n")


@pytest.mark.covers("D19.1")
def test_it_is_refused_through_the_loader_too():
    with pytest.raises(Exception, match="classed 'open'"):
        parse_policy_text(text("  t__free: {redact_result: [secret]}\n"))


@pytest.mark.covers("D19.2")
def test_a_tool_open_by_default_or_by_a_wildcard_is_refused_the_same():
    with pytest.raises(ValidationError, match="'t__any' is classed 'logged'"):
        load("  t__any: {hide_params: [token]}\n", default="logged")
    with pytest.raises(ValidationError, match="'t__free' is classed 'open'"):
        load("  t__free: {hide_params: [token]}\n", open_='"t__f*"')


@pytest.mark.covers("D19.2")
def test_a_rule_on_a_tag_that_holds_an_open_tool_is_refused():
    with pytest.raises(ValidationError, match="'t__free' is classed 'open'"):
        load("  tag:lookups: {redact_result: [secret]}\n")


@pytest.mark.covers("D19.2")
def test_a_wildcard_rule_wholly_over_open_tools_is_refused():
    with pytest.raises(ValidationError, match="classed 'open'"):
        load('  "t__f*": {redact_result: [secret]}\n', open_='"t__f*"')


@pytest.mark.covers("D19.3")
def test_what_still_loads():
    load("  t__work: {redact_result: [secret], hide_params: [token]}\n")   # gated
    load("  t__free: {}\n  t__noted: {}\n")                 # a rule that sets nothing
    load("  t__never: {max_calls_per_session: 1}\n")         # blocked: never runs
    policy = load("  t__work: {mutating: true}\n")
    assert [f for f in lint_policy(policy)
            if f.code == "RULE_COVERS_UNGATED_TOOL"] == []


@pytest.mark.covers("D19.4")
def test_a_wildcard_rule_that_takes_in_an_open_tool_is_a_warning():
    """The rule is right for the gated tools it covers, so the policy loads;
    the linter names each tool the rule will not reach."""
    policy, findings = parse_policy_text(
        text('  "t__*": {redact_result: [secret]}\n'))
    found = [f for f in findings if f.code == "RULE_COVERS_UNGATED_TOOL"]
    assert [f.severity for f in found] == ["warning", "warning"]
    assert "'t__free', which is classed 'open'" in found[0].message
    assert "'t__noted', which is classed 'logged'" in found[1].message
    assert "redact_result" in found[0].message


@pytest.mark.covers("D19.4")
def test_a_wildcard_rule_over_gated_tools_only_is_not_warned_about():
    _, findings = parse_policy_text(text('  "t__w*": {redact_result: [secret]}\n'))
    assert [f for f in findings if f.code == "RULE_COVERS_UNGATED_TOOL"] == []
