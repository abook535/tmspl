"""Static coherence linting (lint_policy) — patterns that conflict with
classification, global rules, or the loop budget are caught BEFORE load, and
load_policy fails closed on any error-severity finding."""

from pathlib import Path

import pytest
import yaml

from tmspl.model import Policy, PolicyError
from tmspl.lint import lint_policy
from tmspl.load import load_policy

ROOT = Path(__file__).resolve().parent.parent


def _pol(text: str) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


def _codes(text: str, severity: str) -> set[str]:
    return {f.code for f in lint_policy(_pol(text)) if f.severity == severity}


def test_shipped_example_lints_clean():
    # load_policy runs the linter; a clean load proves zero error findings.
    pol = load_policy(ROOT / "examples" / "policy.example.yaml")
    assert [f for f in lint_policy(pol) if f.severity == "error"] == []


@pytest.mark.covers("D12.1")
def test_min_calls_exceeding_a_rule_is_an_error():
    errs = _codes("""
classification: {default: gated}
patterns:
  - name: p
    steps:
      - {name: s, tools: [t__fix], min_calls: 2}
rules:
  t__fix: {max_calls_per_execution: 1}
""", "error")
    assert "min-calls-exceeds-rule" in errs


def test_multi_tool_step_with_an_uncapped_option_is_satisfiable():
    # min_calls=2 with one capped + one UNCAPPED tool can still be met.
    errs = _codes("""
classification: {default: gated}
patterns:
  - name: p
    steps:
      - {name: s, tools: [t__a, t__b], min_calls: 2}
rules:
  t__a: {max_calls_per_execution: 1}
""", "error")
    assert "min-calls-exceeds-rule" not in errs


def test_blocked_tool_in_a_pattern_is_an_error():
    errs = _codes("""
classification: {default: gated, blocked: [t__delete_*]}
patterns:
  - name: p
    steps:
      - {name: s, tools: [t__delete_db], min_calls: 1}
""", "error")
    assert "blocked-in-pattern" in errs


def test_ungated_tool_in_a_pattern_is_an_error():
    errs = _codes("""
classification: {default: gated, logged: [t__list]}
patterns:
  - name: p
    steps:
      - {name: s, tools: [t__list], min_calls: 1}
""", "error")
    assert "ungated-in-pattern" in errs


def test_pattern_exceeding_loop_budget_is_an_error():
    errs = _codes("""
classification: {default: gated}
loop_guard: {max_calls_per_execution: 2}
patterns:
  - name: p
    steps:
      - {name: a, tools: [t__x], min_calls: 2}
      - {name: b, tools: [t__y], min_calls: 2}
""", "error")
    assert "pattern-exceeds-budget" in errs


@pytest.mark.covers("D12.1")
def test_load_policy_fails_closed_on_lint_error(tmp_path):
    (tmp_path / "policy.yaml").write_text("""
classification: {default: gated}
patterns:
  - name: p
    steps:
      - {name: s, tools: [t__fix], min_calls: 2}
rules:
  t__fix: {max_calls_per_execution: 1}
""")
    with pytest.raises(PolicyError, match="lint failed"):
        load_policy(tmp_path / "policy.yaml")
