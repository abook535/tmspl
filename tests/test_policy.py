"""Policy DSL parsing, classification, and ad-hoc plan validation."""

from pathlib import Path

import pytest
import yaml

from tmspl.model import Policy, PolicyError, RequireClause, StepDef
from tmspl.lint import lint_policy
from tmspl.load import load_policy

ROOT = Path(__file__).resolve().parent.parent


def test_sampler_policy_is_valid_and_lints_clean():
    pol = load_policy(ROOT / "examples" / "policy.sampler.yaml")
    assert lint_policy(pol) == []                         # loads + coherent
    assert {p.name for p in pol.patterns} >= {
        "read-only-survey", "diagnose-then-remediate", "diagnose-approve-fix",
        "corroborate-then-record"}
    assert pol.tags["triage_reads"]                      # tags
    assert pol.classification.classify("ops__delete_x") == "blocked"
    r = pol.rules["ops__check_approval"]
    assert r.repeatable and "approval_id" in r.inject_args   # vault inject
    assert pol.rules["ops__create_incident"].redact_result[0].alias == "snow"
    assert pol.approvals["change-approval"].max_actions == 4 and pol.wait.enabled
    assert pol.pattern("diagnose-declare-fix").block_at(1) == ("change-approval", 1, 1)
    by = {l.name: l for l in pol.linkages}               # both linkage kinds
    assert by["mirror-open-to-audit"].call.mcp == "audit__open_record"
    assert by["mirror-recount-to-collector"].call.http.method == "POST"
    assert by["mirror-open-to-audit"].map["external_id"] == "result.gate_session_id"


def test_shipped_example_policy_is_valid():
    pol = load_policy(ROOT / "examples" / "policy.example.yaml")
    assert pol.pattern("diagnose-then-remediate") is not None
    assert pol.classification.classify("ops__delete_volume") == "blocked"
    assert pol.classification.classify("ops__drop_table") == "blocked"
    assert pol.classification.classify("ops__ping") == "open"
    assert pol.classification.classify("ops__get_docs_page") == "logged"
    assert pol.classification.classify("ops__restart_service") == "gated"
    assert pol.rules["ops__restart_service"].mutating is True
    assert pol.loop_guard.max_repeat_identical == 1
    assert pol.classification.hide_blocked is False
    assert pol.pattern("diagnose-approve-fix") is not None
    assert pol.approvals["change-approval"].expires == 3600
    declared = pol.pattern("diagnose-declare-fix")
    assert [s.approval for s in declared.steps] == [None, "change-approval", None]
    # the four-phase shape pattern, with its encoded min_calls
    shape = pol.pattern("gather-checkpoint-remediate-close")
    assert shape is not None
    assert [(s.name, s.min_calls) for s in shape.steps] == [
        ("gather", 1), ("checkpoint", 1), ("remediate", 0), ("close", 0)]


def test_classification_precedence_blocked_wins(test_policy):
    assert test_policy.classification.classify("toy__delete_volume") == "blocked"
    assert test_policy.classification.classify("toy__get_status") == "gated"


def test_step_max_below_min_rejected():
    with pytest.raises(Exception):
        StepDef.model_validate({"tools": ["t"], "min_calls": 3, "max_calls": 1})


def test_require_clause_shapes():
    # an argument check needs a returned path
    with pytest.raises(Exception):
        RequireClause.model_validate({"tools": ["t"], "arg_to_match_return": "service"})
    # equals and contains are mutually exclusive
    with pytest.raises(Exception):
        RequireClause.model_validate({"tools": ["t"], "return": {
            "path": "p", "equals": "a", "contains": "b"}})
    # equals/contains need a path
    with pytest.raises(Exception):
        RequireClause.model_validate({"tools": ["t"], "return": {"equals": "a"}})
    ok = RequireClause.model_validate({"tools": ["t"], "return": {"path": "p"},
                                       "arg_to_match_return": "service",
                                       "min_count": 1})
    assert "observed" in ok.describe()


def test_duplicate_pattern_names_rejected():
    with pytest.raises(Exception):
        Policy.model_validate({
            "patterns": [
                {"name": "p", "steps": [{"tools": ["a"]}]},
                {"name": "p", "steps": [{"tools": ["b"]}]},
            ]
        })


def test_unknown_policy_keys_rejected():
    with pytest.raises(Exception):
        Policy.model_validate({"patterns": [], "tool_rules": {}})


def test_validate_plan_happy_path(test_policy):
    pattern = test_policy.validate_plan([
        {"tools": ["toy__get_status"], "name": "look"},
        {"tools": ["toy__restart_service"], "max_calls": 1},
    ])
    assert pattern.name == "adhoc"
    assert len(pattern.steps) == 2
    assert pattern.steps[0].min_calls == 1  # default


def test_validate_plan_rejects_blocked_tool(test_policy):
    # Whether a tool is blocked is checked by the checks every pattern gets;
    # lint_plan is validate_plan plus those.
    from tmspl.lint import lint_plan
    with pytest.raises(PolicyError, match="blocked"):
        lint_plan(test_policy, [{"tools": ["toy__delete_volume"]}])


def test_a_plan_may_not_state_its_own_requirements(test_policy):
    with pytest.raises(PolicyError, match="may not"):
        test_policy.validate_plan([
            {"tools": ["toy__restart_service"],
             "requires": [{"tools": ["toy__get_status"]}]}])


def test_validate_plan_rejects_disallowed_tool(test_policy):
    with pytest.raises(PolicyError, match="outside"):
        test_policy.validate_plan([{"tools": ["other__thing"]}])


def test_validate_plan_rejects_too_many_steps(test_policy):
    steps = [{"tools": ["toy__get_status"]}] * 6  # max_steps: 5
    with pytest.raises(PolicyError, match="at most 5"):
        test_policy.validate_plan(steps)


def test_validate_plan_rejects_bad_schema(test_policy):
    with pytest.raises(PolicyError, match="schema invalid"):
        test_policy.validate_plan([{"tools": [], "bogus_key": 1}])


def test_validate_plan_rejects_when_disabled(test_policy):
    pol = Policy.model_validate({
        **yaml.safe_load("{}"),
        "patterns": [{"name": "only", "steps": [{"tools": ["x__y"]}]}],
        "adhoc_plans": {"enabled": False},
    })
    with pytest.raises(PolicyError, match="disabled"):
        pol.validate_plan([{"tools": ["x__y"]}])
