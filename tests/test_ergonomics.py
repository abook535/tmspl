"""D3 ergonomics: the `requires` shorthands.

These tests are load-bearing in a way that is easy to miss. The shorthands are
normalised in a `mode="before"` validator, so they never appear in the model's
JSON schema — which means the D2 grammar guard CANNOT see them. Removing a
shorthand would silently break every policy using it and the guard would stay
green. These tests are the only thing standing there.

Every case asserts the shorthand produces a clause IDENTICAL to the verbose
form, because "shorthand" that means something subtly different is worse than
no shorthand at all.
"""

import pytest
import yaml

from tmspl.model import Policy, RequireClause


def _clause(spec) -> RequireClause:
    return RequireClause.model_validate(spec)


def _yaml_clause(text: str) -> RequireClause:
    return _clause(yaml.safe_load(text))


# --------------------------------------------------------------------------- #
# Bare string: existence                                                       #
# --------------------------------------------------------------------------- #

def test_bare_string_is_an_existence_clause():
    assert _clause("ops__get_status") == _clause(
        {"required_calls": ["ops__get_status"]})


def test_bare_string_in_a_real_step():
    pol = Policy.model_validate(yaml.safe_load("""
version: 2
classification: {default: gated}
patterns:
  - name: p
    steps:
      - name: look
        tools: [ops__get_status]
      - name: act
        tools: [ops__restart]
        requires:
          - ops__get_status
"""))
    clause = pol.pattern("p").steps[1].requires[0]
    assert clause.required_calls == ["ops__get_status"]
    assert clause.min_count == 1
    assert not clause.arg_binding and not clause.result_checks


def test_bare_string_accepts_a_tag_sigil():
    pol = Policy.model_validate(yaml.safe_load("""
version: 2
tags:
  reads: [ops__get_status, ops__list_alerts]
classification: {default: gated}
patterns:
  - name: p
    steps:
      - name: look
        tools: [ops__get_status]
      - name: act
        tools: [ops__restart]
        requires:
          - "tag:reads"
"""))
    assert pol.pattern("p").steps[1].requires[0].required_calls == [
        "ops__get_status", "ops__list_alerts"]


# --------------------------------------------------------------------------- #
# `required_call:` singular                                                    #
# --------------------------------------------------------------------------- #

def test_required_call_singular_matches_the_list_form():
    short = _yaml_clause("{required_call: ops__get_status, result_checks: "
                         "[{required_call_result_path: health, equals: degraded}]}")
    long = _yaml_clause("{required_calls: [ops__get_status], result_checks: "
                        "[{required_call_result_path: health, equals: degraded}]}")
    assert short == long


def test_required_call_and_required_calls_together_is_refused():
    with pytest.raises(Exception, match="not both"):
        _clause({"required_call": "a__b", "required_calls": ["a__c"]})


def test_one_line_matches_a_list_of_one_line():
    line = {"required_call_result_path": "health", "equals": "degraded"}
    assert _clause({"required_call": "a__b", "result_checks": line}) == _clause(
        {"required_call": "a__b", "result_checks": [line]})


# --------------------------------------------------------------------------- #
# An argument check has one spelling: a line of `arg_binding`                  #
# --------------------------------------------------------------------------- #

def test_bind_is_not_a_key():
    with pytest.raises(Exception, match="bind"):
        _clause({"required_call": "a__b", "bind": "service"})


def test_an_argument_check_describes_the_argument_and_the_returned_path():
    """describe() is what the LLM is shown on refusal."""
    clause = _yaml_clause("{required_call: ops__get_status, arg_binding: "
                          "[{required_call_result_path: name, gated_call_arg: service}]}")
    [line] = clause.arg_binding
    assert (line.required_call_result_path, line.gated_call_arg) == ("name", "service")
    assert "argument 'service'" in clause.describe() and "name" in clause.describe()


# --------------------------------------------------------------------------- #
# Every shape validates                                                        #
# --------------------------------------------------------------------------- #

def test_every_shape_validates():
    _yaml_clause("{required_calls: [a__b]}")
    _yaml_clause("{required_calls: [a__b], min_count: 3}")
    _yaml_clause("{required_call: a__b, result_checks: [{required_call_result_path: x}]}")
    _yaml_clause("{required_call: a__b, result_checks: [{required_call_result_path: x, equals: y}]}")
    _yaml_clause("{required_call: a__b, result_checks: [{required_call_result_path: x, has_item: y}]}")
    _yaml_clause("{required_call: a__b, arg_binding: [{required_call_result_path: x, gated_call_arg: y}], scope: session}")
    _yaml_clause("{required_call: 'tag:t', result_checks: [{required_call_result_path: x}]}")


def test_shorthand_does_not_bypass_clause_validation():
    """A shorthand must not become a hole in the shape rules: a binding line
    without the path it reads is still nonsense however it was spelled."""
    with pytest.raises(Exception, match="required_call_result_path"):
        _clause({"required_call": "a__b",
                 "arg_binding": {"gated_call_arg": "service"}})
    with pytest.raises(Exception, match="a line makes one comparison"):
        _clause({"required_call": "a__b", "result_checks": {
            "required_call_result_path": "x", "equals": 1, "has_item": 2}})


def test_an_empty_clause_is_still_refused():
    with pytest.raises(Exception, match="needs the earlier call"):
        _clause({})
