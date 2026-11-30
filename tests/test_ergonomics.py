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
    assert _clause("ops__get_status") == _clause({"tools": ["ops__get_status"]})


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
    assert clause.tools == ["ops__get_status"]
    assert clause.min_count == 1 and clause.path is None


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
    assert pol.pattern("p").steps[1].requires[0].tools == [
        "ops__get_status", "ops__list_alerts"]


# --------------------------------------------------------------------------- #
# `tool:` singular                                                             #
# --------------------------------------------------------------------------- #

def test_tool_singular_matches_the_verbose_form():
    short = _yaml_clause("{tool: ops__get_status, return: {path: health, equals: degraded}}")
    long = _yaml_clause("{tools: [ops__get_status], return: {path: health, equals: degraded}}")
    assert short == long


def test_tool_and_tools_together_is_refused():
    with pytest.raises(Exception, match="not both"):
        _clause({"tool": "a__b", "tools": ["a__c"]})


# --------------------------------------------------------------------------- #
# An argument check has one spelling: `return:` + `arg_to_match_return`        #
# --------------------------------------------------------------------------- #

def test_bind_is_not_a_key():
    with pytest.raises(Exception, match="bind"):
        _clause({"tool": "a__b", "bind": "service"})


def test_an_argument_check_describes_the_argument_and_the_returned_path():
    """describe() is what the LLM is shown on refusal."""
    clause = _yaml_clause("{tool: ops__get_status, return: {path: name}, "
                          "arg_to_match_return: service}")
    assert (clause.path, clause.arg_to_match_return) == ("name", "service")
    assert "argument 'service'" in clause.describe() and "'name'" in clause.describe()


# --------------------------------------------------------------------------- #
# The verbose form is untouched                                                #
# --------------------------------------------------------------------------- #

def test_every_verbose_shape_still_validates():
    _yaml_clause("{tools: [a__b]}")
    _yaml_clause("{tools: [a__b], min_count: 3}")
    _yaml_clause("{tools: [a__b], return: {path: x}}")
    _yaml_clause("{tools: [a__b], return: {path: x, equals: y}}")
    _yaml_clause("{tools: [a__b], return: {path: x, contains: y}}")
    _yaml_clause("{tools: [a__b], return: {path: x}, arg_to_match_return: y, scope: session}")
    _yaml_clause("{tags: [t], return: {path: x}}")


def test_shorthand_does_not_bypass_clause_validation():
    """A shorthand must not become a hole in the shape rules — an argument
    check without a returned path is still nonsense however it was spelled."""
    with pytest.raises(Exception, match="also needs 'return:'"):
        _clause({"tool": "a__b", "arg_to_match_return": "service"})
    with pytest.raises(Exception, match="not both"):
        _clause({"tool": "a__b", "return": {"path": "x", "equals": 1, "contains": 2}})


def test_an_empty_clause_is_still_refused():
    with pytest.raises(Exception, match="at least one tool"):
        _clause({})
