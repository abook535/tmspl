"""Tag definitions (Policy.tags) and tag references in steps / requires /
ad-hoc plans. Tags are reusable named sets of tool patterns; references are
expanded INTO `tools` at load time, so everything downstream is unchanged."""

import pytest
import yaml

from tmspl.model import Policy, PolicyError


def _policy(text: str) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))


TAGGED = """
version: 1
tags:
  diagnostics: [svc__get_red_status, svc__get_green_status, svc__get_blue_status]
  fixes: [svc__fix_red, svc__fix_green, svc__fix_blue]
classification:
  default: gated
patterns:
  - name: diagnose-then-fix
    steps:
      - name: diagnose
        tags: [diagnostics]
        min_calls: 1
      - name: fix
        tags: [fixes]
        min_calls: 0
        requires:
          - tags: [diagnostics]
            return:
              path: group
            arg_to_match_return: group
"""


def test_tags_expand_into_step_tools():
    pol = _policy(TAGGED)
    diagnose, fix = pol.pattern("diagnose-then-fix").steps
    assert diagnose.tools == [
        "svc__get_red_status", "svc__get_green_status", "svc__get_blue_status"]
    assert diagnose.tags == ["diagnostics"]          # original ref kept for display
    assert diagnose.matches("svc__get_blue_status")  # behaves like an explicit list
    assert fix.tools == ["svc__fix_red", "svc__fix_green", "svc__fix_blue"]


def test_tags_expand_inside_requires():
    pol = _policy(TAGGED)
    fix = pol.pattern("diagnose-then-fix").steps[1]
    clause = fix.requires[0]
    assert clause.tools == [
        "svc__get_red_status", "svc__get_green_status", "svc__get_blue_status"]


def test_explicit_tools_and_tags_merge_dedup():
    pol = _policy("""
version: 1
tags:
  reads: [svc__get_status, svc__list_alerts]
patterns:
  - name: p
    steps:
      - name: s
        tools: [svc__get_status, svc__read_logs]
        tags: [reads]
""")
    step = pol.pattern("p").steps[0]
    # explicit first, then tag members, get_status not duplicated
    assert step.tools == ["svc__get_status", "svc__read_logs", "svc__list_alerts"]


def test_render_surfaces_the_tag_name():
    pol = _policy(TAGGED)
    rendered = pol.pattern("diagnose-then-fix").render()
    assert rendered["steps"][0]["tags"] == ["diagnostics"]


def test_unknown_tag_reference_rejected():
    with pytest.raises(Exception) as exc:
        _policy("""
version: 1
patterns:
  - name: p
    steps:
      - {name: s, tags: [nope]}
""")
    assert "nope" in str(exc.value)


def test_tag_with_no_tools_rejected():
    with pytest.raises(Exception) as exc:
        _policy("""
version: 1
tags:
  empty: []
patterns:
  - name: p
    steps:
      - {name: s, tools: [svc__x]}
""")
    assert "empty" in str(exc.value)


def test_step_needs_tools_or_tags():
    with pytest.raises(Exception):
        _policy("""
version: 1
patterns:
  - name: p
    steps:
      - {name: s, min_calls: 1}
""")


ADHOC = """
version: 1
tags:
  reads: [toy__get_status, toy__list_alerts]
classification:
  default: gated
adhoc_plans:
  enabled: true
  allowed_tools: [toy__*]
  max_steps: 5
"""


def test_adhoc_plan_can_reference_tags():
    pol = _policy(ADHOC)
    pattern = pol.validate_plan([{"name": "s", "tags": ["reads"], "min_calls": 1}])
    assert pattern.steps[0].tools == ["toy__get_status", "toy__list_alerts"]


def test_adhoc_plan_unknown_tag_rejected():
    pol = _policy(ADHOC)
    with pytest.raises(PolicyError) as exc:
        pol.validate_plan([{"name": "s", "tags": ["missing"]}])
    assert "missing" in str(exc.value)


# --------------------------------------------------------------------------- #
# D3: a `tag:<name>` reference works ANYWHERE a tool pattern does              #
#                                                                              #
# Before D3 a tag could only be referenced through a sibling `tags:` field,    #
# which exists in steps / requires / ad-hoc plans and nowhere else. Sections    #
# holding a bare list of patterns had no way to say "the same set" and had to   #
# repeat it — the readability tax D3 set out to remove.                        #
# --------------------------------------------------------------------------- #

SIGILS = """
version: 2
tags:
  reads: [ops__get_status, ops__list_alerts]
  writes: [ops__restart, ops__scale]
  destructive: [ops__delete_volume]
classification:
  default: gated
  open: ["tag:reads", ops__ping]
  blocked: ["tag:destructive"]
adhoc_plans:
  enabled: true
  allowed_tools: ["tag:reads"]
rules:
  "tag:writes":
    max_calls_per_session: 2
    mutating: true
"""


def test_tag_sigil_expands_in_classification_lists():
    pol = _policy(SIGILS)
    assert pol.classification.open == [
        "ops__get_status", "ops__list_alerts", "ops__ping"]
    assert pol.classification.blocked == ["ops__delete_volume"]
    # and it is the CLASSIFIER, not just the list, that changed
    assert pol.classification.classify("ops__get_status") == "open"
    assert pol.classification.classify("ops__delete_volume") == "blocked"


def test_tag_sigil_expands_in_adhoc_allowed_tools():
    pol = _policy(SIGILS)
    assert pol.adhoc_plans.allowed_tools == ["ops__get_status", "ops__list_alerts"]


def test_tag_sigil_as_a_rules_key_fans_the_rule_out():
    pol = _policy(SIGILS)
    assert set(pol.rules) == {"ops__restart", "ops__scale"}
    for tool in ("ops__restart", "ops__scale"):
        matched = pol.rules_for(tool)
        assert len(matched) == 1
        assert matched[0][1].max_calls_per_session == 2
        assert matched[0][1].mutating is True


def test_fanned_out_rules_are_independent_objects():
    """Each expansion gets its own copy, so resolving clause tool lists on one
    cannot be seen through an alias on another."""
    pol = _policy(SIGILS)
    pol.rules["ops__restart"].max_calls_per_session = 99
    assert pol.rules["ops__scale"].max_calls_per_session == 2


def test_tag_sigil_works_inside_a_step_tools_list():
    pol = _policy(SIGILS + """
patterns:
  - name: p
    steps:
      - name: look
        tools: ["tag:reads", ops__extra]
""")
    assert pol.pattern("p").steps[0].tools == [
        "ops__get_status", "ops__list_alerts", "ops__extra"]


def test_undefined_tag_sigil_names_the_section_and_the_known_tags():
    with pytest.raises(Exception) as exc:
        _policy("""
version: 2
tags:
  reads: [ops__get_status]
classification:
  default: gated
  open: ["tag:nope"]
""")
    message = str(exc.value)
    assert "nope" in message and "classification.open" in message
    assert "reads" in message           # tells you what IS defined


def test_two_rules_landing_on_one_tool_is_refused_not_guessed():
    """Overlap via fnmatch is fine (rules_for applies them all); two
    definitions for the IDENTICAL key have no unambiguous combination."""
    with pytest.raises(Exception) as exc:
        _policy("""
version: 2
tags:
  writes: [ops__restart]
classification:
  default: gated
rules:
  "tag:writes":
    max_calls_per_session: 2
  ops__restart:
    max_calls_per_session: 5
""")
    assert "merge" in str(exc.value)


def test_overlapping_fnmatch_rules_still_both_apply():
    pol = _policy("""
version: 2
tags:
  writes: [ops__restart]
classification:
  default: gated
rules:
  "tag:writes":
    max_calls_per_session: 2
  "ops__*":
    mutating: true
""")
    assert len(pol.rules_for("ops__restart")) == 2


def test_a_policy_using_no_sigils_is_completely_unaffected():
    """The whole feature is opt-in: nothing about an existing policy changes."""
    pol = _policy(TAGGED)
    assert pol.classification.open == []
    assert pol.pattern("diagnose-then-fix").steps[0].tools == [
        "svc__get_red_status", "svc__get_green_status", "svc__get_blue_status"]
