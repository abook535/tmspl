"""Splitting a policy across multiple files: directory merge, `includes`,
conflict detection, and cross-file uniqueness."""

import pytest

import tmspl.model as policy
from tmspl.model import PolicyError
from tmspl.load import load_policy

BASE = """
version: 1
classification:
  default: gated
  open: ["ops__ping"]
loop_guard:
  max_repeat_identical: 2
"""

RULES = """
classification:
  blocked: ["ops__delete_*"]
rules:
  ops__restart_service:
    mutating: true
"""

PATTERN_A = """
patterns:
  - name: alpha
    steps:
      - {name: s, tools: [ops__get_status], min_calls: 1}
"""

PATTERN_B = """
patterns:
  - name: beta
    steps:
      - {name: s, tools: [ops__list_alerts], min_calls: 1}
"""


def write(dir_path, name, text):
    p = dir_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_directory_merge(tmp_path):
    write(tmp_path, "00-base.yaml", BASE)
    write(tmp_path, "10-rules.yaml", RULES)
    write(tmp_path, "20-alpha.yaml", PATTERN_A)
    write(tmp_path, "21-beta.yaml", PATTERN_B)

    pol = load_policy(tmp_path)
    assert {p.name for p in pol.patterns} == {"alpha", "beta"}
    # scalars / blocks from different files all present
    assert pol.loop_guard.max_repeat_identical == 2
    assert pol.rules["ops__restart_service"].mutating is True
    # classification lists from base + rules are unioned
    assert pol.classification.classify("ops__ping") == "open"
    assert pol.classification.classify("ops__delete_x") == "blocked"


def test_includes_with_globs(tmp_path):
    write(tmp_path, "base.yaml", BASE)
    write(tmp_path, "patterns/alpha.yaml", PATTERN_A)
    write(tmp_path, "patterns/beta.yaml", PATTERN_B)
    root = write(tmp_path, "policy.yaml",
                 "includes: [base.yaml, 'patterns/*.yaml']\n")

    pol = load_policy(root)
    assert {p.name for p in pol.patterns} == {"alpha", "beta"}
    assert pol.loop_guard.max_repeat_identical == 2


def test_conflicting_scalar_is_an_error(tmp_path):
    write(tmp_path, "a.yaml", "loop_guard: {max_repeat_identical: 1}\n")
    write(tmp_path, "b.yaml", "loop_guard: {max_repeat_identical: 5}\n")
    with pytest.raises(PolicyError, match="conflicting policy values"):
        load_policy(tmp_path)


def test_equal_scalar_across_files_is_fine(tmp_path):
    write(tmp_path, "a.yaml", "version: 1\n" + PATTERN_A)
    write(tmp_path, "b.yaml", "version: 1\n" + PATTERN_B)
    pol = load_policy(tmp_path)
    # The merge agreed on `version: 1` (a disagreement raises — see the test
    # above); D2 then migrates the merged whole up to the current schema.
    assert pol.version == policy.SCHEMA_VERSION
    assert len(pol.patterns) == 2


def test_duplicate_pattern_name_across_files_rejected(tmp_path):
    write(tmp_path, "a.yaml", PATTERN_A)
    write(tmp_path, "b.yaml", PATTERN_A)  # same pattern name 'alpha' twice
    with pytest.raises(PolicyError, match="duplicate pattern names"):
        load_policy(tmp_path)


def test_includes_are_cycle_safe(tmp_path):
    write(tmp_path, "a.yaml", "includes: [b.yaml]\n" + PATTERN_A)
    write(tmp_path, "b.yaml", "includes: [a.yaml]\n" + PATTERN_B)
    pol = load_policy(tmp_path / "a.yaml")
    assert {p.name for p in pol.patterns} == {"alpha", "beta"}


def test_missing_include_is_an_error(tmp_path):
    root = write(tmp_path, "policy.yaml", "includes: ['nope/*.yaml']\n")
    with pytest.raises(PolicyError, match="matched no files"):
        load_policy(root)


def test_single_file_still_works(tmp_path):
    root = write(tmp_path, "policy.yaml", BASE + PATTERN_A)
    pol = load_policy(root)
    assert pol.pattern("alpha") is not None
    assert pol.loop_guard.max_repeat_identical == 2


TAGS_FILE = """
tags:
  diagnostics: [ops__get_status, ops__list_alerts]
"""

PATTERN_USING_TAG = """
patterns:
  - name: tagged
    steps:
      - {name: s, tools: ["tag:diagnostics"], min_calls: 1}
"""


def test_tag_defined_after_its_use_still_resolves(tmp_path):
    # Directory load is alphabetical: the pattern file (10-) loads BEFORE the
    # tags file (90-), so the tag is REFERENCED before it is DEFINED. Because
    # resolution runs on the merged whole, it must still resolve.
    write(tmp_path, "10-pattern.yaml", PATTERN_USING_TAG)
    write(tmp_path, "90-tags.yaml", TAGS_FILE)
    pol = load_policy(tmp_path)
    assert pol.pattern("tagged").steps[0].tools == [
        "ops__get_status", "ops__list_alerts"]


def test_tag_resolution_is_load_order_independent_via_includes(tmp_path):
    write(tmp_path, "pattern.yaml", PATTERN_USING_TAG)
    write(tmp_path, "tags.yaml", TAGS_FILE)
    # include the USING file before the DEFINING file — order must not matter
    root = write(tmp_path, "policy.yaml", "includes: [pattern.yaml, tags.yaml]\n")
    pol = load_policy(root)
    assert pol.pattern("tagged").steps[0].tools == [
        "ops__get_status", "ops__list_alerts"]
