"""The DSL grammar guard (dev-notes/0001, D2 open item 4).

Two halves, and the second matters as much as the first: the guard itself, and
self-tests proving the classifier actually detects what it claims. A guard that
silently returned "no changes" would pass forever while the contract rotted.
"""

import copy

import pytest

import tmspl.model as policy_mod
from schema_guard import (ADDITIVE, BREAKING, COSMETIC, Change, current_json_schema,
                          diff_schema, golden_path, load_golden)

REFRESH = "uv run python tests/schema_guard.py --write"


def _severities(changes: list[Change]) -> set[str]:
    return {c.severity for c in changes}


# --------------------------------------------------------------------------- #
# The guard                                                                     #
# --------------------------------------------------------------------------- #

def test_a_golden_exists_for_the_current_schema():
    assert load_golden() is not None, (
        f"no grammar golden for DSL schema {policy_mod.SCHEMA_VERSION} at "
        f"{golden_path()} — create it with `{REFRESH}`")


def test_the_dsl_grammar_has_not_drifted_from_its_golden():
    """The contract check. If this fails you changed the DSL grammar — the
    question is only whether you meant to, and whether it needs a version bump."""
    golden = load_golden()
    assert golden is not None
    changes = diff_schema(golden["json_schema"], current_json_schema())
    breaking = [c for c in changes if c.severity == BREAKING]

    assert not breaking, (
        "BREAKING DSL grammar change — policies that are valid today would "
        f"stop loading:\n  " + "\n  ".join(str(c) for c in breaking)
        + f"\n\nThis needs SCHEMA_VERSION bumped past "
        f"{policy_mod.SCHEMA_VERSION} AND a SchemaMigration that rewrites old "
        f"policies forward, then `{REFRESH}`. If you did not intend to break "
        "the grammar, revert instead — see dev-notes/0001.")

    assert not changes, (
        "DSL grammar changed, but compatibly (no version bump needed):\n  "
        + "\n  ".join(str(c) for c in changes)
        + f"\n\nConfirm it is intended and refresh the golden: `{REFRESH}`")


def test_the_golden_records_the_version_it_describes():
    golden = load_golden()
    assert golden["schema_version"] == policy_mod.SCHEMA_VERSION


# --------------------------------------------------------------------------- #
# Self-tests: prove the classifier detects what the guard depends on           #
# --------------------------------------------------------------------------- #

@pytest.fixture
def base() -> dict:
    return {
        "properties": {
            "keep": {"type": "string", "default": "x"},
            "drop": {"type": "string"},
            "mode": {"enum": ["a", "b"]},
        },
        "required": ["keep"],
        "title": "Thing",
    }


def test_identical_schemas_produce_no_changes(base):
    assert diff_schema(base, copy.deepcopy(base)) == []


def test_removing_a_field_is_breaking(base):
    new = copy.deepcopy(base)
    del new["properties"]["drop"]
    changes = diff_schema(base, new)
    assert _severities(changes) == {BREAKING}
    assert "drop" in changes[0].path


def test_renaming_a_field_is_breaking(base):
    # A rename is a removal plus an addition; the removal is what breaks.
    new = copy.deepcopy(base)
    new["properties"]["renamed"] = new["properties"].pop("drop")
    changes = diff_schema(base, new)
    assert BREAKING in _severities(changes)


def test_adding_an_optional_field_is_additive(base):
    new = copy.deepcopy(base)
    new["properties"]["extra"] = {"type": "integer", "default": 0}
    assert _severities(diff_schema(base, new)) == {ADDITIVE}


def test_making_a_field_required_is_breaking(base):
    new = copy.deepcopy(base)
    new["required"] = ["keep", "drop"]
    changes = diff_schema(base, new)
    assert _severities(changes) == {BREAKING}
    assert "now required" in changes[0].detail


def test_dropping_a_requirement_is_additive(base):
    new = copy.deepcopy(base)
    new["required"] = []
    assert _severities(diff_schema(base, new)) == {ADDITIVE}


def test_widening_an_enum_is_additive(base):
    # The real precedent: H1 added `human` to validate_result.via alongside
    # `http`. Old policies stayed valid, so that must NOT demand a bump.
    new = copy.deepcopy(base)
    new["properties"]["mode"]["enum"] = ["a", "b", "c"]
    assert _severities(diff_schema(base, new)) == {ADDITIVE}


def test_narrowing_an_enum_is_breaking(base):
    new = copy.deepcopy(base)
    new["properties"]["mode"]["enum"] = ["a"]
    changes = diff_schema(base, new)
    assert _severities(changes) == {BREAKING}
    assert "no longer an accepted value" in changes[0].detail


def test_changing_a_type_is_breaking(base):
    new = copy.deepcopy(base)
    new["properties"]["keep"]["type"] = "integer"
    assert _severities(diff_schema(base, new)) == {BREAKING}


def test_changing_a_default_is_breaking(base):
    """It does not stop an old policy loading — it silently changes what that
    policy MEANS. That is the drift the contract exists to catch."""
    new = copy.deepcopy(base)
    new["properties"]["keep"]["default"] = "y"
    changes = diff_schema(base, new)
    assert _severities(changes) == {BREAKING}
    assert "means" in changes[0].detail


def test_documentation_changes_are_cosmetic(base):
    new = copy.deepcopy(base)
    new["title"] = "Thing, renamed"
    new["properties"]["keep"]["description"] = "a docstring edit"
    assert _severities(diff_schema(base, new)) == {COSMETIC}


def test_a_cosmetic_change_alone_never_demands_a_version_bump(base):
    """Editing a field docstring must not be able to fail the build as
    'breaking' — that would train people to bump the schema to shut it up."""
    new = copy.deepcopy(base)
    new["properties"]["keep"]["description"] = "reworded"
    assert BREAKING not in _severities(diff_schema(base, new))
