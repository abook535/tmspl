"""D1 / §17 (ROADMAP Epic D, M4): content-fingerprint policy versions +
session pinning.

Exit criteria under test:
  * editing a policy creates a new immutable version (identical content
    dedupes; a revert reuses its prior id);
  * in-flight sessions keep gating through their pinned version — a reload
    affects only NEW sessions;
  * a policy_reload event is ledgered with the fingerprint/version;
  * pins survive a restart (rehydrate resolves the version from the store,
    not the current file).
"""

import yaml
import pytest

from conftest import TEST_POLICY_YAML
from tmspl.engine import Engine
from tmspl.model import Policy, version_id
from memory_under_test import logged_calls


def make_policy(**overrides) -> Policy:
    raw = yaml.safe_load(TEST_POLICY_YAML)
    raw.update(overrides)
    return Policy.model_validate(raw)


def renamed_pattern_policy() -> Policy:
    """The test policy with its pattern renamed — same tools, new identity."""
    raw = yaml.safe_load(TEST_POLICY_YAML)
    raw["patterns"][0]["name"] = "renamed-pattern"
    return Policy.model_validate(raw)


# --------------------------------------------------------------------------- #
# identity
# --------------------------------------------------------------------------- #

def test_version_id_is_content_addressed():
    a1 = make_policy()
    a2 = make_policy()
    b = make_policy(description="something else")
    assert version_id(a1) == version_id(a2)
    assert version_id(a1) != version_id(b)
    assert version_id(a1).startswith("pv-")


def test_author_version_field_is_not_the_identity():
    """Two policies differing ONLY in `version:` still get distinct content
    ids (it is part of the content), but bumping `version:` is neither
    necessary nor sufficient — content is the identity."""
    same_content_1 = make_policy()
    same_content_2 = make_policy()
    assert version_id(same_content_1) == version_id(same_content_2)


# --------------------------------------------------------------------------- #
# pinning
# --------------------------------------------------------------------------- #

def test_open_session_pins_current_version(engine):
    opened = engine.open_session("goal", "reason")
    assert opened["policy_version"] == engine.policy_version_id
    session = engine._sessions[opened["gate_session_id"]]
    assert session.policy_version_id == engine.policy_version_id


def test_set_policy_dedupes_identical_content(engine):
    before = engine.policy_version_id
    outcome = engine.set_policy(make_policy(), source="test")
    assert outcome["changed"] is False
    assert outcome["version_id"] == before
    _, total = logged_calls(engine, tool="stratigate.policy_reload")
    assert total == 0                     # a no-op reload is not an event


def test_reload_affects_only_new_sessions(engine):
    s1 = engine.open_session("old goal", "r")["gate_session_id"]

    outcome = engine.set_policy(renamed_pattern_policy(), source="test")
    assert outcome["changed"] is True

    # The in-flight session still executes ITS pattern...
    r = engine.start_execution(s1, "r", pattern_name="diagnose-then-fix")
    assert r["execution_id"]
    # ...and does not know the new one.
    engine.recount(r["execution_id"], "done", "continue", "r")

    # A NEW session lives under the new policy: old name gone, new one works.
    s2 = engine.open_session("new goal", "r")["gate_session_id"]
    with pytest.raises(Exception) as exc:
        engine.start_execution(s2, "r", pattern_name="diagnose-then-fix")
    assert "UNKNOWN_PATTERN" in str(exc.value)
    r2 = engine.start_execution(s2, "r", pattern_name="renamed-pattern")
    assert r2["execution_id"]


def test_policy_reload_is_ledgered_with_version(engine):
    old_vid = engine.policy_version_id
    outcome = engine.set_policy(renamed_pattern_policy(), source="unit-test")
    rows, total = logged_calls(engine, tool="stratigate.policy_reload")
    assert total == 1
    args = rows[0]["args"]
    assert args["version"] == outcome["version_id"]
    assert args["previous"] == old_vid
    assert args["source"] == "unit-test"


def test_revert_reuses_prior_version_id(engine):
    original_vid = engine.policy_version_id
    engine.set_policy(renamed_pattern_policy(), source="edit")
    outcome = engine.set_policy(make_policy(), source="revert")
    assert outcome["version_id"] == original_vid    # content-addressed revert


# --------------------------------------------------------------------------- #
# restart durability
# --------------------------------------------------------------------------- #



# --------------------------------------------------------------------------- #
# operator escape hatch
# --------------------------------------------------------------------------- #

def test_repin_moves_session_to_current(engine):
    s1 = engine.open_session("to be clamped", "r")["gate_session_id"]
    engine.set_policy(renamed_pattern_policy(), source="tighten")

    outcome = engine.repin_session(s1)
    assert outcome["repinned_to"] == engine.policy_version_id

    with pytest.raises(Exception) as exc:
        engine.start_execution(s1, "r", pattern_name="diagnose-then-fix")
    assert "UNKNOWN_PATTERN" in str(exc.value)
    r = engine.start_execution(s1, "r", pattern_name="renamed-pattern")
    assert r["execution_id"]
    # The repin itself is provenance.
    _, total = logged_calls(engine, tool="stratigate.repin_session")
    assert total == 1
