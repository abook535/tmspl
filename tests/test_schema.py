"""DSL schema versioning.

Two axes are deliberately kept apart:

  * SCHEMA version — `version:` in the file, the DSL spelling the author wrote
    against. TMSPL has not been deployed, so the current grammar is schema 1
    and there are no migrations yet. The machinery that would carry an older
    schema forward (`tmspl.migrate`) and the support window are kept, empty,
    for the first change after release.
  * CONTENT version — the fingerprint id a session pins to (D1/§17). The
    declared `version:` is normalized out of it.
"""

from pathlib import Path

import pytest
import yaml

import tmspl.model as policy_mod
from tmspl.load import load_policy, parse_policy_text, resolve_raw
from tmspl.migrate import MIGRATIONS, declared_schema_version, migrate
from tmspl.model import OLDEST_SCHEMA_VERSION, SCHEMA_VERSION, Policy, PolicyError

LINKED = """
linkages:
  - name: mirror-open
    trigger: open_session
    call: {mcp: "audit__open_record", outside_the_gate: true}
    map: { external_id: result.gate_session_id }
"""


def _raw(body: str) -> dict:
    return yaml.safe_load(body)


# --------------------------------------------------------------------------- #
# Today: schema 1, nothing to migrate                                          #
# --------------------------------------------------------------------------- #

def test_the_current_schema_is_1_with_no_migrations():
    assert SCHEMA_VERSION == 1 and OLDEST_SCHEMA_VERSION == 1
    assert MIGRATIONS == ()


def test_current_schema_policy_loads_clean():
    pol, warnings = resolve_raw(_raw(f"version: {SCHEMA_VERSION}" + LINKED))
    assert pol.linkages[0].trigger == "open_session"
    assert warnings == []


def test_absent_version_reads_as_the_current_schema():
    raw = _raw(LINKED.lstrip())
    assert "version" not in raw
    pol, warnings = resolve_raw(raw)
    assert pol.linkages[0].trigger == "open_session"
    assert pol.version == SCHEMA_VERSION
    assert warnings == []


def test_migrate_does_not_mutate_the_input_and_is_idempotent():
    raw = _raw("version: 1" + LINKED)
    before = yaml.safe_dump(raw, default_flow_style=False)
    once, warnings = migrate(raw)
    assert yaml.safe_dump(raw, default_flow_style=False) == before
    twice, again = migrate(once)
    assert once == twice and warnings == again == []


def test_a_spelling_that_was_never_in_schema_1_is_refused():
    with pytest.raises(ValueError):          # pydantic's ValidationError
        parse_policy_text("version: 1" + LINKED.replace("trigger:", "on:"))


def test_load_policy_reports_the_source_on_an_error(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text("version: 1" + LINKED.replace("trigger:", "on:"))
    with pytest.raises(PolicyError) as exc:
        load_policy(path)
    assert str(path) in str(exc.value)      # which file, not just what


# --------------------------------------------------------------------------- #
# The version field itself                                                     #
# --------------------------------------------------------------------------- #

def test_a_schema_newer_than_the_engine_is_refused():
    with pytest.raises(PolicyError) as exc:
        resolve_raw({"version": SCHEMA_VERSION + 1})
    assert "upgrade the gate" in str(exc.value)


def test_a_schema_older_than_the_oldest_is_refused():
    with pytest.raises(PolicyError, match="no longer supports"):
        resolve_raw({"version": OLDEST_SCHEMA_VERSION - 1})


@pytest.mark.parametrize("bad", ["1", 1.0, True, None, [1]])
def test_a_non_integer_version_is_refused(bad):
    with pytest.raises(PolicyError, match="integer DSL schema version"):
        resolve_raw({"version": bad})


def test_shipped_policies_are_on_the_current_schema():
    root = Path(__file__).resolve().parent.parent
    for path in sorted((root / "examples").glob("*.yaml")):
        raw = yaml.safe_load(path.read_text())
        assert raw.get("version") == SCHEMA_VERSION, path.name


def test_directly_constructed_policy_is_current_schema():
    # A Policy built in code (sandboxes, tests, ad-hoc plans) never went
    # through a file, so it is current-schema by definition.
    assert Policy().version == SCHEMA_VERSION


def test_declared_version_is_normalized_out_of_the_fingerprint():
    """Two policies differing ONLY in whether they declare `version:` are the
    same content."""
    declared, _ = resolve_raw(_raw("version: 1" + LINKED))
    undeclared, _ = resolve_raw(_raw(LINKED.lstrip()))
    assert policy_mod.version_id(declared) == policy_mod.version_id(undeclared)


# --------------------------------------------------------------------------- #
# The support window, for when there is more than one schema.                #
# Tested at HYPOTHETICAL versions.                                             #
# --------------------------------------------------------------------------- #

def test_window_keeps_the_newest_three_schemas():
    depth = 3
    # Early on there is nothing to drop: the floor cannot go below 1.
    assert policy_mod.oldest_supported(1, depth) == 1
    assert policy_mod.oldest_supported(3, depth) == 1
    # From schema 4 the window starts sliding, one out for each one in.
    assert policy_mod.oldest_supported(4, depth) == 2
    assert policy_mod.oldest_supported(5, depth) == 3


def test_end_of_life_error_offers_a_route_forward(monkeypatch):
    # Simulate having dropped schema 1, with a recorded sunset release.
    monkeypatch.setattr(policy_mod, "OLDEST_SCHEMA_VERSION", 2)
    monkeypatch.setattr(policy_mod, "SCHEMA_VERSION", 3)
    monkeypatch.setattr(policy_mod, "SCHEMA_SUNSET", {1: "0.9.4"})
    with pytest.raises(PolicyError) as exc:
        declared_schema_version({"version": 1})
    message = str(exc.value)
    assert "no longer supports" in message
    assert "0.9.4" in message              # the two-hop route, not a dead end
