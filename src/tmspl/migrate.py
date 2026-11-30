"""Schema migrations: an older policy is carried forward in memory at load."""

from __future__ import annotations

import copy
from collections.abc import Callable
from dataclasses import dataclass


from . import model as _model
from .lint import LintFinding
from .model import (SCHEMA_VERSION, SUPPORTED_SCHEMA_DEPTH, PolicyError,
                    oldest_supported)



@dataclass(frozen=True)
class SchemaMigration:
    """One step up the DSL schema ladder, from `to_version - 1` to
    `to_version`. `apply` rewrites a raw policy mapping in place, appending a
    warning finding per construct it rewrites; `audit` raises PolicyError if a
    policy already declaring `to_version` still uses a retired spelling."""

    to_version: int
    summary: str
    apply: Callable[[dict, list[LintFinding]], None]
    audit: Callable[[dict], None]


# No migrations yet: TMSPL has not been deployed, so the current grammar is
# schema 1. When a construct is renamed or removed after the first release,
# bump SCHEMA_VERSION and add a SchemaMigration here.
MIGRATIONS: tuple[SchemaMigration, ...] = ()

# The ladder must have no missing rungs: migrate() walks MIGRATIONS in order
# and trusts that following it from any declared schema lands on SCHEMA_VERSION.
# Adding a step without bumping SCHEMA_VERSION (or vice versa) would silently
# skip a rename, so check it at import rather than at some later load.
assert [m.to_version for m in MIGRATIONS] == list(
    range(_model.OLDEST_SCHEMA_VERSION + 1, SCHEMA_VERSION + 1)), (
    f"MIGRATIONS must step one at a time from {_model.OLDEST_SCHEMA_VERSION} to "
    f"{SCHEMA_VERSION}; got {[m.to_version for m in MIGRATIONS]}")


def declared_schema_version(raw: dict) -> int:
    """The schema a raw policy targets, validated against what this engine can
    speak. An ABSENT `version:` reads as the OLDEST schema: a file written
    before the field existed must keep loading, and assuming "oldest" only
    ever costs a migration pass that finds nothing to do."""
    version = raw.get("version", _model.OLDEST_SCHEMA_VERSION)
    if isinstance(version, bool) or not isinstance(version, int):
        raise PolicyError(
            f"policy `version:` must be an integer DSL schema version, got "
            f"{version!r}. This engine speaks schema {SCHEMA_VERSION}.")
    if version > SCHEMA_VERSION:
        raise PolicyError(
            f"policy targets DSL schema {version}, but this stratigate speaks "
            f"up to schema {SCHEMA_VERSION} — upgrade the gate, or author the "
            "policy against the older schema.")
    if version < _model.OLDEST_SCHEMA_VERSION:
        # End of life. Never a dead end: name the last release that still
        # accepted this schema so the customer can upgrade in two hops.
        route = (f"Upgrade it with stratigate {_model.SCHEMA_SUNSET[version]}, which "
                 f"was the last release to accept schema {version}, then bring "
                 "the result here."
                 if version in _model.SCHEMA_SUNSET else
                 "Re-author it against a supported schema.")
        raise PolicyError(
            f"policy targets DSL schema {version}, which this engine no longer "
            f"supports — it accepts schema {_model.OLDEST_SCHEMA_VERSION} through "
            f"{SCHEMA_VERSION} (the newest {SUPPORTED_SCHEMA_DEPTH} versions). "
            + route)
    return version


def migrate(raw: dict) -> tuple[dict, list[LintFinding]]:
    """Bring a raw policy mapping up to SCHEMA_VERSION.

    Returns the migrated copy (the input is never mutated) and any deprecation
    warnings raised along the way, in the same LintFinding shape lint_policy
    uses — so every caller's existing warning channel carries them for free.
    Idempotent: migrating an already-current mapping is a no-op audit pass.
    """
    declared = declared_schema_version(raw)
    out = copy.deepcopy(raw)
    findings: list[LintFinding] = []
    # Last call: this schema is still accepted, but the NEXT bump drops it out
    # of the window. Deprecation warnings say "this construct moved"; this says
    # "this whole schema is about to stop loading" — a different, louder thing,
    # and the customer's cue that the runway is nearly used up.
    if declared < oldest_supported(SCHEMA_VERSION + 1):
        findings.append(LintFinding(
            "warning", "SCHEMA_LAST_CALL",
            f"policy declares DSL schema {declared}, which is the oldest this "
            f"engine accepts — the next schema release drops it. Update the "
            f"policy to schema {SCHEMA_VERSION} while it still loads."))
    for step in MIGRATIONS:
        if declared < step.to_version:
            step.apply(out, findings)
        else:
            step.audit(out)
    out["version"] = SCHEMA_VERSION
    return out, findings


