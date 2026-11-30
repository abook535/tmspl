"""Grammar guard for the policy DSL (dev-notes/0001, D2 open item 4).

The DSL's shape is a contract with customers who author policies we do not
control, so changing it must be a deliberate act rather than a side effect.
This module snapshots the `Policy` model's JSON schema per DSL schema version
and classifies any drift:

  cosmetic  documentation only (title / description) — refresh the golden
  additive  a previously valid policy is STILL valid (new optional field, new
            accepted enum value, a field that stopped being required) — no
            version bump; refresh the golden
  breaking  a previously valid policy would STOP being valid (field removed or
            renamed, field became required, accepted value withdrawn, type
            changed) — requires a SCHEMA_VERSION bump AND a migration

Defaults are treated as breaking on purpose. A changed default does not stop
an old policy loading, but it silently changes what that policy MEANS for every
file that omits the field — the exact failure mode the contract exists to
prevent. Forcing a deliberate decision there is the point.

Refresh a golden after an intended change:

    uv run python tests/schema_guard.py --write
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tmspl.model import SCHEMA_VERSION, Policy# noqa: E402

GOLDEN_DIR = Path(__file__).resolve().parent / "schema_golden"

COSMETIC = "cosmetic"
ADDITIVE = "additive"
BREAKING = "breaking"

# Keys whose lists are sets, where each DIRECTION of change has its own meaning.
_DIRECTIONAL_LISTS = {"required", "enum"}
# Keys that carry documentation rather than grammar.
_DOC_KEYS = {"title", "description"}


@dataclass(frozen=True)
class Change:
    severity: str
    path: str
    detail: str

    def __str__(self) -> str:
        return f"[{self.severity}] {self.path}: {self.detail}"


def current_json_schema() -> dict:
    return Policy.model_json_schema()


def golden_path(schema_version: int = SCHEMA_VERSION) -> Path:
    return GOLDEN_DIR / f"v{schema_version}.json"


def write_golden(schema_version: int = SCHEMA_VERSION) -> Path:
    GOLDEN_DIR.mkdir(exist_ok=True)
    path = golden_path(schema_version)
    path.write_text(json.dumps(
        {"schema_version": schema_version,
         "note": "Golden snapshot of the policy DSL grammar. Regenerate with "
                 "`uv run python tests/schema_guard.py --write` ONLY after an "
                 "intended change — see dev-notes/0001.",
         "json_schema": current_json_schema()},
        indent=2, sort_keys=True) + "\n")
    return path


def load_golden(schema_version: int = SCHEMA_VERSION) -> dict | None:
    path = golden_path(schema_version)
    return json.loads(path.read_text()) if path.exists() else None


def diff_schema(old, new, path: str = "$", parent_key: str | None = None
                ) -> list[Change]:
    """Classify every difference between two JSON-schema fragments."""
    if type(old) is not type(new):
        return [Change(BREAKING, path,
                       f"shape changed: {type(old).__name__} -> "
                       f"{type(new).__name__}")]

    if isinstance(old, dict):
        return _diff_dict(old, new, path)
    if isinstance(old, list):
        return _diff_list(old, new, path, parent_key)
    if old == new:
        return []
    if parent_key in _DOC_KEYS:
        return [Change(COSMETIC, path, "documentation changed")]
    if parent_key == "default":
        return [Change(BREAKING, path,
                       f"default changed {old!r} -> {new!r}; this silently "
                       "changes what every policy omitting this field means")]
    return [Change(BREAKING, path, f"value changed {old!r} -> {new!r}")]


def _diff_dict(old: dict, new: dict, path: str) -> list[Change]:
    out: list[Change] = []
    under_properties = path.endswith("properties")

    for key in old.keys() - new.keys():
        where = f"{path}.{key}"
        if key in _DOC_KEYS:
            out.append(Change(COSMETIC, where, "documentation removed"))
        elif under_properties:
            out.append(Change(BREAKING, where,
                              "field removed or renamed — policies using it "
                              "stop loading"))
        else:
            out.append(Change(BREAKING, where, "schema key removed"))

    for key in new.keys() - old.keys():
        where = f"{path}.{key}"
        if key in _DOC_KEYS:
            out.append(Change(COSMETIC, where, "documentation added"))
        elif under_properties:
            out.append(Change(ADDITIVE, where, "new field"))
        else:
            out.append(Change(ADDITIVE, where, "schema key added"))

    for key in old.keys() & new.keys():
        out += diff_schema(old[key], new[key], f"{path}.{key}", key)
    return out


def _diff_list(old: list, new: list, path: str,
               parent_key: str | None) -> list[Change]:
    if parent_key in _DIRECTIONAL_LISTS:
        added = [v for v in new if v not in old]
        removed = [v for v in old if v not in new]
        out: list[Change] = []
        if parent_key == "required":
            # Newly required field: an old policy that omits it now fails.
            for v in added:
                out.append(Change(BREAKING, path,
                                  f"{v!r} is now required"))
            for v in removed:
                out.append(Change(ADDITIVE, path,
                                  f"{v!r} is no longer required"))
        else:                                    # enum
            for v in removed:
                out.append(Change(BREAKING, path,
                                  f"{v!r} is no longer an accepted value"))
            for v in added:
                out.append(Change(ADDITIVE, path,
                                  f"{v!r} is a new accepted value"))
        return out

    if len(old) != len(new):
        return [Change(BREAKING, path,
                       f"list length changed {len(old)} -> {len(new)}")]
    out = []
    for i, (o, n) in enumerate(zip(old, new)):
        out += diff_schema(o, n, f"{path}[{i}]", parent_key)
    return out


if __name__ == "__main__":
    if "--write" in sys.argv:
        print(f"wrote {write_golden()}")
    else:
        golden = load_golden()
        if golden is None:
            print(f"no golden for schema {SCHEMA_VERSION}; run with --write")
            raise SystemExit(1)
        changes = diff_schema(golden["json_schema"], current_json_schema())
        for change in changes:
            print(change)
        raise SystemExit(1 if changes else 0)
