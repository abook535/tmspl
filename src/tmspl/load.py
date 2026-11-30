"""Loading a policy: from a mapping, a string, a file or a directory.

SPLITTING A POLICY ACROSS FILES
-------------------------------
A policy can be assembled from several files, two ways (combinable):

  * point STRATIGATE_POLICY at a DIRECTORY (or use policy.d/) — every
    *.yaml/*.yml/*.json in it is loaded and merged, in filename order;
  * give any file an `includes:` list of paths/globs (relative to that
    file) — each match is loaded and merged. Includes are followed
    recursively and are cycle-safe.

Merge rules: list sections (patterns, classification.open/logged/blocked)
are CONCATENATED; mappings (rules, loop_guard, …) are merged key-by-key;
two files setting the SAME scalar must agree (a real disagreement is an
error, so files compose without silent override). Pattern-name uniqueness
is still enforced across the merged whole. A typical split:

  policy.d/
    00-base.yaml        # version, classification, loop_guard, adhoc_plans
    10-rules.yaml       # rules: { … }  (vault/redaction, limits)
    patterns/diagnose.yaml   patterns/approve.yaml   # one pattern each
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from .lint import LintFinding, lint_policy
from .migrate import migrate
from .model import Policy, PolicyError



_POLICY_SUFFIXES = (".yaml", ".yml", ".json")


def _parse_file(path: Path) -> dict:
    text = path.read_text()
    try:
        data = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise PolicyError(f"could not parse policy file {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise PolicyError(f"policy file {path} must hold a mapping at the top level")
    return data


def _deep_merge(base: Any, overlay: Any, where: str) -> Any:
    """Merge two raw fragments: dicts key-by-key, lists concatenated, scalars
    must agree (disagreement is a conflict, not a silent override)."""
    if isinstance(base, dict) and isinstance(overlay, dict):
        out = dict(base)
        for key, value in overlay.items():
            out[key] = (_deep_merge(out[key], value, f"{where}.{key}")
                        if key in out else value)
        return out
    if isinstance(base, list) and isinstance(overlay, list):
        return base + overlay
    if base == overlay:
        return base
    raise PolicyError(
        f"conflicting policy values for {where!r}: {base!r} vs {overlay!r} — "
        "two policy files disagree on a setting that may be defined only once")


def _gather_fragments(path: Path, seen: set[Path]) -> list[tuple[Path, dict]]:
    """Expand one path into (file, data-minus-includes) fragments, following
    `includes` and directories recursively. Each file is loaded at most once."""
    if path.is_dir():
        files = sorted(p for p in path.iterdir()
                       if p.is_file() and p.suffix in _POLICY_SUFFIXES)
        out: list[tuple[Path, dict]] = []
        for f in files:
            out.extend(_gather_fragments(f, seen))
        return out
    if not path.exists():
        raise PolicyError(f"policy path {path} does not exist")
    resolved = path.resolve()
    if resolved in seen:
        return []
    seen.add(resolved)
    data = _parse_file(path)
    includes = data.pop("includes", []) or []
    if not isinstance(includes, list):
        raise PolicyError(f"`includes` in {path} must be a list of paths/globs")
    out = []
    for entry in includes:
        matches = sorted(path.parent.glob(entry)) if not Path(entry).is_absolute() \
            else sorted(Path(entry).parent.glob(Path(entry).name))
        if not matches:
            raise PolicyError(f"include {entry!r} in {path} matched no files")
        for match in matches:
            out.extend(_gather_fragments(match, seen))
    out.append((path, data))
    return out



def resolve_raw(raw: dict) -> tuple[Policy, list[LintFinding]]:
    """Raw mapping -> resolved Policy, the ONE path every entry point shares:
    migrate to the current schema, validate/resolve, then lint. Returns the
    policy plus every non-fatal finding (deprecations + lint warnings); any
    `error` finding raises, so an incoherent policy never reaches the engine.
    """
    migrated, findings = migrate(raw)
    pol = Policy.model_validate(migrated)
    findings += lint_policy(pol)
    errors = [f for f in findings if f.severity == "error"]
    if errors:
        detail = "\n".join(f"  - [{f.code}] {f.message}" for f in errors)
        raise PolicyError(f"policy lint failed:\n{detail}")
    return pol, [f for f in findings if f.severity == "warning"]


def load_policy(path: Path) -> Policy:
    """Load (and, for a directory / includes, merge) a policy into one model.

    Three explicit phases, so the ORDER source files load in never changes the
    result:
      1. LOAD    — read every file (directory entries + `includes` globs) into
                   memory as raw fragments.
      2. MERGE   — deep-merge the fragments into ONE raw policy dict (dicts
                   key-by-key, lists concatenated, scalar conflicts rejected).
      3. MIGRATE — rewrite an older declared schema up to SCHEMA_VERSION (D2),
                   in memory only; deprecations surface as warnings.
      4. RESOLVE — validate + resolve sections in a fixed order (tags, then
                   rules, then patterns) against the merged whole; see
                   Policy._finalize.
      5. LINT    — static coherence checks (lint_policy); any `error` finding
                   raises here, so an incoherent policy never reaches the
                   engine (fail closed). `warning` findings go to stderr.
    """
    # 1. LOAD — every file into memory.
    fragments = _gather_fragments(path, set())
    # 2. MERGE — into one raw dict; per-section, so file order is irrelevant.
    merged: dict = {}
    for _, data in fragments:
        merged = _deep_merge(merged, data, "<policy>")
    sources = ", ".join(str(p) for p, _ in fragments) or str(path)
    # 3-5. MIGRATE -> RESOLVE -> LINT, the shared path (see resolve_raw).
    try:
        pol, warnings = resolve_raw(merged)
    except ValidationError as exc:
        raise PolicyError(f"invalid merged policy from [{sources}]: {exc}") from exc
    except PolicyError as exc:
        raise PolicyError(f"policy from [{sources}]: {exc}") from exc
    for w in warnings:
        print(f"stratigate: policy lint warning [{w.code}]: {w.message}",
              file=sys.stderr)
    return pol



def parse_policy_text(text: str) -> tuple[Policy, list[LintFinding]]:
    """A policy held as YAML or JSON text -> resolved Policy, through the same
    path a file takes: parse, migrate an older declared schema, validate, lint
    (fail closed). For hosts that keep policies somewhere other than on disk."""
    # JSON text is read as JSON, exactly as a .json file is. Reading it as
    # YAML changes meaning: YAML takes 1e3 as the text "1e3", JSON as 1000.
    try:
        if text.lstrip().startswith("{"):
            try:
                raw = json.loads(text)
            except json.JSONDecodeError:
                raw = yaml.safe_load(text)     # a YAML flow mapping
        else:
            raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"could not parse policy text: {exc}") from exc
    if raw is None:
        raw = {}                     # empty text, or JSON null: as a file is
    if not isinstance(raw, dict):
        raise PolicyError("policy must be a mapping at the top level")
    return resolve_raw(raw)
