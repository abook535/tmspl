"""Behavioural fingerprint of a policy (dev-notes/0001, D2 open item 5).

Drive a policy through a REAL engine and record what it decides. Probes are
DERIVED from the policy rather than hand-written, so every pattern gets the
same treatment — walk it forward, try to jump ahead, try to go back.

Only stable identifiers are recorded: refusal CODES and step positions, never
refusal prose.

There is no frozen corpus while TMSPL is on schema 1 with no migrations. When
a migration is added, frozen copies of older-schema policies and behavioural
goldens of them come back, to prove the migration keeps their meaning.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tmspl.results import Refused

from tmspl.engine import Engine  # noqa: E402
from tmspl.model import Policy, PolicyError, version_id# noqa: E402
from memory_under_test import Recorder  # noqa: E402

_GLOB_CHARS = "*?["


def _is_concrete(tool: str) -> bool:
    return not any(ch in tool for ch in _GLOB_CHARS)


def concrete_tools(pol: Policy) -> list[str]:
    """Every literal tool name the policy mentions, in a stable order."""
    seen: list[str] = []

    def add(name: str) -> None:
        if _is_concrete(name) and name not in seen:
            seen.append(name)

    for group in (pol.classification.open, pol.classification.logged,
                  pol.classification.blocked):
        for name in group:
            add(name)
    for members in pol.tags.values():
        for name in members:
            add(name)
    for key in pol.rules:
        add(key)
    # Loop steps and superflow stages (dev-note 0006) name PATTERNS, and every
    # pattern they can reach is in this list — so their tools are collected
    # here; a loop step itself has none.
    for pattern in pol.patterns:
        for step in pattern.steps:
            for name in step.tools:
                add(name)
    # What a superflow names on its own: the evidence a stage reads its
    # iteration target from, and the clauses that complete it.
    for flow in pol.superflows:
        for stage in flow.stages:
            if stage.min_from is not None:
                for name in stage.min_from.tools:
                    add(name)
            for clause in stage.complete_when:
                for name in clause.tools:
                    add(name)
    return sorted(seen)


def _upstreams(tools: list[str]) -> list[str]:
    return sorted({t.split("__")[0] for t in tools if "__" in t})


def _engine(pol: Policy, upstream_names: list[str]) -> Engine:
    return Engine(pol, Recorder())


def _attempt(engine: Engine, execution_id: str, tool: str) -> str:
    """One gated call. Returns a STABLE outcome token — a step position on
    success, a refusal code on a block. Never the refusal prose."""
    try:
        ctx = engine.gate_check(
            tool, {"execution_id": execution_id, "reason": "corpus probe"})
    except Refused as exc:
        try:
            return f"refused:{json.loads(str(exc))['stratigate_refusal']}"
        except (ValueError, KeyError):
            return "refused:UNPARSED"
    except PolicyError:
        return "refused:POLICY_ERROR"
    outcome = engine.record_gated(ctx, ok=True, result={"ok": True})
    return f"step:{outcome.get('step', '?')}"


def _first_concrete(tools: list[str]) -> str | None:
    return next((t for t in tools if _is_concrete(t)), None)


def probe_pattern(pol: Policy, pattern_name: str,
                  upstream_names: list[str]) -> list[dict]:
    """Walk one pattern: jump ahead (should be refused), walk it forward, then
    try to go back. A fresh engine per pattern keeps per-session budgets from
    bleeding between patterns and makes the transcript order-independent."""
    engine = _engine(pol, upstream_names)
    pattern = pol.pattern(pattern_name)
    assert pattern is not None
    sid = engine.open_session(f"probe {pattern_name}", "corpus")["gate_session_id"]
    eid = engine.start_execution(
        sid, "corpus", "probe", pattern_name=pattern_name)["execution_id"]

    transcript: list[dict] = []

    # 1. Jump straight to the last step — ordering should refuse this.
    last = _first_concrete(pattern.steps[-1].tools) if pattern.steps else None
    if last is not None and len(pattern.steps) > 1:
        transcript.append({"probe": "jump-ahead", "tool": last,
                           "outcome": _attempt(engine, eid, last)})

    # 2. Walk forward, satisfying each step's minimum.
    for i, step in enumerate(pattern.steps):
        tool = _first_concrete(step.tools)
        if tool is None:
            transcript.append({"probe": f"step-{i + 1}",
                               "outcome": "skipped:no-concrete-tool"})
            continue
        for attempt in range(max(1, step.min_calls)):
            transcript.append({
                "probe": f"step-{i + 1}.{attempt + 1}", "tool": tool,
                "outcome": _attempt(engine, eid, tool)})

    # 3. Try to return to the first step after advancing past it.
    first = _first_concrete(pattern.steps[0].tools) if pattern.steps else None
    if first is not None and len(pattern.steps) > 1:
        transcript.append({"probe": "backtrack", "tool": first,
                           "outcome": _attempt(engine, eid, first)})

    # 4. Does the engine consider the pattern satisfied by that walk?
    recap = engine.recount(eid, "probe done", "close", "corpus")
    transcript.append({"probe": "recount",
                       "outcome": f"satisfied:{recap['pattern_satisfied']}"})
    return transcript


def probe_adhoc(pol: Policy, upstream_names: list[str]) -> str:
    """Whether a minimal ad-hoc plan over the policy's own first gated tool is
    accepted. Records acceptance only — the refusal prose is D3's to reword."""
    gated = [t for t in concrete_tools(pol)
             if pol.classification.classify(t) == "gated"]
    if not gated:
        return "no-gated-tool"
    try:
        pol.validate_plan([{"tools": [gated[0]]}])
    except PolicyError:
        return "refused"
    return "accepted"


def fingerprint_policy(pol: Policy) -> dict:
    """The full snapshot, in two complementary halves — neither is sufficient:

      resolved_version_id  the D1 content fingerprint of the policy AFTER
          migration. Catches a migration that alters the resolved policy at
          all, including changes the probe cannot see. The probe walks one
          path per pattern, so it is blind to a guard being weakened while a
          REDUNDANT guard still blocks the same call: dropping a step's
          `requires` when a global rule also gates that tool leaves every
          probe outcome identical. Content identity is not fooled by that.

      classification / patterns / adhoc_plan  what the engine actually DECIDES.
          Catches the opposite failure: policy content unchanged, but the
          engine now interprets it differently. A content hash cannot see that
          at all, because nothing about the policy moved.
    """
    tools = concrete_tools(pol)
    upstream_names = _upstreams(tools)
    return {
        "resolved_version_id": version_id(pol),
        "classification": {t: pol.classification.classify(t) for t in tools},
        "classification_default": pol.classification.default,
        "patterns": {p.name: probe_pattern(pol, p.name, upstream_names)
                     for p in pol.patterns},
        "adhoc_plan": probe_adhoc(pol, upstream_names),
    }
