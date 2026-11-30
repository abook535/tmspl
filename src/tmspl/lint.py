"""The policy linter: checks a resolved policy can actually be completed."""

from __future__ import annotations

import re

from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Literal


from .model import BootstrapDef, Policy, PolicyError, pattern_problems



def _is_concrete(tool: str) -> bool:
    """True if `tool` is a literal name, not an fnmatch pattern."""
    return not any(ch in tool for ch in "*?[")


@dataclass
class LintFinding:
    """One coherence problem found by lint_policy. `error` blocks loading;
    `warning` is surfaced (stderr) but does not."""

    severity: Literal["error", "warning"]
    code: str
    message: str


def lint_policy(pol: Policy) -> list[LintFinding]:
    """Static coherence checks BEYOND structural validation: flag patterns
    that can never be satisfied because they conflict with classification, the
    global per-tool rules, or the loop budget. Pure — returns findings; the
    caller decides what to do (load_policy raises on any `error`).

    Checks: a step listing a blocked tool (never runs) or a non-gated tool
    (can't advance the gate); a step whose min_calls exceeds the total calls
    its tools are allowed per execution by global rules; a pattern whose
    minimum work exceeds loop_guard.max_calls_per_execution.
    """
    out: list[LintFinding] = []
    budget = pol.loop_guard.max_calls_per_execution

    # An HTTP linkage whose address is outside the allowlist is never handed
    # to the host: it is recorded as failed each time it falls due.
    for link in pol.linkages:
        if link.call.http is None:
            continue
        probe = re.sub(r"\{[^{}]*\}", "x", link.call.http.url)
        if not pol.outbound.allows(probe):
            out.append(LintFinding(
                "warning", "LINKAGE_NOT_ALLOWLISTED",
                f"linkage {link.name!r} calls {link.call.http.url!r}, which "
                f"does not match outbound.allowlist {pol.outbound.allowlist!r}; "
                "it will be recorded as failed and never sent"))

    # An http_check whose address is outside the allowlist is never handed to
    # the host either, and its verdict is then always a failure: whatever
    # waits on it could never be called.
    for name, check in pol.http_checks.items():
        if not pol.outbound.allows(check.url):
            out.append(LintFinding(
                "error", "CHECK_NOT_ALLOWLISTED",
                f"http_check {name!r} asks {check.url!r}, which does not "
                f"match outbound.allowlist {pol.outbound.allowlist!r}; the "
                "check would always fail, and what waits on it could never "
                "be called"))

    # Bootstrap and finalize are held to the same step checks as patterns.
    checked = [(p, None) for p in pol.patterns]
    checked += [(d.as_pattern(), d.phase) for d in pol.session_phases()]
    for p, phase in checked:
        out.extend(lint_pattern(pol, p, phase=phase))

    out.extend(_lint_injected_secrets(pol))
    out.extend(_lint_loops(pol))
    out.extend(_lint_superflows(pol))
    out.extend(_lint_session_phases(pol))
    return out


def lint_pattern(pol: Policy, p, phase: str | None = None,
                 plan: bool = False) -> list[LintFinding]:
    """The checks on ONE pattern: can it be completed under this policy? The
    checks themselves are model.pattern_problems, which named patterns, the
    bootstrap and finalize phases, and submitted plans all go through."""
    return [LintFinding(severity, code, message)  # type: ignore[arg-type]
            for severity, code, message in pattern_problems(pol, p, phase, plan)]


def lint_plan(pol: Policy, steps: list[dict]):
    """A plan a model submitted -> (pattern, warnings). Raises PolicyError,
    with every problem listed, if it cannot be accepted. This is
    Policy.check_plan, shaped for a caller that wants findings."""
    pattern, errors, warnings = pol.check_plan(steps)
    if errors:
        raise PolicyError(
            "the plan cannot be accepted under this policy: "
            + "; ".join(errors))
    return pattern, [LintFinding("warning", w.split("]")[0].lstrip("["),
                                 w.split("] ", 1)[-1]) for w in warnings]


def _lint_injected_secrets(pol: Policy) -> list[LintFinding]:
    """A value that is stripped from one tool's result and injected into
    another tool's arguments is meant to stay hidden from the model. The tool
    it is injected into may well echo it back. Warn when that tool's own
    result is not redacted for it. (A warning, not an error: the linter does
    not know what a tool returns.)"""

    def overlap(a: str, b: str) -> bool:
        return a == b or fnmatchcase(a, b) or fnmatchcase(b, a)

    out: list[LintFinding] = []
    for key, rule in pol.rules.items():
        # Every redaction that applies to the tools this rule covers,
        # including ones written under another matching key.
        own_paths = [r.path for k, other in pol.rules.items()
                     if overlap(k, key) for r in other.redact_result]
        # Covered when the whole result is hidden, or a path ends at the name.
        own = {"*"} & set(own_paths) | {p.split(".")[-1] for p in own_paths
                                       if p.split(".")[-1] != "*"}
        for arg, spec in rule.inject_args.items():
            leaf = spec.path.split(".")[-1]
            producers = [
                k for k, r in pol.rules.items()
                if any(overlap(k, pat) for pat in spec.tools)
                and any(red.alias is None and red.path == spec.path
                        for red in r.redact_result)]
            if producers and not ({arg, leaf, "*"} & own):
                out.append(LintFinding(
                    "warning", "INJECTED_SECRET_MAY_ECHO",
                    f"rule {key!r} injects {arg!r} from a value that rule "
                    f"{producers[0]!r} hides from the model ({spec.path!r}), "
                    f"but {key!r} does not redact its own result for it; if "
                    f"the tool returns the value, the model will see it. Add "
                    f"redact_result: [{leaf!r}] to {key!r} if it does"))
    return out


def _lint_session_phases(pol: Policy) -> list[LintFinding]:
    """Bootstrap and finalize tools are phase-ONLY: a pattern step (or the
    other phase) listing one could never be satisfied, because the gate
    refuses it everywhere else."""
    def shares(phase: BootstrapDef, tools: list[str]) -> list[str]:
        return sorted({t for t in tools if phase.claims(t) or any(
            fnmatchcase(b, t) for b in phase.tools())})

    out: list[LintFinding] = []
    for phase in pol.session_phases():
        for p in pol.patterns:
            for i, step in enumerate(p.steps):
                if shared := shares(phase, step.tools):
                    out.append(LintFinding(
                        "error", f"{phase.phase}-tool-in-pattern",
                        f"pattern {p.name!r} step {step.label(i)!r} lists "
                        f"{shared}, which {phase.phase} claims; {phase.phase} "
                        f"tools are callable only during the {phase.phase}"))
    if pol.bootstrap is not None and pol.finalize is not None:
        if shared := shares(pol.bootstrap, pol.finalize.tools()):
            out.append(LintFinding(
                "error", "tool-in-bootstrap-and-finalize",
                f"bootstrap and finalize both list {shared}; a tool belongs to "
                "one of them — the gate refuses each phase's tools in the other"))
    return out


def _lint_loops(pol: Policy) -> list[LintFinding]:
    """Nested-loop coherence (dev-note 0006): a pattern reachable from itself
    through loop steps recurses until max_loop_depth refuses it, and a static
    nesting deeper than max_loop_depth can never be fully entered."""
    out: list[LintFinding] = []
    children = {p.name: [c for s in p.steps if s.loop for c in s.loop.patterns]
                for p in pol.patterns}

    def depth(name: str, path: tuple[str, ...]) -> int | None:
        """Deepest static nesting below `name`; None when it recurses."""
        deepest = 0
        for child in children.get(name, []):
            if child in path:
                return None
            d = depth(child, path + (child,))
            if d is None:
                return None
            deepest = max(deepest, d + 1)
        return deepest

    for p in pol.patterns:
        if not children[p.name]:
            continue
        d = depth(p.name, (p.name,))
        if d is None:
            out.append(LintFinding(
                "warning", "loop-recursion",
                f"pattern {p.name!r} can loop back into itself through loop "
                f"steps; nesting stops at max_loop_depth={pol.max_loop_depth}"))
        elif d > pol.max_loop_depth:
            out.append(LintFinding(
                "error", "loop-depth-exceeded",
                f"pattern {p.name!r} nests loops {d} deep but max_loop_depth "
                f"is {pol.max_loop_depth} — its innermost loop can never run"))
    return out


def _lint_superflows(pol: Policy) -> list[LintFinding]:
    """Superflow coherence (dev-note 0006): stages nothing can reach, and
    patterns shared by a stage and its successor (the agent then has to name
    the stage on every execute_pattern there)."""
    out: list[LintFinding] = []
    for flow in pol.superflows:
        reached = {flow.start_stage}
        frontier = [flow.start_stage]
        while frontier:
            stage = flow.stage(frontier.pop())
            for nxt in (stage.next if stage else []):
                if nxt not in reached:
                    reached.add(nxt)
                    frontier.append(nxt)
        for s in flow.stages:
            where = f"superflow {flow.name!r} stage {s.name!r}"
            if s.name not in reached:
                out.append(LintFinding(
                    "warning", "stage-unreachable",
                    f"{where} cannot be reached from start "
                    f"{flow.start_stage!r}"))
            for nxt in s.next:
                target = flow.stage(nxt)
                shared = sorted(set(s.patterns) & set(target.patterns)) \
                    if target else []
                if shared and nxt != s.name:
                    out.append(LintFinding(
                        "warning", "stage-pattern-overlap",
                        f"{where} and its successor {nxt!r} both run "
                        f"{shared}; once {s.name!r} is complete, "
                        "execute_pattern there must pass stage= to choose"))
                if s.adhoc.allow and target and target.adhoc.allow \
                        and nxt != s.name:
                    out.append(LintFinding(
                        "warning", "stage-adhoc-overlap",
                        f"{where} and its successor {nxt!r} both run ad-hoc "
                        f"plans; once {s.name!r} is complete, submit_plan "
                        "there must pass stage= to choose"))
            if s.adhoc.allow and not pol.adhoc_plans.enabled:
                out.append(LintFinding(
                    "warning", "stage-adhoc-disabled",
                    f"{where} allows ad-hoc plans but adhoc_plans.enabled is "
                    "false, so submit_plan is refused there anyway"))
    return out


# --------------------------------------------------------------------------- #
# DSL schema migration (ROADMAP D2) lives in tmspl.migrate.
# --------------------------------------------------------------------------- #


