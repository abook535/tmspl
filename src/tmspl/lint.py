"""The policy linter: checks a resolved policy can actually be completed."""

from __future__ import annotations

import re

from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Literal


from .model import (BootstrapDef, Policy, PolicyError, all_leaves, pattern_problems, ways_through,
                    same_call_pairs)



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

    # A linkage's tool call runs outside the gate. Two things an author may
    # not have meant: the tool has a rule, which will not be applied to this
    # call; the call is handed what the model wrote.
    for link in pol.linkages:
        target = link.call.mcp
        if target is None:
            continue
        skipped = sorted({name for _, rule in pol.rules_for(target)
                          for name in rule.model_dump(exclude_defaults=True)})
        if skipped:
            out.append(LintFinding(
                "warning", "LINKAGE_SKIPS_RULE",
                f"linkage {link.name!r} calls {target!r}, which has a rule "
                f"({', '.join(skipped)}). A linkage runs outside the gate: "
                "none of that is applied to the linkage's call"))
        from_model = sorted(arg for arg, source in link.map.items()
                            if source == "args" or source.startswith("args."))
        if from_model:
            out.append(LintFinding(
                "warning", "LINKAGE_TAKES_MODEL_INPUT",
                f"linkage {link.name!r} hands {target!r} what the model "
                f"sent to {link.trigger} ({', '.join(from_model)}), and "
                f"{'even when that call is refused' if link.when == 'always' else 'each time that call succeeds'}. "
                "Nothing checks those values on the way: be sure the tool "
                "can take any text the model chooses"))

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
    out.extend(_lint_same_call_clauses(pol))
    out.extend(_lint_freshness(pol))
    out.extend(_lint_rules_over_ungated_tools(pol))
    out.extend(_lint_arg_conditions(pol))
    out.extend(_lint_disqualifying(pol))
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


def _lint_same_call_clauses(pol: Policy) -> list[LintFinding]:
    """Two clauses on one required call that both only check values can be
    met by two different results. No argument is tied to either, so no wrong
    entity is acted on and the policy loads; but "it was degraded" and "it
    was in us" were probably meant of one result. (Where an argument is
    bound, the policy does not load at all: see check_same_call_clauses.)"""
    places = [(f"rule {key!r}", rule.requires)
              for key, rule in pol.rules.items()]
    for p in [*pol.patterns, *pol.session_phases()]:
        name = getattr(p, "phase", None) or f"pattern {p.name!r}"
        places.extend((f"{name} step {step.label(i)!r}", step.requires)
                      for i, step in enumerate(p.steps))
    out: list[LintFinding] = []
    told: set = set()
    for where, clauses in places:
        found = [pair for way in ways_through(clauses)
                 for pair in same_call_pairs(way)]
        for first, second, call in found:
            if first.any_result or second.any_result:
                continue
            if (id(first), id(second)) in told:
                continue
            told.add((id(first), id(second)))
            out.append(LintFinding(
                "warning", "CLAUSES_MAY_USE_DIFFERENT_RESULTS",
                f"{where} has two clauses on {call!r} that each check a "
                "value. They can be met by two different results. If you "
                "mean one result, put both lines under one clause's "
                "'result_checks'; if you mean two, add 'any_result: true' "
                "to one of the clauses"))
    return out


def _same_tool(one: str, other: str) -> bool:
    """Whether two tool patterns can name the same tool (a name or a
    wildcard on either side)."""
    return one == other or fnmatchcase(one, other) or fnmatchcase(other, one)


def _lint_freshness(pol: Policy) -> list[LintFinding]:
    """Two things that load and are probably not meant.

    A changing tool left out of every mutation group: safe, since it then
    outdates every reading, but most likely an omission.

    A step that can make a change more than once, needs a FRESH reading for
    it, and has no way to take one: steps only move forward, so a reading
    from an earlier step cannot be repeated unless that step keeps it
    callable, and a step under an approval runs only what was declared."""
    out: list[LintFinding] = []
    if pol.mutation_groups:
        grouped = [entry for group in pol.mutation_groups.values()
                   for entry in group.mutated_by]
        for key, rule in pol.rules.items():
            if rule.mutating and not any(_same_tool(key, e) for e in grouped):
                out.append(LintFinding(
                    "warning", "MUTATING_TOOL_IN_NO_GROUP",
                    f"{key!r} is mutating and is in no group under "
                    "'mutation_groups', so a call of it puts EVERY reading "
                    "out of date. That is safe, and probably an omission: "
                    "add it to the 'mutated_by' of the group it changes"))
    for p in pol.patterns:
        for i, step in enumerate(p.steps):
            if step.loop is not None or step.max_calls == 1:
                continue
            under_approval = (step.approval is not None
                              or p.block_at(i) is not None)
            for tool in step.tools:
                if not pol._may_mutate(tool):
                    continue
                clauses = [c for c in all_leaves(list(step.requires) + [
                    c for key, rule in pol.rules.items()
                    if _same_tool(tool, key) for c in rule.requires])
                    if c.is_plain]
                for clause in clauses:
                    if clause.since != "last_mutation":
                        continue
                    kept = any(_same_tool(call, entry)
                               for call in clause.required_calls
                               for earlier in p.steps[:i]
                               for entry in earlier.stays_callable)
                    here = not under_approval and any(
                        _same_tool(call, entry)
                        for call in clause.required_calls
                        for entry in step.tools)
                    if kept or here:
                        continue
                    where = f"pattern {p.name!r} step {step.label(i)!r}"
                    reading = " or ".join(clause.required_calls)
                    out.append(LintFinding(
                        "warning", "FRESH_EVIDENCE_OUT_OF_REACH",
                        f"{where} can call {tool!r} more than once, and "
                        f"each call needs a reading of {reading} taken "
                        "since the last change ('since: last_mutation'). "
                        "After the first call there is no way to take one: "
                        + ("the step is under an approval, which runs only "
                           "what was declared. " if under_approval else
                           f"{reading} is not a tool of this step, and steps "
                           "only move forward. ")
                        + f"Mark {reading} 'stays_callable' in the earlier "
                        "step that lists it: tools: [{tool: "
                        f"{clause.required_calls[0]}, stays_callable: true}}]"
                        + ("" if under_approval else
                           ", or list it in this step too")))
    return out


def _lint_rules_over_ungated_tools(pol: Policy) -> list[LintFinding]:
    """A rule is applied to gated calls only. A rule written on an open or a
    logged tool by name does not load at all. A rule whose key is a wildcard
    may take in such a tool beside gated ones: the rule is right for the
    others, so that is a warning, naming each tool the rule will not reach.
    Only tools the classification names in full can be seen from here."""
    out: list[LintFinding] = []
    wild = [k for k in pol.rules if any(ch in k for ch in "*?[")]
    named = [(cls, tool)
             for cls in ("open", "logged")
             for tool in getattr(pol.classification, cls)
             if not any(ch in tool for ch in "*?[")]
    for key in wild:
        fields = sorted(pol.rules[key].model_dump(exclude_defaults=True))
        if not fields:
            continue
        for cls, tool in named:
            if fnmatchcase(tool, key) \
                    and pol.classification.classify(tool) == cls:
                out.append(LintFinding(
                    "warning", "RULE_COVERS_UNGATED_TOOL",
                    f"rule {key!r} ({', '.join(fields)}) also matches "
                    f"{tool!r}, which is classed {cls!r}. A rule is applied "
                    f"to gated tools only, so it does nothing for {tool!r}: "
                    "nothing is checked, hidden or counted there. Class "
                    f"{tool!r} as gated if the rule is meant for it"))
    return out


def _lint_disqualifying(pol: Policy) -> list[LintFinding]:
    """A `disqualifying_call` clause at session scope, on a tool some pattern
    has the model call. One such result closes the gated call for the rest
    of the session, and nothing the model does reopens it. That may be what
    is meant; it is worth a look. (With `since: last_mutation` a later
    change clears it, so nothing is said.)"""
    places = [(f"rule {key!r}", rule.requires) for key, rule in pol.rules.items()]
    for p in [*pol.patterns, *pol.session_phases()]:
        name = getattr(p, "phase", None) or f"pattern {p.name!r}"
        places.extend((f"{name} step {step.label(i)!r}", step.requires)
                      for i, step in enumerate(p.steps))
    for flow in pol.superflows:
        places.extend((f"superflow {flow.name!r} stage {s.name!r} complete_when",
                       s.complete_when) for s in flow.stages)
    callable_tools = [tool for p in [*pol.patterns, *pol.session_phases()]
                      for step in p.steps for tool in step.tools]
    out: list[LintFinding] = []
    for where, clauses in places:
        for clause in all_leaves(clauses):
            if not clause.disqualifying or clause.scope != "session" \
                    or clause.since == "last_mutation":
                continue
            called = [call for call in clause.required_calls
                      if any(_same_tool(call, tool) for tool in callable_tools)]
            if called:
                out.append(LintFinding(
                    "warning", "DISQUALIFYING_FOR_THE_SESSION",
                    f"{where}: a 'disqualifying_call' clause on "
                    f"{' or '.join(called)} at session scope. One such "
                    "result closes the gated call for the rest of the "
                    "session, and nothing the model does reopens it. If that "
                    "is meant, leave it. If the model should be able to put "
                    "it right, add 'since: last_mutation' (only results "
                    "since the last change count) or use a narrower scope"))
    return out


_INLINE_FLAGS = re.compile(r"^\(\?[aiLmsux]+\)")


def _anchored(pattern: str) -> bool:
    """Whether a regular expression is held to the WHOLE value: it starts
    with ^ (or \\A) and ends with $ (or \\Z), any flags written first set
    aside. A pattern that is not is looked for anywhere in the value."""
    body = _INLINE_FLAGS.sub("", pattern)
    starts = body.startswith(("^", "\\A"))
    ends = (body.endswith("\\Z")
            or (body.endswith("$") and not body.endswith("\\$")))
    return starts and ends


def _lint_arg_conditions(pol: Policy) -> list[LintFinding]:
    """Conditions a rule puts on a call's arguments (`args`).

    An ERROR: a condition on an argument that ANOTHER rule matching the same
    tool hides. What the model sends for a hidden argument is discarded, so
    the condition would check nothing. (The same rule doing both does not
    load at all.)

    A warning: a `matches_regex` that is not anchored. It passes any value
    that CONTAINS a match, which is rarely what a restriction means."""
    out: list[LintFinding] = []
    for key, rule in pol.rules.items():
        for arg, cond in rule.args.items():
            top = arg.split(".")[0]
            for other_key, other in pol.rules.items():
                if other_key == key or top not in other.hide_params:
                    continue
                if (_is_concrete(key) and fnmatchcase(key, other_key)) or \
                        (_is_concrete(other_key) and fnmatchcase(other_key, key)):
                    out.append(LintFinding(
                        "error", "ARG_CONDITION_ON_HIDDEN",
                        f"rule {key!r} puts a condition on the argument "
                        f"{arg!r}, and rule {other_key!r}, which matches the "
                        f"same tool, hides {top!r}: whatever the model sends "
                        "for it is discarded, so the condition would check "
                        "nothing. Remove one of the two"))
            out.extend(_regex_finding(f"rule {key!r}", arg, cond))
    for owner in [*pol.patterns, *pol.session_phases()]:
        name = getattr(owner, "name", None) or owner.phase
        for i, step in enumerate(owner.steps):
            for tool, conditions in step.args.items():
                for arg, cond in conditions.items():
                    out.extend(_regex_finding(
                        f"{name!r} step {step.label(i)!r}, {tool}", arg, cond))
    # A step's condition that reaches outside a rule's, or sits beside one
    # it cannot be compared with. Both must hold, so the step does less than
    # it reads as doing. (Where nothing could pass, the policy does not
    # load.) The engine says the same when the policy is put in force.
    for where, text in pol.step_arg_findings():
        out.append(LintFinding("warning", "STEP_ARGS_BESIDE_RULE", text))
    return out


def _regex_finding(where: str, arg: str, cond) -> list[LintFinding]:
    if cond.group is not None:
        return [f for entry in cond.group[1]
                for f in _regex_finding(where, arg, entry)]
    found = cond.comparator
    if not found or found[0] != "matches_regex" or _anchored(found[1]):
        return []
    return [LintFinding(
        "warning", "REGEX_NOT_ANCHORED",
        f"{where}: the condition on {arg!r} is "
        f"matches_regex {found[1]!r}, which is looked for "
        "ANYWHERE in the value, so it passes any value that "
        "contains a match. Write ^ at the start and $ at the end "
        "to hold it to the whole value, or leave it as it is if "
        "\"contains\" is what is meant")]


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
    """Nested-loop coherence: a pattern reachable from itself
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
    """Superflow coherence: stages nothing can reach, and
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
# DSL schema migration lives in tmspl.migrate.
# --------------------------------------------------------------------------- #


