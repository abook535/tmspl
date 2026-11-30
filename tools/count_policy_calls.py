"""Count serial call histories up to a chosen depth in a fresh named execution.

Each reachable prefix branches once per representative next request. A refusal
ends the branch. Only an admitted call branches on its possible host outcomes.
At the final depth count admission decisions before settlement. Previous host
failures are possible history, distinct from a policy refusing the request.
"""

from __future__ import annotations

import argparse
import asyncio
import itertools
import json
import math
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, PositiveInt, RootModel, model_validator

from tmspl import callpath
from tmspl.callpath import CallContext, Outcome, failed, not_run, succeeded, unknown
from tmspl.engine import Engine
from tmspl.load import load_policy
from tmspl.model import Policy, PolicyError
from tmspl.names import is_tool_name
from tmspl.results import Refuse, Refused

ROOT = Path(__file__).resolve().parents[1]


class ToolDomain(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    arguments: dict[str, PositiveInt] = Field(default_factory=dict)
    echo: list[str] = Field(default_factory=list)
    results: list[dict[str, Any]] = Field(default_factory=lambda: [{}], min_length=1)
    outcomes: list[Literal["succeeded", "failed", "unknown", "not_run"]] = Field(
        default_factory=lambda: ["succeeded"], min_length=1
    )

    @model_validator(mode="after")
    def check_alternatives(self):
        if set(self.echo) - self.arguments.keys():
            raise ValueError("echo must name a configured argument")
        if any(set(self.echo).intersection(result) for result in self.results):
            raise ValueError("a result field cannot also come from echo")
        if len(set(self.outcomes)) != len(self.outcomes):
            raise ValueError("each outcome must be listed only once")
        result_keys = {json.dumps(r, sort_keys=True, allow_nan=False) for r in self.results}
        if len(result_keys) != len(self.results):
            raise ValueError("result alternatives must be distinct")
        return self

    def sizes(self):
        requests = math.prod(self.arguments.values())
        settlements = len(self.outcomes)
        if "succeeded" in self.outcomes:
            settlements += len(self.results) - 1
        return {"requests": requests, "outcomes_per_admission": settlements}

    def requests(self, tool):
        values = [range(1, size + 1) for size in self.arguments.values()]
        for selection in itertools.product(*values):
            args = dict(zip(self.arguments, selection))
            settlements = []
            for kind in self.outcomes:
                if kind == "succeeded":
                    echoed = {field: args[field] for field in self.echo}
                    settlements.extend(succeeded({**result, **echoed}) for result in self.results)
                else:
                    make_outcome = {"failed": failed, "unknown": unknown, "not_run": not_run}
                    settlements.append(make_outcome[kind]("representative host outcome"))
            yield Request(tool, args, tuple(settlements))


@dataclass(frozen=True)
class Request:
    tool: str
    args: dict
    settlements: tuple[Outcome, ...]


def policy_location(refusal: Refuse, pattern: str, tool: str) -> tuple[str, ...]:
    """Attribute once to the primary source reported by this decision."""
    source = refusal.facts.get("source", {})
    if source.get("kind") == "rule":
        return ("rules", source["rule"], refusal.code)
    if source.get("kind") == "step":
        return ("patterns", pattern, "steps", str(source["index"]), refusal.code)
    if source.get("kind") == "loop_guard":
        return ("loop_guard", source["limit"], refusal.code)
    if refusal.code == "NOT_IN_PATTERN":
        return ("patterns", pattern, refusal.code)
    if refusal.code == "REPEAT_CALL":
        return ("loop_guard", "max_repeat_identical", refusal.code)
    if refusal.code == "INJECTION_UNRESOLVED":
        return ("rules_for_tool", tool, "inject_args", refusal.code)
    if refusal.code == "TOOL_BLOCKED":
        return ("classification", "blocked", refusal.code)
    return ("other", refusal.code)


def tree(counts):
    result = {}
    for path, count in sorted(counts.items()):
        node = result
        for key in path[:-1]:
            node = node.setdefault(key, {})
        node[path[-1]] = count
    return result


def missing_sources(refusal: Refuse):
    """A policy source appears once for each unmet prerequisite it supplied."""
    sources = []
    for item in refusal.facts.get("unmet", ()):
        source = item["source"]
        if source["kind"] == "step":
            location = f"patterns[{source['pattern']}].steps[{source['index']}]"
        else:
            location = f"rules[{source['rule']}]"
        sources.append(location)
    return tuple(sorted(sources))


def predicate_counts(policy: Policy, patterns: list[str]) -> dict:
    """Number of configured checks of each kind on the named call path."""
    return {
        "classification": {"blocked_selectors": len(policy.classification.blocked)},
        "patterns": {
            p.name: {"steps": [
                {"requires": len(step.requires), "min_calls": int(step.min_calls > 0),
                 "max_calls": int(step.max_calls is not None),
                 "approval": int(step.approval is not None),
                 "loop": int(step.loop is not None), "http_check": int(step.http_check is not None)}
                for step in p.steps
            ]}
            for p in policy.patterns if p.name in patterns
        },
        "rules": {
            key: {"requires": len(rule.requires),
                  "required_injections": sum(spec.required for spec in rule.inject_args.values()),
                  "max_calls_per_execution": int(rule.max_calls_per_execution is not None),
                  "max_calls_per_session": int(rule.max_calls_per_session is not None),
                  "http_check": int(rule.http_check is not None)}
            for key, rule in policy.rules.items()
        },
        "loop_guard": {"max_calls_per_execution": 1, "max_repeat_identical": 1},
    }


async def count_pattern(policy: Policy, pattern: str, requests: list[Request], depth: int):
    tools = sorted({r.tool for r in requests})
    levels = [Counter() for _ in range(depth)]
    refusals = Counter()
    prerequisite_sets = Counter()
    # Each prefix is (request, simulated settlement). An answered request has
    # no host settlement. Replay into private memory so siblings cannot share
    # a ledger, reservation, step position, or evidence from another branch.
    async def visit(prefix):
        level = levels[len(prefix)]
        for request in requests:
            engine = Engine(policy, tools=tools)
            session = engine.open_session("count", "count")
            execution = engine.start_execution(session["gate_session_id"], "count", pattern_name=pattern)
            context = CallContext(execution["execution_id"], "count")
            for previous, outcome in prefix:
                begun = callpath.begin_call(engine, previous.tool, previous.args, context)
                expected = "answer" if outcome is None else "allow"
                if begun.decision != expected:
                    raise RuntimeError(f"replay diverged for {previous.tool}: {begun.decision}")
                if outcome is not None:
                    settled = await callpath.finish_call(engine, begun, outcome, duration_ms=0)
                    if settled.refusal:
                        raise RuntimeError(settled.refusal.message)

            begun = callpath.begin_call(engine, request.tool, request.args, context)
            if begun.broken:
                raise RuntimeError(begun.refusal.message)
            level[begun.decision] += 1
            if begun.refusal:
                refusals[policy_location(begun.refusal, pattern, request.tool)] += 1
                if sources := missing_sources(begun.refusal):
                    prerequisite_sets[sources] += 1
            elif len(prefix) + 1 < depth:
                outcomes = (None,) if begun.answer else request.settlements
                for outcome in outcomes:
                    await visit((*prefix, (request, outcome)))

    await visit(())
    finished = levels[-1]["allow"] + levels[-1]["answer"]
    refused = sum(refusals.values())
    return {
        "by_attempt": [
            {"attempt": i, **{k: c[k] for k in ("allow", "answer", "refuse")}}
            for i, c in enumerate(levels, start=1)
        ],
        "first_refusals": tree(refusals),
        "unmet_prerequisite_sources": [
            {"sources": dict(Counter(sources)), "histories": count}
            for sources, count in sorted(prerequisite_sets.items())
        ],
        "refused_histories": refused,
        "reached_depth_without_refusal": finished,
        "terminal_histories": finished + refused,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, default=ROOT / "examples/policy.yaml")
    parser.add_argument("--domain", type=Path, default=ROOT / "examples/call-count-domain.yaml")
    parser.add_argument("--pattern", help="one named pattern (default: every named pattern)")
    parser.add_argument("--depth", type=int, default=2, help="maximum attempted calls")
    parser.add_argument("--dictionary", action="store_true", help="show numeric policy and input dictionaries")
    args = parser.parse_args()
    if args.depth < 1:
        parser.error("--depth must be positive")
    try:
        policy = load_policy(args.policy)
        raw = yaml.safe_load(args.domain.read_text())
        domains = RootModel[dict[str, ToolDomain]].model_validate(raw).root
        if not domains:
            parser.error("the domain must contain at least one tool")
        for tool in domains:
            if not is_tool_name(tool):
                parser.error(f"invalid registered tool name {tool!r}")
        names = [p.name for p in policy.patterns]
        if args.pattern and args.pattern not in names:
            parser.error(f"unknown pattern {args.pattern!r}; choose from {names}")
        if args.pattern:
            names = [args.pattern]
        sizes = {tool: domain.sizes() for tool, domain in domains.items()}
        report = {"tools": sizes, "requests_per_prefix": sum(s["requests"] for s in sizes.values())}
        if args.dictionary:
            report["configured_check_counts"] = predicate_counts(policy, names)
        else:
            requests = [r for tool, spec in domains.items() for r in spec.requests(tool)]
            report["max_attempts"] = args.depth
            report["patterns"] = {}
            totals = dict.fromkeys(("refused_histories", "reached_depth_without_refusal", "terminal_histories"), 0)
            for name in names:
                try:
                    counts = asyncio.run(count_pattern(policy, name, requests, args.depth))
                except Refused as exc:
                    # Fresh sessions cannot enter every pattern (e.g. a required bootstrap).
                    report["patterns"][name] = {"start_refusal": exc.refusal.code}
                    continue
                report["patterns"][name] = counts
                for key in totals:
                    totals[key] += counts[key]
            report["totals"] = totals
    except (OSError, PolicyError, ValueError, yaml.YAMLError) as exc:
        parser.error(str(exc))
    print(yaml.safe_dump(report, sort_keys=False), end="")


if __name__ == "__main__":
    main()
