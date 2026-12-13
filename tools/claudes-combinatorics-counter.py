"""Count the combinations a TMSPL policy can take.

Each grammar field is given its CLASSES: the values that behave differently
from one another, not every value it could hold. `min_calls` has five (not
written, zero, one, more than one, negative), not one per integer. The counter then works out, for
each model:

  shapes     combinations of classes the model accepts
  rejected   combinations the model refuses to load (each is a "must fail" case)
  full       shapes with every nested model expanded (the complete count)
  pairwise   the fewest cases in which every pair of classes that can occur
             together does so at least once (found greedily, so an upper bound)

Whether a combination is valid is not restated here: each one is built from
the example values below and given to the real model, so the counter cannot
disagree with the grammar. Rules that only the whole Policy enforces (a named
approval, check or tag must be defined) are not applied at this level.

A model field with no entry here fails the run, so a field added to the
grammar has to be given its classes.

    uv run python tools/claudes-combinatorics-counter.py
    uv run python tools/claudes-combinatorics-counter.py --rows StepDef
"""

from __future__ import annotations

import argparse
import itertools
import json
import sys
import typing
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Callable

from pydantic import BaseModel, ValidationError

from tmspl.model import (LoopDef, Policy, RequireClause, StepDef,
                         _disqualifying_paths, path_steps)

OMIT = object()          # the key is left out of the document


@dataclass(frozen=True)
class Cls:
    """One class of a field: a label, a value that stands for it, and how
    many combinations it expands to (1 unless it holds a nested model).
    `example` and `weight` may be functions, worked out when needed."""
    label: str
    example: Any = OMIT
    weight: int | Callable[[], int] = 1


def unclassed(why: str) -> list[Cls]:
    """A field that changes nothing about what is allowed (a name, a note)."""
    return [Cls(f"({why})")]


PLAIN = {"required_calls": ["ops__inspect"]}
BOUND = {"required_call_result_path": "group", "gated_call_arg": "group"}
BINDING = {"required_calls": ["ops__inspect"], "arg_binding": [BOUND]}


def _binds(labels: dict) -> bool:
    return labels["arg_binding"] != "none"


def _plain(labels: dict) -> bool:
    return labels["arg_binding"] == "none"


# --------------------------------------------------------------------------- #
# The dictionary: model -> field -> classes.
# --------------------------------------------------------------------------- #
CLASSES: dict[type[BaseModel], dict[str, list[Cls]]] = {
    RequireClause: {
        # The earlier call whose result is the evidence. A tag is written
        # here as "tag:<name>" and is a literal once the policy is loaded.
        "required_calls": [Cls("none", []),
                           Cls("one", ["ops__inspect"]),
                           Cls("several", ["ops__inspect", "ops__list"]),
                           Cls("glob", ["ops__*"])],
        "min_count": [Cls("one", 1), Cls("more", 2)],
        # The result holds a collection of records, at a path or as the
        # whole result: every line must then hold on the same ENTRY.
        "one_entry_of": [Cls("none"), Cls("named", "items")],
        "one_entry_of_result": [Cls("no"), Cls("yes", True)],
        # A collection inside the entry the lines matched, to two levels
        # below the clause's own.
        "within_that_entry": [
            Cls("none"),
            Cls("one level", {"one_entry_of": "parts", "result_checks": [
                {"required_call_result_path": "ok"}]}),
            Cls("two levels", {"one_entry_of": "parts", "within_that_entry": {
                "one_entry_of": "pieces", "result_checks": [
                    {"required_call_result_path": "ok"}]}})],
        # Lines tying an argument of the gated call to the result.
        "arg_binding": [Cls("none"),
                        Cls("exact", [BOUND]),
                        Cls("soft", [{**BOUND, "soft": True}]),
                        Cls("fan-out", [{**BOUND, "required_call_result_path":
                                         "items.*.group"}]),
                        Cls("two lines", [BOUND, {
                            "required_call_result_path": "region",
                            "gated_call_arg": "region"}])],
        # Lines comparing the result with a value written in the policy.
        # Every line of both sections is judged on the SAME result, so a
        # "*" may appear only where the clause has one line in all.
        "result_checks": [
            Cls("none"),
            Cls("present", [{"required_call_result_path": "health"}]),
            Cls("equals", [{"required_call_result_path": "health",
                            "equals": "ready"}]),
            Cls("has_item", [{"required_call_result_path": "labels",
                              "has_item": "ready"}]),
            Cls("has_text", [{"required_call_result_path": "summary",
                              "has_text": "ready"}]),
            Cls("fan-out", [{"required_call_result_path": "items.*.state",
                             "equals": "ready"}]),
            # the value is there, and is null; and nothing is there at all
            Cls("null", [{"required_call_result_path": "owner",
                          "equals": None}]),
            Cls("absent", [{"required_call_result_path": "lock",
                            "exists": False}]),
            # the key is filled from an argument of the gated call
            Cls("by key", [{"required_call_result_path": "{group}.health",
                            "equals": "ready"}]),
            Cls("two lines", [
                {"required_call_result_path": "health", "equals": "ready"},
                {"required_call_result_path": "owner"}]),
            # a group in place of a line: one of its lines is enough
            Cls("a group", [{"any_of": [
                {"required_call_result_path": "health", "equals": "ready"},
                {"required_call_result_path": "state", "equals": "ok"}]}])],
        # This fact may come from another result than a sibling clause on
        # the same call. (Whether there IS a sibling is the policy's to say.)
        "any_result": [Cls("no"), Cls("yes", True)],
        # How recent the evidence must be: not said, newer than the last
        # change that matters to it, or any age.
        "since": [Cls("not said"), Cls("last_mutation", "last_mutation"),
                  Cls("ever", "ever")],
        "scope": [Cls(s, s) for s in ("execution", "ancestors", "subtree",
                                      "stage", "cycle", "session")],
        "note": unclassed("text"),
        # Written `disqualifying_call`: the clause holds when NO such result
        # is there (see WRITTEN for how the document is built).
        "disqualifying": [Cls("no"), Cls("yes", True)],
        # The clause is an entry of a group. With both, it is an entry of an
        # `all_of` that is itself an entry of an `any_of`.
        "any_of": [Cls("none"), Cls("an entry", True)],
        "all_of": [Cls("none"), Cls("an entry", True)],
    },
    LoopDef: {
        "patterns": [Cls("none", []),
                     Cls("one", ["inspect-item"]),
                     Cls("several", ["inspect-item", "repair-item"])],
        "count": [Cls("satisfied", "satisfied"), Cls("any", "any")],
    },
    StepDef: {
        "name": unclassed("text"),
        "tools": [Cls("none", []),
                  Cls("one", ["ops__apply"]),
                  Cls("several", ["ops__apply", "ops__list"]),
                  Cls("glob", ["ops__*"])],
        # Whether a tool of the step stays callable after the step has
        # passed. Written on the tool's entry in `tools`, so it has no
        # value of its own here (see DERIVED).
        "stays_callable": [Cls("none"), Cls("kept")],
        # "not written" is the default, one call. "negative" never loads.
        "min_calls": [Cls("not written"), Cls("zero", 0), Cls("one", 1),
                      Cls("more", 2), Cls("negative", -1)],
        # Relative to min_calls, because that is what decides the behaviour.
        "max_calls": [Cls("none"),
                      Cls("equal to min", lambda d: d.get("min_calls", 1)),
                      Cls("above min", lambda d: d.get("min_calls", 1) + 1),
                      Cls("below min", lambda d: d.get("min_calls", 1) - 1)],
        # A list, bounded at two clauses. Whether one of them binds an
        # argument is kept apart: a loop step may not have one.
        "requires": [
            Cls("none", []),
            Cls("one, no binding", [PLAIN],
                lambda: count(RequireClause, _plain)),
            Cls("one, binding", [BINDING],
                lambda: count(RequireClause, _binds)),
            Cls("two, no binding", [PLAIN, PLAIN],
                lambda: count(RequireClause, _plain) ** 2),
            Cls("two, a binding", [PLAIN, BINDING],
                lambda: count(RequireClause) ** 2
                - count(RequireClause, _plain) ** 2),
        ],
        "loop": [
            Cls("none"),
            Cls("count satisfied", {"patterns": ["inspect-item"]},
                lambda: count(LoopDef, lambda l: l["count"] == "satisfied")),
            Cls("count any", {"patterns": ["inspect-item"], "count": "any"},
                lambda: count(LoopDef, lambda l: l["count"] == "any")),
        ],
        "http_check": [Cls("none"), Cls("named", "ready")],
        "approval": [Cls("none"), Cls("named", "change")],
        # Set by TMSPL on a plan's steps inside `approve_together`.
        "together": [Cls("none"), Cls("grouped", 1)],
        # What the step asks of a tool's arguments while the call is in it.
        "args": [Cls("none"),
                 Cls("on a tool", lambda d: {
                     (d.get("tools") or ["ops__apply"])[0]: {
                         "count": {"at_most": 3}}})],
        # Not a field of the step (see DERIVED): whether a rule on a tool
        # the step takes names an approval.
        "rule_approval": [Cls("none"), Cls("on a tool")],
    },
}


# Classes that are not fields of the model: they come from the rest of the
# policy, and change what the step or clause allows all the same. Each has a
# test of which combinations can occur, since the model cannot say.
DERIVED: dict[type[BaseModel], dict[str, Callable[[dict], bool]]] = {
    StepDef: {
        # a loop step takes no tools, so no rule on a tool reaches it
        "rule_approval": lambda labels: not (
            labels["rule_approval"] != "none" and labels["loop"] != "none"),
        # a kept tool is a tool of the step, in a pattern an author wrote
        "stays_callable": lambda labels: not (
            labels["stays_callable"] != "none" and (
                labels["tools"] == "none" or labels["loop"] != "none"
                or labels["together"] != "none")),
        # a plan names each tool exactly: a grouped step has no wildcard
        "together": lambda labels: not (
            labels["together"] != "none" and labels["tools"] == "glob"),
        # `args` is keyed by a tool of the step (the policy checks this)
        "args": lambda labels: not (
            labels["args"] != "none" and labels["tools"] == "none"),
    },
}


# How a document is written where it differs from the classes' own values.
OTHER = {"required_calls": ["ops__other"]}


def _written_clause(data: dict) -> dict:
    data = dict(data)
    in_any, in_all = data.pop("any_of", False), data.pop("all_of", False)
    if data.pop("disqualifying", False):
        if data.get("min_count") == 1:          # the default, not written
            del data["min_count"]
        data["disqualifying_calls"] = data.pop("required_calls", [])
        data = _disqualifying_paths(data, to_plain=False)
    if in_all:
        data = {"all_of": [data, OTHER]}
    if in_any:
        data = {"any_of": [data, OTHER]}
    return data


WRITTEN: dict[type[BaseModel], Callable[[dict], dict]] = {
    RequireClause: _written_clause,
}

# Fields that only WRAP what the rest describes, so whether the rest loads
# does not depend on them: a clause loads or not, whichever group it is an
# entry of. They are not multiplied through the combinations (three such
# fields would make eight times the work); every combination is counted
# once for each way of wrapping it, and each wrapper class is paired with
# every class that occurs.
WRAPPERS: dict[type[BaseModel], tuple[str, ...]] = {
    RequireClause: ("any_of", "all_of"),
}


# Combinations known not to load, told from the labels alone, so they are
# not built and tried. Only what the model refuses in so many words.
def _clause_never_loads(labels: dict) -> bool:
    return labels["required_calls"] == "none" or (
        labels["disqualifying"] == "yes" and (
            labels["arg_binding"] != "none" or labels["min_count"] != "one"
            or labels["any_result"] != "no"
            or labels["result_checks"] == "by key"))


NEVER: dict[type[BaseModel], Callable[[dict], bool]] = {
    RequireClause: _clause_never_loads,
}


# Classes written inside a nested block of the model: class name -> (the key
# the block is written under, the model's field for it). They keep their own
# names in the tables, and are placed in the block when a document is built.
NESTED: dict[type[BaseModel], dict[str, tuple[str, str]]] = {}


# --------------------------------------------------------------------------- #
# Counting.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Combo:
    labels: tuple[tuple[str, str], ...]     # (field, class label), in order
    weight: int
    valid: bool

    def as_dict(self) -> dict[str, str]:
        return dict(self.labels)


def _weight(cls: Cls) -> int:
    return cls.weight() if callable(cls.weight) else cls.weight


@lru_cache(maxsize=None)
def combos(model: type[BaseModel]) -> tuple[Combo, ...]:
    """Every combination of the model's classes, each tried on the model."""
    wrappers = WRAPPERS.get(model, ())
    fields = {n: (cs[:1] if n in wrappers else cs)
              for n, cs in CLASSES[model].items()}
    names = list(fields)
    wrapped = 1
    for n in wrappers:
        wrapped *= len(CLASSES[model][n])
    never = NEVER.get(model)
    pair = {(n, c.label): (n, c.label) for n, cs in fields.items() for c in cs}
    out = []
    for picked in itertools.product(*fields.values()):
        if never is not None and never(
                {n: c.label for n, c in zip(names, picked)}):
            out.append(Combo(tuple(pair[n, c.label]
                                   for n, c in zip(names, picked)), 0, False))
            continue
        data = {n: c.example for n, c in zip(names, picked)
                if c.example is not OMIT and not callable(c.example)}
        for n, c in zip(names, picked):       # values that depend on others
            if callable(c.example):
                data[n] = c.example(data)
        for name, (block, _field) in NESTED.get(model, {}).items():
            if name in data:
                data.setdefault(block, {})[name] = data.pop(name)
        try:
            model.model_validate(WRITTEN.get(model, dict)(data))
            valid = True
        except (ValidationError, ValueError):
            valid = False
        labels = {n: c.label for n, c in zip(names, picked)}
        valid = valid and all(can_occur(labels)
                              for can_occur in DERIVED.get(model, {}).values())
        weight = wrapped
        for c in picked:
            weight *= _weight(c)
        out.append(Combo(tuple(pair[n, c.label] for n, c in zip(names, picked)),
                         weight, valid))
    return tuple(out)


def document(model: type[BaseModel], labels: dict[str, str]) -> dict:
    """The document that stands for one combination of class labels: what
    `combos` tries on the model. (Used by the tests that run every pairwise
    case, so a new class is exercised without a case written by hand.)"""
    data: dict = {}
    late = []
    for name, classes in CLASSES[model].items():
        cls = next(c for c in classes if c.label == labels[name])
        if callable(cls.example):
            late.append((name, cls.example))
        elif cls.example is not OMIT:
            data[name] = cls.example
    for name, example in late:
        data[name] = example(data)
    for name, (block, _field) in NESTED.get(model, {}).items():
        if name in data:
            data.setdefault(block, {})[name] = data.pop(name)
    return WRITTEN.get(model, dict)(data)


@lru_cache(maxsize=None)     # asked again for every step shape
def count(model: type[BaseModel],
          where: Callable[[dict], bool] | None = None) -> int:
    """The full number of valid combinations of `model`, nested models
    expanded; `where` keeps only those whose class labels it accepts."""
    return sum(c.weight for c in combos(model)
               if c.valid and (where is None or where(c.as_dict())))


def pairwise(model: type[BaseModel]) -> list[Combo]:
    """Valid combinations that between them hold every pair of classes able
    to occur together. Greedy: each pick covers the most pairs still open."""
    valid = [c for c in combos(model) if c.valid]
    pairs_of = [frozenset(itertools.combinations(c.labels, 2)) for c in valid]
    open_pairs = set().union(*pairs_of) if pairs_of else set()
    chosen: list[Combo] = []
    while open_pairs:
        best = max(range(len(valid)),
                   key=lambda i: len(pairs_of[i] & open_pairs))
        chosen.append(valid[best])
        open_pairs -= pairs_of[best]
    # ... and, for each way of wrapping, rows that between them hold every
    # class that occurs (so each is paired with each wrapper class).
    for wrapping in _wrappings(model)[1:]:
        open_labels = {label for c in valid for label in c.labels
                       if label[0] not in WRAPPERS[model]}
        while open_labels:
            best = max(valid, key=lambda c: len(open_labels & set(c.labels)))
            open_labels -= set(best.labels)
            chosen.append(Combo(tuple(
                (n, wrapping.get(n, label)) for n, label in best.labels),
                best.weight, True))
    return chosen


def _wrappings(model: type[BaseModel]) -> list[dict[str, str]]:
    """Each way the model's wrapper fields can be set; the first is "not
    wrapped"."""
    names = WRAPPERS.get(model, ())
    return [dict(zip(names, labels)) for labels in itertools.product(
        *([c.label for c in CLASSES[model][n]] for n in names))]


def valid_pairs(model: type[BaseModel]) -> set:
    """Every pair of (field, class label) that occurs in some valid mix."""
    found = set().union(*(itertools.combinations(c.labels, 2)
                          for c in combos(model) if c.valid))
    wrappers = WRAPPERS.get(model, ())
    if not wrappers:
        return found
    order = list(CLASSES[model])
    occurring = {label for a, b in found for label in (a, b)
                 if label[0] not in wrappers}
    wrapper_labels = [(n, c.label) for n in wrappers for c in CLASSES[model][n]]
    for w in wrapper_labels:
        for other in [*occurring, *wrapper_labels]:
            if other[0] != w[0]:
                found.add(tuple(sorted((w, other),
                                       key=lambda l: order.index(l[0]))))
    return found


# --------------------------------------------------------------------------- #
# The other direction: which classes is a REAL step or clause, taken from a
# loaded policy? Used by the test suite's coverage report to see which
# combinations the tests actually ran. The labels are the ones in CLASSES.
#
# A loaded policy has had its tags expanded into `tools`; `tag_tools` is what
# the tags named, so the tools written by hand can be told apart again.
# --------------------------------------------------------------------------- #
def _tools_label(tools: list[str], tag_tools: set[str]) -> str:
    own = [t for t in tools if t not in tag_tools]
    if not own:
        return "none"
    if any(ch in t for t in own for ch in "*?["):
        return "glob"
    return "one" if len(own) == 1 else "several"


def _single(model: type[BaseModel], field: str) -> str:
    return CLASSES[model][field][0].label


def _has_wildcard(path) -> bool:
    return any(kind == "each" for kind, _ in path_steps(path))


def classify_clause(clause: RequireClause,
                    tag_tools: set[str] = frozenset(),
                    inside: frozenset = frozenset()) -> dict[str, str]:
    """`inside`: the kinds of group ("any_of", "all_of") the clause is an
    entry of; the clause itself is never a group (see `leaves_in_groups`)."""
    binding, checks = clause.arg_binding, clause.result_checks
    if not binding:
        bound = "none"
    elif len(binding) > 1:
        bound = "two lines"
    elif _has_wildcard(binding[0].required_call_result_path):
        bound = "fan-out"
    else:
        bound = "soft" if binding[0].soft else "exact"
    if not checks:
        checked = "none"
    elif len(checks) > 1:
        checked = "two lines"
    elif checks[0].group is not None:
        checked = "a group"
    elif _has_wildcard(checks[0].required_call_result_path):
        checked = "fan-out"
    elif checks[0].placeholders:
        checked = "by key"
    else:
        found = checks[0].comparator
        # an exact or a soft condition: a condition is set either way
        # (and so for every comparison that judges ONE value against a
        # written one: not_equals, one_of, the numeric ones, like,
        # matches_regex. They share one judging function and differ only
        # in it, which tests/test_more_comparators.py covers value by
        # value; as classes here they would multiply the pairs and test
        # nothing new)
        checked = ("present" if found is None or found == ("exists", True)
                   else "absent" if found[0] == "exists"
                   else "null" if found[1] is None
                   else found[0] if found[0] in ("has_item", "has_text")
                   else "equals")
    return {
        "required_calls": _tools_label(clause.required_calls, tag_tools),
        "min_count": "one" if clause.min_count == 1 else "more",
        "one_entry_of": "none" if clause.one_entry_of is None else "named",
        "one_entry_of_result": "yes" if clause.one_entry_of_result else "no",
        "within_that_entry": ("none", "one level",
                              "two levels")[len(clause.levels) - 1],
        "arg_binding": bound,
        "result_checks": checked,
        "any_result": "yes" if clause.any_result else "no",
        "since": clause.since or "not said",
        "scope": clause.scope,
        "note": _single(RequireClause, "note"),
        "disqualifying": "yes" if clause.disqualifying else "no",
        "any_of": "an entry" if "any_of" in inside else "none",
        "all_of": "an entry" if "all_of" in inside else "none",
    }


def leaves_in_groups(clause: RequireClause, inside: frozenset = frozenset()
                     ) -> list[tuple[RequireClause, frozenset]]:
    """Each clause an entry of `requires` stands for, with the kinds of
    group it sits in."""
    if clause.group is None:
        return [(clause, inside)]
    kind, entries = clause.group
    return [found for entry in entries
            for found in leaves_in_groups(entry, inside | {kind})]


def written_clauses(clauses: list[RequireClause]) -> list[RequireClause]:
    """The clauses an author wrote. A loaded policy also holds the ones the
    loader adds for an http_check (on "validate:<tool>"); those are left out."""
    return [c for c in clauses
            if not (c.required_calls and all(t.startswith("validate:")
                                             for t in c.required_calls))]


def classify_step(step: StepDef, tag_tools: set[str] = frozenset(),
                  rule_approval: bool = False) -> dict[str, str]:
    """`rule_approval`: a rule on a tool the step takes names an approval
    (the caller knows the policy; the step does not)."""
    clauses = written_clauses(step.requires)
    binding = any(c.binds for c in clauses)
    if "min_calls" not in step.model_fields_set:
        min_calls = "not written"
    else:
        min_calls = {0: "zero", 1: "one"}.get(step.min_calls, "more")
    return {
        "name": _single(StepDef, "name"),
        "tools": _tools_label(step.tools, tag_tools),
        "stays_callable": "kept" if step.stays_callable else "none",
        "min_calls": min_calls,
        "max_calls": ("none" if step.max_calls is None else
                      "equal to min" if step.max_calls == step.min_calls else
                      "above min"),
        "requires": ("none" if not clauses else
                     ("one, " if len(clauses) == 1 else "two, ")
                     + (("binding" if len(clauses) == 1 else "a binding")
                        if binding else "no binding")),
        "loop": ("none" if step.loop is None else f"count {step.loop.count}"),
        "http_check": "none" if step.http_check is None else "named",
        "approval": "none" if step.approval is None else "named",
        "together": "none" if step.together is None else "grouped",
        "args": "on a tool" if step.args else "none",
        "rule_approval": "on a tool" if rule_approval else "none",
    }


def pairs_of(model: type[BaseModel], labels: dict[str, str]) -> set:
    """The pairs one classified step or clause holds, in valid_pairs' form."""
    ordered = tuple((name, labels[name]) for name in CLASSES[model])
    return set(itertools.combinations(ordered, 2))


# --------------------------------------------------------------------------- #
# The check: every field of a classed model has classes, and nothing is stale.
# --------------------------------------------------------------------------- #
def _models_under(annotation: Any, found: set) -> None:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        if annotation not in found:
            found.add(annotation)
            for field in annotation.model_fields.values():
                _models_under(field.annotation, found)
        return
    for inner in typing.get_args(annotation):
        _models_under(inner, found)


def problems() -> list[str]:
    out = []
    for model, fields in CLASSES.items():
        real = set(model.model_fields) | set(DERIVED.get(model, {}))
        nested = NESTED.get(model, {})
        fields = ({name for name in fields if name not in nested}
                  | {field for name, (_block, field) in nested.items()
                     if name in fields})
        for name in sorted(real - set(fields)):
            out.append(f"{model.__name__}.{name} has no classes")
        for name in sorted(set(fields) - real):
            out.append(f"{model.__name__}.{name} is classed but is not a "
                       "field of the model")
    return out


def not_yet_classed() -> list[str]:
    found: set = set()
    _models_under(Policy, found)
    return sorted(m.__name__ for m in found if m not in CLASSES)


# --------------------------------------------------------------------------- #
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rows", metavar="MODEL",
                        help="print the pairwise cases for one model")
    parser.add_argument("--dictionary", action="store_true",
                        help="print representative class counts per field and list unclassified models")
    opts = parser.parse_args()

    found = problems()
    if found:
        print("The class dictionary does not match the grammar:")
        for line in found:
            print(f"  {line}")
        return 1

    by_name = {m.__name__: m for m in CLASSES}
    if opts.dictionary:
        print(json.dumps({
            "classes_per_field": {
                model.__name__: {name: len(classes) for name, classes in fields.items()}
                for model, fields in CLASSES.items()
            },
            "unclassified_models": not_yet_classed(),
        }, indent=2))
        return 0
    if opts.rows:
        if opts.rows not in by_name:
            print(f"no classes for {opts.rows!r}; classed: {sorted(by_name)}")
            return 1
        model = by_name[opts.rows]
        varying = [n for n, cls in CLASSES[model].items() if len(cls) > 1]
        for i, combo in enumerate(pairwise(model), start=1):
            labels = combo.as_dict()
            print(f"{i:>3}  " + "  ".join(f"{n}={labels[n]}" for n in varying))
        return 0

    print(f"{'model':<16}{'shapes':>8}{'rejected':>10}{'full':>16}"
          f"{'pairwise':>10}")
    for model in CLASSES:
        all_ = combos(model)
        shapes = sum(1 for c in all_ if c.valid)
        print(f"{model.__name__:<16}{shapes:>8}{len(all_) - shapes:>10}"
              f"{count(model):>16,}{len(pairwise(model)):>10}")
    rest = not_yet_classed()
    if rest:
        print(f"\nNot classed yet ({len(rest)}): {', '.join(rest)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
