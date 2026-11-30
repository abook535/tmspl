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

from tmspl.model import LoopDef, Policy, RequireClause, StepDef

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


PLAIN = {"tools": ["ops__inspect"]}
BINDING = {"tools": ["ops__inspect"], "return": {"path": "group"},
           "arg_to_match_return": "group"}


def _binds(labels: dict) -> bool:
    return labels["arg_to_match_return"] != "none"


def _plain(labels: dict) -> bool:
    return labels["arg_to_match_return"] == "none"


# --------------------------------------------------------------------------- #
# The dictionary: model -> field -> classes.
# --------------------------------------------------------------------------- #
CLASSES: dict[type[BaseModel], dict[str, list[Cls]]] = {
    RequireClause: {
        "tools": [Cls("none", []),
                  Cls("one", ["ops__inspect"]),
                  Cls("several", ["ops__inspect", "ops__list"]),
                  Cls("glob", ["ops__*"])],
        "tags": [Cls("none"), Cls("one", ["reads"])],
        "min_count": [Cls("one", 1), Cls("more", 2)],
        "path": [Cls("none"),
                 Cls("plain", "health"),
                 Cls("fan-out", "items.*.state")],
        "equals": [Cls("none"), Cls("set", "ready")],
        "contains": [Cls("none"), Cls("set", "ready")],
        "arg_to_match_return": [Cls("none"), Cls("set", "group")],
        "scope": [Cls(s, s) for s in ("execution", "ancestors", "subtree",
                                      "stage", "cycle", "session")],
        "note": unclassed("text"),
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
        "tags": [Cls("none"), Cls("one", ["reads"])],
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
    },
}


# Classes written inside a nested block of the model: class name -> (the key
# the block is written under, the model's field for it). They keep their own
# names in the tables, and are placed in the block when a document is built.
NESTED: dict[type[BaseModel], dict[str, tuple[str, str]]] = {
    RequireClause: {name: ("return", "returns")
                    for name in ("path", "equals", "contains")},
}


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
    fields = CLASSES[model]
    names = list(fields)
    out = []
    for picked in itertools.product(*fields.values()):
        data = {n: c.example for n, c in zip(names, picked)
                if c.example is not OMIT and not callable(c.example)}
        for n, c in zip(names, picked):       # values that depend on others
            if callable(c.example):
                data[n] = c.example(data)
        for name, (block, _field) in NESTED.get(model, {}).items():
            if name in data:
                data.setdefault(block, {})[name] = data.pop(name)
        try:
            model.model_validate(data)
            valid = True
        except (ValidationError, ValueError):
            valid = False
        weight = 1
        for c in picked:
            weight *= _weight(c)
        out.append(Combo(tuple((n, c.label) for n, c in zip(names, picked)),
                         weight, valid))
    return tuple(out)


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
    return chosen


def valid_pairs(model: type[BaseModel]) -> set:
    """Every pair of (field, class label) that occurs in some valid mix."""
    return set().union(*(itertools.combinations(c.labels, 2)
                         for c in combos(model) if c.valid))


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


def classify_clause(clause: RequireClause,
                    tag_tools: set[str] = frozenset()) -> dict[str, str]:
    def is_set(value: Any) -> str:
        return "none" if value is None else "set"
    return {
        "tools": _tools_label(clause.tools, tag_tools),
        "tags": "one" if clause.tags else "none",
        "min_count": "one" if clause.min_count == 1 else "more",
        "path": ("none" if clause.path is None else
                 "fan-out" if "*" in clause.path.split(".") else "plain"),
        "equals": is_set(clause.equals),
        "contains": is_set(clause.contains),
        "arg_to_match_return": is_set(clause.arg_to_match_return),
        "scope": clause.scope,
        "note": _single(RequireClause, "note"),
    }


def written_clauses(clauses: list[RequireClause]) -> list[RequireClause]:
    """The clauses an author wrote. A loaded policy also holds the ones the
    loader adds for an http_check (on "validate:<tool>"); those are left out."""
    return [c for c in clauses
            if not (c.tools and all(t.startswith("validate:") for t in c.tools))]


def classify_step(step: StepDef,
                  tag_tools: set[str] = frozenset()) -> dict[str, str]:
    clauses = written_clauses(step.requires)
    binding = any(c.arg_to_match_return is not None for c in clauses)
    if "min_calls" not in step.model_fields_set:
        min_calls = "not written"
    else:
        min_calls = {0: "zero", 1: "one"}.get(step.min_calls, "more")
    return {
        "name": _single(StepDef, "name"),
        "tools": _tools_label(step.tools, tag_tools),
        "tags": "one" if step.tags else "none",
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
        real = set(model.model_fields)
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
