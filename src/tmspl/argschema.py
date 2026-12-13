"""Showing a rule's conditions on arguments in the schema a model is given.

A condition the model learns only from a refusal costs a call. A host that
has a tool's input schema (JSON Schema) can hand it here with the conditions
the policy puts on that tool, and show the model the result.

The schema is ADVICE. What enforces a condition is the check when the call
is made; a client that ignores the schema gains nothing.

  one_of                      -> enum
  equals                      -> const
  at_least / at_most          -> minimum / maximum
  above / below               -> exclusiveMinimum / exclusiveMaximum
  required: true              -> the argument is listed under `required`
  anything else, and a note   -> a sentence added to the description

Where the tool's own schema is already tighter, the tighter of the two is
kept. A regular expression is described and never written as `pattern`:
JSON Schema's dialect is not Python's, and a client checking with another
engine could turn away a call the gate would allow.

Nothing is invented: a condition on an argument the schema does not have
changes nothing here (see `schema_findings`).
"""

from __future__ import annotations

import copy
from typing import Any

from .lint import LintFinding
from .model import ArgCondition, is_number

_MARK = "[policy]"


def _same(a: Any, b: Any) -> bool:
    """Exactly equal, as `equals` judges it: true is not 1."""
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    return a == b


def _find(schema: dict, key: str) -> tuple[list[dict], dict | None]:
    """The object schemas on the way to `key` (a dot-path), outermost first,
    and the schema of the property itself, or None if the schema does not
    describe it."""
    parents, current = [], schema
    parts = key.split(".")
    for i, part in enumerate(parts):
        if not isinstance(current, dict):
            return parents, None
        properties = current.get("properties")
        if not isinstance(properties, dict) or not isinstance(properties.get(part), dict):
            return parents, None
        parents.append(current)
        current = properties[part]
    return parents, current


def _say(prop: dict, sentence: str) -> None:
    text = f"{_MARK} {sentence}"
    had = prop.get("description")
    if isinstance(had, str) and had.strip():
        if text not in had:
            prop["description"] = f"{had.rstrip()} {text}"
    else:
        prop["description"] = text


def _tighten(prop: dict, cond: ArgCondition, arg: str) -> None:
    found = cond.comparator
    words = cond.describe(arg).split("` ", 1)[1]        # without the name
    if cond.group is not None:
        kind, entries = cond.group
        values = [v for e in entries if e.group is None and e.comparator[0]
                  in ("equals", "one_of")
                  for v in ([e.comparator[1]] if e.comparator[0] == "equals"
                            else e.comparator[1])]
        if kind == "all_of" and all(e.group is None for e in entries):
            for entry in entries:                        # every one holds
                _tighten(prop, entry, arg)
        elif kind == "any_of" and all(
                e.group is None and e.comparator[0] in ("equals", "one_of")
                for e in entries):                       # a list of values
            _tighten(prop, ArgCondition(one_of=values), arg)
        else:
            _say(prop, f"must be {words.removesuffix(', and given')}.")
    elif found is None:
        pass                                             # required only
    elif found[0] == "one_of":
        allowed = list(found[1])
        if isinstance(prop.get("enum"), list):
            allowed = [v for v in prop["enum"] if any(_same(v, a) for a in allowed)]
        if allowed:
            prop["enum"] = allowed
        else:
            _say(prop, f"must be {words}.")
    elif found[0] == "equals":
        if "const" in prop and not _same(prop["const"], found[1]):
            _say(prop, f"must be {words}.")
        else:
            prop["const"] = found[1]
    elif found[0] in _BOUNDS:
        keyword, tighter = _BOUNDS[found[0]]
        had = prop.get(keyword)
        if had is None or (is_number(had) and tighter(found[1], had)):
            prop[keyword] = found[1]
        elif not is_number(had):                         # an older dialect's boolean
            _say(prop, f"must be {words}.")
    elif found == ("exists", False):
        _say(prop, "do not send this argument.")
    else:
        _say(prop, f"must be {words}.")
    if cond.note:
        _say(prop, cond.note.rstrip(".") + ".")


_BOUNDS = {
    "at_least": ("minimum", lambda new, had: new > had),
    "at_most": ("maximum", lambda new, had: new < had),
    "above": ("exclusiveMinimum", lambda new, had: new > had),
    "below": ("exclusiveMaximum", lambda new, had: new < had),
}


def constrain_schema(schema: dict | None,
                     conditions: list[tuple[str, ArgCondition]]) -> dict:
    """`schema` with the conditions shown in it. The schema given is not
    changed. `conditions` are (argument or dot-path, condition) pairs: every
    condition the policy's rules put on the tool."""
    out = copy.deepcopy(schema or {})
    for key, cond in conditions:
        parents, prop = _find(out, key)
        if prop is None:
            continue
        _tighten(prop, cond, key)
        if cond.required:
            for parent, part in zip(parents, key.split(".")):
                listed = parent.get("required")
                if not isinstance(listed, list):
                    listed = parent["required"] = []
                if part not in listed:
                    listed.append(part)
    return out


def schema_findings(tool: str, schema: dict | None,
                    conditions: list[tuple[str, str, ArgCondition]]
                    ) -> list[LintFinding]:
    """What a tool's own schema shows about the conditions a policy puts on
    it, as lint warnings. `conditions` are (rule key, argument, condition).

      ARG_NOT_IN_SCHEMA        the tool has no such argument: the condition
                               can never be met or broken, and is probably
                               a misspelling.
      ARG_CONDITION_SKIPPABLE  the tool does not require the argument and
                               the policy does not either, so the condition
                               is skipped by leaving the argument out.

    A tool whose schema lists no properties says nothing, and nothing is
    reported for it."""
    if not isinstance(schema, dict) or not isinstance(schema.get("properties"), dict):
        return []
    out: list[LintFinding] = []
    for rule, key, cond in conditions:
        parents, prop = _find(schema, key)
        if prop is None:
            if schema.get("additionalProperties") in (None, False) or "." in key:
                out.append(LintFinding(
                    "warning", "ARG_NOT_IN_SCHEMA",
                    f"rule {rule!r} puts a condition on {key!r}, and the "
                    f"schema of {tool} describes no such argument (it has: "
                    f"{sorted(schema['properties'])}). Check the spelling: a "
                    "condition on an argument that is never sent checks "
                    "nothing"))
            continue
        if cond.required or cond.comparator == ("exists", False):
            continue
        optional = [part for parent, part in zip(parents, key.split("."))
                    if part not in (parent.get("required") or [])]
        if optional:
            out.append(LintFinding(
                "warning", "ARG_CONDITION_SKIPPABLE",
                f"rule {rule!r}: the condition on {key!r} ({cond.describe(key)}) "
                f"is made only when the argument is sent, and {tool} does "
                f"not require {' or '.join(repr(p) for p in optional)}. A "
                "call that leaves it out is not checked, and the tool uses "
                "a default of its own. If the condition restricts where or "
                "what the call acts on, add 'required: true'"))
    return out
