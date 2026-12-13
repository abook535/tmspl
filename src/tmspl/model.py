"""The TMSPL policy grammar: every model a policy document is made of.

DSL SCHEMA VERSION
------------------
`version:` is the DSL schema a policy is written against — NOT a revision
number for the policy itself (stratigate versions policy CONTENT by
fingerprint, automatically; see version_id). TMSPL has not been deployed,
so the grammar is schema 1 and there are no migrations yet; a schema newer than
the engine is refused outright. See migrate / SCHEMA_VERSION.

DSL shape
---------
  version: 1
  description: free text served by get_policy
  classification:
    default: gated            # gated | logged | open
    open:    ["toy__ping"]    # fnmatch patterns over canonical tool names
    logged:  []
    blocked: ["toy__delete_*"]
    hide_blocked: false       # false (default) = advertise, refuse + ledger
  patterns:
    - name: diagnose-then-fix
      description: Investigate before remediation.
      steps:
        - name: triage
          tools: [toy__get_status, toy__list_alerts]   # any order within step
          min_calls: 1          # calls needed before the next step unlocks
          max_calls: 4          # total calls allowed in this step
        - name: remediate
          tools: [toy__restart_service]
          max_calls: 1
          requires:             # gate on REMEMBERED results of this execution
            - required_call: toy__get_status    # the EARLIER call; evidence
              arg_binding:        # the restart call's `service` argument
                - {required_call_result_path: service, gated_call_arg: service}
              result_checks:      # and, in the SAME result, health is degraded
                - {required_call_result_path: health, equals: degraded}
  rules:                        # global, apply in every pattern AND ad-hoc plan
    toy__restart_service:
      max_calls_per_session: 2
      mutating: true            # success resets identical-call repeat counters
      requires:
        - required_call: toy__get_status
          result_checks:
            - {required_call_result_path: health, equals: degraded}
  loop_guard:
    max_calls_per_execution: 30 # successful-call budget per execution
    max_repeat_identical: 1     # identical (tool, args) repeats allowed
  adhoc_plans:
    enabled: true
    allowed_tools: ["toy__*"]   # null => any non-blocked gated tool
    max_steps: 12
  linkages:                     # fire a SUBSEQUENT call off a control transition
    - name: mirror-open
      trigger: open_session     # one of LINKABLE_CONTROL_TOOLS
      call: { mcp: "audit__record_session" }   # or http: {method, url, ...}
      map:                      # linked_arg <- args.<path> | result.<path> | const:<v>
        external_id: result.gate_session_id          # KEY SWAP: gate_session_id -> external_id
        goal:        args.goal
      when: ok                  # ok (default) | always
      on_error: warn            # warn (best-effort, default) | fail
  max_executions_per_session: null

Canonical tool names are "{prefix}__{tool}" (double underscore). Tool name
entries everywhere in the policy may be fnmatch patterns.
"""


from __future__ import annotations

import hashlib
import re
from fnmatch import fnmatchcase
from typing import Any, ClassVar, Literal

from pydantic import (BaseModel, Field, PrivateAttr, ValidationError,
                      field_validator, model_serializer, model_validator)

from tmspl import addresses





# The longest a policy may make the host wait. A policy sets these durations,
# and each one holds a request open on the host: with no ceiling, a policy (or
# a slow receiver it names) could tie requests up for as long as it liked.
# A policy that asks for more does not load.
MAX_OUTSIDE_CALL_SECONDS = 60.0    # an http check's or an http linkage's `timeout`
MAX_WAIT_SECONDS = 300.0           # `wait.max_seconds`, one call of the wait tool


class PolicyError(ValueError):
    """Raised for unloadable policy files and rejected ad-hoc plans."""


# Where a prerequisite / vault lookup searches for evidence.
#   execution  this execution only
#   ancestors  this execution plus the executions it is nested in (loops)
#   subtree    this execution plus every loop iteration nested under it
#   stage      every execution of the current superflow stage visit
#   cycle      every execution of the current superflow cycle
#   session    every execution of the session
# stage/cycle outside a superflow session fall back to session; ancestors /
# subtree in an un-nested execution reduce to execution.
EvidenceScope = Literal["execution", "ancestors", "subtree", "stage", "cycle",
                        "session"]

_SCOPE_PHRASES = {
    "ancestors": "in this execution or the executions it is nested in",
    "subtree": "in this execution or any loop iteration nested under it",
    "stage": "anywhere in the current superflow stage",
    "cycle": "anywhere in the current superflow cycle",
    "session": "anywhere in this session",
}


def scope_phrase(scope: str) -> str:
    """How a refusal says where evidence was searched ("within this
    execution", "anywhere in this session", ...)."""
    return _SCOPE_PHRASES.get(scope, "within this execution")


class _OmitNewDefaults(BaseModel):
    """Leave fields added AFTER a model shipped out of its dumps while they
    hold their default. `fingerprint` hashes the model dump
    and `pattern_json` snapshots it, so a new field that always serialized
    would mint a new version id for every unchanged policy on upgrade, and
    write rows an older engine (extra=forbid) can no longer rehydrate."""

    _omit_when_default: ClassVar[tuple[str, ...]] = ()

    @model_serializer(mode="wrap")
    def _omit_defaults(self, handler):
        data = handler(self)
        if isinstance(data, dict):
            fields = type(self).model_fields
            for name in self._omit_when_default:
                if name in data and getattr(self, name) == fields[name].get_default(
                        call_default_factory=True):
                    del data[name]
            data = self._as_written(data)
        return data

    def _as_written(self, data: dict) -> dict:
        """A model's own last word on its dump (see StepDef)."""
        return data


# DSL SCHEMA VERSION. `version:` in a policy file is the schema
# the author wrote against — NOT the content-version id a session pins to
# (that is the fingerprint, see version_id below; the two are different axes).
#
# A policy declaring an older schema is MIGRATED FORWARD in memory at load
# (see migrate) so it keeps working under a newer engine; the file on disk is
# never rewritten. Bump SCHEMA_VERSION and append a SchemaMigration whenever a
# construct is renamed or removed.
SCHEMA_VERSION = 1

# SUPPORT WINDOW. Customers
# author policies we do not control, so an engine upgrade must never force a
# rewrite. We accept the current schema plus the two before it; older than that
# may be dropped, but only with a route forward (see SCHEMA_SUNSET).
SUPPORTED_SCHEMA_DEPTH = 3


def oldest_supported(schema_version: int = SCHEMA_VERSION,
                     depth: int = SUPPORTED_SCHEMA_DEPTH) -> int:
    """The oldest schema an engine at `schema_version` still accepts. Taking
    args (rather than reading the constants) keeps the window rule testable at
    hypothetical versions — the behaviour that matters is what happens at
    schema 4, not what happens today."""
    return max(1, schema_version - depth + 1)


OLDEST_SCHEMA_VERSION = oldest_supported()

# When a schema finally falls out of the window, record the last release that
# accepted it, so the end-of-life error can hand the customer a two-hop upgrade
# path (old policy -> that release -> current) instead of a dead end. Empty
# until we actually drop one; filling it in is a release-checklist step.
SCHEMA_SUNSET: dict[int, str] = {}


_CONTAINS_GONE = (
    "'contains' is gone, because it meant three things. Write 'has_item: x' "
    "(the value is a LIST and one item is exactly x) or 'has_text: x' (the "
    "value is TEXT and x appears in it). To ask that a key is present, write "
    "the path to that key")


def _hard_spelling(data: Any) -> Any:
    """`hard_equals` is another spelling of `equals`: accepted when read,
    written back as `equals`."""
    if isinstance(data, dict) and "contains" in data:
        raise ValueError(_CONTAINS_GONE)
    if isinstance(data, dict) and "hard_equals" in data:
        if "equals" in data:
            raise ValueError("'hard_equals' and 'equals' mean the same; "
                             "write one of them")
        data = dict(data)
        data["equals"] = data.pop("hard_equals")
    if isinstance(data, dict):
        for short, plain in _SHORT_SPELLINGS.items():
            if short in data:
                if plain in data:
                    raise ValueError(f"{short!r} and {plain!r} mean the "
                                     "same; write one of them")
                data = dict(data)
                data[plain] = data.pop(short)
    return data


# The numeric comparisons have plain names. The short ones are accepted when
# read and written back as the plain ones, as `hard_equals` is as `equals`.
_SHORT_SPELLINGS = {"gte": "at_least", "lte": "at_most",
                    "gt": "above", "lt": "below"}
_NUMERIC = ("at_least", "at_most", "above", "below")

# `matches_regex` is judged by Python's `re`, which can be made slow by a
# value written to do so. A value longer than this is not searched and does
# not pass. It bounds the cost; it does not remove it.
REGEX_VALUE_CAP = 4096


# The comparisons a line of `result_checks`, or an http check's `expect`, can
# make. A line makes ONE, or none (the path need only be present).
#
# Which one is decided by the key that was WRITTEN, not by its value, because
# `equals: null` is a real comparison: the value is there, and it is null.
# "Not written" and "written as null" are told apart by pydantic's record of
# the keys it was given (`model_fields_set`), and everything that reads a
# comparison goes through `_written_comparator`.
_COMPARATORS = ("equals", "soft_equals", "not_equals", "one_of",
                "at_least", "at_most", "above", "below", "like",
                "matches_regex", "has_item", "has_text", "exists")


def is_number(value: Any) -> bool:
    """A number, for the numeric comparisons. A boolean is not one."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


MAX_GROUP_DEPTH = 3


class _Compares(BaseModel):
    """The comparisons a line can make, one per line.

      equals         EXACTLY the given value (`hard_equals` is the same)
      soft_equals    the given value, ignoring case, surrounding spaces and
                     type
      not_equals     something is there, and it is not exactly the given
                     value
      one_of         exactly one of the listed values
      at_least       a number, and not below the given one (`gte`)
      at_most        a number, and not above the given one (`lte`)
      above          a number, and greater than the given one (`gt`)
      below          a number, and less than the given one (`lt`)
      like           text that matches the given pattern as a WHOLE; "*"
                     stands for any text, none included, and is the only
                     wildcard; case counts
      matches_regex  text in which the given regular expression is found
                     (Python's `re`). It means what a regex means: anywhere
                     in the value unless the pattern is anchored with ^ and
                     $. Text longer than REGEX_VALUE_CAP does not pass
      has_item       a LIST with exactly the given item
      has_text       TEXT with the given text in it
      exists         false: NOTHING is at the path. true: something is

    Nothing is converted: "7" is not a number, and a value of the wrong
    kind does not pass. Nothing at the path fails every one of them but
    `exists: false`."""

    equals: Any = None
    soft_equals: Any = None
    not_equals: Any = None
    one_of: list[Any] | None = None
    at_least: Any = None
    at_most: Any = None
    above: Any = None
    below: Any = None
    like: Any = None
    matches_regex: Any = None
    has_item: Any = None
    has_text: Any = None
    exists: bool | None = None


def _group_of(found: BaseModel) -> tuple[str, list] | None:
    """("any_of" | "all_of", its entries) where a line or a condition is a
    group of them; None where it makes a comparison itself."""
    if found.any_of is not None:
        return "any_of", found.any_of
    if found.all_of is not None:
        return "all_of", found.all_of
    return None


def _group_depth(found: BaseModel) -> int:
    group = _group_of(found)
    return 0 if group is None else 1 + max(
        (_group_depth(e) for e in group[1]), default=0)


def _check_group(found: BaseModel, what: str, beside: list[str]) -> None:
    """The shape of a group of lines or of conditions: one kind, nothing
    beside it, two entries or more, three levels at most."""
    kind, entries = _group_of(found)
    if found.any_of is not None and found.all_of is not None:
        raise ValueError(f"{what} is 'any_of' or 'all_of', not both; put one "
                         "inside the other")
    if beside:
        raise ValueError(
            f"{kind!r} stands in place of a comparison: "
            f"{' and '.join(repr(k) for k in beside)} cannot be written "
            "beside it. Write each comparison as an entry of the group")
    if len(entries) < 2:
        raise ValueError(f"{kind!r} needs at least two entries: with one, "
                         "write it on its own")
    if _group_depth(found) > MAX_GROUP_DEPTH:
        raise ValueError(f"groups ('any_of', 'all_of') are nested "
                         f"{_group_depth(found)} deep; the most is "
                         f"{MAX_GROUP_DEPTH}")


def _group_words(kind: str, said: list[str]) -> str:
    return "(" + (" or " if kind == "any_of" else " and ").join(said) + ")"


def _written_comparator(found: BaseModel) -> tuple[str, Any] | None:
    for name in _COMPARATORS:
        if name in found.model_fields_set:
            return name, getattr(found, name)
    return None


def _one_condition(found: BaseModel) -> None:
    given = [name for name in _COMPARATORS if name in found.model_fields_set]
    if len(given) > 1:
        raise ValueError("a line makes one comparison, not "
                         f"{' and '.join(repr(g) for g in given)}; write a "
                         "line for each")
    for name in _NUMERIC:
        if name in given and not is_number(getattr(found, name)):
            raise ValueError(
                f"{name!r} compares numbers, and {getattr(found, name)!r} "
                "is not a number")
    if "like" in given and not isinstance(found.like, str):
        raise ValueError(f"'like' takes a text pattern such as \"staging-*\", "
                         f"and {found.like!r} is not text")
    if "one_of" in given and not found.one_of:
        raise ValueError("'one_of' takes a list of the values allowed, with "
                         "at least one in it")
    if "matches_regex" in given:
        pattern = found.matches_regex
        if not isinstance(pattern, str):
            raise ValueError("'matches_regex' takes a regular expression as "
                             f"text, and {pattern!r} is not text")
        try:
            re.compile(pattern)
        except re.error as err:
            raise ValueError(f"'matches_regex': the pattern {pattern!r} is "
                             f"not a regular expression ({err})") from None
    if "has_text" in given and not isinstance(found.has_text, str):
        raise ValueError(
            f"'has_text' looks for text inside text, and {found.has_text!r} "
            "is not text; for an item of a list write 'has_item', and for a "
            "whole value 'equals'")
    if "exists" in given and not isinstance(found.exists, bool):
        raise ValueError("'exists' is true (something is at the path, null "
                         "included) or false (nothing is there)")


def _only_the_written_comparator(found: BaseModel, data: Any) -> Any:
    """A line is written back as it was written: its path and the ONE
    comparison it makes. Otherwise a bare path and `equals: null` would
    dump, and so fingerprint, the same. A group is written back as its
    entries; a line that is not one dumps as it always did."""
    if isinstance(data, dict):
        group = _group_of(found) if hasattr(found, "any_of") else None
        for key in ("any_of", "all_of"):
            entries = data.pop(key, None)
            if group is not None and key == group[0]:
                kept = entries
        if group is not None:
            return {group[0]: kept,
                    **{k: v for k, v in data.items() if k in ("required", "note")}}
        written = _written_comparator(found)
        for name in _COMPARATORS:
            data.pop(name, None)
        if written is not None:
            data[written[0]] = written[1]
    return data


def _describe_comparison(path: str, found: tuple[str, Any] | None) -> str:
    if found is None or found == ("exists", True):
        return f"contains the path {path!r}"
    name, value = found
    if name == "exists":
        return f"has nothing at {path!r}"
    if name == "equals":
        return f"has {path} == {value!r}"
    if name == "soft_equals":
        return f"has {path} matching {value!r} (ignoring case and type)"
    if name == "has_item":
        return f"has the item {value!r} in the list at {path}"
    if name == "has_text":
        return f"has the text {value!r} in {path}"
    return f"has {path} {_COMPARISON_WORDS[name]} {value!r}"


_COMPARISON_WORDS = {
    "not_equals": "!=", "one_of": "one of", "at_least": "at least",
    "at_most": "at most", "above": "above", "below": "below",
    "like": "like", "matches_regex": "matching the regex"}


def _one_line_or_many(value: Any) -> Any:
    """A section is written as one line or as a list of lines. It is kept,
    and written back, as a list."""
    return [value] if isinstance(value, dict) else value


# --------------------------------------------------------------------------- #
# A path into a required call's result.
#
# Written as a dotted string, the normal form:
#
#     services.{service}.health
#
# or in full, as a list of steps, one per level, each saying where its key
# comes from. The first step is the top level of the result, the second is
# one level down:
#
#     - literal_key: services
#     - key_from_gated_call_arg: service
#     - literal_key: health
#
# Both are the same thing once loaded. The full form exists for a key the
# dotted form cannot spell: one that contains a dot, a brace or a "*".
# --------------------------------------------------------------------------- #
_ARG_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


class PathStep(BaseModel):
    """One level of a path written in full."""

    model_config = {"extra": "forbid"}

    literal_key: str | None = None            # the key spelled exactly this
    key_from_gated_call_arg: str | None = None   # the key equal to that
                                                 # argument of the gated call

    @model_validator(mode="after")
    def _one(self) -> "PathStep":
        if (self.literal_key is None) == (self.key_from_gated_call_arg is None):
            raise ValueError(
                "a step of a path has exactly one of 'literal_key' (the key "
                "spelled exactly that) and 'key_from_gated_call_arg' (the "
                "key equal to that argument of the gated call)")
        if self.literal_key == "":
            raise ValueError("'literal_key' is empty")
        if self.key_from_gated_call_arg is not None \
                and not _ARG_NAME.fullmatch(self.key_from_gated_call_arg):
            raise ValueError(
                f"'key_from_gated_call_arg: {self.key_from_gated_call_arg}' "
                "is not the name of an argument")
        return self

    def dotted(self) -> str | None:
        """This step as a segment of a dotted path, if it can be one."""
        if self.key_from_gated_call_arg is not None:
            return "{%s}" % self.key_from_gated_call_arg
        key = self.literal_key
        if key == "*" or any(ch in key for ch in ".{}"):
            return None
        return key


ResultPath = str | list[PathStep]

_BRACE_IN_PATH = (
    "in the path {path!r}, a brace is allowed only as a placeholder that "
    "fills a WHOLE segment with an argument of the gated call, as in "
    "\"services.{{service}}.health\". For a key that itself contains a "
    "brace or a dot, write the path as a list of steps: "
    "[{{literal_key: ...}}, ...]")


def _normal_path(value: Any) -> Any:
    """Check a written path, and keep it in ONE form: the dotted string
    whenever the path can be written that way, the list of steps only when
    it cannot. So the two forms load, behave and fingerprint the same."""
    if isinstance(value, str):
        for segment in value.split("."):
            if ("{" in segment or "}" in segment) and not (
                    segment.startswith("{") and segment.endswith("}")
                    and _ARG_NAME.fullmatch(segment[1:-1])):
                raise ValueError(_BRACE_IN_PATH.format(path=value))
        return value
    if isinstance(value, list):
        if not value:
            raise ValueError("a path written as a list of steps is empty")
        steps = []
        for step in value:
            if isinstance(step, str):
                raise ValueError(
                    f"in a path written as a list, each step says where its "
                    f"key comes from: write {{literal_key: {step}}}, not the "
                    f"bare {step!r}")
            steps.append(step if isinstance(step, PathStep)
                         else PathStep.model_validate(step))
        segments = [step.dotted() for step in steps]
        if all(segment is not None for segment in segments):
            return ".".join(segments)
        return steps
    return value


def path_steps(path: ResultPath) -> list[tuple[str, str]]:
    """A path as (kind, name) steps, top level first. The kinds: "key", the
    key spelled `name`; "arg", the key equal to the gated call's argument
    `name`; "each", every item of a list or value of a dictionary."""
    if isinstance(path, str):
        return [("each", "*") if segment == "*"
                else ("arg", segment[1:-1]) if segment.startswith("{")
                else ("key", segment)
                for segment in path.split(".")]
    return [("arg", step.key_from_gated_call_arg)
            if step.key_from_gated_call_arg is not None
            else ("key", step.literal_key) for step in path]


def path_args(path: ResultPath) -> list[str]:
    """The arguments of the gated call that fill a key of this path."""
    return [name for kind, name in path_steps(path) if kind == "arg"]


def path_words(path: ResultPath) -> str:
    """A path as a refusal or a description shows it."""
    if isinstance(path, str):
        return path
    return " > ".join("{%s}" % name if kind == "arg" else repr(name)
                      for kind, name in path_steps(path))


def _has_wildcard(path: ResultPath) -> bool:
    return any(kind == "each" for kind, _ in path_steps(path))


class BindingLine(BaseModel):
    """One line of `arg_binding`: an argument of the GATED call (the call
    asking for permission now) must equal the value at a path in the REQUIRED
    call's result (the earlier call the clause names).

    The model has to SEND a value the result held; nothing is copied for it.
    The comparison is exact unless `soft: true`, which ignores case,
    surrounding spaces and type ("Node-7" and "node-7", 7 and "7"). Use it
    only where the tool behind the value does not tell such things apart
    either."""

    model_config = {"extra": "forbid"}

    required_call_result_path: ResultPath
    gated_call_arg: str
    soft: bool = False

    @field_validator("required_call_result_path", mode="before")
    @classmethod
    def _path(cls, value: Any) -> Any:
        return _normal_path(value)

    @model_validator(mode="after")
    def _no_placeholder(self) -> "BindingLine":
        if path_args(self.required_call_result_path):
            raise ValueError(
                "a line of 'arg_binding' already names the argument it ties "
                "to the result ('gated_call_arg'); a placeholder, or a "
                "'key_from_gated_call_arg' step, belongs in the path of a "
                "'result_checks' line")
        return self


class CheckLine(_Compares):
    """One line of `result_checks`: the value at a path in the REQUIRED
    call's result, compared with a value written in the policy. `path` is a
    dot-path (a "*" segment fans out over list items / dict values, in a
    clause of one line only). With one of the conditions below the value
    there must meet it; with none, the path need only be present.

    The comparisons are listed on `_Compares`. `equals` is exact: text
    matches character for character, and a number, a boolean and text are
    never equal to one another. `soft_equals` ignores case, surrounding
    spaces and type; use it only where the tool behind the value does not
    tell such things apart either.

    A key that is present with the value null EXISTS: the upstream sent it.
    `equals: null` asks for exactly that, a key that is there and null."""

    model_config = {"extra": "forbid"}

    required_call_result_path: ResultPath | None = None
    # A group in place of a line: `any_of` holds when one
    # of its lines does, `all_of` when every one does. Each entry is a line
    # with its own path, or a group. All of it is judged on the SAME result
    # (or entry) the clause's other lines are.
    any_of: list["CheckLine"] | None = None
    all_of: list["CheckLine"] | None = None

    @model_serializer(mode="wrap")
    def _as_written(self, handler):
        return _only_the_written_comparator(self, handler(self))

    @property
    def group(self) -> tuple[str, list["CheckLine"]] | None:
        return _group_of(self)

    def leaves(self) -> list["CheckLine"]:
        """The lines this stands for: itself, or every line of a group."""
        if self.group is None:
            return [self]
        return [leaf for entry in self.group[1] for leaf in entry.leaves()]

    @property
    def paths(self) -> list:
        return [leaf.required_call_result_path for leaf in self.leaves()]

    @field_validator("required_call_result_path", mode="before")
    @classmethod
    def _path(cls, value: Any) -> Any:
        return None if value is None else _normal_path(value)

    @model_validator(mode="before")
    @classmethod
    def _spelling(cls, data: Any) -> Any:
        return _hard_spelling(data)

    @model_validator(mode="after")
    def _one(self) -> "CheckLine":
        if self.group is not None:
            _check_group(self, "a line of 'result_checks'", [
                name for name in ("required_call_result_path", *_COMPARATORS)
                if name in self.model_fields_set])
            if any(_has_wildcard(path) for path in self.paths):
                raise ValueError(
                    "a '*' (\"some entry\") may not be used in a line of a "
                    "group: each line of the group would be met by its own "
                    "entry. Name the collection with 'one_entry_of', so the "
                    "group is judged on one entry")
            return self
        if self.required_call_result_path is None:
            raise ValueError("a line of 'result_checks' names where in the "
                             "result to look: 'required_call_result_path'")
        _one_condition(self)
        if self.placeholders and _has_wildcard(self.required_call_result_path):
            raise ValueError(
                f"the path {path_words(self.required_call_result_path)!r} "
                "fills a key from an argument of the gated call, which ties "
                "the call to ONE entry; '*' (\"some entry\") may not be "
                "used in the same path")
        return self

    @property
    def placeholders(self) -> list[str]:
        """The gated call's arguments that fill a key of this line's path
        (of any line of it, for a group)."""
        return [name for path in self.paths for name in path_args(path)]

    @property
    def comparator(self) -> tuple[str, Any] | None:
        """The one comparison this line makes, as (name, value); None when
        the path need only be present. Every reader of a line goes through
        this, so there is one place that knows which keys compare."""
        return _written_comparator(self)

    def describe(self) -> str:
        if self.group is not None:
            return _group_words(self.group[0],
                                [entry.describe() for entry in self.group[1]])
        return _describe_comparison(
            path_words(self.required_call_result_path), self.comparator)


_SEPARATE_TAGS_KEY_GONE = (
    "the separate 'tags' key is gone: write a tag where a tool name goes, "
    "as an entry of '{key}', for example {key}: [\"tag:<name>\"]")

# An old spelling, or a name a writer is likely to guess, and what to write.
_CLAUSE_KEYS_THAT_MOVED = {
    "tool": "'tool' is now 'required_call': the earlier call whose result "
            "is the evidence",
    "tools": "'tools' is now 'required_calls' (or 'required_call' for one)",
    "tags": "the separate 'tags' key is gone; write a tag where a tool name "
            "goes, as 'required_call: \"tag:<name>\"'",
    "return": "'return' is now 'result_checks', a list of lines such as "
              "{required_call_result_path: health, equals: degraded}",
    "arg_to_match_return": "'arg_to_match_return' is now a line of "
                           "'arg_binding': {required_call_result_path: "
                           "<path>, gated_call_arg: <argument>}",
    "soft_match": "'soft_match' is now 'soft: true' on the 'arg_binding' "
                  "line it applies to",
    "prev_call": "the key is 'required_call'",
    "prereq_call": "the key is 'required_call'",
    "needs_call": "the key is 'required_call'",
}
_LINE_KEYS_AT_CLAUSE_LEVEL = ("path", "result_path", "required_call_result_path",
                              "gated_call_arg", "equals", "hard_equals",
                              "soft_equals", "contains", "has_item",
                              "has_text", "exists", "not_equals", "one_of",
                              "at_least", "at_most", "above", "below",
                              "like", "matches_regex", "gte", "lte", "gt",
                              "lt")
_LINE_KEYS_THAT_MOVED = {
    "path": "the key is 'required_call_result_path'",
    "result_path": "the key is 'required_call_result_path'",
}

_CLAUSE_SHAPE = """\
A requires clause names two calls. The REQUIRED call is the earlier one
whose recorded result is the evidence; the GATED call is the one asking
for permission now.

  - required_call: ops__inspect
    arg_binding:
      - {required_call_result_path: name, gated_call_arg: service}
    result_checks:
      - {required_call_result_path: health, equals: degraded}

Every line of both sections must hold on the SAME result of the required
call."""


# How many collections may be nested in one clause: the clause's own, and
# two levels of `within_that_entry`.
MAX_COLLECTION_DEPTH = 3


def _old_line_keys(data: dict) -> dict:
    """Bring `arg_binding` and `result_checks` to lists of lines, refusing an
    old or guessed key on a line with what to write in its place."""
    for section in ("arg_binding", "result_checks"):
        if section not in data:
            continue
        lines = _one_line_or_many(data[section])
        if isinstance(lines, list):
            for line in lines:
                if not isinstance(line, dict):
                    continue
                for key, advice in _LINE_KEYS_THAT_MOVED.items():
                    if key in line:
                        raise ValueError(
                            f"in a line of '{section}', {advice}")
        data[section] = lines
    return data


class EntryLevel(BaseModel):
    """`within_that_entry`: a collection INSIDE the entry the level above
    matched, and what one entry of it must have. Shaped like the data:

        one_entry_of: clusters
        arg_binding: [{required_call_result_path: name, gated_call_arg: cluster}]
        within_that_entry:
          one_entry_of: services
          arg_binding: [{required_call_result_path: name, gated_call_arg: service}]
          result_checks: [{required_call_result_path: health, equals: degraded}]

    "One entry of `clusters` whose name is this call's `cluster`; and within
    THAT entry, one entry of `services` whose name is this call's `service`
    and whose health is degraded." Every key means what it means on the
    clause; paths are read inside this level's entry."""

    model_config = {"extra": "forbid"}

    one_entry_of: ResultPath
    arg_binding: list[BindingLine] = Field(default_factory=list)
    result_checks: list[CheckLine] = Field(default_factory=list)
    within_that_entry: "EntryLevel | None" = None

    @model_validator(mode="before")
    @classmethod
    def _written(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        stray = sorted(set(data) & {"required_call", "required_calls",
                                    "min_count", "scope", "since", "note",
                                    "any_result", "one_entry_of_result"})
        if stray:
            raise ValueError(
                f"{', '.join(repr(k) for k in stray)} cannot be written "
                "under 'within_that_entry'. A level names its collection "
                "('one_entry_of') and has 'arg_binding' and 'result_checks' "
                "lines; which call, how many results, the scope and "
                "'since' are said once, on the clause")
        if "one_entry_of" not in data:
            raise ValueError(
                "'within_that_entry' needs 'one_entry_of': the collection "
                "inside the entry above that this level reads")
        return _old_line_keys(dict(data))

    @field_validator("one_entry_of", mode="before")
    @classmethod
    def _collection_path(cls, value: Any) -> Any:
        return _normal_path(value)

    @model_serializer(mode="wrap")
    def _no_empty_inner(self, handler):
        data = handler(self)
        if isinstance(data, dict) and data.get("within_that_entry") is None:
            data.pop("within_that_entry", None)
        return data


def _has_key(data: Any, key: str) -> bool:
    if isinstance(data, dict):
        return key in data or any(_has_key(v, key) for v in data.values())
    if isinstance(data, list):
        return any(_has_key(v, key) for v in data)
    return False


def _disqualifying_paths(data: dict, to_plain: bool) -> dict:
    """A `disqualifying_call` clause writes its lines' paths as
    `disqualifying_call_result_path`. Inside, a line is a line: the key is
    turned to `required_call_result_path` when read and back when written."""
    old, new = (("disqualifying_call_result_path", "required_call_result_path")
                if to_plain else
                ("required_call_result_path", "disqualifying_call_result_path"))

    def lines(value: Any) -> Any:
        if to_plain and isinstance(value, dict):
            value = [value]
        if not isinstance(value, list):
            return value
        out = []
        for line in value:
            if isinstance(line, dict):
                if to_plain and new in line:
                    raise ValueError(
                        "on a 'disqualifying_call' clause a line's path is "
                        "written 'disqualifying_call_result_path', not "
                        "'required_call_result_path'")
                line = {(new if k == old else k):
                        (lines(v) if k in ("any_of", "all_of") else v)
                        for k, v in line.items()}
            out.append(line)
        return out

    def level(d: Any) -> Any:
        if not isinstance(d, dict):
            return d
        d = dict(d)
        if "result_checks" in d:
            d["result_checks"] = lines(d["result_checks"])
        if isinstance(d.get("within_that_entry"), dict):
            d["within_that_entry"] = level(d["within_that_entry"])
        return d

    return level(data)


class RequireClause(BaseModel):
    """A prerequisite evaluated against recorded calls.

    Two calls are involved, and every key says which one it is about:

      the REQUIRED call   the earlier call whose recorded result is the
                          evidence (`required_call`, or `required_calls`
                          for any one of several);
      the GATED call      the call asking for permission now. On a rule it
                          is the rule's own tool; on a step it is whichever
                          of the step's tools is being called.

    By which sections are written:

      required_call only (+ min_count)   at least min_count prior successful
                                         calls of it.
      + result_checks                    lines comparing its RESULT with a
                                         value written in the policy.
                                         "Prove it before you touch it."
      + arg_binding                      lines tying an ARGUMENT of the gated
                                         call to a value in that result. The
                                         model may only act on entities it
                                         has actually inspected.

    EVERY line of both sections must hold on the SAME result. `min_count`
    counts the results on which they all do. Two separate clauses are two
    independent facts, which may come from two different results; where two
    clauses name the same required call and one binds an argument, that has
    to be said on purpose with `any_result: true`, or the policy does not
    load.

    `scope` controls which calls are searched: "execution" (default) checks
    only the current execution; "session" checks every execution of the
    session — e.g. require an approval granted in an earlier execution before
    a fix in a later one. Nested loops add "ancestors" / "subtree", superflows
    add "stage" / "cycle" (see EvidenceScope).

    SHORTHAND. The bare tool name is the whole clause "it must have been
    called successfully":

      - ops__get_status
    """

    model_config = {"extra": "forbid"}

    required_calls: list[str] = Field(default_factory=list)
    min_count: int = Field(default=1, ge=1)
    # The required call's result holds a COLLECTION, a list or a dictionary
    # of records, at this path (or IS one: `one_entry_of_result`). Every line
    # must then hold on the same ENTRY, and the lines' paths are read inside
    # that entry. A dictionary's keys are ignored: each value is an entry.
    one_entry_of: ResultPath | None = None
    one_entry_of_result: bool = False
    arg_binding: list[BindingLine] = Field(default_factory=list)
    result_checks: list[CheckLine] = Field(default_factory=list)
    # A collection inside the entry these lines matched (see EntryLevel).
    within_that_entry: EntryLevel | None = None
    # This fact may come from a different result than another clause on the
    # same required call. Written only where two results are really meant.
    any_result: bool = False
    scope: EvidenceScope = "execution"
    # How recent the evidence must be. "last_mutation": only results recorded
    # AFTER the most recent change that matters to them count (a call of a
    # `mutating` tool, anywhere in the session; see `mutation_groups`), so the
    # model must look again after every change. "ever": one reading is
    # enough, however old. A clause that checks a value on a tool that
    # changes things must say which; neither is assumed.
    since: Literal["last_mutation", "ever"] | None = None
    note: str | None = None
    # A clause written with `disqualifying_call` holds when NO result in its
    # scope meets its lines: such a result disqualifies the gated call.
    disqualifying: bool = False
    # A group in place of a clause: `any_of` holds when one of its entries
    # does, `all_of` when every one does (so a branch of `any_of` can need
    # two things). The entries are clauses or groups, each with its own
    # scope. A group has a `note` and nothing else.
    any_of: list["RequireClause"] | None = None
    all_of: list["RequireClause"] | None = None
    # The tags `required_calls` named before they were expanded in place.
    # For display only: a policy is judged, and written back, by the tools.
    _tag_refs: list[str] = PrivateAttr(default_factory=list)

    @property
    def tag_refs(self) -> list[str]:
        return list(self._tag_refs)

    @model_validator(mode="before")
    @classmethod
    def _shorthand(cls, data: Any) -> Any:
        """Normalise the written forms into the canonical fields BEFORE
        validation, so only one shape exists from here on, and refuse an old
        or guessed spelling with what to write in its place."""
        if isinstance(data, str):
            return {"required_calls": [data]}
        if not isinstance(data, dict):
            return data
        data = dict(data)

        for key, advice in _CLAUSE_KEYS_THAT_MOVED.items():
            if key in data:
                raise ValueError(f"{advice}.\n\n{_CLAUSE_SHAPE}")
        misplaced = [k for k in _LINE_KEYS_AT_CLAUSE_LEVEL if k in data]
        if misplaced:
            raise ValueError(
                f"{' and '.join(repr(k) for k in misplaced)} cannot sit "
                "beside 'required_call': a comparison goes on a line of "
                "'result_checks', and an argument on a line of "
                f"'arg_binding'.\n\n{_CLAUSE_SHAPE}")

        groups = [k for k in ("any_of", "all_of") if k in data]
        if groups:
            extra = sorted(set(data) - {groups[0], "note"})
            if len(groups) > 1 or extra:
                raise ValueError(
                    f"{groups[0]!r} is a group of clauses and stands in "
                    "place of one: beside it only 'note' is written, not "
                    f"{' or '.join(repr(k) for k in (groups[1:] + extra))}. "
                    "What a clause says (its call, scope, since, lines) is "
                    "written on each entry of the group")
            return data
        if "disqualifying" in data:
            raise ValueError("'disqualifying' is not written; write "
                             "'disqualifying_call: <tool>'")
        negative = [k for k in ("disqualifying_call", "disqualifying_calls")
                    if k in data]
        if negative:
            if len(negative) > 1 or "required_call" in data \
                    or "required_calls" in data:
                raise ValueError(
                    "a clause names 'required_call' (a result that must be "
                    "there) or 'disqualifying_call' (one that must not be), "
                    "and one of them only; for both, write two clauses")
            for key, why in (
                    ("arg_binding", "it takes 'result_checks' only: \"no such "
                     "result for THIS argument\" is not written yet"),
                    ("min_count", "one such result is enough to disqualify"),
                    ("any_result", "it is not paired with another clause")):
                if key in data:
                    raise ValueError(f"a 'disqualifying_call' clause has no "
                                     f"{key!r}: {why}")
            named = data.pop(negative[0])
            data["required_calls"] = named if negative[0].endswith("s") else [named]
            data["disqualifying"] = True
            data = _disqualifying_paths(data, to_plain=True)
        elif _has_key({k: data.get(k) for k in ("result_checks", "within_that_entry")},
                      "disqualifying_call_result_path"):
            raise ValueError(
                "'disqualifying_call_result_path' belongs to a clause "
                "written with 'disqualifying_call'; under 'required_call' "
                "the key is 'required_call_result_path'")

        if "required_call" in data:
            if "required_calls" in data:
                raise ValueError("use either 'required_call' (one) or "
                                 "'required_calls' (several), not both")
            data["required_calls"] = [data.pop("required_call")]

        return _old_line_keys(data)

    @model_serializer(mode="wrap")
    def _no_empty_inner(self, handler):
        data = handler(self)
        if not isinstance(data, dict):
            return data
        if data.get("within_that_entry") is None:
            data.pop("within_that_entry", None)
        # Written back as written: a group as its entries and its note, a
        # disqualifying clause under its own keys, and an ordinary clause
        # with none of the three (so it dumps as it always did).
        group = self.group
        if group is not None:
            kept = {group[0]: data[group[0]]}
            if self.note is not None:
                kept["note"] = self.note
            return kept
        for key in ("any_of", "all_of"):
            data.pop(key, None)
        if data.pop("disqualifying", False):
            data = {("disqualifying_calls" if k == "required_calls" else k): v
                    for k, v in data.items() if k not in ("min_count", "arg_binding", "any_result")}
            data = _disqualifying_paths(data, to_plain=False)
        return data

    @property
    def group(self) -> tuple[str, list["RequireClause"]] | None:
        """("any_of" | "all_of", its entries) when this stands for a group
        of clauses; None for a clause."""
        if self.any_of is not None:
            return "any_of", self.any_of
        if self.all_of is not None:
            return "all_of", self.all_of
        return None

    @property
    def is_plain(self) -> bool:
        """An ordinary clause: a result that must be there."""
        return self.group is None and not self.disqualifying

    def leaves(self) -> list["RequireClause"]:
        """The clauses this stands for: itself, or every clause of a group
        however deep."""
        if self.group is None:
            return [self]
        return [leaf for entry in self.group[1] for leaf in entry.leaves()]

    @property
    def calls(self) -> list[str]:
        """Every earlier call this names: its own, or those of a group."""
        out: list[str] = []
        for leaf in self.leaves():
            out.extend(c for c in leaf.required_calls if c not in out)
        return out

    def _depth(self) -> int:
        return 0 if self.group is None else 1 + max(
            e._depth() for e in self.group[1])

    @property
    def levels(self) -> list["RequireClause | EntryLevel"]:
        """The clause, then each `within_that_entry` under it, outermost
        first. Each has `one_entry_of`, `arg_binding` and `result_checks`."""
        out: list[Any] = [self]
        while out[-1].within_that_entry is not None:
            out.append(out[-1].within_that_entry)
        return out

    @property
    def all_bindings(self) -> list[BindingLine]:
        return [line for level in self.levels for line in level.arg_binding]

    @property
    def all_checks(self) -> list[CheckLine]:
        return [line for level in self.levels for line in level.result_checks]

    @model_validator(mode="after")
    def _shape(self) -> "RequireClause":
        if self.group is not None:
            kind, entries = self.group
            if len(entries) < 2:
                raise ValueError(
                    f"{kind!r} needs at least two entries: with one, write "
                    "that clause on its own")
            if self._depth() > MAX_GROUP_DEPTH:
                raise ValueError(
                    f"groups ('any_of', 'all_of') are nested "
                    f"{self._depth()} deep; the most is {MAX_GROUP_DEPTH}")
            return self
        if self.disqualifying and self.placeholders:
            raise ValueError(
                "a 'disqualifying_call' clause takes no key from an argument "
                "of the gated call (a placeholder in a path): \"no such "
                "result for THIS argument\" is not written yet")
        if not self.required_calls:
            raise ValueError("a requires clause needs the earlier call it "
                             "depends on: 'required_call' (or "
                             "'required_calls' for any one of several)")
        lines = [*self.all_bindings, *self.all_checks]
        starred = any(
            _has_wildcard(path) for line in lines
            for path in getattr(line, "paths", None)
            or [line.required_call_result_path])
        levels = self.levels
        if len(levels) > 1:
            if not self.in_collection:
                raise ValueError(
                    "'within_that_entry' reads a collection inside ONE "
                    "entry, so the clause must first say which collection "
                    "that entry is in: add 'one_entry_of: <path>' (or "
                    "'one_entry_of_result: true') beside 'required_call'")
            if len(levels) > MAX_COLLECTION_DEPTH:
                raise ValueError(
                    f"a clause reads at most {MAX_COLLECTION_DEPTH} levels "
                    f"of collection, and this one nests {len(levels)}. "
                    "Past three the better answer is a tool that returns "
                    "less")
            last = levels[-1]
            if not last.arg_binding and not last.result_checks:
                raise ValueError(
                    "the innermost 'within_that_entry' has no lines, so it "
                    "says nothing about an entry; add 'arg_binding' or "
                    "'result_checks' there, or drop it")
            for level in levels[1:]:
                if _has_wildcard(level.one_entry_of) \
                        or path_args(level.one_entry_of):
                    raise ValueError(
                        "'one_entry_of' names where the collection is, with "
                        "plain keys only: no '*' and no placeholder. The "
                        "lines are then read inside each entry of it")
        if self.one_entry_of is not None and self.one_entry_of_result:
            raise ValueError(
                "use 'one_entry_of: <path>' (the collection is at that path "
                "in the result) or 'one_entry_of_result: true' (the result "
                "itself is the collection), not both")
        if self.in_collection:
            if not lines:
                raise ValueError(
                    "'one_entry_of' says every line must hold on the same "
                    "entry of a collection, and this clause has no lines; "
                    "add 'arg_binding' or 'result_checks', or drop it")
            if self.one_entry_of is not None and (
                    _has_wildcard(self.one_entry_of)
                    or path_args(self.one_entry_of)):
                raise ValueError(
                    "'one_entry_of' names where the collection is, with "
                    "plain keys only: no '*' and no placeholder. The lines "
                    "are then read inside each entry of it")
            if starred:
                raise ValueError(
                    "under 'one_entry_of' a path is read inside ONE entry, "
                    "so it may not use '*'. For a collection inside each "
                    "entry, name it with 'within_that_entry: {one_entry_of: "
                    "<path>, ...}'")
        elif len(lines) > 1 and starred:
            raise ValueError(
                "a clause with more than one line may not use '*' in a "
                "path: every line must hold on the same result, and '*' "
                "would let each line pick a different item of a list. To "
                "say \"one entry of this list has all of these\", name the "
                "list with 'one_entry_of: <path>' (or 'one_entry_of_result: "
                "true' when the result itself is the list) and write each "
                "path as it reads inside an entry")
        return self

    @field_validator("one_entry_of", mode="before")
    @classmethod
    def _collection_path(cls, value: Any) -> Any:
        return _normal_path(value)

    @property
    def in_collection(self) -> bool:
        """Whether the lines are judged on one entry of a collection."""
        return self.one_entry_of is not None or self.one_entry_of_result

    @property
    def placeholders(self) -> list[str]:
        """The gated call's arguments that fill a key of a path."""
        return [name for line in self.all_checks
                for name in line.placeholders]

    @property
    def binds(self) -> bool:
        """Whether the clause ties an argument of the gated call to a
        result: by a line of `arg_binding`, or by a path whose key is filled
        from an argument. For a group: whether any of its clauses does."""
        if self.group is not None:
            return any(entry.binds for entry in self.group[1])
        return bool(self.all_bindings) or bool(self.placeholders)

    def describe(self) -> str:
        if self.group is not None:
            kind, entries = self.group
            said = (f" {'or' if kind == 'any_of' else 'and'} ".join(
                f"({i}) {entry.describe()}" for i, entry in enumerate(entries, 1)))
            return (("any one of: " if kind == "any_of" else "all of: ") + said
                    + (f" ({self.note})" if self.note else ""))
        who = " or ".join(self.required_calls)
        base = (f"{self.min_count} prior successful calls of {who}"
                if self.min_count > 1
                else f"NO prior successful call of {who}" if self.disqualifying
                else f"a prior successful call of {who}")
        def said(level) -> str:
            parts: list[str] = []
            for line in level.arg_binding:
                how = ("matching (ignoring case and type)" if line.soft
                       else "equal to")
                parts.append(
                    f"has {path_words(line.required_call_result_path)} "
                    f"{how} this call's argument {line.gated_call_arg!r}")
            parts.extend(line.describe() for line in level.result_checks)
            return ", and ".join(parts)

        own = said(self)
        if own or self.within_that_entry is not None:
            holder = ("whose result" if not self.in_collection
                      else "whose result has one entry" if self.one_entry_of_result
                      else f"whose result has one entry of "
                           f"{path_words(self.one_entry_of)!r}")
            base += f" {holder}" + ((" that " if self.in_collection else " ")
                                    + own if own else "")
        for level in self.levels[1:]:
            inner = said(level)
            base += (f"; and, within that entry, one entry of "
                     f"{path_words(level.one_entry_of)!r}"
                     + (f" that {inner}" if inner else ""))
        if self.since == "last_mutation":
            base += ", recorded since the last change"
        if self.scope != "execution":
            base += f" ({scope_phrase(self.scope)})"
        if self.note:
            base += f" ({self.note})"
        return base


_SAME_CALL_TWICE = """\
{where} has two clauses on {call}, and one of them binds an argument. They
can be satisfied by two DIFFERENT results: the argument may be tied to one
result while the other clause is met by another.

If you mean the same result, put every 'arg_binding' and 'result_checks'
line in ONE clause. If you mean two results, add 'any_result: true' to one
of the clauses."""


def all_leaves(clauses) -> list[RequireClause]:
    """Every clause in a list of clauses and groups, however deep."""
    return [leaf for clause in clauses or () for leaf in clause.leaves()]


def same_call_pairs(clauses: list[RequireClause]
                    ) -> list[tuple[RequireClause, RequireClause, str]]:
    """Pairs of clauses that name the same required call at the same scope
    and each say something about its RESULT (the bare "it was called" form
    says nothing about one). Each pair comes with a call they share."""
    telling = [c for c in clauses if c.is_plain
               and (c.all_bindings or c.all_checks)
               # a clause TMSPL adds for an http_check waits on a verdict
               and not all(n.startswith("validate:") for n in c.required_calls)]
    pairs = []
    for i, first in enumerate(telling):
        for second in telling[i + 1:]:
            if first.scope != second.scope:
                continue
            shared = [call for call in first.required_calls
                      if call in second.required_calls]
            if shared:
                pairs.append((first, second, shared[0]))
    return pairs


MAX_WAYS_THROUGH = 256


def ways_through(clauses: list[RequireClause]) -> list[list[RequireClause]]:
    """Each set of clauses that can hold TOGETHER and let the call through:
    a list of clauses is one way; an `any_of` makes a way for each of its
    entries; an `all_of` adds every one of its entries to the way."""
    ways: list[list[RequireClause]] = [[]]
    for clause in clauses or ():
        if clause.group is None:
            options = [[clause]]
        elif clause.group[0] == "all_of":
            options = ways_through(clause.group[1])
        else:
            options = [way for entry in clause.group[1]
                       for way in ways_through([entry])]
        ways = [way + option for way in ways for option in options]
        if len(ways) > MAX_WAYS_THROUGH:
            raise ValueError(
                f"the groups ('any_of', 'all_of') written here can be met in "
                f"more than {MAX_WAYS_THROUGH} different ways; that is more "
                "than anyone can check. Write fewer alternatives")
    return ways


def check_same_call_clauses(clauses: list[RequireClause], where: str) -> None:
    """Refuse two clauses on one required call where an argument is bound and
    neither clause says two results are meant. With
    groups, this is asked of each way through them: the clauses that would
    hold together."""
    for way in ways_through(clauses):
        pairs = same_call_pairs(way)
        for first, second, call in pairs:
            if (first.binds or second.binds) \
                    and not (first.any_result or second.any_result):
                raise ValueError(_SAME_CALL_TWICE.format(where=where,
                                                         call=repr(call)))
        paired = {id(c) for first, second, _ in pairs for c in (first, second)}
        for clause in way:
            if clause.any_result and id(clause) not in paired:
                raise ValueError(
                    f"{where} has a clause on {clause.required_calls} marked "
                    "'any_result: true', but no other clause on the same call "
                    "for it to differ from; remove 'any_result'")


class LoopDef(BaseModel):
    """A nested PLAN -> ACT -> RECOUNT loop declared on a pattern step.
    While the parent execution sits on the step, each
    iteration is a CHILD execution of one of `patterns`, started with
    execute_pattern and ended with recount — the same verbs as the top-level
    loop. The step's min_calls / max_calls count child iterations.

    `count` decides which iterations count toward those bounds: `satisfied`
    (default) only those whose pattern was satisfied at recount, `any` every
    recounted iteration."""

    model_config = {"extra": "forbid"}

    patterns: list[str] = Field(min_length=1)
    count: Literal["satisfied", "any"] = "satisfied"


class StepDef(_OmitNewDefaults):
    """One step of a pattern: a set of tools callable in any order — or, with
    `loop`, a nested loop of child pattern iterations (see LoopDef).

    `tools` lists tool names, patterns, or a policy-level tag written as
    `tag:<name>` (each tag names a reusable set of tool patterns; see
    Policy.tags). At load time a tag is expanded in place, so everything
    downstream sees a single resolved tool list.
    """

    model_config = {"extra": "forbid"}
    _omit_when_default: ClassVar[tuple[str, ...]] = ("loop", "http_check",
                                                     "approval", "together",
                                                     "stays_callable", "args")

    name: str | None = None
    tools: list[str] = Field(default_factory=list)
    # The tools of this step that STAY CALLABLE after the pattern has moved
    # past it. Steps only move forward, so without this a
    # reading taken in an earlier step can never be taken again, and a
    # requirement that asks for a fresh reading could never be met twice.
    #
    # WRITTEN, and written back, on the tool's own entry in `tools`:
    #     tools: [{tool: ops__get_status, stays_callable: true}, ops__ping]
    # and held here, so that `tools` stays one resolved list of names.
    stays_callable: list[str] = Field(default_factory=list)
    min_calls: int = Field(default=1, ge=0)
    max_calls: int | None = Field(default=None, ge=1)
    requires: list[RequireClause] = Field(default_factory=list)
    # What the arguments of a call made IN THIS STEP must be, by tool (a
    # step lists several) and then by argument: see ArgCondition. It holds
    # beside whatever the tool's rules ask, and both must hold: a step can
    # narrow a rule and never widen it.
    #     args: {ops__scale: {replicas: {at_most: 4}}}
    args: dict[str, dict[str, "ArgCondition"]] = Field(default_factory=dict)
    # Set by the policy, never written: what was found where this step's
    # conditions reach outside a rule's (shown with the step).
    _arg_warnings: list[str] = PrivateAttr(default_factory=list)
    loop: LoopDef | None = None
    # An outside HTTP check, by the name it has under the policy's
    # `http_checks`, that every successful call made IN THIS STEP owes. Every
    # later step of the pattern then waits for the verdicts to pass.
    http_check: str | None = None
    # The approval (by the name it has under the policy's `approvals`) this
    # step's calls must be declared and approved under. Consecutive steps
    # naming the same approval are ONE block, declared and approved together.
    approval: str | None = None
    # Set by TMSPL, never written in a policy: this step of a plan a model
    # submitted is in the plan's Nth `approve_together` group. The steps of
    # one group are a block with no approval of its own: what it needs comes
    # from the rules on the tools declared for it.
    together: int | None = None
    # The tags `tools` named before they were expanded in place (display).
    _tag_refs: list[str] = PrivateAttr(default_factory=list)

    @property
    def tag_refs(self) -> list[str]:
        return list(self._tag_refs)

    @model_validator(mode="before")
    @classmethod
    def _no_separate_tags(cls, data: Any) -> Any:
        if isinstance(data, dict) and "tags" in data:
            raise ValueError(_SEPARATE_TAGS_KEY_GONE.format(key="tools"))
        return data

    @model_validator(mode="before")
    @classmethod
    def _tool_entries(cls, data: Any) -> Any:
        """An entry of `tools` is a plain name, or an object that says the
        tool stays callable: {tool: <name>, stays_callable: true}."""
        if not isinstance(data, dict):
            return data
        if "stays_callable" in data:
            raise ValueError(
                "'stays_callable' is written beside the tool it is about, "
                "on that tool's entry in 'tools': "
                "tools: [{tool: <name>, stays_callable: true}]")
        entries = data.get("tools")
        if not isinstance(entries, list) \
                or not any(isinstance(e, dict) for e in entries):
            return data
        names, kept = [], []
        for entry in entries:
            if not isinstance(entry, dict):
                names.append(entry)
                continue
            unknown = sorted(set(entry) - {"tool", "stays_callable"})
            if unknown or not isinstance(entry.get("tool"), str):
                raise ValueError(
                    "an entry of 'tools' is a tool name, or an object "
                    "{tool: <name>, stays_callable: true}"
                    + (f"; not {unknown}" if unknown else ""))
            flag = entry.get("stays_callable", False)
            if not isinstance(flag, bool):
                raise ValueError("'stays_callable' is true or false")
            names.append(entry["tool"])
            if flag and entry["tool"] not in kept:
                kept.append(entry["tool"])
        return {**data, "tools": names, "stays_callable": kept} if kept \
            else {**data, "tools": names}

    def _as_written(self, data: dict) -> dict:
        kept = data.pop("stays_callable", None)
        if kept:
            data["tools"] = [{"tool": name, "stays_callable": True}
                             if name in kept else name
                             for name in data.get("tools", [])]
        return data

    def keeps(self, tool: str) -> bool:
        """Whether `tool` stays callable once the pattern is past this step."""
        return any(fnmatchcase(tool, pat) for pat in self.stays_callable)

    @model_validator(mode="after")
    def _shape(self) -> "StepDef":
        if self.together is not None and self.approval is not None:
            raise ValueError("a step is under an approval the policy names, "
                             "or in a group a plan made, not both")
        if self.together is not None and (
                self.loop is not None or self.requires
                or self.http_check is not None):
            raise ValueError("`together` is set by TMSPL on the steps of a "
                             "plan, which state no loop, requires or "
                             "http_check")
        if self.loop is not None and self.approval is not None:
            raise ValueError("an approval covers declared tool calls; a loop "
                             "step makes none")
        if self.loop is not None and self.http_check is not None:
            raise ValueError("an http_check checks the result of a tool call; "
                             "a loop step makes none")
        if self.args and (self.loop is not None or self.together is not None):
            raise ValueError("'args' asks about the arguments of a tool call "
                             "made in the step; a loop step makes none, and "
                             "a plan's steps state none")
        for tool, conditions in self.args.items():
            if not isinstance(tool, str) or not tool or tool.startswith("tag:"):
                raise ValueError(
                    "a step's 'args' is keyed by a tool the step lists, then "
                    "by argument: args: {<tool>: {<argument>: {at_most: 4}}}"
                    + ("; a tag is not written here, name the tool"
                       if isinstance(tool, str) and tool.startswith("tag:") else ""))
            if not conditions:
                raise ValueError(f"'args' names {tool!r} and asks nothing of it")
            _check_arg_conditions(conditions, [], f"args of {tool!r}")
        if self.loop is not None:
            if self.tools:
                raise ValueError("a loop step runs child patterns, not tools; "
                                 "drop 'tools' or drop 'loop'")
            if any(c.binds for c in self.requires):
                raise ValueError("a loop step's requires are checked when an "
                                 "iteration starts, which has no gated call "
                                 "and so no arguments: drop 'arg_binding', "
                                 "and any placeholder in a path")
        elif not self.tools:
            raise ValueError("a step needs at least one tool (in 'tools'), "
                             "or a 'loop'")
        if self.max_calls is not None and self.max_calls < self.min_calls:
            raise ValueError(
                f"max_calls ({self.max_calls}) is below min_calls ({self.min_calls})"
            )
        return self

    def label(self, index: int) -> str:
        return self.name or f"step{index + 1}"

    def arg_conditions(self, tool: str) -> list[tuple[str, "ArgCondition"]]:
        """What this step asks of the arguments of a call of `tool`."""
        return [(arg, cond) for key, conditions in self.args.items()
                if fnmatchcase(tool, key) for arg, cond in conditions.items()]

    def matches(self, tool: str) -> bool:
        return any(fnmatchcase(tool, pat) for pat in self.tools)

    def render(self, index: int) -> dict:
        out: dict[str, Any] = {
            "step": index + 1,
            "name": self.label(index),
            "tools": self.tools,
            "min_calls": self.min_calls,
        }
        if self.loop is not None:
            out["loop"] = {"patterns": self.loop.patterns,
                           "count": self.loop.count,
                           "note": "min_calls/max_calls count child iterations"}
        if self._tag_refs:
            out["tags"] = self.tag_refs     # which tags `tools` was written with
        if self.stays_callable:
            out["stays_callable"] = self.stays_callable
            out["stays_callable_note"] = (
                "these stay callable after this step has passed, to take a "
                "reading again; such a call moves nothing and needs no "
                "declaring under a later step's approval")
        if self.args:
            out["args"] = {tool: [cond.describe(arg) for arg, cond in conditions.items()]
                           for tool, conditions in self.args.items()}
            out["args_note"] = (
                "what the arguments of a call made in this step must be, "
                "beside whatever the tool's own rules ask: both hold")
            if self._arg_warnings:
                out["args_warnings"] = list(self._arg_warnings)
        if self.max_calls is not None:
            out["max_calls"] = self.max_calls
        if self.requires:
            out["requires"] = [c.describe() for c in self.requires]
        if self.http_check is not None:
            out["http_check"] = self.http_check
        if self.approval is not None:
            out["approval"] = self.approval
            out["note"] = ("declare the calls for this step with "
                           "declare_actions; they run once approved")
        if self.together is not None:
            out["approve_together"] = self.together
            out["note"] = ("declare every call for this group of steps with "
                           "one declare_actions; they run once approved")
        return out


class PatternDef(BaseModel):
    """A named, ordered tool-call pattern the LLM may execute."""

    model_config = {"extra": "forbid"}

    name: str
    description: str = ""
    steps: list[StepDef] = Field(min_length=1)

    @model_validator(mode="before")
    @classmethod
    def _blocks(cls, data: Any) -> Any:
        """An approval block is written as one entry holding its own steps:

            - approved_by: change-approval
              steps: [ {...}, {...} ]

        It is flattened here into those steps, each marked with the
        approval, so everything downstream sees one flat list of steps."""
        if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
            return data
        flat: list[Any] = []
        for entry in data["steps"]:
            if not (isinstance(entry, dict) and "approved_by" in entry):
                flat.append(entry)
                continue
            extra = sorted(set(entry) - {"approved_by", "steps"})
            inner = entry.get("steps")
            if extra or not isinstance(inner, list) or not inner:
                raise ValueError(
                    "an approval block is `approved_by: <name>` and a "
                    "non-empty `steps` list, and nothing else"
                    + (f"; got also {extra}" if extra else ""))
            for step in inner:
                if not isinstance(step, dict) or "approved_by" in step:
                    raise ValueError("an approval block holds steps; blocks "
                                     "do not nest")
                if "approval" in step:
                    raise ValueError("a step inside an approval block takes "
                                     "the block's approval; drop its own")
                flat.append({**step, "approval": entry["approved_by"]})
        return {**data, "steps": flat}

    def block_at(self, index: int) -> tuple[str | None, int, int] | None:
        """The approval block step `index` is in: (approval, first, last).

        A block is the run of consecutive steps naming the same approval, or
        the steps of one `approve_together` group of a submitted plan; the
        approval is None for a group, which has none of its own. None when
        the step is in neither."""
        step = self.steps[index]
        if step.approval is None and step.together is None:
            return None

        def same(other: "StepDef") -> bool:
            return (other.approval, other.together) == (step.approval,
                                                        step.together)
        first = last = index
        while first > 0 and same(self.steps[first - 1]):
            first -= 1
        while last + 1 < len(self.steps) and same(self.steps[last + 1]):
            last += 1
        return step.approval, first, last

    def render(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "steps": [s.render(i) for i, s in enumerate(self.steps)],
        }


class InjectArg(BaseModel):
    """How to resolve one hidden argument from the session's VAULT — the
    remembered (server-side) results of earlier calls.

    The argument never appears in the tool's advertised schema; the LLM calls
    the tool without it and the gate injects the real value before forwarding
    upstream. Combined with redact_result on the producing tool, the LLM
    never possesses the value at all, so it cannot fake the call with data
    obtained elsewhere.
    """

    model_config = {"extra": "forbid"}

    tools: list[str] = Field(min_length=1)  # producing tools (fnmatch)
    path: str                                # dot-path to the value in their results
    # Disambiguation when several producing calls exist: this call's
    # `match_arg` argument must equal the value at `match_path` in the
    # producing result. Omit both to just take select=latest/earliest.
    match_arg: str | None = None
    match_path: str | None = None
    # The two are compared exactly, unless this is set (then case,
    # surrounding spaces and type are ignored).
    soft_match: bool = False
    scope: EvidenceScope = "session"
    select: Literal["latest", "earliest"] = "latest"
    required: bool = True   # no resolvable value => refuse (vs. omit the arg)
    note: str | None = None

    @model_validator(mode="after")
    def _match_pair(self) -> "InjectArg":
        if (self.match_arg is None) != (self.match_path is None):
            raise ValueError("match_arg and match_path must be set together")
        if self.soft_match and self.match_arg is None:
            raise ValueError("soft_match says how match_arg is compared with "
                             "match_path; set those too")
        return self


class RedactRule(BaseModel):
    """One redaction of a tool result. With no `alias` the value at `path` is
    STRIPPED from everything the LLM sees. With `alias` set, the value is
    instead REPLACED by a stand-in token (e.g. "snow-3f9a2b1c0d4e5f6a"): the
    model gets a handle it can pass on, and the real value never appears in
    anything it is shown.

    `redeem_at` says where the stand-in is turned back into the real value:
    a list of `<tool>.<argument>` (the argument may be a dot-path, and the
    tool a pattern). Passed to any other tool, or in any other argument, the
    call is refused: a stand-in that every tool redeemed could be read back
    through any tool that stores or echoes what it is given. With no
    `redeem_at` the stand-in is a label only, redeemed nowhere.

    The token is made from the value and a key kept for the session: the
    same value gives the same token within a session, a different one in
    another, and it cannot be worked out from a guess at the value."""

    model_config = {"extra": "forbid"}

    path: str
    alias: str | None = None
    redeem_at: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _redeemable(self) -> "RedactRule":
        if self.redeem_at and self.alias is None:
            raise ValueError("`redeem_at` says where a stand-in is turned "
                             "back; set `alias` too")
        for entry in self.redeem_at:
            tool, _, arg = entry.partition(".")
            if not tool or not arg or any(not part for part in arg.split(".")):
                raise ValueError(
                    f"redeem_at entry {entry!r} must be <tool>.<argument>, "
                    "e.g. ops__update_incident.sys_id")
        return self

    def redeems(self) -> list[tuple[str, str]]:
        """`redeem_at` as (tool pattern, argument path) pairs."""
        return [(tool, arg) for tool, _, arg in
                (entry.partition(".") for entry in self.redeem_at)]


class OutboundConfig(BaseModel):
    """The gate's outbound-call surface (C1): which endpoints stratigate may
    ever call out to. Empty allowlist = NO outbound calls (fail closed)."""

    model_config = {"extra": "forbid"}

    # Hosts, each with an optional path under it. No wildcards: see addresses.py.
    allowlist: list[str] = Field(default_factory=list)

    @field_validator("allowlist")
    @classmethod
    def _entries_are_plain_addresses(cls, entries: list[str]) -> list[str]:
        for entry in entries:
            problem = addresses.entry_problem(entry)
            if problem:
                raise ValueError(f"outbound.allowlist entry {entry!r}: {problem}")
        return entries

    def allows(self, url: str) -> bool:
        return addresses.allowed(url, self.allowlist)


class Expect(_Compares):
    """What an HTTP check's reply must hold to count as a pass. Read like a
    requires clause's result check: the path must exist, or its value meet
    the one comparison written."""

    model_config = {"extra": "forbid"}

    path: str

    @model_serializer(mode="wrap")
    def _as_written(self, handler):
        return _only_the_written_comparator(self, handler(self))

    @property
    def comparator(self) -> tuple[str, Any] | None:
        """The one comparison the reply must meet; None for "it is there"."""
        return _written_comparator(self)

    @model_validator(mode="before")
    @classmethod
    def _spelling(cls, data: Any) -> Any:
        return _hard_spelling(data)

    @model_validator(mode="after")
    def _one(self) -> "Expect":
        _one_condition(self)
        if "{" in self.path or "}" in self.path:
            raise ValueError(
                f"an http_check's 'expect' reads the checker's reply, where "
                f"there is no gated call to take an argument from: the path "
                f"{self.path!r} may not hold a placeholder or a brace")
        return self


class CheckSend(BaseModel):
    """What is put in the body of an HTTP check. Always what the MODEL may
    see: the policy's redactions apply, so a checker is never sent a value
    the policy hides."""

    model_config = {"extra": "forbid"}

    tool: bool = True                    # the tool's name
    args: list[str] | bool = False       # False none, True all, or the named ones
    result: bool = True                  # the tool's result
    session_goal: bool = False


class HttpCheck(BaseModel):
    """An outside HTTP check of a tool's result, defined once under the
    policy's `http_checks` and referred to by name from a tool rule or a
    pattern step (`http_check: <name>`).

    TMSPL does not make the request. When a checked call SUCCEEDS, TMSPL
    builds the request, records that a verdict is awaited, and hands the
    request to the host (on the finished call's `.due`). The host makes it
    and gives the reply back (gate.report_check); TMSPL judges the reply
    against `expect` and records the verdict as evidence named
    "validate:<tool>". The checked call itself has already run: a check
    gates what follows it."""

    model_config = {"extra": "forbid"}

    url: str
    method: Literal["POST", "PUT", "PATCH"] = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    # Seconds to wait for the reply; at most MAX_OUTSIDE_CALL_SECONDS.
    timeout: float = Field(default=10.0, gt=0, le=MAX_OUTSIDE_CALL_SECONDS)
    send: CheckSend = Field(default_factory=CheckSend)
    expect: Expect


class CheckUse(BaseModel):
    """A tool rule's `http_check`: which defined check every successful call
    of the tool owes, and what its verdict gates.

      http_check: scale-validator              just the name, or
      http_check: {check: scale-validator, gates: [ops__update_incident]}

    Every tool in `gates` requires the verdict: it is refused while one is
    awaited, and when one did not pass. Each call of the checked tool needs
    its OWN passing verdict; a pass on one does not cover another."""

    model_config = {"extra": "forbid"}

    check: str
    gates: list[str] = Field(default_factory=list)
    scope: EvidenceScope = "execution"

    @model_validator(mode="before")
    @classmethod
    def _by_name(cls, data: Any) -> Any:
        return {"check": data} if isinstance(data, str) else data


_ARG_CONDITION_WORDS = {
    "equals": "exactly {v!r}",
    "soft_equals": "{v!r} (ignoring case and type)",
    "not_equals": "not {v!r}", "one_of": "one of {v!r}",
    "at_least": "at least {v!r}", "at_most": "at most {v!r}",
    "above": "above {v!r}", "below": "below {v!r}",
    "like": "like {v!r}", "matches_regex": "text matching the regex {v!r}",
    "has_item": "a list with the item {v!r}",
    "has_text": "text with {v!r} in it"}


class ArgCondition(_Compares):
    """What a rule asks of ONE argument of the call it gates: one comparison
    with a value written in the policy (the same comparisons a line of
    `result_checks` makes), and whether the argument has to be sent at all.

    The comparison is made WHEN THE ARGUMENT IS SENT. A call that leaves the
    argument out is refused only under `required: true`; otherwise the tool
    behind the call is left to deal with what it was not given. So a
    condition that restricts WHERE or WHAT a call acts on should be marked
    required, or it is passed by saying nothing.

      {at_most: 10}                          checked when sent
      {one_of: [dev, staging], required: true}   must be sent, and be one
      {required: true}                       must be sent; anything will do
      {exists: false}                        must NOT be sent

    `note` is shown to the model with a refusal: say why."""

    model_config = {"extra": "forbid"}

    required: bool = False
    note: str | None = None
    # A group in place of the comparison: `any_of` holds
    # when one of its entries does, `all_of` when every one does (a range
    # is `all_of: [{at_least: 1}, {at_most: 10}]`). An entry is a
    # comparison or a group; `required` and `note` belong to the argument.
    any_of: list["ArgCondition"] | None = None
    all_of: list["ArgCondition"] | None = None

    @property
    def group(self) -> tuple[str, list["ArgCondition"]] | None:
        return _group_of(self)

    def leaves(self) -> list["ArgCondition"]:
        if self.group is None:
            return [self]
        return [leaf for entry in self.group[1] for leaf in entry.leaves()]

    @model_serializer(mode="wrap")
    def _as_written(self, handler):
        data = _only_the_written_comparator(self, handler(self))
        if isinstance(data, dict):
            if not self.required:
                data.pop("required", None)
            if self.note is None:
                data.pop("note", None)
        return data

    @model_validator(mode="before")
    @classmethod
    def _spelling(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            raise ValueError(
                "a condition on an argument is written as a mapping holding "
                "one comparison, for example {at_most: 10} or "
                "{one_of: [dev, staging], required: true}; for an exact "
                f"value write {{equals: {data!r}}}")
        return _hard_spelling(data)

    @model_validator(mode="after")
    def _one(self) -> "ArgCondition":
        if self.group is not None:
            _check_group(self, "a condition", [
                name for name in _COMPARATORS if name in self.model_fields_set])
            for entry in self.group[1]:
                if entry.required or entry.note is not None:
                    raise ValueError(
                        "'required' and 'note' are said of the argument, "
                        "once, beside the group; not on an entry of it")
                if entry.comparator and entry.comparator[0] == "exists":
                    raise ValueError(
                        "'exists' is not written inside a group. An argument "
                        "that is not sent already passes, unless it is "
                        "'required: true'")
            return self
        _one_condition(self)
        found = self.comparator
        if found is None and not self.required:
            raise ValueError(
                "the condition asks nothing: write one comparison (such as "
                "at_most: 10), or 'required: true' for an argument that only "
                "has to be sent")
        if found == ("exists", True):
            raise ValueError("for an argument that has to be sent, write "
                             "'required: true'")
        if found == ("exists", False) and self.required:
            raise ValueError("'exists: false' says the argument must not be "
                             "sent, and 'required: true' that it must")
        return self

    @property
    def comparator(self) -> tuple[str, Any] | None:
        return _written_comparator(self)

    def _said(self) -> str:
        if self.group is not None:
            return _group_words(self.group[0],
                                [entry._said() for entry in self.group[1]])
        name, value = self.comparator
        return _ARG_CONDITION_WORDS[name].format(v=value)

    def describe(self, arg: str) -> str:
        """The condition as a refusal and a description say it."""
        found = self.comparator
        if found is None and self.group is None:
            return f"`{arg}` given"
        if found is not None and found[0] == "exists":
            return f"`{arg}` not given"
        return f"`{arg}` {self._said()}" + (", and given" if self.required else "")


def _check_arg_conditions(args: dict[str, "ArgCondition"],
                          hidden: list[str], where: str) -> None:
    """The keys of an `args` section: an argument's name, or a dot-path into
    one. A condition holds for ONE value, so the path names no "*" and takes
    no key from another argument."""
    for key in args:
        if not isinstance(key, str) or not key or "" in key.split("."):
            raise ValueError(
                f"{where}: {key!r} is not an argument's name, or a dot-path "
                "into one (such as target.namespace)")
        if "{" in key or "}" in key or "*" in key.split("."):
            raise ValueError(
                f"{where}: the condition on {key!r} must name ONE value. A "
                "'*' (every entry) and a key taken from another argument "
                "are not written here")
        top = key.split(".")[0]
        if top in hidden:
            raise ValueError(
                f"{where}: {top!r} is in 'hide_params', so whatever the "
                "model sends for it is discarded and the tool never receives "
                f"it. A condition on {key!r} would check nothing; remove "
                "one of the two")


def _exactly(a: Any, b: Any) -> bool:
    """Equal as `equals` judges two written values: true is not 1."""
    return isinstance(a, bool) == isinstance(b, bool) and a == b


def _allowed(cond: "ArgCondition") -> tuple | None:
    """What a condition lets through, in a form two conditions can be
    compared in: ("set", values), ("range", low, low_in, high, high_in), or
    ("other", name, value) for a comparison whose reach cannot be worked
    out here. None when it compares nothing."""
    if cond.group is not None:
        kind, entries = cond.group
        parts = [_allowed(entry) for entry in entries]
        if kind == "all_of" and all(p[0] == "range" for p in parts):
            # every bound holds: the higher of the lows, the lower of the highs
            span = parts[0]
            for part in parts[1:]:
                span = _narrower(span, part)
            return span
        if kind == "any_of" and all(p[0] == "set" for p in parts):
            return ("set", [v for p in parts for v in p[1]])
        return ("other", kind, cond.model_dump())
    found = cond.comparator
    if found is None or found[0] == "exists":
        return None
    name, value = found
    if name == "equals":
        return ("set", [value])
    if name == "one_of":
        return ("set", list(value))
    if name == "at_least":
        return ("range", value, True, None, True)
    if name == "above":
        return ("range", value, False, None, True)
    if name == "at_most":
        return ("range", None, True, value, True)
    if name == "below":
        return ("range", None, True, value, False)
    return ("other", name, value)


def _within(x: Any, span: tuple) -> bool:
    _, low, low_in, high, high_in = span
    if not is_number(x):
        return False
    if low is not None and (x < low or (x == low and not low_in)):
        return False
    return not (high is not None and (x > high or (x == high and not high_in)))


def _span_words(span: tuple) -> str:
    _, low, low_in, high, high_in = span
    parts = []
    if low is not None:
        parts.append(f"{'at least' if low_in else 'above'} {low!r}")
    if high is not None:
        parts.append(f"{'at most' if high_in else 'below'} {high!r}")
    return " and ".join(parts)


def arg_overlap(rule: "ArgCondition", step: "ArgCondition"
                ) -> tuple[str, str | None]:
    """How a step's condition on an argument sits with a rule's on the same
    argument. Both have to hold, so a step can narrow a rule and never widen
    it. Returns what was found and, where it can be worked out, what can
    actually pass:

      "fine"     the step asks no more than the rule allows (or the same)
      "wider"    the step reaches outside the rule: only the overlap passes
      "empty"    nothing can meet both
      "unknown"  the two cannot be compared here (a pattern, a regex, text)
    """
    a, b = _allowed(rule), _allowed(step)
    gone = [c.comparator == ("exists", False) for c in (rule, step)]
    if any(gone):
        other = step if gone[0] else rule
        needs = other.required or _allowed(other) is not None
        return ("empty", None) if (other.required and not all(gone)) else (
            "fine" if all(gone) or not needs else "unknown", None)
    if a is None or b is None:
        return "fine", None
    if a[0] == "other" or b[0] == "other":
        return ("fine" if a == b else "unknown"), None
    if a[0] == "set" and b[0] == "set":
        both = [x for x in b[1] if any(_exactly(x, y) for y in a[1])]
        if not both:
            return "empty", None
        return ("fine", None) if len(both) == len(b[1]) else ("wider", f"one of {both!r}")
    if a[0] == "range" and b[0] == "set":
        both = [x for x in b[1] if _within(x, a)]
        if not both:
            return "empty", None
        return ("fine", None) if len(both) == len(b[1]) else ("wider", f"one of {both!r}")
    if a[0] == "set" and b[0] == "range":
        both = [x for x in a[1] if _within(x, b)]
        return ("empty", None) if not both else ("wider", f"one of {both!r}")
    low, low_in, high, high_in = _narrower(a, b)[1:]
    return _range_overlap(a, b, low, low_in, high, high_in)


def _narrower(a: tuple, b: tuple) -> tuple:
    """Two ranges held together: the higher of the lows, the lower of the
    highs."""
    def tighter_low(p, q):
        (v, inc), (w, jnc) = p, q
        if v is None: return q
        if w is None: return p
        return (v, inc and jnc) if v == w else (p if v > w else q)
    def tighter_high(p, q):
        (v, inc), (w, jnc) = p, q
        if v is None: return q
        if w is None: return p
        return (v, inc and jnc) if v == w else (p if v < w else q)
    low, low_in = tighter_low((a[1], a[2]), (b[1], b[2]))
    high, high_in = tighter_high((a[3], a[4]), (b[3], b[4]))
    return ("range", low, low_in, high, high_in)


def _range_overlap(a: tuple, b: tuple, low, low_in, high, high_in
                   ) -> tuple[str, str | None]:
    if low is not None and high is not None and (
            low > high or (low == high and not (low_in and high_in))):
        return "empty", None
    both = ("range", low, low_in, high, high_in)
    if both == b:
        return "fine", None
    return "wider", _span_words(both)


def may_be_one_tool(one: str, other: str) -> bool:
    """Whether two tool names or patterns can name the same tool."""
    return one == other or fnmatchcase(one, other) or fnmatchcase(other, one)


class ToolRule(BaseModel):
    """Global per-tool constraints, enforced in every pattern and ad-hoc plan."""

    model_config = {"extra": "forbid"}

    max_calls_per_execution: int | None = Field(default=None, ge=0)
    max_calls_per_session: int | None = Field(default=None, ge=0)
    requires: list[RequireClause] = Field(default_factory=list)
    # What the call's own arguments must be, by argument name (or a dot-path
    # into one). Stateless: it looks at this call and nothing earlier. Holds
    # wherever the tool is called. See ArgCondition.
    args: dict[str, ArgCondition] = Field(default_factory=dict)
    # Mutating tools change the world: a successful mutating call resets the
    # identical-call repeat counters, so re-observing state after a change is
    # a legitimate recheck rather than a doom loop.
    mutating: bool = False
    # Which endings of a call of this (mutating) tool make earlier readings
    # out of date, for a clause that says `since: last_mutation`, and clear
    # the repeat counters so that the model may look again. Unset means
    # succeeded and unknown: a new state is confirmed, or nobody can say it
    # did not happen. A call that failed leaves the previous state standing
    # unless `failed` is listed (for a change that adds up). A call that was
    # refused or never ran reached nothing, and cannot be listed.
    evidence_outdated_after: list[Literal["succeeded", "unknown", "failed"]] \
        | None = None
    # Repeatable tools are POLL-style reads whose result legitimately changes
    # over time (e.g. an approval/status check): identical repeats are NOT
    # refused by the loop guard (which would echo a STALE result). Still bounded
    # by max_calls_per_* and the per-execution loop budget. Differs from
    # `mutating`: a poll changes nothing, so it must not reset OTHER tools'
    # repeat counters — it only exempts itself from the identical-repeat refusal.
    repeatable: bool = False
    # Redactions of this tool's results, applied EVERYWHERE the LLM can see
    # them (returned result, recount ledger, get_ledger previews, repeat-call
    # echoes). Each entry is either a bare dot-path string (strip the value) or
    # {path, alias} (replace the value with a stable stand-in token mapped
    # server-side; see RedactRule). The full result stays in session storage
    # for prerequisite evaluation, vault injection, and operator provenance.
    redact_result: list[RedactRule] = Field(default_factory=list)

    @field_validator("redact_result", mode="before")
    @classmethod
    def _coerce_redact(cls, v: Any) -> Any:
        # Allow bare path strings as shorthand for {path: <str>} (strip).
        if isinstance(v, list):
            return [{"path": x} if isinstance(x, str) else x for x in v]
        return v
    # Input-schema properties hidden from the advertised/described schema.
    # LLM-supplied values for hidden params are discarded, never forwarded.
    hide_params: list[str] = Field(default_factory=list)
    # What the model is told when this tool FAILS. An error's text is the
    # upstream's own, and may repeat what it was sent. By default the exact
    # values this call hid from the model are cut out of it and the rest is
    # shown. Set this for a tool whose errors are not to be trusted at all:
    # the model is then told only that the tool failed, and the text is
    # kept for the operator.
    hide_errors: bool = False
    # Hidden args resolved server-side from the vault (keys are arg names;
    # they are implicitly hidden — no need to repeat them in hide_params).
    inject_args: dict[str, InjectArg] = Field(default_factory=dict)
    # An outside HTTP check every successful call of this tool owes, by the
    # name it has under the policy's `http_checks` (see CheckUse).
    http_check: CheckUse | None = None
    # The approval (by the name it has under the policy's `approvals`) every
    # call of this tool needs, however the tool is reached: in a named
    # pattern or in a plan a model submitted. The call must be declared
    # (declare_actions) and approved before it runs.
    approval: str | None = None
    # Other approvals that are enough instead. A call declared in a block
    # that is under one of these needs no further approval for this rule.
    or_approved_under: list[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _not_on_a_rule(cls, data: Any) -> Any:
        if isinstance(data, dict) and "stays_callable" in data:
            raise ValueError(
                "'stays_callable' is not written on a rule: a rule tightens "
                "what a pattern allows and never loosens it. Put it on the "
                "tool's entry in the step that lists it: "
                "tools: [{tool: <name>, stays_callable: true}]")
        return data

    @model_validator(mode="after")
    def _arg_conditions(self) -> "ToolRule":
        _check_arg_conditions(self.args, self.hide_params, "args")
        return self

    @model_validator(mode="after")
    def _outdating(self) -> "ToolRule":
        listed = self.evidence_outdated_after
        if listed is not None:
            if not self.mutating:
                raise ValueError(
                    "'evidence_outdated_after' says which endings of a "
                    "CHANGING call make earlier readings out of date; it "
                    "needs 'mutating: true' on the same rule")
            if "succeeded" not in listed:
                raise ValueError(
                    "'evidence_outdated_after' must list 'succeeded': a "
                    "change that succeeded always makes earlier readings "
                    "out of date. Add 'unknown' and 'failed' as the tool "
                    "needs")
        return self

    @property
    def outdating_outcomes(self) -> frozenset[str]:
        """How a call of this tool must end to outdate earlier readings."""
        if not self.mutating:
            return frozenset()
        return frozenset(self.evidence_outdated_after
                         or ("succeeded", "unknown"))

    @model_validator(mode="after")
    def _alternatives_need_an_approval(self) -> "ToolRule":
        if self.or_approved_under and self.approval is None:
            raise ValueError("or_approved_under lists what is accepted "
                             "INSTEAD of this rule's approval; set `approval` "
                             "too")
        return self


class MutationGroup(BaseModel):
    """One concern of a policy: the tools that OBSERVE it and the tools that
    CHANGE it. A reading goes out of date (`since: last_mutation`) only when
    something in its own concern changes: a note on a ticket does not change
    a service's health.

    What is not grouped stays safe: a mutating tool in no group outdates
    every reading, and a reading tool in no group is outdated by every
    mutation. With no groups declared, everything is one group."""

    model_config = {"extra": "forbid"}

    observed_by: list[str] = Field(default_factory=list)
    mutated_by: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _both(self) -> "MutationGroup":
        if not self.observed_by or not self.mutated_by:
            raise ValueError(
                "a mutation group needs both 'observed_by' (the tools whose "
                "results describe it) and 'mutated_by' (the tools that "
                "change it)")
        return self


class ToolInstructions(BaseModel):
    """Policy-authored text wrapped around one tool's advertised description
    (top-level `instructions:`, keyed like `rules`): `pre` is prepended, `post`
    appended. Applies on the advertised path and to describe_tool on the lazy
    path, whatever the tool's classification."""

    model_config = {"extra": "forbid"}

    pre: str | None = None
    post: str | None = None

    @field_validator("pre", "post")
    @classmethod
    def _strip(cls, v: str | None) -> str | None:
        v = (v or "").strip()
        return v or None

    @model_validator(mode="after")
    def _not_empty(self) -> "ToolInstructions":
        if self.pre is None and self.post is None:
            raise ValueError("instructions entry needs `pre`, `post`, or both")
        return self


class LoopGuard(BaseModel):
    """Anti-doom-loop limits, enforced on every execution."""

    model_config = {"extra": "forbid"}

    # Total successful gated calls allowed in one execution.
    max_calls_per_execution: int = Field(default=30, ge=1)
    # An identical (tool, args) call may be made at most this many times per
    # execution; repeats are refused with the prior result echoed back.
    max_repeat_identical: int = Field(default=1, ge=1)


class AdhocPlans(_OmitNewDefaults):
    """Constraints on patterns the LLM builds on the fly via submit_plan."""

    model_config = {"extra": "forbid"}
    # Added after the model shipped: left out of dumps while unset, so that a
    # policy which does not use it keeps the version id it always had.
    _omit_when_default: ClassVar[tuple[str, ...]] = ("max_calls_per_step",)

    # Off unless the policy turns it on: a plan is the model's own choice of
    # steps, which the policy's author has not seen.
    enabled: bool = False
    allowed_tools: list[str] | None = None
    max_steps: int = Field(default=12, ge=1)
    # The most calls one plan step may allow. A plan step that asks for more
    # is refused; one that states no maximum gets this one. None = no cap
    # beyond the rules on the tools and the execution's call budget.
    max_calls_per_step: int | None = Field(default=None, ge=1)


class WaitConfig(BaseModel):
    """The native `wait` tool: block server-side for up to `max_seconds` so the
    LLM can PARK briefly on an out-of-band approval instead of busy-polling or
    ending its turn. Disabled by default — `wait` is refused unless opted in."""

    model_config = {"extra": "forbid"}

    enabled: bool = False
    # Ceiling per wait call. Set comfortably BELOW the MCP client's request
    # timeout so the call returns a clean result rather than a transport error
    # (stratigate cannot know the client's timeout; this is the safe bound).
    # A policy may not set it above MAX_WAIT_SECONDS.
    max_seconds: float = Field(default=50.0, gt=0, le=MAX_WAIT_SECONDS)
    # Duration used when the caller requests none (defaults to max_seconds).
    default_seconds: float | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def _bounds(self) -> "WaitConfig":
        if self.default_seconds is not None and self.default_seconds > self.max_seconds:
            raise ValueError("default_seconds may not exceed max_seconds")
        return self

    def resolve(self, requested: float | None) -> float:
        """Clamp a requested duration into [0, max_seconds]; None -> default."""
        target = (self.default_seconds or self.max_seconds
                  if requested is None else requested)
        return max(0.0, min(float(target), self.max_seconds))


class Approval(BaseModel):
    """An approval, defined once under the policy's `approvals` and named
    where it applies in a pattern: on one step (`approval: <name>`) or on a
    block of steps (`- approved_by: <name>` with its own `steps`).

    The steps it covers are BUNDLED. Before any tool in them may run, the
    model declares the exact calls it means to make there, with their
    arguments (declare_actions). TMSPL freezes that list and hands the host
    an approval request showing it. The host gets the decision and gives it
    back (gate.report_approval). Once approved, the model may only TRIGGER
    the declared calls: the frozen arguments are used, whatever it passes,
    and a call it did not declare is refused. Steps outside are ordinary.

    TMSPL does not ask anybody anything, and keeps no clock: reaching the
    approver, and letting an unanswered request lapse (`expires`), are the
    host's business."""

    model_config = {"extra": "forbid"}

    # The most calls one declaration may hold.
    max_actions: int = Field(default=8, ge=1)
    # Seconds the request is good for. Handed to the host with the request;
    # the host reports a lapsed one as denied.
    expires: float | None = Field(default=None, gt=0)
    # For the approver: what this approval is for.
    description: str = ""


# Control-plane ("strategy") tools a linkage may hook — the engine STATE
# TRANSITIONS, i.e. the analog of samplemcp's super-session calls that mirror
# every transition to an outside service. Read tools (get_policy / get_session /
# get_ledger) are deliberately NOT linkable: a linkage is for side-effecting a
# transition, not for surfacing a read.
LINKABLE_CONTROL_TOOLS = (
    "open_session",
    "declare_superflow",
    "execute_pattern",
    "submit_plan",
    "recount",
    "resume_execution",
    "declare_actions",
    "close_session",
    # Engine transitions that happen INSIDE those calls: a
    # loop opening / ending, a superflow entering a stage, a cycle closing.
    # Their args and result are the transition event itself
    # ({event, gate_session_id, execution_id?, stage?, cycle?, ...}).
    "loop_enter",
    "loop_exit",
    "stage_enter",
    "cycle_complete",
    # The session's bootstrap closing (its first flow started, or its
    # superflow was declared); args/result are the event, as above.
    "bootstrap_complete",
    # The session's finalize opening (finalize_session) and completing (at
    # close_session); the completion's args/result are the event, as above.
    "finalize_session",
    "finalize_complete",
)


class HttpCall(BaseModel):
    """An outbound HTTP request fired as a linkage's subsequent call.

    The transformed values (see Linkage.map) become the JSON body (send: json,
    default) or the query string (send: query). `url` may contain {placeholder}
    fields, filled from the same transformed values before the request."""

    model_config = {"extra": "forbid"}

    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "POST"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    send: Literal["json", "query"] = "json"
    # Seconds to wait for the reply; at most MAX_OUTSIDE_CALL_SECONDS.
    timeout: float = Field(default=10.0, gt=0, le=MAX_OUTSIDE_CALL_SECONDS)


class LinkedCall(BaseModel):
    """The subsequent call a linkage makes — EXACTLY ONE of `mcp` or `http`.

      mcp:  a canonical "{prefix}__{tool}" name on a configured upstream MCP
            server. Called DIRECTLY (not through the gate — it is stratigate's
            own side-effect, not the LLM's tool call).
      http: an outbound HTTP request (see HttpCall).

    A call to a tool must also say `outside_the_gate: true`. NOTHING in the
    policy is applied to it: not the tool's classification, not its rule
    (requires, approval, limits, hiding), not a pattern. It runs whenever
    its trigger does, with whatever its `map` hands it, and that can be text
    the model wrote. The field changes nothing at run time. It is there so
    that nobody writes such a call, or reads a policy holding one, without
    being told."""

    model_config = {"extra": "forbid"}

    mcp: str | None = None
    http: HttpCall | None = None
    outside_the_gate: bool = False

    @model_validator(mode="after")
    def _exactly_one(self) -> "LinkedCall":
        if (self.mcp is None) == (self.http is None):
            raise ValueError("a linkage `call` must set exactly one of "
                             "`mcp` or `http`")
        if self.mcp is not None and not self.outside_the_gate:
            raise ValueError(
                f"a linkage that calls a tool ({self.mcp!r}) runs OUTSIDE "
                "the gate: the tool's classification, its rule (requires, "
                "approval, limits, hiding) and the patterns do not apply to "
                "it, and its arguments may come from what the model sent. "
                "If that is what you mean, say so beside it: "
                "`outside_the_gate: true`")
        if self.http is not None and self.outside_the_gate:
            raise ValueError(
                "`outside_the_gate` goes with `mcp`. An `http` call is not "
                "a tool, and is held to `outbound.allowlist` instead")
        return self

    def describe(self) -> str:
        if self.mcp is not None:
            return f"mcp:{self.mcp}"
        assert self.http is not None
        return f"http:{self.http.method} {self.http.url}"


class Linkage(BaseModel):
    """Fire a SUBSEQUENT call whenever a stratigate control-plane tool runs.

    When the LLM calls the control tool named `trigger` (one of
    LINKABLE_CONTROL_TOOLS), stratigate also makes `call` — an MCP tool on a
    configured upstream, or an HTTP request. `map` is the KEY TRANSFORM: each
    entry is `linked_arg: <source>`, where <source> is one of

        args.<dot.path>     a value from the arguments the LLM sent to `on`
        result.<dot.path>   a value from the dict the control call returned
        const:<text>        a literal (JSON-parsed when possible, else string)
        args  /  result     the whole args / result dict

    so the keys the control call used are SWAPPED for the keys the linked call
    expects (e.g. result.gate_session_id -> external_id). This is the declarative
    generalization of samplemcp's hard-coded "mirror every super-session
    transition to an outside service": open_super_session ->
    open_super_session_remote(external_id=super_id, goal=goal, ...),
    start_sub_sequence -> register_sub_sequence(super_external_id=super_id,
    flow_name=flow, ...), close_super -> close_super_session_remote(...). Each
    of those is one Linkage here: `trigger` is the transition, `call` is the
    mirror target, `map` is the super_id->external_id / flow->flow_name
    remapping.

    The key is `trigger`, not `on`: PyYAML reads a bare `on:` key as the
    boolean true (YAML 1.1).

    `when`     ok (default) fires only when the control call SUCCEEDED; always
               fires even when it raised (the linked call then gets result=null
               and only the args namespace to map from).
    `on_error` warn (default) is best-effort — a failed linked call is logged
               and ledgered, but the control call still returns; fail surfaces
               the error to the caller. NOTE: the control transition has
               already been recorded and is NOT rolled back when a linkage
               fails — `fail` reports, it does not undo."""

    model_config = {"extra": "forbid"}

    name: str
    trigger: str
    call: LinkedCall
    map: dict[str, str] = Field(default_factory=dict)
    when: Literal["ok", "always"] = "ok"
    on_error: Literal["warn", "fail"] = "warn"
    note: str | None = None

    @field_validator("trigger")
    @classmethod
    def _known_trigger(cls, v: str) -> str:
        if v not in LINKABLE_CONTROL_TOOLS:
            raise ValueError(
                "linkage `trigger` must name a control-plane tool, one of "
                f"{list(LINKABLE_CONTROL_TOOLS)}; got {v!r}")
        return v


ToolClass = Literal["gated", "logged", "open", "blocked"]


class Classification(BaseModel):
    """How each upstream tool is fronted (see PLAN.md §3.2)."""

    model_config = {"extra": "forbid"}

    default: Literal["gated", "logged", "open"] = "gated"
    open: list[str] = Field(default_factory=list)
    logged: list[str] = Field(default_factory=list)
    blocked: list[str] = Field(default_factory=list)
    # By default blocked tools stay ADVERTISED and are refused (and ledgered)
    # at call time — attempted calls are useful provenance. Set true to hide
    # them from tool listings entirely.
    hide_blocked: bool = False

    def classify(self, tool: str) -> ToolClass:
        for cls, patterns in (
            ("blocked", self.blocked),
            ("open", self.open),
            ("logged", self.logged),
        ):
            if any(fnmatchcase(tool, pat) for pat in patterns):
                return cls  # type: ignore[return-value]
        return self.default


# A tag reference usable ANYWHERE a tool pattern may be written (D3). Tools are
# canonically "{prefix}__{tool}" and never contain a colon, so the prefix
# cannot collide with a real name.
TAG_REF = "tag:"


def _expand_tag_sigils(patterns: list[str], tag_map: dict[str, list[str]],
                       where: str) -> list[str]:
    """Resolve `tag:<name>` entries in a tool-pattern list, in place of the
    tag, preserving order and de-duplicating. Entries that are not tag
    references pass through untouched."""
    out: list[str] = []

    def add(tool: str) -> None:
        if tool not in out:
            out.append(tool)

    for entry in patterns:
        if not entry.startswith(TAG_REF):
            add(entry)
            continue
        name = entry[len(TAG_REF):]
        if name not in tag_map:
            known = sorted(tag_map) or ["(none defined)"]
            raise ValueError(
                f"{where} references undefined tag {name!r}; defined tags: {known}")
        for tool in tag_map[name]:
            add(tool)
    return out


def _expand_tags_in(holder: Any, field: str,
                    tag_map: dict[str, list[str]], where: str) -> None:
    """Expand the `tag:<name>` entries of a step's tools or a clause's
    required calls in place, and keep the NAMES of the tags it referred to
    (`tag_refs`), which the expanded list no longer shows. A second pass
    over an already expanded list keeps what the first one found."""
    written = getattr(holder, field)
    named = [entry[len(TAG_REF):] for entry in written
             if entry.startswith(TAG_REF)]
    setattr(holder, field, _expand_tag_sigils(written, tag_map, where))
    if field == "tools" and getattr(holder, "stays_callable", None):
        holder.stays_callable = _expand_tag_sigils(
            holder.stays_callable, tag_map, where)
    if named:
        holder._tag_refs = list(dict.fromkeys([*holder._tag_refs, *named]))


class StageIterations(BaseModel):
    """How many counted iterations a superflow stage needs (`min`) and allows
    (`max`, None = unbounded) before the flow moves on."""

    model_config = {"extra": "forbid"}

    min: int = Field(default=1, ge=0)
    max: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _bounds(self) -> "StageIterations":
        if self.max is not None and self.max < self.min:
            raise ValueError(f"iterations.max ({self.max}) is below "
                             f"iterations.min ({self.min})")
        return self


class CountFrom(BaseModel):
    """Read a stage's iteration target from recorded evidence instead of
    fixing it in the policy — e.g. "as many work iterations as the plan
    listed items". The value at `path` in a result of `tools` is measured as
    a list `length` or taken as an integer `value`, then clamped to the
    stage's [iterations.min, iterations.max]. No evidence => iterations.min."""

    model_config = {"extra": "forbid"}

    tools: list[str] = Field(default_factory=list)
    path: str
    measure: Literal["length", "value"] = "length"
    scope: Literal["stage", "cycle", "session"] = "cycle"
    select: Literal["latest", "earliest"] = "latest"

    @model_validator(mode="before")
    @classmethod
    def _no_separate_tags(cls, data: Any) -> Any:
        if isinstance(data, dict) and "tags" in data:
            raise ValueError(_SEPARATE_TAGS_KEY_GONE.format(key="tools"))
        return data

    @model_validator(mode="after")
    def _shape(self) -> "CountFrom":
        if not self.tools:
            raise ValueError("min_from needs at least one tool (in 'tools')")
        return self


class StageAdhoc(BaseModel):
    """Whether a superflow stage also runs ad-hoc plans (submit_plan), and on
    what terms. Off by default: a stage runs only its named patterns. The
    policy-wide `adhoc_plans` still applies — `enabled: false` there wins, and
    `allowed_tools` / `max_steps` here can only narrow it, never widen it.
    `guidance` is prose for the agent, shown wherever the stage is offered."""

    model_config = {"extra": "forbid"}

    allow: bool = False
    guidance: str = ""
    allowed_tools: list[str] | None = None
    max_steps: int | None = Field(default=None, ge=1)

    def render(self) -> dict:
        return {"guidance": self.guidance,
                **({"allowed_tools": self.allowed_tools}
                   if self.allowed_tools is not None else {}),
                **({"max_steps": self.max_steps}
                   if self.max_steps is not None else {})}


class StageDef(_OmitNewDefaults):
    """One stage of a superflow: a set of patterns the agent may run, each
    run being one PLAN -> ACT -> RECOUNT iteration — plus ad-hoc plans when
    `adhoc.allow` is set. The stage is COMPLETE once enough iterations count
    (iterations.min, or min_from) AND every complete_when clause holds; only
    then may the flow move to a stage in `next`. An empty `next` makes the
    stage terminal (close the session). (A superflow marked
    `strict: false` reports completion and does not hold the move back.)

    `complete_when` is the stage's CONDITION: each clause names the calls to
    look for and what their results must show, exactly as a `requires`
    clause does, and ALL of them must hold. They are read over the calls of
    this stage visit (or, with `scope: cycle` / `session`, wider)."""

    model_config = {"extra": "forbid"}
    _omit_when_default: ClassVar[tuple[str, ...]] = ("adhoc",)

    name: str
    description: str = ""
    patterns: list[str] = Field(min_length=1)
    iterations: StageIterations = Field(default_factory=StageIterations)
    count: Literal["satisfied", "any"] = "satisfied"
    min_from: CountFrom | None = None
    complete_when: list[RequireClause] = Field(default_factory=list)
    next: list[str] = Field(default_factory=list)
    # The recount summary of this stage's last iteration becomes the cycle's
    # summary in session recaps (one line per cycle, however long the run).
    rollup: bool = False
    adhoc: StageAdhoc = Field(default_factory=StageAdhoc)

    def runs(self, pattern_name: str, adhoc: bool) -> bool:
        """Whether an iteration of this kind may run in this stage."""
        return self.adhoc.allow if adhoc else pattern_name in self.patterns

    @model_validator(mode="after")
    def _shape(self) -> "StageDef":
        if any(c.binds for c in self.complete_when):
            raise ValueError(f"stage {self.name!r} complete_when clauses are "
                             "checked between iterations, which have no gated "
                             "call and so no arguments: drop 'arg_binding', "
                             "and any placeholder in a path")
        return self


class SuperflowDef(BaseModel):
    """A session-level graph of stages linking patterns, A -> B -> C -> A.
    A session opened with `superflow=<name>` may only run
    patterns the graph allows at its current position; returning to `start`
    begins a new cycle."""

    model_config = {"extra": "forbid"}

    name: str
    description: str = ""
    start: str | None = None            # default: the first stage
    stages: list[StageDef] = Field(min_length=1)
    max_cycles: int | None = Field(default=None, ge=1)
    # Strict (the default): a stage in `next` may be entered only once the
    # current stage is COMPLETE (its iterations counted and every
    # complete_when clause holding). Not strict: a `next` stage may be
    # entered at any time; completion is still worked out and reported, but
    # it holds nothing back. Either way only the stages in `next` are open.
    strict: bool = True

    def stage(self, name: str) -> StageDef | None:
        for s in self.stages:
            if s.name == name:
                return s
        return None

    @property
    def start_stage(self) -> str:
        return self.start or self.stages[0].name

    def render(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "start": self.start_stage,
            "max_cycles": self.max_cycles,
            "strict": self.strict,
            "stages": [
                {"name": s.name,
                 "description": s.description,
                 "patterns": s.patterns,
                 "iterations": {"min": s.iterations.min,
                                "max": s.iterations.max},
                 "count": s.count,
                 **({"min_from": s.min_from.model_dump()} if s.min_from else {}),
                 **({"complete_when": [c.describe() for c in s.complete_when]}
                    if s.complete_when else {}),
                 "next": s.next,
                 **({"rollup": True} if s.rollup else {}),
                 **({"adhoc": s.adhoc.render()} if s.adhoc.allow else {})}
                for s in self.stages
            ],
        }


BOOTSTRAP_PATTERN = "bootstrap"
FINALIZE_PATTERN = "finalize"


class BootstrapDef(BaseModel):
    """Calls that set a session up before any work: run once per session,
    right after open_session, and before any superflow or flow may start.
    The gate opens the bootstrap itself (open_session returns its
    execution_id) and closes it when the first flow starts — there is no
    PLAN (execute_pattern) and no REFLECT (recount). Its tools are callable
    ONLY there; its results are session evidence for everything after
    (`scope: session` in requires / inject_args / min_from)."""

    model_config = {"extra": "forbid"}
    # Which session phase this is: the pattern name it runs under, and the
    # word every message uses for it.
    phase: ClassVar[str] = BOOTSTRAP_PATTERN

    description: str = ""
    steps: list[StepDef] = Field(min_length=1)

    @model_validator(mode="after")
    def _no_loops(self) -> "BootstrapDef":
        if any(s.loop is not None for s in self.steps):
            raise ValueError(f"{self.phase} steps call tools; a loop step "
                             "belongs in a pattern")
        if any(s.approval is not None or s.together is not None
               for s in self.steps):
            raise ValueError(f"a {self.phase} step cannot be under an "
                             "approval; approvals belong in a pattern")
        return self

    def as_pattern(self) -> "PatternDef":
        return PatternDef(name=self.phase,
                          description=self.description or f"session {self.phase}",
                          steps=self.steps)

    def tools(self) -> list[str]:
        return [t for s in self.steps for t in s.tools]

    def claims(self, tool: str) -> bool:
        """Whether `tool` is one of this phase's (phase-only) tools."""
        return any(fnmatchcase(tool, pat) for pat in self.tools())


class FinalizeDef(BootstrapDef):
    """Calls that finish a session's work: the closing bracket to `bootstrap`.
    The agent opens it with finalize_session once its last flow is recounted;
    from then on no flow may start, and close_session is refused until its
    steps are met — close_session then completes it. Like the bootstrap it has
    no PLAN and no REFLECT, its tools are callable ONLY there, and it reads
    everything the session did as session evidence. close_session(force=true)
    still closes a session without it, recorded as never finalized."""

    phase: ClassVar[str] = FINALIZE_PATTERN


class SessionsConfig(BaseModel):
    """How sessions bind to superflows. By default a superflow is opt-in: the
    agent names one at open_session or runs a free session. `default_superflow`
    binds every session that names none; `require_superflow` refuses a session
    that ends up with none (it is redundant once a default is set)."""

    model_config = {"extra": "forbid"}

    require_superflow: bool = False
    default_superflow: str | None = None


class Policy(_OmitNewDefaults):
    model_config = {"extra": "forbid"}
    _omit_when_default: ClassVar[tuple[str, ...]] = ("superflows",
                                                     "max_loop_depth",
                                                     "sessions", "bootstrap",
                                                     "finalize", "instructions")

    # The DSL schema this resolved policy speaks. Raw files declaring an older
    # schema are migrated up before validation, so a Policy in hand is always
    # current-schema; a policy built directly in code is current by definition.
    # An ABSENT `version:` in a file means the oldest schema (see migrate).
    version: int = SCHEMA_VERSION
    description: str = ""
    # Reusable named sets of tool patterns. Steps and requires-clauses may
    # reference a tag instead of repeating the tool list; references are
    # expanded into `tools` at load time (see _finalize).
    tags: dict[str, list[str]] = Field(default_factory=dict)
    classification: Classification = Field(default_factory=Classification)
    patterns: list[PatternDef] = Field(default_factory=list)
    rules: dict[str, ToolRule] = Field(default_factory=dict)
    # Which changes make which readings out of date (see MutationGroup).
    mutation_groups: dict[str, MutationGroup] = Field(default_factory=dict)
    loop_guard: LoopGuard = Field(default_factory=LoopGuard)
    adhoc_plans: AdhocPlans = Field(default_factory=AdhocPlans)
    # Approvals, by name. A pattern step or block refers to one (see Approval).
    approvals: dict[str, Approval] = Field(default_factory=dict)
    # Who decides an approval. hitl, a person in the loop: every approval is
    # decided by a person. hotl, a person on the loop: a reviewer (another
    # model, say) decides; what it approves runs, and what it denies goes to
    # a person, who has the last word. The host says who decided
    # (gate.report_approval); TMSPL applies this.
    approval_mode: Literal["hitl", "hotl"] = "hitl"
    wait: WaitConfig = Field(default_factory=WaitConfig)
    # Outside HTTP checks, by name. A tool rule or a pattern step refers to
    # one with `http_check: <name>` (see HttpCheck).
    http_checks: dict[str, HttpCheck] = Field(default_factory=dict)
    # The only addresses a linkage or an http_check may name.
    outbound: OutboundConfig = Field(default_factory=OutboundConfig)
    # Subsequent calls fired off control-plane transitions (see Linkage).
    linkages: list[Linkage] = Field(default_factory=list)
    max_executions_per_session: int | None = Field(default=None, ge=1)
    # Session-level graphs of stages linking patterns.
    superflows: list[SuperflowDef] = Field(default_factory=list)
    # How deep loop steps may nest (a top-level execution is depth 0).
    max_loop_depth: int = Field(default=3, ge=1)
    # Whether sessions must follow a superflow, and which one by default.
    sessions: SessionsConfig = Field(default_factory=SessionsConfig)
    # Calls that set each session up before any superflow or flow.
    bootstrap: BootstrapDef | None = None
    # Calls that finish each session's work, between its last flow and close.
    finalize: FinalizeDef | None = None
    # Text wrapped around advertised tool descriptions, keyed like `rules`
    # (fnmatch or `tag:`). Compiled into _instruction_index at load.
    instructions: dict[str, ToolInstructions] = Field(default_factory=dict)

    # Built by _finalize: exact tool names in O(1), glob keys scanned in
    # policy order. _instruction_memo caches each tool's resolved (pre, post).
    _instruction_index: tuple[dict[str, tuple[int, ToolInstructions]],
                              list[tuple[int, str, ToolInstructions]]] = \
        PrivateAttr(default=({}, []))
    _instruction_memo: dict[str, tuple[list[str], list[str]]] = \
        PrivateAttr(default_factory=dict)

    def session_phases(self) -> list[BootstrapDef]:
        """The bootstrap and finalize this policy defines, in session order."""
        return [d for d in (self.bootstrap, self.finalize) if d is not None]

    def phase_claiming(self, tool: str) -> str | None:
        """'bootstrap' / 'finalize' when `tool` is that phase's own tool."""
        return next((d.phase for d in self.session_phases() if d.claims(tool)),
                    None)

    @model_validator(mode="after")
    def _finalize(self) -> "Policy":
        """Resolve the merged policy in a FIXED logical order, independent of
        the order the source files were loaded/merged in:

          1. tags       — validate the complete, merged tag table;
          2. tool lists — expand `tag:` sigils in classification and
                          ad-hoc plan limits (D3: tags work everywhere a tool
                          pattern does);
          3. rule keys  — expand `tag:` sigils used as `rules` dict keys;
          4. rules      — expand tag references in global rules;
          5. patterns   — enforce unique names and expand step/requires tag refs;
                          loop steps must name defined patterns;
          5b. checks    — every `http_check` must name a defined check; one
                          on a rule puts a requirement on its verdict onto
                          the tools it gates, one on a step onto every later
                          step of its pattern;
          6. linkages   — enforce unique names;
          7. superflows — enforce unique names, resolve stage / pattern refs,
                          and the `sessions` default / requirement;
          8. instructions — expand `tag:` keys and compile the lookup the
                          advertised surface reads (instructions_for).

        Because every reference is resolved against the already-merged whole, a
        tag (or rule) may be DEFINED in a different file than the step that USES
        it, and the files may be loaded in any order.
        """
        self._resolve_tags()
        self._resolve_tool_lists()
        self._resolve_rule_keys()
        self._resolve_rules()
        self._refuse_rules_on_ungated_tools()
        self._resolve_patterns()
        self._resolve_freshness()
        self._resolve_checks()
        self._resolve_linkages()
        self._resolve_superflows()
        self._resolve_instructions()
        return self

    # -- phase 1: tags ------------------------------------------------------- #
    def _resolve_tags(self) -> None:
        """Validate the merged tag table that phases 2 and 3 resolve against."""
        for tag, members in self.tags.items():
            if not members:
                raise ValueError(f"tag {tag!r} defines no tools")

    # -- phase 2: plain tool lists (D3) --------------------------------------- #
    def _resolve_tool_lists(self) -> None:
        """Expand `tag:` sigils everywhere a bare list of tool patterns is
        accepted. Before D3 tags worked only in pattern steps, requires
        clauses, and ad-hoc plans — so the same idea had to be spelled two
        different ways depending on which section you were in."""
        cls = self.classification
        for field in ("open", "logged", "blocked"):
            setattr(cls, field, _expand_tag_sigils(
                getattr(cls, field), self.tags, f"classification.{field}"))
        if self.adhoc_plans.allowed_tools is not None:
            self.adhoc_plans.allowed_tools = _expand_tag_sigils(
                self.adhoc_plans.allowed_tools, self.tags,
                "adhoc_plans.allowed_tools")

    # -- phase 3: rule keys (D3) ---------------------------------------------- #
    def _resolve_rule_keys(self) -> None:
        """A `rules` key may be `tag:<name>`, applying one rule to every tool
        in the tag. Each expansion gets its OWN copy — `_resolve_rules` mutates
        clause tool lists in place, and shared instances would be resolved
        repeatedly through aliases of the same object.

        A collision is refused rather than merged: two rules for one tool have
        no unambiguous combination (whose `max_calls_per_session` wins?), and
        silently picking one would be a security-relevant guess. Note that
        OVERLAP is still fine — `rules_for` matches every key by fnmatch and
        the engine applies them all; this only rejects two definitions landing
        on the identical key."""
        if not any(key.startswith(TAG_REF) for key in self.rules):
            return
        resolved: dict[str, ToolRule] = {}
        origin: dict[str, str] = {}
        for key, rule in self.rules.items():
            if not key.startswith(TAG_REF):
                targets, source = [key], key
            else:
                targets = _expand_tag_sigils([key], self.tags, "rules key")
                source = key
            for target in targets:
                if target in resolved:
                    raise ValueError(
                        f"rules key {source!r} defines a rule for {target!r}, "
                        f"which {origin[target]!r} already defines — two rules "
                        "for one tool cannot be combined unambiguously; merge "
                        "them into a single entry")
                resolved[target] = (rule if source == target
                                    else rule.model_copy(deep=True))
                origin[target] = source
        self.rules = resolved

    # -- phase 8: tool instructions ------------------------------------------ #
    def _resolve_instructions(self) -> None:
        """Expand `tag:` keys (a collision with another key is refused, as
        for `rules`) and compile the advertised-description lookup."""
        resolved: dict[str, ToolInstructions] = {}
        origin: dict[str, str] = {}
        for key, entry in self.instructions.items():
            targets = (_expand_tag_sigils([key], self.tags, "instructions key")
                       if key.startswith(TAG_REF) else [key])
            for target in targets:
                if target in resolved:
                    raise ValueError(
                        f"instructions key {key!r} defines instructions for "
                        f"{target!r}, which {origin[target]!r} already defines "
                        "— merge them into a single entry")
                resolved[target] = entry
                origin[target] = key
        self.instructions = resolved
        exact: dict[str, tuple[int, ToolInstructions]] = {}
        globs: list[tuple[int, str, ToolInstructions]] = []
        for order, (key, entry) in enumerate(resolved.items()):
            if any(ch in key for ch in "*?["):
                globs.append((order, key, entry))
            else:
                exact[key] = (order, entry)
        self._instruction_index = (exact, globs)
        self._instruction_memo = {}

    def instructions_for(self, tool: str) -> tuple[list[str], list[str]]:
        """(pre texts, post texts) for this canonical tool name, from every
        matching `instructions` key in policy order."""
        memo = self._instruction_memo.get(tool)
        if memo is not None:
            return memo
        exact, globs = self._instruction_index
        hits = [(order, entry) for order, key, entry in globs
                if fnmatchcase(tool, key)]
        if tool in exact:
            hits.append(exact[tool])
        hits.sort(key=lambda h: h[0])
        memo = ([e.pre for _, e in hits if e.pre],
                [e.post for _, e in hits if e.post])
        self._instruction_memo[tool] = memo
        return memo

    def describe_tool(self, tool: str, description: str | None) -> str | None:
        """`description` wrapped in this tool's pre/post instructions;
        untouched when none match."""
        pre, post = self.instructions_for(tool)
        if not pre and not post:
            return description
        return "\n\n".join([*pre, *([description] if description else []),
                             *post])

    # -- phase 4: global rules ----------------------------------------------- #
    def _resolve_rules(self) -> None:
        """Expand tag references in global rules."""
        for key, rule in self.rules.items():
            for c in all_leaves(rule.requires):
                _expand_tags_in(c, "required_calls", self.tags,
                                f"rule {key!r} requires")
            check_same_call_clauses(rule.requires, f"rule {key!r}")
            for name in ([rule.approval] if rule.approval else []) \
                    + rule.or_approved_under:
                if name not in self.approvals:
                    raise ValueError(
                        f"rule {key!r} names approval {name!r}, which is "
                        "not defined under approvals (defined: "
                        f"{sorted(self.approvals)})")

    def ungated_rule_fields(self, key: str) -> tuple[str, list[str]] | None:
        """For a rules key that names a tool classed open or logged: that
        class, and what the rule sets. None when the tool is gated or blocked,
        or the rule sets nothing."""
        cls = self.classification.classify(key)
        if cls not in ("open", "logged"):
            return None
        fields = sorted(self.rules[key].model_dump(exclude_defaults=True))
        return (cls, fields) if fields else None

    def _refuse_rules_on_ungated_tools(self) -> None:
        """A rule is applied to a GATED call only. An open or a logged tool
        is let straight through: nothing in a rule is checked, hidden or
        counted for it. A policy that writes a rule on such a tool would read
        as protecting something it does not, so it does not load.

        (A key with a wildcard that takes in such a tool beside gated ones is
        the linter's to warn about: RULE_COVERS_UNGATED_TOOL.)"""
        for key in self.rules:
            found = self.ungated_rule_fields(key)
            if found is None:
                continue
            cls, fields = found
            raise ValueError(
                f"the rule on {key!r} sets {', '.join(fields)}, but {key!r} is "
                f"classed {cls!r}. A rule is applied to gated tools only: an "
                f"{cls} tool is let straight through, so "
                f"{'it' if len(fields) == 1 else 'none of it'} would "
                f"{'not ' if len(fields) == 1 else ''}be checked, hidden or "
                "counted. Either class the tool as gated (see "
                "`classification`), or remove the rule"
                + (". The rule may have been written on a tag that holds "
                   "this tool" if self.tags else ""))

    # -- phase 5: patterns --------------------------------------------------- #
    def _resolve_patterns(self) -> None:
        """Enforce unique pattern names and expand step / requires tag refs."""
        names = [p.name for p in self.patterns]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(f"duplicate pattern names: {sorted(dupes)}")
        known = set(names)
        for p in self.patterns:
            for i, step in enumerate(p.steps):
                where = f"pattern {p.name!r} step {step.label(i)!r}"
                _expand_tags_in(step, "tools", self.tags, where)
                for c in all_leaves(step.requires):
                    _expand_tags_in(c, "required_calls", self.tags,
                                    f"{where} requires")
                check_same_call_clauses(step.requires, where)
                if step.together is not None:
                    raise ValueError(
                        f"{where} sets `together`, which TMSPL sets itself "
                        "on a plan a model submits; in a pattern, put steps "
                        "under one approval with `approved_by`")
                if step.approval is not None \
                        and step.approval not in self.approvals:
                    raise ValueError(
                        f"{where} names approval {step.approval!r}, which is "
                        "not defined under approvals (defined: "
                        f"{sorted(self.approvals)})")
                if step.loop is not None:
                    unknown = [n for n in step.loop.patterns if n not in known]
                    if unknown:
                        raise ValueError(
                            f"{where} loops over undefined pattern(s) "
                            f"{unknown}; defined patterns: {sorted(known)}")
        for phase in self.session_phases():
            for i, step in enumerate(phase.steps):
                where = f"{phase.phase} step {step.label(i)!r}"
                _expand_tags_in(step, "tools", self.tags, where)
                for c in all_leaves(step.requires):
                    _expand_tags_in(c, "required_calls", self.tags,
                                    f"{where} requires")
                check_same_call_clauses(step.requires, where)

    # -- phase 5a: how recent evidence must be --------------------------------- #
    def is_mutating(self, tool: str) -> bool:
        """Whether a rule on this tool says it changes things."""
        return any(rule.mutating for _key, rule in self.rules_for(tool))

    def _may_mutate(self, pattern: str) -> bool:
        """Whether a tool pattern (a name or a wildcard) takes in a tool
        that some rule marks `mutating`."""
        if self.is_mutating(pattern):
            return True
        return any(rule.mutating and fnmatchcase(key, pattern)
                   for key, rule in self.rules.items())

    def outdating_outcomes(self, tool: str) -> frozenset[str]:
        """The endings of a call of `tool` that make earlier readings out of
        date; empty for a tool that changes nothing."""
        found: frozenset[str] = frozenset()
        for _key, rule in self.rules_for(tool):
            found |= rule.outdating_outcomes
        return found

    def outdates(self, mutating_tool: str, observing_tool: str) -> bool:
        """Whether a change made by `mutating_tool` puts a reading taken by
        `observing_tool` out of date. Anything not grouped stays safe: an
        ungrouped change outdates every reading, and an ungrouped reading is
        outdated by every change."""
        def within(tool: str, entries: list[str]) -> bool:
            return any(fnmatchcase(tool, entry) for entry in entries)

        groups = list(self.mutation_groups.values())
        mutated = [g for g in groups if within(mutating_tool, g.mutated_by)]
        observed = [g for g in groups if within(observing_tool, g.observed_by)]
        if not mutated or not observed:
            return True
        return any(g in observed for g in mutated)

    def _check_step_args(self, owner: str, index: int, step: "StepDef") -> None:
        """A step's `args` against the step's tools and the rules. What does
        not make sense does not load; what probably is not meant is kept as
        a finding (see `step_arg_findings`) and shown with the step."""
        step._arg_warnings = []
        where = f"{owner!r} step {step.label(index)!r}"
        for tool, conditions in step.args.items():
            if not any(may_be_one_tool(tool, listed) for listed in step.tools):
                raise ValueError(
                    f"{where}: 'args' names {tool!r}, which is not a tool of "
                    f"the step (its tools: {step.tools})")
            for arg, cond in conditions.items():
                top = arg.split(".")[0]
                for key, rule in self.rules.items():
                    if not may_be_one_tool(tool, key):
                        continue
                    if top in rule.hide_params:
                        raise ValueError(
                            f"{where}: a condition on {arg!r} of {tool!r}, "
                            f"and rule {key!r} hides {top!r}: whatever the "
                            "model sends for it is discarded, so the "
                            "condition would check nothing")
                    if arg not in rule.args:
                        continue
                    kind, passes = arg_overlap(rule.args[arg], cond)
                    said = (f"rule {key!r} asks for {rule.args[arg].describe(arg)} "
                            f"wherever {tool} is called, and {where} asks for "
                            f"{cond.describe(arg)}")
                    if kind == "empty":
                        raise ValueError(
                            f"{said}. No value meets both, so no call of "
                            f"{tool} could be made in that step. A step "
                            "cannot widen a rule: to allow more, change the "
                            "rule")
                    if kind == "wider":
                        step._arg_warnings.append(
                            f"{said}. Both must hold, so in that step only "
                            f"`{arg}` {passes} can pass. A step cannot widen "
                            "a rule: to allow more, change the rule")
                    elif kind == "unknown":
                        step._arg_warnings.append(
                            f"{said}. Both must hold: a value has to meet "
                            "each of them. A step cannot widen a rule")

    def step_arg_findings(self) -> list[tuple[str, str]]:
        """(where, what) for every step whose condition on an argument
        reaches outside a rule's on the same argument, or sits beside one it
        cannot be compared with. The engine reports them when the policy is
        put in force and lint reports them too; the step shows them to the
        model."""
        return [(f"{getattr(owner, 'name', None) or owner.phase}/{step.label(i)}", text)
                for owner in [*self.patterns, *self.session_phases()]
                for i, step in enumerate(owner.steps)
                for text in step._arg_warnings]

    def _resolve_freshness(self) -> None:
        for name, group in self.mutation_groups.items():
            where = f"mutation_groups.{name}"
            group.observed_by = _expand_tag_sigils(
                group.observed_by, self.tags, f"{where}.observed_by")
            group.mutated_by = _expand_tag_sigils(
                group.mutated_by, self.tags, f"{where}.mutated_by")
            for entry in group.mutated_by:
                if not self._may_mutate(entry):
                    raise ValueError(
                        f"{where}.mutated_by lists {entry!r}, but no rule "
                        f"says it changes things. Add 'mutating: true' to "
                        f"the rule for {entry!r}: the group says WHAT it "
                        "affects, the rule says THAT it changes things")
        any_mutating = any(rule.mutating for rule in self.rules.values())

        def check(clauses: list[RequireClause], where: str,
                  changing: str | None) -> None:
            for clause in all_leaves(clauses):
                if clause.since == "last_mutation" and not any_mutating:
                    raise ValueError(
                        f"{where} says 'since: last_mutation', but no rule "
                        "in this policy is 'mutating: true', so it would "
                        "ask for nothing. Mark the tools that change things "
                        "'mutating: true' on their rules")
                if changing and clause.all_checks and clause.since is None:
                    raise ValueError(
                        f"{changing} is mutating, and {where} checks a value "
                        f"from {' or '.join(clause.required_calls)} without "
                        "saying how recent it must be. Add 'since: "
                        "last_mutation' to require a reading newer than the "
                        "last change, or 'since: ever' if one reading is "
                        "enough")

        for key, rule in self.rules.items():
            mutating = rule.mutating or (
                not any(ch in key for ch in "*?[") and self.is_mutating(key))
            check(rule.requires, f"a clause of rule {key!r}",
                  key if mutating else None)
        for owner in [*self.patterns, *self.session_phases()]:
            name = getattr(owner, "name", None) or owner.phase
            for i, step in enumerate(owner.steps):
                self._check_step_args(name, i, step)
                for tool in step.stays_callable:
                    if self._may_mutate(tool):
                        raise ValueError(
                            f"{name!r} step {step.label(i)!r} marks {tool!r} "
                            "'stays_callable', and a rule says it is "
                            "mutating. Only a tool that changes nothing may "
                            "stay callable: that is what makes such a call "
                            "harmless to a step that was approved")
                changing = next((tool for tool in step.tools
                                 if self._may_mutate(tool)), None)
                check(step.requires,
                      f"a clause of {name!r} step {step.label(i)!r}", changing)
        for flow in self.superflows:
            for stage in flow.stages:
                check(stage.complete_when,
                      f"a complete_when clause of stage {stage.name!r}", None)

    # -- phase 5b: http checks ------------------------------------------------ #
    def _resolve_checks(self) -> None:
        """Resolve every `http_check` reference, and put a requirement on the
        check's verdict where it gates. The verdict is recorded as evidence
        named "validate:<tool>", so the gating is done by the ordinary
        requirements."""
        def defined(name: str, where: str) -> HttpCheck:
            if name not in self.http_checks:
                raise ValueError(
                    f"{where} names http_check {name!r}, which is not defined "
                    f"under http_checks (defined: {sorted(self.http_checks)})")
            return self.http_checks[name]

        def waits(tools: list[str], name: str, scope: str) -> RequireClause:
            check = self.http_checks[name]
            expect = check.expect.model_dump()
            expect["required_call_result_path"] = expect.pop("path")
            return RequireClause.model_validate({
                "required_calls": [f"validate:{t}" for t in tools],
                "result_checks": [expect], "scope": scope,
                "note": f"the result of {' or '.join(tools)} must pass the "
                        f"{name!r} check first"})

        for key, rule in list(self.rules.items()):
            use = rule.http_check
            if use is None:
                continue
            defined(use.check, f"rule {key!r}")
            use.gates = _expand_tag_sigils(use.gates, self.tags,
                                           f"rule {key!r} http_check.gates")
            for target in use.gates:
                self.rules.setdefault(target, ToolRule()).requires.append(
                    waits([key], use.check, use.scope))
        for owner in [*self.patterns, *self.session_phases()]:
            name = getattr(owner, "name", None) or owner.phase
            for i, step in enumerate(owner.steps):
                if step.http_check is None:
                    continue
                defined(step.http_check, f"{name!r} step {step.label(i)!r}")
                for later in owner.steps[i + 1:]:
                    later.requires.append(
                        waits(step.tools, step.http_check, "execution"))

    # -- phase 6: linkages --------------------------------------------------- #
    def _resolve_linkages(self) -> None:
        """Enforce unique linkage names across the merged whole."""
        names = [l.name for l in self.linkages]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(f"duplicate linkage names: {sorted(dupes)}")
        # "The model can never call this" and "the gate calls it whenever the
        # model does X" cannot both be meant.
        for link in self.linkages:
            target = link.call.mcp
            if target and self.classification.classify(target) == "blocked":
                raise ValueError(
                    f"linkage {link.name!r} calls {target!r}, which the "
                    "policy classes as blocked. A linkage runs outside the "
                    "gate, so the tool WOULD run, each time "
                    f"{link.trigger} is called. Take the tool out of "
                    "classification.blocked, or remove the linkage")

    # -- phase 7: superflows ---------------------------------------------------- #
    def _resolve_superflows(self) -> None:
        """Enforce unique superflow and stage names, and resolve every stage,
        `next`, `start` and pattern reference against the merged whole."""
        names = [f.name for f in self.superflows]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(f"duplicate superflow names: {sorted(dupes)}")
        patterns = {p.name for p in self.patterns}
        for flow in self.superflows:
            where = f"superflow {flow.name!r}"
            stages = [s.name for s in flow.stages]
            dupes = {n for n in stages if stages.count(n) > 1}
            if dupes:
                raise ValueError(f"{where} has duplicate stage names: "
                                 f"{sorted(dupes)}")
            if flow.start is not None and flow.start not in stages:
                raise ValueError(f"{where} start {flow.start!r} is not one of "
                                 f"its stages {stages}")
            for s in flow.stages:
                at = f"{where} stage {s.name!r}"
                unknown = [n for n in s.patterns if n not in patterns]
                if unknown:
                    raise ValueError(f"{at} names undefined pattern(s) "
                                     f"{unknown}; defined patterns: "
                                     f"{sorted(patterns)}")
                bad_next = [n for n in s.next if n not in stages]
                if bad_next:
                    raise ValueError(f"{at} `next` names unknown stage(s) "
                                     f"{bad_next}; stages: {stages}")
                for c in all_leaves(s.complete_when):
                    _expand_tags_in(c, "required_calls", self.tags,
                                    f"{at} complete_when")
                check_same_call_clauses(s.complete_when, f"{at} complete_when")
                if s.min_from is not None:
                    s.min_from.tools = _expand_tag_sigils(
                        s.min_from.tools, self.tags,
                        f"{at} min_from")
                if s.adhoc.allowed_tools is not None:
                    s.adhoc.allowed_tools = _expand_tag_sigils(
                        s.adhoc.allowed_tools, self.tags,
                        f"{at} adhoc.allowed_tools")
        default = self.sessions.default_superflow
        if default is not None and default not in names:
            raise ValueError(f"sessions.default_superflow {default!r} is not a "
                             f"defined superflow; superflows: {names}")
        if self.sessions.require_superflow and not names:
            raise ValueError("sessions.require_superflow is set but the policy "
                             "defines no superflows, so no session could open")

    def superflow(self, name: str) -> SuperflowDef | None:
        for flow in self.superflows:
            if flow.name == name:
                return flow
        return None

    def linkages_for(self, on_tool: str) -> list[Linkage]:
        """Linkages triggered by control-plane tool `on_tool`."""
        return [l for l in self.linkages if l.trigger == on_tool]

    def pattern(self, name: str) -> PatternDef | None:
        for p in self.patterns:
            if p.name == name:
                return p
        return None

    def rules_for(self, tool: str) -> list[tuple[str, ToolRule]]:
        """Rules whose (fnmatch) key matches this canonical tool name."""
        return [(k, r) for k, r in self.rules.items() if fnmatchcase(tool, k)]

    def approvals_on(self, tool: str) -> list[tuple[str, frozenset[str]]]:
        """What the rules on a tool say about approval: for each rule that
        names one, (the approval it needs, every approval it accepts). Empty
        when a call of the tool needs none."""
        return [(rule.approval,
                 frozenset([rule.approval, *rule.or_approved_under]))
                for _key, rule in self.rules_for(tool)
                if rule.approval is not None]

    def approvals_needed(self, block: str | None,
                         tools: list[str]) -> list[str]:
        """The approvals ONE declaration needs, in the order they came in.

        It starts with the approval of the block the calls are declared in,
        if that block has one. Then each declared tool in turn: a rule on it
        that names an approval is met if that approval, or one it accepts
        instead, is already needed; if not, the rule's approval is added."""
        needed: list[str] = [block] if block is not None else []
        for tool in tools:
            for wanted, accepted in self.approvals_on(tool):
                if not accepted.intersection(needed):
                    needed.append(wanted)
        return needed

    def validate_plan(self, steps: list[dict], name: str = "adhoc") -> PatternDef:
        """A plan a model submitted -> an executable pattern. Raises
        PolicyError, listing EVERY problem found, when the plan cannot be
        accepted under this policy. See check_plan for what is checked."""
        pattern, errors, _warnings = self.check_plan(steps, name)
        if errors:
            raise PolicyError("; ".join(errors))
        assert pattern is not None
        return pattern

    def check_plan(self, steps: Any, name: str = "adhoc"
                   ) -> tuple["PatternDef | None", list[str], list[str]]:
        """Everything that decides whether a submitted plan is acceptable, in
        ONE place: (pattern or None, errors, warnings).

        A plan is a list of steps. A step may say only `tools` (each a tool
        by its exact name) or `tags`, a `name`, `min_calls` and `max_calls`.
        It may not say `requires` or `loop`, even empty: what must be true
        before a tool runs is the policy's to state, as rules on the tool.

        Consecutive steps may be wrapped as {"approve_together": [step, ...]}:
        they are then declared and approved as one block. A plan cannot name
        an approval; which approvals a call needs comes from the rules on its
        tool. A group none of whose tools needs approval is refused.

        Then the plan is held to the checks every pattern gets
        (pattern_problems). Every problem is collected, not only the first.
        """
        from .names import is_tool_name
        cfg = self.adhoc_plans
        if not cfg.enabled:
            return None, [
                "ad-hoc plans are disabled by policy; choose one of the named "
                f"patterns instead: {[p.name for p in self.patterns]}"], []
        if not isinstance(steps, list) or not steps:
            return None, ["a plan needs at least one step"], []

        shape = ('Each step is {"tools": [..], "name"?, "min_calls"?, '
                 '"max_calls"?}')
        errors: list[str] = []
        # Groups are flattened into their steps, each marked with its group,
        # so everything after this sees one flat list of steps.
        flat: list[tuple[Any, int | None]] = []
        groups = 0
        for entry in steps:
            if not (isinstance(entry, dict) and "approve_together" in entry):
                flat.append((entry, None))
                continue
            inner = entry["approve_together"]
            extra = sorted(set(entry) - {"approve_together"})
            if extra or not isinstance(inner, list) or not inner:
                errors.append(
                    "a group is {\"approve_together\": [step, ...]} with at "
                    "least one step, and nothing else"
                    + (f"; got also {extra}" if extra else ""))
                continue
            if any(isinstance(x, dict) and "approve_together" in x
                   for x in inner):
                errors.append("an approve_together group holds steps; groups "
                              "do not nest")
                continue
            groups += 1
            flat.extend((x, groups) for x in inner)
        if len(flat) > cfg.max_steps:
            return None, [f"plan has {len(flat)} steps; policy allows at "
                          f"most {cfg.max_steps}"], []
        if not flat:
            return None, errors or ["a plan needs at least one step"], []

        parsed: list[StepDef | None] = []
        for i, (raw, group) in enumerate(flat):
            where = f"step {i + 1}"
            found: list[str] = []
            if not isinstance(raw, dict):
                errors.append(f"{where} schema invalid: a step is a mapping. "
                              + shape)
                parsed.append(None)
                continue
            if "stays_callable" in raw or any(
                    isinstance(entry, dict) for entry in raw.get("tools") or []
                    if isinstance(raw.get("tools"), list)):
                found.append(
                    f"{where} marks a tool to stay callable; a plan may not. "
                    "A plan lists tool names; what loosens a pattern is "
                    "written by the policy's author, in a named pattern")
            if "args" in raw:
                found.append(
                    f"{where} states its own `args`; a plan may not. What a "
                    "tool's arguments must be comes from the policy's rules "
                    "on that tool, which hold in every plan")
            if "requires" in raw:
                found.append(
                    f"{where} states its own `requires`; a plan may not. "
                    "Requirements come from the policy's rules on each tool, "
                    "and those apply to a plan as they are")
            if "loop" in raw:
                found.append(
                    f"{where} declares a loop; nested loops exist only in "
                    "named patterns. Choose a pattern with a loop step, or "
                    "plan the work as tool steps")
            extra = sorted(set(raw) - {"name", "tools", "tags", "min_calls",
                                       "max_calls", "requires", "loop"})
            if extra:
                found.append(f"{where} schema invalid: unknown key(s) "
                             f"{extra}. " + shape)
            for key in ("tools",):
                value = raw.get(key, [])
                if not isinstance(value, list) or not all(
                        isinstance(v, str) for v in value):
                    found.append(f"{where} schema invalid: `{key}` is a list "
                                 "of names")
            for key in ("min_calls", "max_calls"):
                value = raw.get(key)
                if value is not None and (isinstance(value, bool)
                                          or not isinstance(value, int)):
                    found.append(f"{where} schema invalid: `{key}` is a whole "
                                 f"number, not {type(value).__name__}")
            if raw.get("name") is not None and not isinstance(raw["name"], str):
                found.append(f"{where} schema invalid: `name` is text")
            if found:
                errors.extend(found)
                parsed.append(None)
                continue
            try:
                step = StepDef.model_validate(
                    {k: v for k, v in raw.items() if v is not None})
            except ValidationError as exc:
                errors.append(f"{where} schema invalid: "
                              + "; ".join(e["msg"] for e in exc.errors())
                              + ". " + shape)
                parsed.append(None)
                continue
            try:
                _expand_tags_in(step, "tools", self.tags, where)
            except ValueError as exc:
                errors.append(str(exc))
                parsed.append(None)
                continue
            cap = cfg.max_calls_per_step
            if cap is not None:
                if step.max_calls is not None and step.max_calls > cap:
                    errors.append(
                        f"{where} asks for max_calls={step.max_calls}; "
                        f"this policy allows a plan step at most {cap}")
                if step.min_calls > cap:
                    errors.append(
                        f"{where} asks for min_calls={step.min_calls}; "
                        f"this policy allows a plan step at most {cap} calls")
                if step.max_calls is None:
                    step.max_calls = cap
            for tool in step.tools:
                # A plan names its tools exactly. A wildcard written by a
                # model could match more than the policy's own allow-list
                # does, and is matched again, more widely, at call time.
                if any(ch in tool for ch in "*?["):
                    errors.append(
                        f"{where} uses {tool!r}; a plan names each tool "
                        "exactly, without wildcards")
                    continue
                if not is_tool_name(tool):
                    errors.append(f"{where} uses {tool!r}, which is not a "
                                  "tool name (\"<prefix>__<tool-name>\")")
                    continue
                phase = self.phase_claiming(tool)
                if phase is not None:
                    errors.append(
                        f"{where} uses {tool!r}, a {phase} tool — "
                        f"callable only during the session's {phase}, never in "
                        "a plan")
                if cfg.allowed_tools is not None and not any(
                        fnmatchcase(tool, allowed) for allowed in cfg.allowed_tools):
                    errors.append(
                        f"{where} uses {tool!r}, which is outside the "
                        f"tools this policy allows in ad-hoc plans: "
                        f"{cfg.allowed_tools}")
            step.together = group
            parsed.append(step)

        for group in range(1, groups + 1):
            members = [(i, p) for i, p in enumerate(parsed)
                       if p is not None and p.together == group]
            if members and len(members) == sum(
                    1 for _raw, g in flat if g == group) and not any(
                    self.approvals_on(tool)
                    for _i, p in members for tool in p.tools):
                first, last = members[0][0] + 1, members[-1][0] + 1
                span = (f"step {first}" if first == last
                        else f"steps {first} to {last}")
                errors.append(
                    f"{span} are wrapped in approve_together, but none of "
                    "their tools needs approval, so there is nothing to "
                    "approve; list them as ordinary steps")

        usable = [p for p in parsed if p is not None]
        whole = len(usable) == len(parsed)
        # The checks every pattern gets. When some steps could not be read,
        # the rest are still checked step by step, so that a blocked tool in
        # step 3 is reported alongside the bad shape of step 1; the checks on
        # the plan as a whole wait until every step is readable.
        warnings: list[str] = []
        if not usable:
            return None, errors, warnings      # no step could be read at all
        pattern = PatternDef(name=name, description="ad-hoc plan", steps=usable)
        numbering = [i for i, p in enumerate(parsed) if p is not None]
        for severity, code, message in pattern_problems(
                self, pattern, plan=True, whole=whole, numbering=numbering):
            (errors if severity == "error" else warnings).append(
                f"[{code}] {message}")
        return (pattern if whole and not errors else None), errors, warnings

    @staticmethod
    def check_stage_plan(plan: PatternDef, stage: StageDef) -> None:
        """Hold an already-validated ad-hoc plan to a superflow stage's
        narrower `adhoc` terms. Raises PolicyError with a coaching message."""
        cfg = stage.adhoc
        if cfg.max_steps is not None and len(plan.steps) > cfg.max_steps:
            raise PolicyError(
                f"plan has {len(plan.steps)} steps; stage {stage.name!r} "
                f"allows at most {cfg.max_steps}")
        if cfg.allowed_tools is None:
            return
        for i, step in enumerate(plan.steps):
            for tool_pat in step.tools:
                if not any(fnmatchcase(tool_pat, allowed)
                           for allowed in cfg.allowed_tools):
                    raise PolicyError(
                        f"step {i + 1} uses {tool_pat!r}, which is outside the "
                        f"tools stage {stage.name!r} allows in ad-hoc plans: "
                        f"{cfg.allowed_tools}")





def pattern_problems(pol: "Policy", p: "PatternDef", phase: str | None = None,
                     plan: bool = False, whole: bool = True,
                     numbering: list[int] | None = None
                     ) -> list[tuple[str, str, str]]:
    """Can ONE pattern be completed under this policy? Returns
    (severity, code, message) for each problem.

    The same function checks a policy author's named patterns when a policy
    loads, the bootstrap and finalize phases, and a plan a model submits
    (`plan=True`), so none is held to a different standard.

    Errors: a step listing a blocked tool (never runs) or a non-gated one
    (cannot advance the pattern); a step, or several steps between them,
    needing more calls than the global rules allow their tools; a pattern
    whose minimum work is more than the execution's call budget.

    `whole=False` skips the checks on the pattern as a whole (some of its
    steps could not be read). `numbering` gives each step's original
    position, for the messages."""
    out: list[tuple[str, str, str]] = []
    budget = pol.loop_guard.max_calls_per_execution

    def is_concrete(tool: str) -> bool:
        return not any(ch in tool for ch in "*?[")

    def exec_cap(tool: str) -> int | None:
        """Tightest per-execution ceiling on `tool` across global rules, or
        None if unbounded (a per-session cap also bounds a single execution)."""
        caps = [cap for _k, rule in pol.rules_for(tool)
                for cap in (rule.max_calls_per_execution, rule.max_calls_per_session)
                if cap is not None]
        return min(caps) if caps else None

    subject = "the plan" if plan else f"pattern {p.name!r}"
    total_min = 0
    capped_steps: list[tuple[str, StepDef]] = []
    for i, step in enumerate(p.steps):
        n = (numbering[i] if numbering else i) + 1
        where = (f"plan step {n} ({step.label(n - 1)!r})" if plan else
                 f"{phase} step {step.label(i)!r}" if phase else
                 f"pattern {p.name!r} step {step.label(i)!r}")
        if step.loop is not None:
            # Iterations run as CHILD executions with their own budget;
            # they cost the parent nothing.
            continue
        total_min += step.min_calls

        for tool in step.tools:
            cls = pol.classification.classify(tool)
            if cls == "blocked":
                out.append((
                    "error", "blocked-in-pattern",
                    f"{where} lists {tool!r}, which is classified 'blocked' "
                    "and can never run"))
            elif cls != "gated":
                out.append((
                    "error", "ungated-in-pattern",
                    f"{where} lists {tool!r}, which is classified {cls!r}; "
                    "only gated tools advance a pattern (open/logged tools "
                    "bypass the gate and carry no execution_id)"))

        # A step is provably unsatisfiable only when EVERY way to meet it is
        # capped: all listed tools concrete AND each has a finite ceiling.
        if step.min_calls >= 1 and step.tools \
                and all(is_concrete(t) for t in step.tools):
            caps = [exec_cap(t) for t in step.tools]
            if all(c is not None for c in caps):
                ceiling = sum(caps)  # type: ignore[arg-type]
                if ceiling < step.min_calls:
                    out.append((
                        "error", "min-calls-exceeds-rule",
                        f"{where} needs min_calls={step.min_calls} but global "
                        f"rules cap its tool(s) at {ceiling} call(s) per "
                        "execution — the step can never be satisfied"))
                else:
                    capped_steps.append((where, step))

    if whole:
        # Steps that each fit their own cap can still need more BETWEEN them
        # than the tools they share are allowed.
        if len(capped_steps) > 1:
            shared = sorted({t for _w, st in capped_steps for t in st.tools})
            room = sum(exec_cap(t) for t in shared)  # type: ignore[misc]
            need = sum(st.min_calls for _w, st in capped_steps)
            if need > room:
                out.append((
                    "error", "min-calls-exceeds-rule",
                    f"{subject}: its steps between them need {need} calls of "
                    f"{shared}, but global rules allow those tools {room} "
                    "call(s) per execution in all — it can never be completed"))
        if total_min > budget:
            out.append((
                "error", "pattern-exceeds-budget",
                f"{subject} needs at least {total_min} calls but "
                f"loop_guard.max_calls_per_execution is {budget} — it can never "
                "complete in one execution"))
    return out


def fingerprint(pol: Policy) -> str:
    """Content identity of a RESOLVED policy: sha256 over
    the canonical model dump — after policy.d/ + includes merging, schema
    migration, and tag expansion. Two loads of the same content agree
    regardless of which files it came from. The author `version:` plays no
    distinguishing part (humans forget to bump it): migration normalizes it to
    SCHEMA_VERSION first, so two policies differing only in declared schema
    fingerprint identically.

    D2 corollary: an engine that adds a migration mints a NEW fingerprint for
    a policy it now rewrites (the resolved content really did change), so a
    gate upgrade can ledger one policy_reload. In-flight sessions are
    unaffected — they keep the version id they were opened with, never a
    re-derived fingerprint."""
    return hashlib.sha256(pol.model_dump_json().encode()).hexdigest()


def version_id(pol: Policy) -> str:
    """The short, ledger/UI-friendly form of the fingerprint."""
    return "pv-" + fingerprint(pol)[:16]


