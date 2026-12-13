"""A rule's conditions on arguments, shown in the schema a model is given.
The schema is advice; the call is checked when it is made."""

import copy

import pytest
import yaml

from tmspl.argschema import constrain_schema, schema_findings
from tmspl.gate import Gate
from tmspl.model import ArgCondition, Policy

SCHEMA = {
    "type": "object",
    "properties": {
        "namespace": {"type": "string", "description": "Where to act."},
        "replicas": {"type": "integer"},
        "service": {"type": "string"},
        "ratio": {"type": "number", "minimum": 0, "maximum": 1},
        "mode": {"type": "string", "enum": ["fast", "safe", "dry"]},
        "token": {"type": "string"},
        "target": {"type": "object", "required": ["zone"], "properties": {
            "zone": {"type": "string"}, "size": {"type": "integer"}}},
    },
    "required": ["service"],
}


def shown(key: str, written: dict, schema: dict = SCHEMA) -> dict:
    return constrain_schema(schema, [(key, ArgCondition.model_validate(written))])


def prop(key: str, written: dict, schema: dict = SCHEMA) -> dict:
    out = shown(key, written, schema)["properties"]
    for part in key.split(".")[:-1]:
        out = out[part]["properties"]
    return out[key.split(".")[-1]]


# ---- what maps onto the schema ------------------------------------------------------

def test_an_allowed_list_becomes_an_enum():
    assert prop("namespace", {"one_of": ["dev", "staging"]}) == {
        "type": "string", "description": "Where to act.", "enum": ["dev", "staging"]}


def test_an_exact_value_becomes_a_const():
    assert prop("namespace", {"equals": "dev"})["const"] == "dev"
    assert prop("namespace", {"equals": None})["const"] is None
    assert prop("namespace", {"hard_equals": "dev"})["const"] == "dev"


@pytest.mark.parametrize("written,keyword", [
    ({"at_least": 2}, "minimum"), ({"at_most": 10}, "maximum"),
    ({"above": 2}, "exclusiveMinimum"), ({"below": 10}, "exclusiveMaximum"),
    ({"gte": 2}, "minimum"), ({"lt": 10}, "exclusiveMaximum"),
])
def test_a_bound_becomes_its_keyword(written, keyword):
    out = prop("replicas", written)
    assert out == {"type": "integer", keyword: next(iter(written.values()))}


def test_a_required_argument_is_listed_as_required():
    out = shown("namespace", {"one_of": ["dev"], "required": True})
    assert out["required"] == ["service", "namespace"]
    assert shown("service", {"required": True})["required"] == ["service"]     # once
    assert shown("namespace", {"one_of": ["dev"]})["required"] == ["service"]
    bare = {"type": "object", "properties": {"a": {"type": "string"}}}
    assert shown("a", {"required": True}, bare)["required"] == ["a"]
    assert prop("a", {"required": True}, bare) == {"type": "string"}           # nothing else to say


# ---- what does not, and the note: a sentence in the description ------------------------

@pytest.mark.parametrize("written,sentence", [
    ({"like": "staging-*"}, "[policy] must be like 'staging-*'."),
    ({"matches_regex": "^dev-[a-z]+$"}, "[policy] must be text matching the regex '^dev-[a-z]+$'."),
    ({"not_equals": "prod"}, "[policy] must be not 'prod'."),
    ({"soft_equals": "dev"}, "[policy] must be 'dev' (ignoring case and type)."),
    ({"has_text": "ok"}, "[policy] must be text with 'ok' in it."),
    ({"has_item": "ro"}, "[policy] must be a list with the item 'ro'."),
    ({"exists": False}, "[policy] do not send this argument."),
])
def test_the_rest_is_said_in_the_description(written, sentence):
    out = prop("service", written)
    assert out == {"type": "string", "description": sentence}
    assert prop("namespace", written)["description"] == "Where to act. " + sentence


def test_a_regex_is_never_written_as_a_pattern():
    assert "pattern" not in prop("service", {"matches_regex": "^a$"})


def test_the_note_is_added_whatever_the_comparison():
    out = prop("replicas", {"at_most": 10, "note": "more than ten needs a change request"})
    assert out == {"type": "integer", "maximum": 10,
                   "description": "[policy] more than ten needs a change request."}
    out = prop("namespace", {"like": "dev-*", "note": "Dev only."})
    assert out["description"] == "Where to act. [policy] must be like 'dev-*'. [policy] Dev only."


def test_showing_a_schema_twice_says_nothing_twice():
    conditions = [("namespace", ArgCondition.model_validate({"like": "dev-*", "note": "why"}))]
    once = constrain_schema(SCHEMA, conditions)
    assert constrain_schema(once, conditions) == once


# ---- the tighter of the two is kept ------------------------------------------------------

@pytest.mark.parametrize("written,kept", [
    ({"at_least": 0.2}, {"minimum": 0.2, "maximum": 1}),       # the policy's is tighter
    ({"at_least": -5}, {"minimum": 0, "maximum": 1}),          # the tool's is
    ({"at_most": 0.5}, {"minimum": 0, "maximum": 0.5}),
    ({"at_most": 7}, {"minimum": 0, "maximum": 1}),
])
def test_a_bound_never_loosens_the_tool_s_own(written, kept):
    assert prop("ratio", written) == {"type": "number", **kept}


def test_an_enum_is_cut_down_to_what_both_allow():
    assert prop("mode", {"one_of": ["safe", "dry", "other"]})["enum"] == ["safe", "dry"]
    # nothing in common: an empty enum is not a schema, so it is said in words
    out = prop("mode", {"one_of": ["x"]})
    assert out["enum"] == ["fast", "safe", "dry"]
    assert out["description"] == "[policy] must be one of ['x']."


def test_true_is_not_one_when_enums_are_compared():
    schema = {"properties": {"n": {"enum": [1, True, "1"]}}}
    assert prop("n", {"one_of": [True]}, schema)["enum"] == [True]
    assert prop("n", {"one_of": [1]}, schema)["enum"] == [1]


def test_a_const_the_tool_already_has_is_kept():
    schema = {"properties": {"n": {"const": "a"}}}
    assert prop("n", {"equals": "a"}, schema) == {"const": "a"}
    assert prop("n", {"equals": "b"}, schema) == {
        "const": "a", "description": "[policy] must be exactly 'b'."}


def test_an_older_dialect_s_boolean_bound_is_left_alone():
    schema = {"properties": {"n": {"minimum": 0, "exclusiveMinimum": True}}}
    assert prop("n", {"above": 5}, schema) == {
        "minimum": 0, "exclusiveMinimum": True, "description": "[policy] must be above 5."}


# ---- inside an argument, and what the schema does not describe --------------------------

def test_a_path_into_an_argument_reaches_the_nested_property():
    out = shown("target.size", {"at_most": 4, "required": True})
    assert out["properties"]["target"]["properties"]["size"] == {"type": "integer", "maximum": 4}
    assert out["properties"]["target"]["required"] == ["zone", "size"]
    assert out["required"] == ["service", "target"]           # and so the argument holding it


@pytest.mark.parametrize("key", ["nope", "target.nope", "service.inner", "target.size.deeper"])
def test_nothing_is_invented_for_an_argument_the_schema_does_not_have(key):
    assert shown(key, {"at_most": 4, "required": True}) == SCHEMA


@pytest.mark.parametrize("schema", [None, {}, {"type": "object"}, {"properties": None},
                                    {"properties": {"a": True}}])
def test_a_schema_that_describes_nothing_is_left_as_it_is(schema):
    assert constrain_schema(schema, [("a", ArgCondition.model_validate({"at_most": 1}))]) == (schema or {})


def test_the_schema_given_is_not_changed():
    before = copy.deepcopy(SCHEMA)
    shown("namespace", {"one_of": ["dev"], "required": True, "note": "x"})
    shown("target.size", {"at_most": 1, "required": True})
    assert SCHEMA == before


# ---- through the gate ---------------------------------------------------------------------

POLICY = """
classification: {default: gated, open: [t__read]}
patterns:
  - name: work
    steps: [{tools: ["t__*"], max_calls: 9}]
rules:
  t__scale:
    hide_params: [token]
    args:
      namespace: {one_of: [dev, staging], required: true}
  "t__*":
    args:
      replicas: {at_most: 10, note: more than ten needs a change request}
  t__charge:
    inject_args: {region: {tools: [t__scale], path: region}}
    args: {region: {one_of: [eu]}, replicas: {at_most: 3}}
"""


def gate():
    return Gate(Policy.model_validate(yaml.safe_load(POLICY)), None,
                tools=["t__scale", "t__charge", "t__read", "t__plain"])


def test_the_gate_shows_every_matching_rule_s_conditions_and_hides_what_is_hidden():
    out = gate().shown_schema("t__scale", SCHEMA)
    assert "token" not in out["properties"]
    assert out["properties"]["namespace"]["enum"] == ["dev", "staging"]
    assert out["properties"]["replicas"] == {
        "type": "integer", "maximum": 10,
        "description": "[policy] more than ten needs a change request."}
    assert out["required"] == ["service", "namespace"]


def test_the_tighter_of_two_rules_is_what_is_shown():
    assert gate().shown_schema("t__charge", SCHEMA)["properties"]["replicas"]["maximum"] == 3


def test_a_condition_on_an_argument_the_gate_fills_in_is_not_shown():
    g = gate()
    schema = {**SCHEMA, "properties": {**SCHEMA["properties"], "region": {"type": "string"}}}
    assert "region" not in g.shown_schema("t__charge", schema)["properties"]
    assert [key for _, key, _ in g.describe_tool("t__charge").arg_conditions] == ["replicas", "replicas"]


def test_a_tool_that_is_not_gated_is_shown_as_it_is():
    assert gate().shown_schema("t__read", SCHEMA) == SCHEMA
    assert gate().describe_tool("t__read").arg_conditions == ()


def test_the_shown_schema_follows_the_policy_now_loaded():
    g = gate()
    g.operator.load_policy(Policy.model_validate(yaml.safe_load(
        POLICY.replace("at_most: 10,", "at_most: 5,"))))
    assert g.shown_schema("t__scale", SCHEMA)["properties"]["replicas"]["maximum"] == 5


# ---- what the tool's schema says about the policy ----------------------------------------

def found(tool: str = "t__scale", schema: dict = SCHEMA, policy: str = POLICY):
    g = Gate(Policy.model_validate(yaml.safe_load(policy)), None, tools=[tool])
    return [(f.severity, f.code, f.message) for f in g.schema_findings(tool, schema)]


def rule(args: str) -> str:
    return POLICY.split("rules:")[0] + "rules:\n  t__scale:\n    args: {%s}\n" % args


def test_a_condition_on_an_argument_the_tool_does_not_have_is_warned_about():
    [(severity, code, message)] = found(policy=rule("namespase: {one_of: [dev], required: true}"))
    assert (severity, code) == ("warning", "ARG_NOT_IN_SCHEMA")
    assert "'namespase'" in message and "'namespace'" in message and "t__scale" in message
    [(_, code, _)] = found(policy=rule("target.sise: {at_most: 1, required: true}"))
    assert code == "ARG_NOT_IN_SCHEMA"


def test_a_condition_that_is_skipped_when_the_argument_is_left_out_is_warned_about():
    [(severity, code, message)] = found(policy=rule("namespace: {one_of: [dev]}"))
    assert (severity, code) == ("warning", "ARG_CONDITION_SKIPPABLE")
    assert "does not require 'namespace'" in message and "required: true" in message
    assert "`namespace` one of ['dev']" in message


@pytest.mark.parametrize("args", [
    "namespace: {one_of: [dev], required: true}",        # the policy requires it
    "service: {like: 'a-*'}",                            # the tool does
    "namespace: {exists: false}",                        # leaving it out is the point
    "target.zone: {equals: a, required: true}",
])
def test_nothing_is_said_when_the_argument_has_to_be_sent(args):
    assert found(policy=rule(args)) == []


def test_inside_an_argument_each_level_has_to_be_required():
    [(_, code, message)] = found(policy=rule("target.zone: {equals: a}"))
    assert code == "ARG_CONDITION_SKIPPABLE"                 # zone is required, target is not
    assert "'target'" in message and "'zone'" not in message.split("does not require")[1]
    [(_, _, message)] = found(policy=rule("target.size: {at_most: 1}"))
    assert "'target' or 'size'" in message


@pytest.mark.parametrize("schema", [None, {}, {"type": "object"}])
def test_a_tool_whose_schema_says_nothing_is_not_reported_on(schema):
    assert found(schema=schema, policy=rule("anything: {at_most: 1}")) == []


def test_a_tool_that_takes_any_argument_is_not_told_one_is_missing():
    open_schema = {**SCHEMA, "additionalProperties": True}
    assert [c for _, c, _ in found(schema=open_schema, policy=rule(
        "extra: {at_most: 1, required: true}"))] == []
