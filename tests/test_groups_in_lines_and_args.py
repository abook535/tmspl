"""`any_of` and `all_of` between `result_checks` lines and inside a condition
of `args`.

  result_checks:
    - {required_call_result_path: region, equals: us}
    - any_of:
        - {required_call_result_path: health, equals: degraded}
        - {required_call_result_path: alerts, at_least: 1}

  args:
    replicas: {all_of: [{at_least: 1}, {at_most: 10}], required: true}
    namespace: {any_of: [{like: "staging-*"}, {equals: dev}]}

Every line of a clause is judged on the SAME result (or entry of it), and so
is a group of lines. A group in `args` is judged on the one value sent."""

import pytest
import yaml
from pydantic import ValidationError

from tmspl.argschema import constrain_schema
from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.lint import lint_policy
from tmspl.model import ArgCondition, CheckLine, Policy, RequireClause, arg_overlap, version_id

BASE = """
classification: {default: gated}
loop_guard: {max_repeat_identical: 99}
patterns:
  - name: work
    steps:
      - {name: all, tools: ["t__*"], max_calls: 99}
"""


def opened(rules: str):
    gate = Gate(Policy.model_validate(yaml.safe_load(BASE + "rules:\n" + rules)), None, tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    return gate, CallContext(gate.start_pattern(sid, "work", "r")["execution_id"], "r")


N = iter(range(10_000))


async def ran(gate, ctx, tool, result):
    begun = gate.begin_call(tool, {"n": next(N)}, ctx)
    assert begun.refusal is None, begun.refusal
    await gate.finish_call(begun, succeeded(result))


def refusal(gate, ctx, tool, args=None):
    return gate.begin_call(tool, {"n": next(N), **(args or {})}, ctx).refusal


# ---- between result_checks lines -----------------------------------------------------------

EITHER = """  t__fix:
    requires:
      - required_call: t__status
        result_checks:
          - {required_call_result_path: region, equals: us}
          - any_of:
              - {required_call_result_path: health, equals: degraded}
              - {required_call_result_path: alerts, at_least: 1}
"""


@pytest.mark.parametrize("result,fix", [
    ({"region": "us", "health": "degraded", "alerts": 0}, True),
    ({"region": "us", "health": "ok", "alerts": 2}, True),
    ({"region": "us", "health": "degraded", "alerts": 2}, True),
    ({"region": "us", "health": "ok", "alerts": 0}, False),
    ({"region": "eu", "health": "degraded", "alerts": 2}, False),     # the other line still has to hold
    ({"region": "us"}, False),                                        # nothing at either path
])
async def test_one_line_of_the_group_is_enough_and_the_other_lines_still_hold(result, fix):
    gate, ctx = opened(EITHER)
    await ran(gate, ctx, "t__status", result)
    assert (refusal(gate, ctx, "t__fix") is None) is fix


async def test_the_group_is_judged_on_the_same_result_as_the_other_lines():
    gate, ctx = opened(EITHER)
    await ran(gate, ctx, "t__status", {"region": "us", "health": "ok", "alerts": 0})
    await ran(gate, ctx, "t__status", {"region": "eu", "health": "degraded", "alerts": 0})
    out = refusal(gate, ctx, "t__fix")
    assert out is not None                        # no ONE result has both
    assert "All of them must hold on the SAME result" in out.message
    assert "the result (has health == 'degraded' or has alerts at least 1): 1 result(s)" in out.message


ALL_IN_ANY = """  t__fix:
    requires:
      - required_call: t__status
        result_checks:
          - any_of:
              - {required_call_result_path: override, equals: true}
              - all_of:
                  - {required_call_result_path: health, equals: degraded}
                  - {required_call_result_path: owner, exists: false}
"""


@pytest.mark.parametrize("result,fix", [
    ({"override": True}, True),
    ({"health": "degraded"}, True),
    ({"health": "degraded", "owner": "sam"}, False),
    ({"health": "ok"}, False),
])
async def test_an_alternative_can_need_two_lines(result, fix):
    gate, ctx = opened(ALL_IN_ANY)
    await ran(gate, ctx, "t__status", result)
    assert (refusal(gate, ctx, "t__fix") is None) is fix


async def test_inside_a_collection_the_group_is_judged_on_one_entry():
    gate, ctx = opened("""  t__fix:
    requires:
      - required_call: t__list
        one_entry_of: items
        arg_binding: [{required_call_result_path: name, gated_call_arg: service}]
        result_checks:
          - any_of:
              - {required_call_result_path: health, equals: degraded}
              - {required_call_result_path: alerts, at_least: 1}
""")
    await ran(gate, ctx, "t__list", {"items": [{"name": "api", "health": "ok", "alerts": 0},
                                               {"name": "db", "health": "degraded", "alerts": 0}]})
    assert refusal(gate, ctx, "t__fix", {"service": "api"}) is not None      # db's health is not api's
    assert refusal(gate, ctx, "t__fix", {"service": "db"}) is None


async def test_a_key_filled_from_an_argument_works_inside_a_group():
    gate, ctx = opened("""  t__fix:
    requires:
      - required_call: t__status
        result_checks:
          - any_of:
              - {required_call_result_path: "{service}.health", equals: degraded}
              - {required_call_result_path: "{service}.alerts", at_least: 1}
""")
    assert Policy.model_validate(yaml.safe_load(BASE)).rules == {}
    await ran(gate, ctx, "t__status", {"api": {"health": "ok", "alerts": 3}, "db": {"health": "ok", "alerts": 0}})
    assert refusal(gate, ctx, "t__fix", {"service": "api"}) is None
    assert refusal(gate, ctx, "t__fix", {"service": "db"}) is not None
    assert refusal(gate, ctx, "t__fix", {}).message.count("no 'service' argument") == 1


async def test_a_group_in_a_disqualifying_clause():
    gate, ctx = opened("""  t__deploy:
    requires:
      - disqualifying_call: t__tests
        result_checks:
          - any_of:
              - {disqualifying_call_result_path: status, equals: failed}
              - {disqualifying_call_result_path: errors, above: 0}
""")
    await ran(gate, ctx, "t__tests", {"status": "passed", "errors": 0})
    assert refusal(gate, ctx, "t__deploy") is None
    await ran(gate, ctx, "t__tests", {"status": "passed", "errors": 2})
    assert refusal(gate, ctx, "t__deploy") is not None


def line(text: str) -> CheckLine:
    return CheckLine.model_validate(yaml.safe_load(text))


def test_a_group_of_lines_as_written_and_as_said():
    text = ("{any_of: [{required_call_result_path: a, equals: 1}, "
            "{all_of: [{required_call_result_path: b}, {required_call_result_path: c, gte: 2}]}]}")
    group = line(text)
    assert group.model_dump() == {"any_of": [
        {"required_call_result_path": "a", "equals": 1},
        {"all_of": [{"required_call_result_path": "b"},
                    {"required_call_result_path": "c", "at_least": 2}]}]}
    assert CheckLine.model_validate(group.model_dump()) == group
    assert group.describe() == "(has a == 1 or (contains the path 'b' and has c at least 2))"
    # a line that is no group dumps as it always did
    assert line("{required_call_result_path: a, equals: 1}").model_dump() == {
        "required_call_result_path": "a", "equals": 1}
    # a disqualifying clause writes its paths back under its own key, groups included
    clause = RequireClause.model_validate(yaml.safe_load(
        "{disqualifying_call: t, result_checks: [{any_of: [{disqualifying_call_result_path: a}, "
        "{disqualifying_call_result_path: b}]}]}"))
    assert clause.model_dump()["result_checks"] == [{"any_of": [
        {"disqualifying_call_result_path": "a"}, {"disqualifying_call_result_path": "b"}]}]


def test_any_of_and_all_of_are_different_policies():
    def version(kind):
        return version_id(Policy.model_validate(yaml.safe_load(
            BASE + "rules:\n" + EITHER.replace("any_of", kind))))
    assert version("any_of") != version("all_of")


@pytest.mark.parametrize("text,message", [
    ("{any_of: [{required_call_result_path: a}]}", "'any_of' needs at least two entries"),
    ("{all_of: []}", "'all_of' needs at least two entries"),
    ("{any_of: [{required_call_result_path: a}, {required_call_result_path: b}], equals: 1}",
     "'any_of' stands in place of a comparison: 'equals' cannot be written beside it"),
    ("{any_of: [{required_call_result_path: a}, {required_call_result_path: b}], required_call_result_path: c}",
     "'required_call_result_path' cannot be written beside it"),
    ("{any_of: [{required_call_result_path: a}, {required_call_result_path: b}], "
     "all_of: [{required_call_result_path: a}, {required_call_result_path: b}]}", "not both"),
    ("{any_of: [{required_call_result_path: 'items.*.a'}, {required_call_result_path: b}]}",
     "may not be used in a line of a group"),
    ("{equals: 1}", "names where in the result to look"),
    ("{any_of: [{required_call_result_path: a}, {all_of: [{required_call_result_path: a}, {any_of: ["
     "{required_call_result_path: a}, {all_of: [{required_call_result_path: a}, {required_call_result_path: b}]}]}]}]}",
     "nested 4 deep; the most is 3"),
])
def test_a_group_of_lines_that_does_not_load(text, message):
    with pytest.raises(ValidationError, match=message):
        line(text)


def test_a_group_may_not_sit_beside_a_fan_out_line():
    with pytest.raises(ValidationError):
        RequireClause.model_validate(yaml.safe_load(
            "{required_call: t, result_checks: [{required_call_result_path: 'items.*.a'}, "
            "{any_of: [{required_call_result_path: b}, {required_call_result_path: c}]}]}"))


def test_a_mutating_tool_s_group_of_checks_must_say_how_recent():
    text = BASE + "rules:\n" + EITHER.replace("  t__fix:\n", "  t__fix:\n    mutating: true\n")
    with pytest.raises(ValidationError, match="without saying how recent it must be"):
        Policy.model_validate(yaml.safe_load(text))


# ---- inside a condition of args ------------------------------------------------------------------

RANGE = "{all_of: [{at_least: 1}, {at_most: 10}], required: true, note: one to ten}"
PLACES = '{any_of: [{like: "staging-*"}, {equals: dev}]}'
ARGS = "  t__scale:\n    args:\n      replicas: %s\n      namespace: %s\n" % (RANGE, PLACES)


@pytest.mark.parametrize("args,passes", [
    ({"replicas": 1}, True), ({"replicas": 10}, True), ({"replicas": 5, "namespace": "dev"}, True),
    ({"replicas": 5, "namespace": "staging-eu"}, True),
    ({"replicas": 0}, False), ({"replicas": 11}, False), ({"replicas": "5"}, False),
    ({}, False),                                              # required
    ({"replicas": 5, "namespace": "prod"}, False),
    ({"replicas": 5, "namespace": "Dev"}, False),
])
def test_a_group_is_judged_on_the_one_value_sent(args, passes):
    gate, ctx = opened(ARGS)
    out = refusal(gate, ctx, "t__scale", args)
    assert (out is None) is passes
    if out is not None:
        assert out.code == "ARG_CONDITION_UNMET"


def test_what_the_refusal_says_of_a_group():
    gate, ctx = opened(ARGS)
    out = refusal(gate, ctx, "t__scale", {"replicas": 11})
    assert "`replicas` (at least 1 and at most 10), and given" in out.message
    assert "this call sent 11" in out.message and "one to ten" in out.message
    out = refusal(gate, ctx, "t__scale", {"replicas": 2, "namespace": "prod"})
    assert "`namespace` (like 'staging-*' or exactly 'dev')" in out.message
    out = refusal(gate, ctx, "t__scale", {})
    assert "no `replicas` argument, and the policy requires one: `replicas` (at least 1" in out.message


def cond(text: str) -> ArgCondition:
    return ArgCondition.model_validate(yaml.safe_load(text))


def test_a_group_of_conditions_as_written():
    assert cond(RANGE).model_dump() == {"all_of": [{"at_least": 1}, {"at_most": 10}],
                                        "required": True, "note": "one to ten"}
    assert cond(PLACES).model_dump() == {"any_of": [{"like": "staging-*"}, {"equals": "dev"}]}
    assert cond("{any_of: [{gte: 3}, {all_of: [{gt: 0}, {lt: 1}]}]}").model_dump() == {
        "any_of": [{"at_least": 3}, {"all_of": [{"above": 0}, {"below": 1}]}]}
    for text in (RANGE, PLACES):
        assert ArgCondition.model_validate(cond(text).model_dump()) == cond(text)
    assert cond("{at_most: 3}").model_dump() == {"at_most": 3}            # as it always did


@pytest.mark.parametrize("text,message", [
    ("{any_of: [{equals: 1}]}", "'any_of' needs at least two entries"),
    ("{all_of: [{at_least: 1}, {at_most: 3}], equals: 2}", "'equals' cannot be written beside it"),
    ("{any_of: [{equals: 1}, {equals: 2}], all_of: [{at_least: 1}, {at_most: 3}]}", "not both"),
    ("{any_of: [{equals: 1, required: true}, {equals: 2}]}", "said of the argument, once, beside the group"),
    ("{any_of: [{equals: 1, note: x}, {equals: 2}]}", "said of the argument, once, beside the group"),
    ("{any_of: [{exists: false}, {equals: 2}]}", "'exists' is not written inside a group"),
    ("{any_of: [{equals: 1}, {at_least: 1, at_most: 3}]}", "a line makes one comparison"),
    ("{any_of: [{equals: 1}, {all_of: [{equals: 1}, {any_of: [{equals: 1}, {all_of: [{equals: 1}, {equals: 2}]}]}]}]}",
     "nested 4 deep"),
])
def test_a_group_of_conditions_that_does_not_load(text, message):
    with pytest.raises(ValidationError, match=message):
        cond(text)


# ---- the schema the model is shown ---------------------------------------------------------------

SCHEMA = {"type": "object", "properties": {"replicas": {"type": "integer"},
                                           "namespace": {"type": "string"}}}


def shown(arg: str, text: str) -> dict:
    return constrain_schema(SCHEMA, [(arg, cond(text))])["properties"][arg]


def test_a_range_is_shown_as_both_bounds():
    out = constrain_schema(SCHEMA, [("replicas", cond(RANGE))])
    assert out["properties"]["replicas"] == {
        "type": "integer", "minimum": 1, "maximum": 10, "description": "[policy] one to ten."}
    assert out["required"] == ["replicas"]


def test_alternatives_that_are_values_are_shown_as_the_list_of_them():
    assert shown("namespace", "{any_of: [{equals: dev}, {one_of: [staging, qa]}]}") == {
        "type": "string", "enum": ["dev", "staging", "qa"]}


def test_any_other_group_is_said_in_words_and_never_as_a_keyword():
    assert shown("namespace", PLACES) == {
        "type": "string", "description": "[policy] must be (like 'staging-*' or exactly 'dev')."}
    assert shown("replicas", "{any_of: [{at_most: 2}, {at_least: 8}], required: true}") == {
        "type": "integer", "description": "[policy] must be (at most 2 or at least 8)."}
    nested = shown("replicas", "{all_of: [{at_least: 1}, {any_of: [{at_most: 2}, {equals: 9}]}]}")
    assert "minimum" not in nested and "must be (at least 1 and (at most 2 or exactly 9))" in nested["description"]


# ---- a rule's group beside a step's condition ---------------------------------------------------------

@pytest.mark.parametrize("rule,step,found,words", [
    (RANGE, "{at_most: 4}", "wider", "at least 1 and at most 4"),           # the range is read as one
    (RANGE, "{all_of: [{at_least: 2}, {at_most: 4}]}", "fine", None),
    (RANGE, "{at_least: 20}", "empty", None),
    ("{any_of: [{equals: dev}, {equals: qa}]}", "{one_of: [dev]}", "fine", None),
    ("{any_of: [{equals: dev}, {equals: qa}]}", "{equals: prod}", "empty", None),
    (PLACES, "{equals: dev}", "unknown", None),                                 # a pattern is not worked out
    ("{any_of: [{at_most: 2}, {at_least: 8}]}", "{at_most: 4}", "unknown", None),
])
def test_how_a_group_sits_with_a_step_s_condition(rule, step, found, words):
    assert arg_overlap(cond(rule), cond(step)) == (found, words)


# ---- lint ------------------------------------------------------------------------------------------------

def test_an_unanchored_regex_inside_a_group_is_still_pointed_out():
    pol = Policy.model_validate(yaml.safe_load(
        BASE + "rules:\n  t__scale:\n    args:\n      name: {any_of: [{matches_regex: 'prod'}, {equals: x}]}\n"))
    assert [f.code for f in lint_policy(pol)].count("REGEX_NOT_ANCHORED") == 1
