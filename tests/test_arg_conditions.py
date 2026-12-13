"""Conditions on a call's own arguments: `args` on a rule.

  rules:
    ops__scale:
      args:
        namespace: {one_of: [dev, staging], required: true}
        replicas:  {at_most: 10, note: more than ten needs a change request}

A condition looks at this call and nothing earlier. It is made when the
argument is SENT: an argument left out is refused only under
`required: true`. It holds wherever the tool is called."""

import json

import pytest
import yaml
from pydantic import ValidationError

from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.model import ArgCondition, Policy, ToolRule, version_id

BASE = """
classification: {default: gated}
loop_guard: {max_repeat_identical: 9}
approvals: {change: {}}
patterns:
  - name: work
    steps:
      - {name: all, tools: ["t__*"], max_calls: 30}
  - name: approved
    steps:
      - {name: act, tools: [t__scale, t__other], approval: change, max_calls: 4}
"""
SCALE = """  t__scale:
    args:
%s
"""


def _gate(rules: str, pattern: str = "work", extra: str = ""):
    gate = Gate(Policy.model_validate(yaml.safe_load(BASE + extra + "rules:\n" + rules)),
                None, tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, pattern, "r")["execution_id"]
    return gate, sid, CallContext(eid, "r")


def _args(*lines: str) -> str:
    return SCALE % "\n".join("      " + line for line in lines)


def _refusal(gate, ctx, tool, args):
    return gate.begin_call(tool, args, ctx).refusal


def _code(gate, ctx, tool, args):
    refusal = _refusal(gate, ctx, tool, args)
    return refusal.code if refusal else None


async def _ran(gate, ctx, tool, args, result=None):
    begun = gate.begin_call(tool, args, ctx)
    assert begun.refusal is None, begun.refusal
    return await gate.finish_call(begun, succeeded(result or {}))


# ---- a condition is made when the argument is sent ---------------------------------

BOTH = _args("namespace: {one_of: [dev, staging], required: true}",
             "replicas: {at_most: 10}",
             "reason: {required: true}")

# (the call's arguments, whether it is let through)
CALLS = [
    ({"namespace": "dev", "replicas": 4, "reason": "load"}, True),
    ({"namespace": "dev", "reason": "load"}, True),            # replicas left out: not required
    ({"namespace": "dev", "replicas": 10, "reason": "load"}, True),
    ({"namespace": "dev", "replicas": 50, "reason": "load"}, False),
    ({"namespace": "dev", "replicas": "4", "reason": "load"}, False),   # text is not a number
    ({"replicas": 4, "reason": "load"}, False),                # namespace is required
    ({"namespace": "prod", "replicas": 4, "reason": "load"}, False),
    ({"namespace": "dev", "replicas": 4}, False),              # reason is required
    ({"namespace": "dev", "replicas": 4, "reason": None}, True),   # sent, and null: it is there
    ({"namespace": None, "reason": "x"}, False),               # sent as null: not one of them
    ({"namespace": "dev", "reason": "x", "other": 99}, True),  # an argument with no condition
]


@pytest.mark.parametrize("args,allowed", CALLS, ids=[json.dumps(a) for a, _ in CALLS])
def test_a_call_is_judged_by_its_arguments(args, allowed):
    gate, _, ctx = _gate(BOTH)
    assert _code(gate, ctx, "t__scale", args) == (None if allowed else "ARG_CONDITION_UNMET")


def test_an_argument_that_must_not_be_sent():
    gate, _, ctx = _gate(_args("force: {exists: false}"))
    assert _code(gate, ctx, "t__scale", {"n": 1}) is None
    refusal = _refusal(gate, ctx, "t__scale", {"force": False})
    assert refusal.code == "ARG_CONDITION_UNMET"
    assert "asks that `force` is not sent" in refusal.message


@pytest.mark.parametrize("written,sent,allowed", [
    ("equals: dev", "dev", True), ("equals: dev", "Dev", False),
    ("soft_equals: dev", " DEV ", True),
    ("not_equals: prod", "dev", True), ("not_equals: prod", "prod", False),
    ("above: 0", 1, True), ("above: 0", 0, False),
    ("below: 5", 4, True), ("at_least: 2", 1, False),
    ("like: 'staging-*'", "staging-api", True), ("like: 'staging-*'", "prod-staging-api", False),
    ("matches_regex: '^SELECT '", "SELECT 1", True),
    ("matches_regex: '^SELECT '", "DROP x; SELECT 1", False),
    ("matches_regex: 'SELECT '", "DROP x; SELECT 1", True),     # no anchor: found anywhere
    ("has_item: ro", ["ro", "x"], True), ("has_item: ro", "ro", False),
    ("has_text: ok", "all ok", True),
    ("gte: 2", 2, True), ("lt: 2", 2, False),
])
def test_every_comparison_a_result_check_makes_is_made_on_an_argument(written, sent, allowed):
    gate, _, ctx = _gate(_args("v: {%s}" % written))
    assert _code(gate, ctx, "t__scale", {"v": sent}) == (None if allowed else "ARG_CONDITION_UNMET")


# ---- a path into an argument ---------------------------------------------------------

def test_a_condition_reads_inside_an_argument():
    gate, _, ctx = _gate(_args("target.namespace: {one_of: [dev], required: true}",
                               "target.replicas: {at_most: 3}"))
    assert _code(gate, ctx, "t__scale", {"target": {"namespace": "dev", "replicas": 3}}) is None
    assert _code(gate, ctx, "t__scale", {"target": {"namespace": "dev"}}) is None
    assert _code(gate, ctx, "t__scale", {"target": {"namespace": "prod"}}) == "ARG_CONDITION_UNMET"
    assert _code(gate, ctx, "t__scale", {"target": {"replicas": 1}}) == "ARG_CONDITION_UNMET"
    assert _code(gate, ctx, "t__scale", {}) == "ARG_CONDITION_UNMET"
    assert _code(gate, ctx, "t__scale", {"target": "dev"}) == "ARG_CONDITION_UNMET"


def test_a_list_where_one_value_is_expected_is_refused_not_skipped():
    """Otherwise a limit on `target.replicas` is passed by sending a list of
    targets, where the path finds nothing and the condition is skipped."""
    gate, _, ctx = _gate(_args("target.replicas: {at_most: 3}"))
    refusal = _refusal(gate, ctx, "t__scale", {"target": [{"replicas": 50}]})
    assert refusal.code == "ARG_CONDITION_UNMET"
    assert "holds a list on the way to `target.replicas`" in refusal.message


# ---- it holds wherever the tool is called -------------------------------------------

def test_every_rule_that_matches_the_tool_applies():
    rules = ("  t__scale:\n    args: {replicas: {at_most: 10}}\n"
             "  \"t__*\":\n    args: {namespace: {not_equals: prod}}\n")
    gate, _, ctx = _gate(rules)
    assert _code(gate, ctx, "t__scale", {"replicas": 4, "namespace": "dev"}) is None
    assert _code(gate, ctx, "t__scale", {"replicas": 40, "namespace": "dev"}) == "ARG_CONDITION_UNMET"
    assert _code(gate, ctx, "t__scale", {"replicas": 4, "namespace": "prod"}) == "ARG_CONDITION_UNMET"
    assert _code(gate, ctx, "t__other", {"replicas": 40, "namespace": "dev"}) is None
    assert _code(gate, ctx, "t__other", {"namespace": "prod"}) == "ARG_CONDITION_UNMET"
    refusal = _refusal(gate, ctx, "t__scale", {"replicas": 40, "namespace": "prod"})
    assert {(u["arg"], u["source"]["rule"]) for u in refusal.facts["unmet"]} == {
        ("replicas", "t__scale"), ("namespace", "t__*")}


def test_it_holds_in_a_plan_the_model_writes():
    extra = "adhoc_plans: {enabled: true}\n"
    gate = Gate(Policy.model_validate(yaml.safe_load(
        BASE + extra + "rules:\n" + _args("replicas: {at_most: 10}"))), None, tools=["t__scale"])
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    token = gate.plan_schema(sid)["plan_token"]
    eid = gate.submit_plan(sid, [{"tools": ["t__scale"]}], "r", "", None, token)["execution_id"]
    ctx = CallContext(eid, "r")
    assert _code(gate, ctx, "t__scale", {"replicas": 11}) == "ARG_CONDITION_UNMET"
    assert _code(gate, ctx, "t__scale", {"replicas": 10}) is None


# ---- what the refusal says -----------------------------------------------------------

def test_the_refusal_names_the_argument_the_condition_and_what_was_sent():
    gate, _, ctx = _gate(_args("replicas: {at_most: 10, note: more than ten needs a change request}"))
    refusal = _refusal(gate, ctx, "t__scale", {"replicas": 50})
    assert refusal.code == "ARG_CONDITION_UNMET"
    assert ("t__scale: the policy asks for `replicas` at most 10, and this call sent 50 "
            "(rule 't__scale'). more than ten needs a change request") in refusal.message
    assert refusal.facts["source"] == {"kind": "rule", "rule": "t__scale"}
    [unmet] = refusal.facts["unmet"]
    assert unmet["arg"] == "replicas" and unmet["requires"] == "`replicas` at most 10"
    assert unmet["note"] == "more than ten needs a change request"
    assert "no earlier call changes it" in refusal.facts["hint"]


def test_a_missing_required_argument_is_named():
    gate, _, ctx = _gate(BOTH)
    refusal = _refusal(gate, ctx, "t__scale", {"replicas": 4})
    assert ("this call has no `namespace` argument, and the policy requires one: "
            "`namespace` one of ['dev', 'staging'], and given") in refusal.message
    assert "and 1 more; see `unmet`" in refusal.message
    assert [u["arg"] for u in refusal.facts["unmet"]] == ["namespace", "reason"]
    assert "this call has no `reason` argument, and the policy requires one" == \
        refusal.facts["unmet"][1]["detail"]


def test_a_long_value_is_cut_in_the_refusal():
    gate, _, ctx = _gate(_args("query: {like: 'SELECT *'}"))
    refusal = _refusal(gate, ctx, "t__scale", {"query": "DROP " + "x" * 500})
    assert "DROP xxx" in refusal.message and "x" * 200 not in refusal.message


def test_a_refused_call_is_not_counted_and_the_next_one_goes_through():
    gate, sid, ctx = _gate(_args("replicas: {at_most: 10}") .replace(
        "    args:", "    max_calls_per_execution: 1\n    args:"))
    for _ in range(3):
        assert _code(gate, ctx, "t__scale", {"replicas": 50}) == "ARG_CONDITION_UNMET"
    assert _code(gate, ctx, "t__scale", {"replicas": 5}) is None


async def test_the_arguments_are_judged_before_the_requirements():
    """No earlier call makes a refused argument allowed, so the model is told
    about the argument first and not sent to make a call that will not help."""
    rules = ("  t__scale:\n    requires: [t__look]\n    args: {replicas: {at_most: 10}}\n")
    gate, _, ctx = _gate(rules)
    assert _code(gate, ctx, "t__scale", {"replicas": 50}) == "ARG_CONDITION_UNMET"
    assert _code(gate, ctx, "t__scale", {"replicas": 5}) == "PREREQ_UNMET"
    await _ran(gate, ctx, "t__look", {})
    assert _code(gate, ctx, "t__scale", {"replicas": 50}) == "ARG_CONDITION_UNMET"
    assert _code(gate, ctx, "t__scale", {"replicas": 5}) is None


# ---- a value is judged as the tool will receive it -----------------------------------

async def test_a_stand_in_is_judged_as_the_value_it_stands_for():
    rules = ("  t__lookup:\n    redact_result:\n"
             "      - {path: account, alias: acct, redeem_at: [t__pay.account]}\n"
             "  t__pay:\n    args: {account: {like: 'GB*', required: true}}\n")
    gate, _, ctx = _gate(rules)
    token = (await _ran(gate, ctx, "t__lookup", {"n": 1}, {"account": "GB-4471"})).result["account"]
    assert "GB" not in token
    assert _code(gate, ctx, "t__pay", {"account": token}) is None      # the token is not like GB*
    other = (await _ran(gate, ctx, "t__lookup", {"n": 2}, {"account": "US-9930-SECRET"})).result["account"]
    refusal = _refusal(gate, ctx, "t__pay", {"account": other})
    assert refusal.code == "ARG_CONDITION_UNMET"
    # the model is shown the stand-in it sent, never the value behind it
    assert other in refusal.message and "US-9930" not in str(refusal.facts) + refusal.message


async def test_an_injected_argument_is_judged_as_what_was_injected():
    rules = ("  t__vault: {redact_result: [region, key]}\n"
             "  t__charge:\n"
             "    inject_args: {region: {tools: [t__vault], path: region}}\n"
             "    args: {region: {one_of: [eu, uk]}, amount: {at_most: 100}}\n")
    gate, _, ctx = _gate(rules)
    await _ran(gate, ctx, "t__vault", {"n": 1}, {"region": "eu", "key": "k"})
    begun = gate.begin_call("t__charge", {"amount": 5, "region": "us"}, ctx)  # the model's is dropped
    assert begun.refusal is None and begun.arguments["region"] == "eu"
    await gate.finish_call(begun, succeeded({}))
    # the model's own arguments are still judged first
    assert _code(gate, ctx, "t__charge", {"amount": 500}) == "ARG_CONDITION_UNMET"
    await _ran(gate, ctx, "t__vault", {"n": 2}, {"region": "us-secret-region", "key": "k"})
    refusal = _refusal(gate, ctx, "t__charge", {"amount": 6})
    assert refusal.code == "ARG_CONDITION_UNMET"
    assert "the value stratigate supplies for it does not meet that" in refusal.message
    assert "us-secret-region" not in refusal.message + str(refusal.facts)


# ---- a call declared for approval ------------------------------------------------------

def test_a_declaration_that_breaks_a_condition_is_refused_before_anyone_is_asked():
    gate, _, ctx = _gate(_args("replicas: {at_most: 10}"), pattern="approved")
    reply = gate.declare_bundle(ctx.execution_id, [
        {"tool": "t__other", "args": {}},
        {"tool": "t__scale", "args": {"replicas": 50}}], "r")
    assert not reply.ok and reply.error.code == "ARG_CONDITION_UNMET"
    assert "t__scale cannot be declared with these arguments" in reply.error.message
    assert "this call sent 50" in reply.error.message
    assert reply.due == []                                       # nobody is asked
    # nothing was declared: the same block can be declared again, properly
    reply = gate.declare_bundle(ctx.execution_id, [
        {"tool": "t__scale", "args": {"replicas": 5}}], "r")
    assert reply.ok and len(reply.due) == 1


def test_a_required_argument_is_required_of_a_declaration():
    gate, _, ctx = _gate(_args("namespace: {required: true}"), pattern="approved")
    reply = gate.declare_bundle(ctx.execution_id, [{"tool": "t__scale", "args": {}}], "r")
    assert reply.error.code == "ARG_CONDITION_UNMET"
    assert "has no `namespace` argument" in reply.error.message


# ---- as written -------------------------------------------------------------------------

def test_a_condition_is_written_back_as_it_was_written():
    def back(written):
        return ArgCondition.model_validate(written).model_dump()
    assert back({"at_most": 10}) == {"at_most": 10}
    assert back({"lte": 10, "required": False}) == {"at_most": 10}
    assert back({"one_of": ["a"], "required": True}) == {"one_of": ["a"], "required": True}
    assert back({"required": True, "note": "why"}) == {"required": True, "note": "why"}
    assert back({"equals": None}) == {"equals": None}
    assert back({"exists": False}) == {"exists": False}


def test_what_changes_the_policy_s_version():
    def version(*lines):
        return version_id(Policy.model_validate(yaml.safe_load(BASE + "rules:\n" + _args(*lines))))
    same = version("replicas: {at_most: 10}")
    assert version("replicas: {lte: 10}") == same
    assert version("replicas: {at_most: 10, required: false}") == same
    assert len({same, version("replicas: {at_most: 11}"), version("replicas: {below: 10}"),
                version("replicas: {at_most: 10, required: true}"),
                version("replicas: {at_most: 10, note: x}"),
                version("replica: {at_most: 10}")}) == 6
    plain = version_id(Policy.model_validate(yaml.safe_load(BASE + "rules:\n  t__scale: {}\n")))
    assert plain != same


def test_what_a_condition_says_of_itself():
    def said(written):
        return ArgCondition.model_validate(written).describe("a")
    assert said({"at_most": 10}) == "`a` at most 10"
    assert said({"at_most": 10, "required": True}) == "`a` at most 10, and given"
    assert said({"required": True}) == "`a` given"
    assert said({"exists": False}) == "`a` not given"
    assert said({"equals": "x"}) == "`a` exactly 'x'"
    assert said({"soft_equals": "x"}) == "`a` 'x' (ignoring case and type)"
    assert said({"not_equals": "x"}) == "`a` not 'x'"
    assert said({"one_of": ["x", "y"]}) == "`a` one of ['x', 'y']"
    assert said({"gt": 1}) == "`a` above 1"
    assert said({"like": "x-*"}) == "`a` like 'x-*'"
    assert said({"matches_regex": "^x"}) == "`a` text matching the regex '^x'"
    assert said({"has_item": "x"}) == "`a` a list with the item 'x'"
    assert said({"has_text": "x"}) == "`a` text with 'x' in it"


# ---- what does not load -----------------------------------------------------------------

@pytest.mark.parametrize("line,message", [
    ("replicas: 10", "written as a mapping holding one comparison.*write \\{equals: 10\\}"),
    ("replicas: [1, 2]", "written as a mapping holding one comparison"),
    ("replicas: {}", "the condition asks nothing"),
    ("replicas: {note: why}", "the condition asks nothing"),
    ("replicas: {required: false}", "the condition asks nothing"),
    ("replicas: {exists: true}", "write 'required: true'"),
    ("replicas: {exists: false, required: true}", "must not be sent.*that it must"),
    ("replicas: {at_least: 1, at_most: 9}", "a line makes one comparison"),
    ("replicas: {at_most: ten}", "'at_most' compares numbers"),
    ("replicas: {matches_regex: '('}", "is not a regular expression"),
    ("replicas: {max: 10}", "max"),
    ("replicas: {at_most: 10, optional: true}", "optional"),
    ("'items.*.size': {at_most: 10}", "must name ONE value"),
    ("'{service}.size': {at_most: 10}", "must name ONE value"),
    ("'a..b': {at_most: 10}", "is not an argument's name"),
    ("'': {at_most: 10}", "is not an argument's name"),
])
def test_what_does_not_load(line, message):
    with pytest.raises(ValidationError, match=message):
        Policy.model_validate(yaml.safe_load(BASE + "rules:\n" + _args(line)))


def test_a_condition_on_an_argument_the_same_rule_hides_does_not_load():
    for key in ("token", "token.scope"):
        with pytest.raises(ValidationError, match="'token' is in 'hide_params'.*would check nothing"):
            ToolRule.model_validate({"hide_params": ["token"], "args": {key: {"equals": "x"}}})
    ToolRule.model_validate({"hide_params": ["token"], "args": {"tokens": {"equals": "x"}}})


def test_args_is_not_written_on_an_open_tool():
    with pytest.raises(ValidationError, match="args"):
        Policy.model_validate(yaml.safe_load(
            "classification: {default: gated, open: [t__read]}\n"
            "rules:\n  t__read: {args: {a: {equals: 1}}}\n"))


# ---- lint ---------------------------------------------------------------------------------

def _lint(rules: str) -> list[tuple[str, str, str]]:
    from tmspl.lint import lint_policy
    pol = Policy.model_validate(yaml.safe_load(BASE + "rules:\n" + rules))
    return [(f.severity, f.code, f.message) for f in lint_policy(pol)
            if f.code in ("ARG_CONDITION_ON_HIDDEN", "REGEX_NOT_ANCHORED")]


@pytest.mark.parametrize("pattern,anchored", [
    ("^SELECT .*$", True), ("SELECT .*", False), ("^SELECT", False), ("SELECT$", False),
    ("(?i)^select .*$", True), ("(?i)select", False),
    ("\\\\Adev-[a-z]+\\\\Z", True), ("^dev-[a-z]+\\\\Z", True),
    ("^cost\\\\$", False),                                  # an escaped $ is a dollar sign
    ("", False),
])
def test_a_regex_on_an_argument_that_is_not_anchored_is_warned_about(pattern, anchored):
    found = _lint("  t__scale:\n    args: {q: {matches_regex: \"%s\"}}\n" % pattern)
    assert [code for _, code, _ in found] == ([] if anchored else ["REGEX_NOT_ANCHORED"])
    if not anchored:
        severity, _, message = found[0]
        assert severity == "warning"
        assert "'q'" in message and "ANYWHERE in the value" in message


def test_the_regex_warning_is_for_arguments_only():
    """In a result check, "the text mentions a ticket" is the usual meaning."""
    assert _lint("  t__scale:\n    requires:\n      - required_call: t__look\n"
                 "        result_checks: [{required_call_result_path: s, matches_regex: abc}]\n") == []
    assert _lint("  t__scale:\n    args: {q: {like: 'abc*'}}\n") == []


@pytest.mark.parametrize("rules,hidden", [
    ("  t__scale: {args: {token: {equals: x}}}\n  \"t__*\": {hide_params: [token]}\n", True),
    ("  \"t__*\": {args: {token.scope: {equals: x}}}\n  t__scale: {hide_params: [token]}\n", True),
    ("  t__scale: {args: {token: {equals: x}}}\n  t__other: {hide_params: [token]}\n", False),
    ("  t__scale: {args: {tokens: {equals: x}}}\n  \"t__*\": {hide_params: [token]}\n", False),
    ("  t__scale: {args: {token: {equals: x}}}\n  \"u__*\": {hide_params: [token]}\n", False),
])
def test_a_condition_on_an_argument_another_rule_hides_is_an_error(rules, hidden):
    found = [(s, c) for s, c, _ in _lint(rules)]
    assert found == ([("error", "ARG_CONDITION_ON_HIDDEN")] if hidden else [])


async def test_a_required_injected_argument_is_looked_for_after_it_is_filled_in():
    """The model never sends it, so judged any earlier it would always be
    missing."""
    rules = ("  t__vault: {redact_result: [region]}\n"
             "  t__charge:\n"
             "    inject_args: {region: {tools: [t__vault], path: region}}\n"
             "    args: {region: {one_of: [eu, uk], required: true}}\n")
    gate, _, ctx = _gate(rules)
    await _ran(gate, ctx, "t__vault", {"n": 1}, {"region": "eu"})
    assert _code(gate, ctx, "t__charge", {"amount": 5}) is None
