"""`args` on a step, and how it sits with a rule's.

A step's condition holds for calls made in that step, beside whatever the
tool's rules ask. BOTH must hold: a step can narrow a rule and never widen
it. Where a step reaches outside a rule the author is told, by the engine
when the policy is put in force, by lint, and by the step as the model is
shown it. Where nothing could pass, the policy does not load."""

import pytest
import yaml
from pydantic import ValidationError

from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.lint import lint_policy
from tmspl.model import ArgCondition, Policy, arg_overlap, version_id

BASE = """
classification: {default: gated}
loop_guard: {max_repeat_identical: 9}
approvals: {change: {}}
patterns:
  - name: quick
    steps:
      - name: look
        tools: [t__look]
      - name: fix
        tools: [t__scale, t__restart]
        max_calls: 9
        args:
          t__scale: {replicas: %s}
  - name: free
    steps:
      - {name: all, tools: ["t__*"], max_calls: 9}
"""
RULE = "rules:\n  t__scale:\n    args: {replicas: %s}\n"


def policy(step: str, rule: str | None = None, text: str = BASE) -> Policy:
    return Policy.model_validate(yaml.safe_load(
        text % step + (RULE % rule if rule else "")))


def opened(pol: Policy, pattern: str = "quick"):
    gate = Gate(pol, None, tools=UNCHECKED)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, pattern, "r")["execution_id"]
    return gate, CallContext(eid, "r")


async def looked(pol: Policy):
    gate, ctx = opened(pol)
    begun = gate.begin_call("t__look", {}, ctx)
    await gate.finish_call(begun, succeeded({}))
    return gate, ctx


def code(gate, ctx, tool, args):
    refusal = gate.begin_call(tool, args, ctx).refusal
    return refusal.code if refusal else None


# ---- it holds in that step, and nowhere else ------------------------------------------

async def test_a_step_s_condition_holds_for_calls_made_in_that_step():
    pol = policy("{at_most: 4}")
    gate, ctx = await looked(pol)
    assert code(gate, ctx, "t__scale", {"replicas": 4}) is None
    refusal = gate.begin_call("t__scale", {"replicas": 8}, ctx).refusal
    assert refusal.code == "ARG_CONDITION_UNMET"
    assert "(step 2 (fix) of pattern 'quick')" in refusal.message
    assert refusal.facts["source"] == {"kind": "step", "pattern": "quick",
                                       "step": "fix", "index": 2}
    assert code(gate, ctx, "t__restart", {"replicas": 8}) is None      # another tool of the step
    # the same tool in another pattern is not held to it
    gate, ctx = opened(pol, "free")
    assert code(gate, ctx, "t__scale", {"replicas": 8}) is None


async def test_left_out_passes_unless_required_as_on_a_rule():
    gate, ctx = await looked(policy("{at_most: 4}"))
    assert code(gate, ctx, "t__scale", {}) is None
    gate, ctx = await looked(policy("{at_most: 4, required: true}"))
    assert code(gate, ctx, "t__scale", {}) == "ARG_CONDITION_UNMET"


# ---- both must hold ---------------------------------------------------------------------

# rule 1..10 would be two conditions; one bound each side is what is written
ROWS = [
    # rule,          step,           value, allowed, refused by
    ("{at_most: 10}", "{at_most: 4}", 3, True, None),
    ("{at_most: 10}", "{at_most: 4}", 8, False, "step"),          # narrower: the step
    ("{at_most: 10}", "{at_most: 4}", 50, False, "both"),
    ("{at_most: 10}", "{at_most: 50}", 8, True, None),
    ("{at_most: 10}", "{at_most: 50}", 30, False, "rule"),        # larger: the 50 never takes effect
    ("{at_most: 10}", "{at_least: 5}", 3, False, "step"),         # offset: only 5..10
    ("{at_most: 10}", "{at_least: 5}", 8, True, None),
    ("{at_most: 10}", "{at_least: 5}", 15, False, "rule"),
    ("{one_of: [1, 2, 3]}", "{one_of: [2, 3, 4]}", 2, True, None),
    ("{one_of: [1, 2, 3]}", "{one_of: [2, 3, 4]}", 1, False, "step"),
    ("{one_of: [1, 2, 3]}", "{one_of: [2, 3, 4]}", 4, False, "rule"),
]


@pytest.mark.parametrize("rule,step,value,allowed,by", ROWS)
async def test_a_call_has_to_meet_the_rule_and_the_step(rule, step, value, allowed, by):
    gate, ctx = await looked(policy(step, rule))
    refusal = gate.begin_call("t__scale", {"replicas": value}, ctx).refusal
    assert (refusal is None) is allowed
    if refusal is not None:
        kinds = {u["source"]["kind"] for u in refusal.facts["unmet"]}
        assert kinds == ({"rule", "step"} if by == "both" else {by})


async def test_a_refusal_by_the_rule_says_the_step_s_wider_limit_does_nothing():
    gate, ctx = await looked(policy("{at_most: 50}", "{at_most: 10}"))
    refusal = gate.begin_call("t__scale", {"replicas": 30}, ctx).refusal
    assert "this call sent 30. The step this call is in allows it; the rule does not, " \
           "and a step cannot widen a rule (rule 't__scale')" in refusal.message
    # not said when the step refused it too, or has nothing to say about the argument
    refusal = gate.begin_call("t__scale", {"replicas": 99}, ctx).refusal
    assert all("cannot widen" not in u["detail"] for u in refusal.facts["unmet"])
    gate, ctx = opened(policy("{at_most: 50}", "{at_most: 10}"), "free")
    refusal = gate.begin_call("t__scale", {"replicas": 30}, ctx).refusal
    assert "cannot widen" not in refusal.message


# ---- how two conditions sit together -------------------------------------------------------

def overlap(rule: str, step: str):
    return arg_overlap(ArgCondition.model_validate(yaml.safe_load(rule)),
                       ArgCondition.model_validate(yaml.safe_load(step)))


@pytest.mark.parametrize("rule,step,found", [
    ("{at_most: 10}", "{at_most: 4}", ("fine", None)),
    ("{at_most: 10}", "{at_most: 10}", ("fine", None)),
    ("{at_most: 10}", "{below: 10}", ("fine", None)),
    ("{below: 10}", "{at_most: 10}", ("wider", "below 10")),
    ("{at_most: 10}", "{at_most: 50}", ("wider", "at most 10")),
    ("{at_most: 10}", "{at_least: 5}", ("wider", "at least 5 and at most 10")),
    ("{at_most: 10}", "{above: 5}", ("wider", "above 5 and at most 10")),
    ("{at_least: 1}", "{below: 5}", ("wider", "at least 1 and below 5")),
    ("{at_least: 5}", "{at_least: 2}", ("wider", "at least 5")),
    ("{at_least: 5}", "{above: 5}", ("fine", None)),
    ("{at_most: 10}", "{at_least: 10}", ("wider", "at least 10 and at most 10")),
    ("{at_most: 10}", "{at_least: 20}", ("empty", None)),
    ("{at_most: 10}", "{above: 10}", ("empty", None)),
    ("{below: 10}", "{at_least: 10}", ("empty", None)),
    ("{one_of: [a, b, c]}", "{one_of: [a, b]}", ("fine", None)),
    ("{one_of: [a, b, c]}", "{equals: a}", ("fine", None)),
    ("{one_of: [a, b]}", "{one_of: [b, c]}", ("wider", "one of ['b']")),
    ("{one_of: [a, b]}", "{one_of: [c]}", ("empty", None)),
    ("{equals: a}", "{equals: b}", ("empty", None)),
    ("{equals: a}", "{one_of: [a, b]}", ("wider", "one of ['a']")),
    ("{one_of: [1]}", "{one_of: [true]}", ("empty", None)),           # true is not 1
    ("{at_most: 10}", "{one_of: [2, 4]}", ("fine", None)),
    ("{at_most: 10}", "{one_of: [2, 40]}", ("wider", "one of [2]")),
    ("{at_most: 10}", "{one_of: [40, x]}", ("empty", None)),          # text is not a number
    ("{at_most: 10}", "{equals: true}", ("empty", None)),
    ("{one_of: [2, 4, 40]}", "{at_most: 10}", ("wider", "one of [2, 4]")),
    ("{one_of: [40, x]}", "{at_most: 10}", ("empty", None)),
    ("{like: 'a-*'}", "{like: 'a-*'}", ("fine", None)),
    ("{like: 'a-*'}", "{like: 'a-b-*'}", ("unknown", None)),
    ("{at_most: 10}", "{matches_regex: '^[0-9]$'}", ("unknown", None)),
    ("{one_of: [a]}", "{not_equals: a}", ("unknown", None)),
    ("{at_most: 10}", "{required: true}", ("fine", None)),
    ("{required: true}", "{at_most: 4}", ("fine", None)),
    ("{exists: false}", "{exists: false}", ("fine", None)),
    ("{exists: false}", "{required: true}", ("empty", None)),
    ("{required: true}", "{exists: false}", ("empty", None)),
    ("{exists: false}", "{at_most: 4, required: true}", ("empty", None)),
    ("{exists: false}", "{at_most: 4}", ("unknown", None)),
])
def test_how_a_step_s_condition_sits_with_a_rule_s(rule, step, found):
    assert overlap(rule, step) == found


# ---- the author is told ----------------------------------------------------------------------

WIDER = ("rule 't__scale' asks for `replicas` at most 10 wherever t__scale is called, and "
         "'quick' step 'fix' asks for `replicas` at least 5. Both must hold, so in that step "
         "only `replicas` at least 5 and at most 10 can pass. A step cannot widen a rule: to "
         "allow more, change the rule")


def test_the_engine_says_so_when_the_policy_is_put_in_force():
    pol = policy("{at_least: 5}", "{at_most: 10}")
    gate = Gate(policy("{at_most: 4}", "{at_most: 10}"), None, tools=UNCHECKED)
    out = gate.operator.load_policy(pol)
    assert out["warnings"] == ["quick/fix: " + WIDER]
    # a step that only narrows is not worth a word
    out = gate.operator.load_policy(policy("{at_most: 3}", "{at_most: 10}"))
    assert "warnings" not in out


def test_lint_says_the_same():
    found = [(f.severity, f.code, f.message) for f in lint_policy(policy("{at_least: 5}", "{at_most: 10}"))
             if f.code == "STEP_ARGS_BESIDE_RULE"]
    assert found == [("warning", "STEP_ARGS_BESIDE_RULE", WIDER)]
    assert not [f for f in lint_policy(policy("{at_most: 4}", "{at_most: 10}"))
                if f.code == "STEP_ARGS_BESIDE_RULE"]


def test_the_step_shows_it_to_the_model():
    pol = policy("{at_least: 5}", "{at_most: 10}")
    shown = pol.patterns[0].steps[1].render(1)
    assert shown["args"] == {"t__scale": ["`replicas` at least 5"]}
    assert shown["args_warnings"] == [WIDER]
    assert "both hold" in shown["args_note"]
    plain = policy("{at_most: 4}", "{at_most: 10}").patterns[0].steps[1].render(1)
    assert "args_warnings" not in plain and plain["args"] == {"t__scale": ["`replicas` at most 4"]}
    assert "args" not in pol.patterns[0].steps[0].render(0)


def test_where_the_two_cannot_be_compared_it_says_only_that_both_apply():
    pol = policy("{like: '1*'}", "{at_most: 10}")
    [(where, text)] = pol.step_arg_findings()
    assert where == "quick/fix"
    assert "Both must hold: a value has to meet each of them. A step cannot widen a rule" in text
    assert "only" not in text


def test_a_wildcard_rule_is_compared_too():
    text = BASE % "{at_most: 50}" + "rules:\n  \"t__s*\":\n    args: {replicas: {at_most: 10}}\n"
    [(_, said)] = Policy.model_validate(yaml.safe_load(text)).step_arg_findings()
    assert "rule 't__s*' asks for" in said and "only `replicas` at most 10 can pass" in said
    other = BASE % "{at_most: 50}" + "rules:\n  t__restart:\n    args: {replicas: {at_most: 10}}\n"
    assert Policy.model_validate(yaml.safe_load(other)).step_arg_findings() == []
    another_arg = BASE % "{at_most: 50}" + "rules:\n  t__scale:\n    args: {size: {at_most: 10}}\n"
    assert Policy.model_validate(yaml.safe_load(another_arg)).step_arg_findings() == []


def test_where_nothing_could_pass_the_policy_does_not_load():
    with pytest.raises(ValidationError, match="No value meets both, so no call of t__scale "
                                              "could be made in that step"):
        policy("{at_least: 20}", "{at_most: 10}")
    with pytest.raises(ValidationError, match="No value meets both"):
        policy("{one_of: [a]}", "{one_of: [b]}")


# ---- a call declared for approval -------------------------------------------------------------

APPROVED = BASE.replace("        max_calls: 9\n", "        max_calls: 9\n        approval: change\n")


async def test_a_declaration_is_held_to_the_step_it_would_run_in():
    gate, ctx = await looked(policy("{at_most: 4}", "{at_most: 10}", APPROVED))
    reply = gate.declare_bundle(ctx.execution_id, [{"tool": "t__scale", "args": {"replicas": 8}}], "r")
    assert reply.error.code == "ARG_CONDITION_UNMET"
    assert "(step 2 (fix) of pattern 'quick')" in reply.error.message
    reply = gate.declare_bundle(ctx.execution_id, [{"tool": "t__scale", "args": {"replicas": 4}}], "r")
    assert reply.ok


# ---- as written, and what does not load -------------------------------------------------------

def test_a_step_without_args_is_written_back_as_before():
    pol = policy("{at_most: 4}")
    dumped = pol.model_dump()["patterns"]
    assert "args" not in dumped[0]["steps"][0] and "args" not in dumped[1]["steps"][0]
    assert dumped[0]["steps"][1]["args"] == {"t__scale": {"replicas": {"at_most": 4}}}
    assert version_id(policy("{lte: 4}")) == version_id(pol)
    assert version_id(policy("{at_most: 5}")) != version_id(pol)


@pytest.mark.parametrize("args,message", [
    ("{t__other: {a: {at_most: 1}}}", "'args' names 't__other', which is not a tool of the step"),
    ("{t__scale: {}}", "asks nothing of it"),
    ("{t__scale: {replicas: 4}}", "written as a mapping holding one comparison"),
    ("{t__scale: {'a.*': {at_most: 1}}}", "must name ONE value"),
    ("{replicas: {at_most: 4}}", "replicas"),                # keyed by tool first
    ("{'tag:x': {a: {at_most: 1}}}", "a tag is not written here"),
])
def test_what_does_not_load(args, message):
    text = BASE.replace("          t__scale: {replicas: %s}\n", "") \
               .replace("        args:\n", "        args: %s\n" % args.replace("%", "%%"))
    with pytest.raises(ValidationError, match=message):
        Policy.model_validate(yaml.safe_load(text))


def test_a_wildcard_key_takes_in_the_step_s_tools_it_matches():
    text = BASE.replace("          t__scale: {replicas: %s}\n", "          \"t__s*\": {replicas: {at_most: 4}}\n")
    pol = Policy.model_validate(yaml.safe_load(text))
    assert [a for a, _ in pol.patterns[0].steps[1].arg_conditions("t__scale")] == ["replicas"]
    assert pol.patterns[0].steps[1].arg_conditions("t__restart") == []


def test_a_condition_on_an_argument_a_rule_hides_does_not_load():
    with pytest.raises(ValidationError, match="rule 't__scale' hides 'replicas'"):
        Policy.model_validate(yaml.safe_load(
            BASE % "{at_most: 4}" + "rules:\n  t__scale: {hide_params: [replicas]}\n"))


def test_a_loop_step_and_a_plan_step_state_no_args():
    from tmspl.model import StepDef
    with pytest.raises(ValidationError, match="a loop step makes none"):
        StepDef.model_validate({"loop": {"patterns": ["p"]}, "args": {"t": {"a": {"at_most": 1}}}})
    pol = Policy.model_validate(yaml.safe_load(
        "classification: {default: gated}\nadhoc_plans: {enabled: true}\npatterns: []\n"))
    gate = Gate(pol, None, tools=["t__scale"])
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    token = gate.plan_schema(sid)["plan_token"]
    reply = gate.submit_plan(sid, [{"tools": ["t__scale"], "args": {"t__scale": {"n": {"at_most": 1}}}}],
                             "r", "", None, token)
    assert not reply.ok and "states its own `args`; a plan may not" in str(reply.error.facts) + reply.error.message


def test_an_unanchored_regex_on_a_step_is_warned_about_too():
    found = [f.message for f in lint_policy(policy("{matches_regex: 'abc'}"))
             if f.code == "REGEX_NOT_ANCHORED"]
    assert len(found) == 1 and "'quick' step 'fix', t__scale" in found[0]


# ---- beside everything else a step can say -----------------------------------------------------

BESIDE = """
classification: {default: gated}
loop_guard: {max_repeat_identical: 9}
approvals: {change: {}}
outbound: {allowlist: ["https://checks.test"]}
http_checks:
  ready: {url: "https://checks.test/verify", expect: {path: verdict, equals: pass}}
patterns:
  - name: work
    steps:
      - {name: look, tools: [t__look], max_calls: 3}
      - %s
      - {name: after, tools: [t__after], min_calls: 0}
"""
ARGS = "args: {t__scale: {replicas: {at_most: 4}}}"
SEEN = "{required_call: t__look, arg_binding: [{required_call_result_path: name, gated_call_arg: service}]}"


@pytest.mark.parametrize("step", [
    "{name: fix, tools: [t__scale], %s}",
    "{name: fix, tools: [t__scale, t__restart], max_calls: 1, %s}",              # max equal to min
    "{name: fix, tools: [t__scale], min_calls: 0, %s}",
    "{name: fix, tools: [t__scale], min_calls: 1, max_calls: 2, %s}",
    "{name: fix, tools: [t__scale], min_calls: 2, %s}",
    "{name: fix, tools: ['t__s*'], %s}",                                           # a wildcard
    "{name: fix, tools: [t__scale], requires: [t__look], %s}",
    "{name: fix, tools: [t__scale], requires: [%s], %%s}" % SEEN,
    "{name: fix, tools: [t__scale], requires: [t__look, {required_call: t__look, min_count: 1}], %s}",
    "{name: fix, tools: [t__scale], requires: [t__look, %s], %%s}" % SEEN,
    "{name: fix, tools: [t__scale, {tool: t__probe, stays_callable: true}], %s}",
    "{name: fix, tools: [t__scale], http_check: ready, %s}",
], ids=["alone", "max-equal-to-min", "min-zero", "min-one", "min-two", "wildcard", "requires",
        "requires-binding", "two-requires", "two-requires-binding", "stays-callable", "http-check"])
async def test_a_step_condition_holds_beside_whatever_else_the_step_says(step):
    pol = Policy.model_validate(yaml.safe_load(BESIDE % (step % ARGS)))
    gate, ctx = opened(pol, "work")
    begun = gate.begin_call("t__look", {}, ctx)
    await gate.finish_call(begun, succeeded({"name": "api"}))
    assert code(gate, ctx, "t__scale", {"service": "api", "replicas": 9}) == "ARG_CONDITION_UNMET"
    assert code(gate, ctx, "t__scale", {"service": "api", "replicas": 3}) is None


@pytest.mark.parametrize("where", ["step", "rule"])
async def test_a_step_condition_is_asked_of_a_declared_call_under_an_approval(where):
    step = "{name: fix, tools: [t__scale], %s%s}" % (
        "approval: change, " if where == "step" else "", ARGS)
    text = BESIDE % step + ("rules:\n  t__scale: {approval: change}\n" if where == "rule" else "")
    gate, ctx = opened(Policy.model_validate(yaml.safe_load(text)), "work")
    begun = gate.begin_call("t__look", {}, ctx)
    await gate.finish_call(begun, succeeded({}))

    def declared(replicas):
        return gate.declare_bundle(ctx.execution_id, [
            {"tool": "t__scale", "args": {"replicas": replicas}}], "r")

    refused = declared(9)
    assert not refused.ok and refused.error.code == "ARG_CONDITION_UNMET"
    bundle = declared(3)
    assert bundle.ok
    # once approved, the call runs in the step, as declared
    gate.report_approval(bundle["bundle_id"], True, by="sam")
    assert code(gate, ctx, "t__scale", {"replicas": 3}) is None
