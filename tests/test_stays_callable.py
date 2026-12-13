"""A tool that stays callable after its step has passed.

Steps only move forward, so a reading taken in an earlier step cannot be
taken again, and under `since: last_mutation` a second change could never
be allowed. Where a step lists a tool, the entry may say it stays callable:

    tools: [{tool: ops__get_status, stays_callable: true}]

Such a call moves nothing, counts toward no step, and needs no declaring
under a later step's approval. It is still evidence, and still subject to
its own rule, to the requires of the step that lists it and to the loop
and repeat limits."""

import pytest
import yaml
from pydantic import ValidationError

from chart_bench import Bench
from tmspl.load import parse_policy_text
from tmspl.model import StepDef

STATUS, RESTART, PING = "ops__get_status", "ops__restart", "ops__ping"
KEPT = "{tool: ops__get_status, stays_callable: true}"

RULES = """
rules:
  ops__restart:
    mutating: true%s
    requires:
      - required_call: ops__get_status
        arg_binding: [{required_call_result_path: name, gated_call_arg: service}]
        result_checks: [{required_call_result_path: health, equals: degraded}]
        since: last_mutation
"""
# where the approval is named: on the acting step, on a block, on the rule
SHAPES = {
    "step": ("      - {name: act, tools: [ops__restart], approval: change, max_calls: 3}\n", ""),
    "block": ("      - approved_by: change\n        steps:\n"
              "          - {name: act, tools: [ops__restart], max_calls: 3}\n", ""),
    "rule": ("      - {name: act, tools: [ops__restart], max_calls: 3}\n",
             "\n    approval: change"),
}


def policy(shape: str = "step", look: str = KEPT, before: str = "", extra: str = "") -> str:
    act, on_rule = SHAPES[shape]
    return f"""
approvals:
  change: {{}}
{extra}patterns:
  - name: fix
    steps:
{before}      - name: look
        tools: [{look}]
        max_calls: 4
{act}""" + RULES % on_rule


def degraded(name: str) -> dict:
    return {"name": name, "health": "degraded"}


async def approved(text: str, *services: str):
    """Each service read once and found degraded; a restart of each declared
    and approved."""
    bench = Bench(text)
    eid = bench.start("fix")
    for name in services:
        await bench.call(eid, STATUS, degraded(name), service=name)
    reply = bench.gate.declare_bundle(
        eid, [{"tool": RESTART, "args": {"service": name}} for name in services], "r")
    assert reply.ok, reply.error
    bench.gate.report_approval(reply["bundle_id"], True, "sam", "")
    return bench, eid, reply


# ---- the plan's table, wherever the approval is named -------------------------

@pytest.mark.parametrize("shape", list(SHAPES))
async def test_a_fresh_reading_can_be_taken_between_approved_changes(shape):
    bench, eid, _ = await approved(policy(shape), "api", "web")     # rows 1 to 3
    await bench.call(eid, RESTART, service="api")                   # 4
    # 5: the reading of web is older than the restart of api
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="web")
    # 6: allowed, though `look` has passed and nothing declared it
    await bench.call(eid, STATUS, degraded("web"), service="web")
    await bench.call(eid, RESTART, service="web")                   # 7


@pytest.mark.parametrize("shape", list(SHAPES))
async def test_without_the_key_the_second_change_can_never_run(shape):
    bench, eid, _ = await approved(policy(shape, look=STATUS), "api", "web")
    await bench.call(eid, RESTART, service="api")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="web")
    await bench.refused(eid, STATUS, "STEP_PASSED", service="web")


async def test_a_new_reading_that_is_healthy_still_refuses_the_change():
    bench, eid, _ = await approved(policy(), "api", "web")
    await bench.call(eid, RESTART, service="api")
    await bench.call(eid, STATUS, {"name": "web", "health": "healthy"}, service="web")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="web")


# ---- what a kept call does and does not do --------------------------------------

async def test_it_counts_toward_no_step_and_moves_nothing():
    text = policy().replace("max_calls: 4", "max_calls: 1").replace(
        "max_calls: 3}", "max_calls: 2}")
    bench, eid, _ = await approved(text, "api")
    await bench.call(eid, RESTART, service="api")
    # `look` allowed one call and had it; `act` allows two and has had one
    for n in range(3):
        await bench.call(eid, STATUS, degraded("api"), service="api", n=n)
    # ... and the pattern is where it was: a tool of `look` that was not
    # kept is still behind it
    await bench.refused(eid, "ops__ping", "NOT_IN_PATTERN")


async def test_it_is_not_callable_before_its_step_is_reached():
    """Stays callable, not always callable: the order of the pattern still
    means something."""
    bench = Bench(policy(before="      - {name: first, tools: [ops__ping]}\n"))
    eid = bench.start("fix")
    await bench.refused(eid, STATUS, "STEP_UNMET", service="api")
    await bench.call(eid, PING)
    await bench.call(eid, STATUS, degraded("api"), service="api")


async def test_nothing_is_let_through_while_an_approval_is_awaited():
    text = policy().replace("      - {name: act,",
                            "      - {name: mid, tools: [ops__ping]}\n      - {name: act,")
    bench = Bench(text)
    eid = bench.start("fix")
    await bench.call(eid, STATUS, degraded("api"), service="api")
    await bench.call(eid, PING)                       # `look` has passed
    await bench.call(eid, STATUS, degraded("web"), service="web")   # kept, and free
    reply = bench.gate.declare_bundle(
        eid, [{"tool": RESTART, "args": {"service": "api"}}], "r")
    await bench.refused(eid, STATUS, "BUNDLE_UNAPPROVED", service="db")
    bench.gate.report_approval(reply["bundle_id"], True, "sam", "")
    await bench.call(eid, RESTART, service="api")
    await bench.call(eid, STATUS, degraded("db"), service="db")


async def test_the_approver_is_told_what_can_be_called_without_approval():
    _, _, reply = await approved(policy(), "api")
    [request] = reply.due
    assert request.arguments["callable_without_approval"] == [STATUS]
    _, _, reply = await approved(policy(look=STATUS), "api")
    assert reply.due[0].arguments["callable_without_approval"] == []


async def test_a_step_can_keep_one_of_its_tools_and_not_another():
    bench, eid, _ = await approved(policy(look=f"{KEPT}, ops__ping"), "api")
    await bench.call(eid, RESTART, service="api")
    await bench.refused(eid, PING, "STEP_PASSED")
    await bench.call(eid, STATUS, degraded("api"), service="api")


async def test_it_is_still_subject_to_its_own_rule_and_the_limits():
    extra = "loop_guard: {max_calls_per_execution: 6}\n"
    text = policy(extra=extra) + "  ops__get_status: {max_calls_per_session: 4}\n"
    bench, eid, _ = await approved(text, "api")
    await bench.call(eid, RESTART, service="api")
    await bench.call(eid, STATUS, degraded("api"), service="api")       # looked again
    # the same call again, with no change in between, is a repeat
    await bench.refused(eid, STATUS, "REPEAT_CALL", service="api")
    await bench.call(eid, STATUS, degraded("b"), service="b")
    await bench.call(eid, STATUS, degraded("c"), service="c")
    await bench.refused(eid, STATUS, "RULE_LIMIT", service="d")          # 4 a session
    bench = Bench(policy(extra="loop_guard: {max_calls_per_execution: 3}\n"))
    eid = bench.start("fix")
    await bench.call(eid, STATUS, degraded("api"), service="api")
    reply = bench.gate.declare_bundle(
        eid, [{"tool": RESTART, "args": {"service": "api"}}], "r")
    bench.gate.report_approval(reply["bundle_id"], True, "sam", "")
    await bench.call(eid, RESTART, service="api")
    await bench.call(eid, STATUS, degraded("web"), service="web")
    await bench.refused(eid, STATUS, "LOOP_BUDGET", service="x")


async def test_it_is_still_subject_to_the_requires_of_the_step_that_lists_it():
    text = policy(before="      - {name: first, tools: [ops__list]}\n").replace(
        "        max_calls: 4\n",
        "        max_calls: 4\n        requires:\n"
        "          - {required_call: ops__list, arg_binding: "
        "[{required_call_result_path: \"names.*\", gated_call_arg: service}]}\n")
    bench = Bench(text)
    eid = bench.start("fix")
    await bench.call(eid, "ops__list", {"names": ["api", "web"]})
    await bench.call(eid, STATUS, degraded("api"), service="api")
    reply = bench.gate.declare_bundle(
        eid, [{"tool": RESTART, "args": {"service": "api"}}], "r")
    bench.gate.report_approval(reply["bundle_id"], True, "sam", "")
    await bench.call(eid, RESTART, service="api")
    refusal = await bench.refused(eid, STATUS, "PREREQ_UNMET", service="other")
    assert refusal.facts["source"]["step"] == "look"
    await bench.call(eid, STATUS, degraded("web"), service="web")


async def test_a_later_step_that_lists_the_tool_takes_the_call_as_usual():
    """`verify` wants a status call of its own. It gets it: a kept call is
    used only where the pattern would otherwise stop the call."""
    text = policy("rule").replace(
        RULES % SHAPES["rule"][1],
        "      - {name: verify, tools: [ops__get_status]}\n" + RULES % SHAPES["rule"][1])
    bench, eid, _ = await approved(text, "api")
    await bench.call(eid, RESTART, service="api")
    await bench.call(eid, STATUS, degraded("api"), service="api")   # taken by `verify`
    await bench.refused(eid, RESTART, "STEP_PASSED", service="api")
    assert bench.recount(eid, "close").ok


BOTH = policy().replace("{name: act, tools: [ops__restart], approval: change",
                        "{name: act, tools: [ops__get_status, ops__restart], approval: change")


async def test_listed_in_the_approved_step_too_it_needs_no_declaring():
    """The acting step lists the reading as well. Undeclared, a call of it
    would be refused there; kept by an earlier step, it is let through."""
    bench, eid, _ = await approved(BOTH, "api", "web")
    await bench.call(eid, RESTART, service="api")
    await bench.call(eid, STATUS, degraded("web"), service="web")
    await bench.call(eid, RESTART, service="web")
    # without the key, the same call is refused for not being declared
    bench, eid, _ = await approved(BOTH.replace(KEPT, STATUS), "api", "web")
    await bench.call(eid, RESTART, service="api")
    await bench.refused(eid, STATUS, "NOT_IN_BUNDLE", service="web")


async def test_a_declared_call_of_a_kept_tool_runs_as_declared():
    """Declaring the reading is still allowed. Then it is an approved call
    of the step: it runs with the arguments that were approved."""
    bench = Bench(BOTH)
    eid = bench.start("fix")
    await bench.call(eid, STATUS, degraded("api"), service="api")
    reply = bench.gate.declare_bundle(eid, [
        {"tool": RESTART, "args": {"service": "api"}},
        {"tool": STATUS, "args": {"service": "api", "after": True}}], "r")
    bench.gate.report_approval(reply["bundle_id"], True, "sam", "")
    await bench.call(eid, RESTART, service="api")
    # sent with other arguments; run with the declared ones
    await bench.runs(eid, STATUS, {"service": "web"}, {"service": "api", "after": True},
                     degraded("api"))
    # the declared call is used up; from here the tool is a kept call again
    await bench.call(eid, STATUS, degraded("web"), service="web")


async def test_it_stays_callable_from_the_first_step_that_marks_it():
    text = policy(before=f"      - {{name: early, tools: [{KEPT}]}}\n", look="ops__ping")
    bench = Bench(text)
    eid = bench.start("fix")
    await bench.call(eid, STATUS, degraded("api"), service="api")
    await bench.call(eid, PING)                                     # now at `look`
    await bench.call(eid, STATUS, degraded("web"), service="web")   # `early` has passed


async def test_it_lasts_for_its_own_execution_and_no_further():
    """Inside a loop and under a superflow the meaning is the same: from the
    point its step is first reached, to the end of THAT execution."""
    text = f"""
patterns:
  - name: outer
    steps:
      - {{name: look, tools: [{KEPT}]}}
      - {{loop: {{patterns: [inner]}}, min_calls: 0}}
      - {{name: after, tools: [ops__ping], min_calls: 0}}
  - {{name: inner, steps: [{{tools: [ops__ping]}}]}}
"""
    bench = Bench(text)
    outer = bench.start("outer")
    await bench.call(outer, STATUS, {}, service="api")
    inner = bench.start("inner", parent=outer)
    await bench.refused(inner, STATUS, "NOT_IN_PATTERN", service="web")   # not the child's
    await bench.call(inner, PING)
    bench.recount(inner, "close")
    await bench.call(outer, PING)                                   # now at `after`
    await bench.call(outer, STATUS, {}, service="web")              # still the parent's
    bench.recount(outer, "close")
    again = bench.start("outer")
    await bench.call(again, STATUS, {}, service="web")              # its own step, afresh


# ---- how it is written -----------------------------------------------------------

def _step(text: str) -> StepDef:
    return StepDef.model_validate(yaml.safe_load(text))


def test_an_entry_is_a_name_or_an_object_and_is_written_back_as_written():
    step = _step(f"{{tools: [ops__ping, {KEPT}, {{tool: ops__list}}]}}")
    assert step.tools == ["ops__ping", STATUS, "ops__list"]
    assert step.keeps(STATUS) and not step.keeps("ops__ping") and not step.keeps("ops__list")
    dumped = step.model_dump()
    assert dumped["tools"] == ["ops__ping", {"tool": STATUS, "stays_callable": True},
                               "ops__list"]
    assert "stays_callable" not in dumped
    assert StepDef.model_validate(dumped) == step
    assert step.render(0)["stays_callable"] == [STATUS]
    plain = _step("{tools: [ops__ping]}")
    assert plain.model_dump()["tools"] == ["ops__ping"]
    assert "stays_callable" not in plain.render(0)


def test_an_entry_takes_a_tag_and_a_wildcard():
    text = policy(look='{tool: "tag:reads", stays_callable: true}',
                  extra='tags: {reads: [ops__get_status, "ops__list_*"]}\n')
    step = parse_policy_text(text)[0].pattern("fix").steps[0]
    assert step.tools == [STATUS, "ops__list_*"] == step.stays_callable
    assert step.keeps("ops__list_alerts")


@pytest.mark.parametrize("text,message", [
    # only a tool that changes nothing
    (policy(look="{tool: ops__restart, stays_callable: true}"), "a rule says it is\\s+mutating"),
    (policy(look='{tool: "ops__re*", stays_callable: true}'), "mutating"),
    # not on a rule: a rule tightens, it never loosens
    (policy() + "  ops__get_status: {stays_callable: true}\n",
     "not written on a rule.*never loosens"),
    # beside the tool, nowhere else
    (policy().replace("        max_calls: 4\n",
                      "        max_calls: 4\n        stays_callable: [ops__get_status]\n"),
     "beside the tool it is about"),
    (policy(look="{tool: ops__get_status, stays_callable: yes please}"), "true or false"),
    (policy(look="{tool: ops__get_status, keep: true}"), "an entry of 'tools' is"),
    (policy(look="{stays_callable: true}"), "an entry of 'tools' is"),
], ids=["mutating", "mutating by wildcard", "on a rule", "as a step key", "not a flag",
        "another key", "no tool"])
def test_what_does_not_load(text, message):
    with pytest.raises(ValidationError, match=f"(?s){message}"):
        parse_policy_text(text)


def test_a_plan_a_model_submits_may_not_keep_a_tool_callable():
    bench = Bench(policy() + "adhoc_plans: {enabled: true}\n")
    for tools in ([{"tool": STATUS, "stays_callable": True}], [STATUS]):
        reply = bench.try_plan([{"tools": tools}, {"tools": [PING]}])
        if isinstance(tools[0], dict):
            assert not reply.ok and "a plan may not" in str(reply.error)
        else:
            assert reply.ok, reply.error


# ---- lint: a pattern the model cannot complete -----------------------------------

def codes(text: str) -> list[str]:
    return [f.code for f in parse_policy_text(text)[1]]


REACH = "FRESH_EVIDENCE_OUT_OF_REACH"


@pytest.mark.parametrize("shape", list(SHAPES))
def test_lint_flags_a_repeated_change_with_no_way_to_read_again(shape):
    """`act` may restart three times, each needs a fresh reading, and the
    reading is a tool of `look` alone."""
    findings = parse_policy_text(policy(shape, look=STATUS))[1]
    [found] = [f for f in findings if f.code == REACH]
    assert found.severity == "warning"
    assert "stays_callable: true" in found.message and "'fix' step 'act'" in found.message
    assert REACH not in codes(policy(shape))          # kept by `look`: reachable


def test_lint_is_quiet_where_the_reading_can_be_taken():
    both = "{name: act, tools: [ops__get_status, ops__restart], "
    # listed in the acting step, which is under no approval
    assert REACH not in codes(policy("rule", look=STATUS).replace(
        "{name: act, tools: [ops__restart], ", both))
    # listed in the acting step, but that step is under an approval
    assert REACH in codes(policy("step", look=STATUS).replace(
        "{name: act, tools: [ops__restart], ", both))
    # only one change can be made
    assert REACH not in codes(policy(look=STATUS).replace("max_calls: 3", "max_calls: 1"))
    # one reading is enough
    assert REACH not in codes(policy(look=STATUS).replace("since: last_mutation",
                                                          "since: ever"))


GROUPED = """
mutation_groups:
  service: {observed_by: [ops__get_status], mutated_by: [ops__restart]}
"""


def test_lint_flags_a_changing_tool_left_out_of_every_group():
    text = policy() + "  ops__scale: {mutating: true}\n"
    assert "MUTATING_TOOL_IN_NO_GROUP" not in codes(text)          # no groups at all
    [found] = [f for f in parse_policy_text(text + GROUPED)[1]
               if f.code == "MUTATING_TOOL_IN_NO_GROUP"]
    assert "'ops__scale'" in found.message and found.severity == "warning"
    assert "MUTATING_TOOL_IN_NO_GROUP" not in codes(policy() + GROUPED)


# ---- a kept tool beside the other things a step can say ---------------------------
# Three steps covering the pairs of `stays_callable` with a step's tools,
# call counts, requires, http_check and approvals. Each is the second step
# of a pattern; a call is let through at it, and the step is written back
# as it was written.

SEED = {"group": "g"}
SEEDED = "{required_call: ops__seed}"
OTHER_SEED = "{required_call: ops__seed, result_checks: [{required_call_result_path: group}]}"
BOUND = ("{required_call: ops__seed, arg_binding: "
         "[{required_call_result_path: group, gated_call_arg: group}]}")
HEAD = """
approvals: {change: {}}
outbound: {allowlist: ["https://c.test"]}
http_checks:
  ready: {url: "https://c.test/v", expect: {path: verdict, equals: pass}}
"""
STEPS = {
    "a wildcard, optional, one requirement, checked": (
        '{tools: [{tool: "ops__get_*", stays_callable: true}], min_calls: 0, '
        f"requires: [{SEEDED}], http_check: ready}}", "", False),
    "two calls, two requirements, under an approval": (
        f"{{tools: [{KEPT}], min_calls: 2, requires: [{SEEDED}, {OTHER_SEED}], "
        "approval: change}", "", True),
    "one call, a binding, approval by rule": (
        f"{{tools: [{KEPT}], min_calls: 1, requires: [{SEEDED}, {BOUND}]}}",
        "rules:\n  ops__get_status: {approval: change}\n", True),
}


@pytest.mark.parametrize("step,rules,declared", list(STEPS.values()), ids=list(STEPS))
async def test_a_kept_tool_beside_what_else_a_step_says(step, rules, declared):
    text = HEAD + f"""patterns:
  - name: work
    steps:
      - {{tools: [ops__seed]}}
      - {step}
      - {{tools: [ops__ping], min_calls: 0}}
""" + rules
    bench = Bench(text)
    written = bench.policy.pattern("work").steps[1]
    assert written.stays_callable and StepDef.model_validate(written.model_dump()) == written
    eid = bench.start("work")
    await bench.call(eid, "ops__seed", SEED)
    if declared:
        reply = bench.gate.declare_bundle(
            eid, [{"tool": STATUS, "args": {"group": "g"}}], "r")
        assert reply.ok, reply.error
        bench.gate.report_approval(reply["bundle_id"], True, "sam", "")
    await bench.call(eid, STATUS, {"ok": True}, group="g")


async def test_a_kept_call_made_early_does_not_use_up_a_declared_one():
    """`act` then `verify` are one approved block, and the reading `look`
    keeps is also the tool of `verify`. Called while `act` still needs a
    call, it is a kept call: it runs as sent, and the declared verify is
    still to come."""
    text = f"""
approvals: {{change: {{}}}}
patterns:
  - name: fix
    steps:
      - {{name: look, tools: [{KEPT}]}}
      - approved_by: change
        steps:
          - {{name: act, tools: [ops__restart], min_calls: 2}}
          - {{name: verify, tools: [ops__get_status]}}
"""
    bench = Bench(text)
    eid = bench.start("fix")
    await bench.call(eid, STATUS, degraded("api"), service="api")
    reply = bench.gate.declare_bundle(eid, [
        {"tool": RESTART, "args": {"service": "api"}},
        {"tool": RESTART, "args": {"service": "web"}},
        {"tool": STATUS, "args": {"service": "api", "after": True}}], "r")
    assert reply.ok, reply.error
    bench.gate.report_approval(reply["bundle_id"], True, "sam", "")
    await bench.call(eid, RESTART, service="api")
    # between the restarts: `verify` cannot take it yet, so it is a kept call
    await bench.runs(eid, STATUS, {"service": "web"}, {"service": "web"}, degraded("web"))
    await bench.call(eid, RESTART, service="web")
    # the declared verify was not used up: it runs, with what was approved
    await bench.runs(eid, STATUS, {"service": "api"}, {"service": "api", "after": True},
                     degraded("api"))
    assert bench.recount(eid, "close").ok
