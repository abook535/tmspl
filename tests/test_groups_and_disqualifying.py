"""`any_of`, `all_of` and `disqualifying_call` in `requires`.

  requires:
    - any_of:
        - {required_call: t__ticket, result_checks: [{required_call_result_path: status, equals: approved}]}
        - {required_call: t__change, result_checks: [{required_call_result_path: state, equals: signed}]}
      note: needs an approved ticket or a signed change record
    - disqualifying_call: t__tests
      result_checks: [{disqualifying_call_result_path: status, equals: failed}]

`disqualifying_call` is the pair of `required_call`: it holds when NO result
in its scope meets its lines. The tool it names may be called freely; it is
the gated call that such a result disqualifies."""

import pytest
import yaml
from pydantic import ValidationError

from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.lint import lint_policy
from tmspl.model import Policy, RequireClause, version_id

BASE = """
classification: {default: gated}
loop_guard: {max_repeat_identical: 9}
patterns:
  - name: work
    steps:
      - {name: all, tools: ["t__*"], max_calls: 40}
"""
PASSED = "{required_call: t__tests, result_checks: [{required_call_result_path: status, equals: passed}]%s}"
FAILED = "{disqualifying_call: t__tests, result_checks: [{disqualifying_call_result_path: status, equals: failed}]%s}"
TICKET = "{required_call: t__ticket, result_checks: [{required_call_result_path: status, equals: approved}]}"
CHANGE = "{required_call: t__change, result_checks: [{required_call_result_path: state, equals: signed}]}"


def gate(*clauses: str, extra: str = "", tool: str = "t__deploy"):
    text = BASE + extra + f"rules:\n  {tool}:\n    requires:\n" + "".join(
        f"      - {c}\n" for c in clauses)
    g = Gate(Policy.model_validate(yaml.safe_load(text)), None, tools=UNCHECKED)
    sid = g.open_session("g", "r", g.policy_version)["gate_session_id"]
    return g, sid, CallContext(g.start_pattern(sid, "work", "r")["execution_id"], "r")


N = iter(range(10_000))


async def ran(g, ctx, tool, result=None):
    begun = g.begin_call(tool, {"n": next(N)}, ctx)
    assert begun.refusal is None, begun.refusal
    await g.finish_call(begun, succeeded(result or {}))


def refusal(g, ctx, tool="t__deploy"):
    return g.begin_call(tool, {"n": next(N)}, ctx).refusal


def allowed(g, ctx, tool="t__deploy") -> bool:
    return refusal(g, ctx, tool) is None


# ---- disqualifying_call --------------------------------------------------------------

@pytest.mark.parametrize("runs,deploy", [
    ([], True),                                   # nothing recorded disqualifies nothing
    (["passed"], True),
    (["failed"], False),
    (["passed", "failed"], False),
    (["failed", "passed"], False),                # a later pass does not erase it
    (["passed", "passed"], True),
    (["Failed"], True),                           # exact, as equals is
])
async def test_one_such_result_disqualifies_the_call(runs, deploy):
    g, _, ctx = gate(FAILED % "")
    for status in runs:
        await ran(g, ctx, "t__tests", {"status": status})
    assert allowed(g, ctx) is deploy


async def test_the_disqualifying_tool_itself_may_be_called_freely():
    g, _, ctx = gate(FAILED % "")
    for status in ("failed", "failed", "passed"):
        await ran(g, ctx, "t__tests", {"status": status})


async def test_with_no_lines_a_call_of_the_tool_at_all_disqualifies():
    g, _, ctx = gate("{disqualifying_call: t__freeze}")
    assert allowed(g, ctx)
    await ran(g, ctx, "t__other")
    assert allowed(g, ctx)
    await ran(g, ctx, "t__freeze")
    assert not allowed(g, ctx)


async def test_any_one_of_several_disqualifying_calls():
    g, _, ctx = gate("{disqualifying_calls: [t__freeze, t__halt]}")
    await ran(g, ctx, "t__halt")
    assert not allowed(g, ctx)


async def test_required_and_disqualifying_together_say_ran_and_none_failed():
    g, _, ctx = gate(PASSED % "", FAILED % "")
    assert refusal(g, ctx).facts["unmet"][0]["kind"] == "required"      # nothing ran
    await ran(g, ctx, "t__tests", {"status": "passed"})
    assert allowed(g, ctx)
    await ran(g, ctx, "t__tests", {"status": "failed"})
    out = refusal(g, ctx)
    assert [u["kind"] for u in out.facts["unmet"]] == ["disqualifying"]


MUTATING = "  t__fix: {mutating: true}\n"


async def test_since_the_last_change_only_later_results_disqualify():
    # the rule for the changing tool sits beside the gated one
    text = BASE + "rules:\n" + MUTATING + "  t__deploy:\n    requires:\n      - " + \
        FAILED % ", since: last_mutation" + "\n"
    g = Gate(Policy.model_validate(yaml.safe_load(text)), None, tools=UNCHECKED)
    sid = g.open_session("g", "r", g.policy_version)["gate_session_id"]
    ctx = CallContext(g.start_pattern(sid, "work", "r")["execution_id"], "r")
    await ran(g, ctx, "t__tests", {"status": "failed"})
    out = refusal(g, ctx)
    assert "It stops counting once a change is made after it" in out.message
    await ran(g, ctx, "t__fix")
    assert allowed(g, ctx)                        # the failure was before the fix
    await ran(g, ctx, "t__tests", {"status": "failed"})
    assert not allowed(g, ctx)


async def test_scope_decides_how_long_it_counts():
    g, sid, ctx = gate(FAILED % "")                               # this execution
    await ran(g, ctx, "t__tests", {"status": "failed"})
    out = refusal(g, ctx)
    assert "It counts until this execution ends" in out.message
    assert g.recount(ctx.execution_id, "done", "close", "r").ok
    fresh = CallContext(g.start_pattern(sid, "work", "r")["execution_id"], "r")
    assert allowed(g, fresh)                                      # a new execution starts clean

    g, sid, ctx = gate(FAILED % ", scope: session")
    await ran(g, ctx, "t__tests", {"status": "failed"})
    assert "closed for the rest of this session" in refusal(g, ctx).message
    assert g.recount(ctx.execution_id, "done", "close", "r").ok
    fresh = CallContext(g.start_pattern(sid, "work", "r")["execution_id"], "r")
    assert not allowed(g, fresh)


async def test_what_the_refusal_says():
    g, _, ctx = gate(FAILED % ", note: no test run may have failed")
    await ran(g, ctx, "t__tests", {"status": "failed"})
    out = refusal(g, ctx)
    assert out.code == "PREREQ_UNMET"
    assert ("t__deploy requires NO prior successful call of t__tests whose result has "
            "status == 'failed' (no test run may have failed)") in out.message
    assert "a result of t__tests that the policy says disqualifies this call was recorded" in out.message
    assert "Do not retry it as it stands" in out.facts["hint"]
    assert out.facts["unmet"][0]["tools"] == ["t__tests"]


async def test_a_collection_can_be_read():
    clause = ("{disqualifying_call: t__tests, one_entry_of: runs, result_checks: "
              "[{disqualifying_call_result_path: status, equals: failed}, "
              "{disqualifying_call_result_path: suite, equals: unit}]}")
    g, _, ctx = gate(clause)
    await ran(g, ctx, "t__tests", {"runs": [{"status": "failed", "suite": "ui"},
                                           {"status": "passed", "suite": "unit"}]})
    assert allowed(g, ctx)                        # no ONE entry is both
    await ran(g, ctx, "t__tests", {"runs": [{"status": "failed", "suite": "unit"}]})
    assert not allowed(g, ctx)


# ---- any_of and all_of ---------------------------------------------------------------------

EITHER = "{any_of: [%s, %s], note: needs an approved ticket or a signed change record}" % (TICKET, CHANGE)


@pytest.mark.parametrize("ticket,change,deploy", [
    (None, None, False), ("approved", None, True), (None, "signed", True),
    ("approved", "signed", True), ("open", "draft", False), ("open", "signed", True),
])
async def test_one_alternative_is_enough(ticket, change, deploy):
    g, _, ctx = gate(EITHER)
    if ticket:
        await ran(g, ctx, "t__ticket", {"status": ticket})
    if change:
        await ran(g, ctx, "t__change", {"state": change})
    assert allowed(g, ctx) is deploy


async def test_the_refusal_lists_each_alternative_and_why_it_does_not_hold():
    g, _, ctx = gate(EITHER)
    await ran(g, ctx, "t__ticket", {"status": "open"})
    out = refusal(g, ctx)
    assert "any one of: (1) a prior successful call of t__ticket" in out.message
    assert "or (2) a prior successful call of t__change" in out.message
    assert "(needs an approved ticket or a signed change record)" in out.message
    assert "none of the alternatives holds. (1) " in out.message and " (2) " in out.message
    [unmet] = out.facts["unmet"]
    assert unmet["kind"] == "any_of" and unmet["tools"] == ["t__ticket", "t__change"]
    assert "one of the alternatives listed has to hold" in out.facts["hint"]


async def test_a_branch_can_need_two_things():
    both = "{all_of: [%s, %s]}" % (TICKET, PASSED % "")
    g, _, ctx = gate("{any_of: [%s, %s]}" % (both, CHANGE))
    await ran(g, ctx, "t__ticket", {"status": "approved"})
    assert not allowed(g, ctx)                    # half of the first branch
    await ran(g, ctx, "t__tests", {"status": "passed"})
    assert allowed(g, ctx)
    g, _, ctx = gate("{any_of: [%s, %s]}" % (both, CHANGE))
    await ran(g, ctx, "t__change", {"state": "signed"})
    assert allowed(g, ctx)


async def test_all_of_says_which_of_its_entries_do_not_hold():
    g, _, ctx = gate("{all_of: [%s, %s]}" % (TICKET, CHANGE))
    await ran(g, ctx, "t__ticket", {"status": "approved"})
    out = refusal(g, ctx)
    detail = out.facts["unmet"][0]["detail"]
    assert "t__change" in detail and "t__ticket" not in detail


async def test_a_disqualifying_clause_can_be_an_alternative():
    """Deploy if the tests passed, or if nobody ran them and froze nothing."""
    g, _, ctx = gate("{any_of: [%s, {disqualifying_call: t__freeze}]}" % (PASSED % ""))
    assert allowed(g, ctx)
    await ran(g, ctx, "t__freeze")
    assert not allowed(g, ctx)
    await ran(g, ctx, "t__tests", {"status": "passed"})
    assert allowed(g, ctx)


async def test_each_entry_keeps_its_own_scope():
    session_wide = TICKET[:-1] + ", scope: session}"
    g, sid, ctx = gate("{any_of: [%s, %s]}" % (session_wide, CHANGE))
    await ran(g, ctx, "t__ticket", {"status": "approved"})
    await ran(g, ctx, "t__change", {"state": "signed"})
    assert g.recount(ctx.execution_id, "done", "close", "r").ok
    fresh = CallContext(g.start_pattern(sid, "work", "r")["execution_id"], "r")
    assert allowed(g, fresh)                      # the ticket was session-wide

    g, sid, ctx = gate("{any_of: [%s, %s]}" % (TICKET, CHANGE))
    await ran(g, ctx, "t__ticket", {"status": "approved"})
    assert g.recount(ctx.execution_id, "done", "close", "r").ok
    fresh = CallContext(g.start_pattern(sid, "work", "r")["execution_id"], "r")
    assert not allowed(g, fresh)


async def test_an_argument_can_be_bound_inside_a_group():
    seen = ("{required_call: t__status, arg_binding: "
            "[{required_call_result_path: name, gated_call_arg: service}]}")
    g, _, ctx = gate("{any_of: [%s, %s]}" % (seen, CHANGE))
    begun = g.begin_call("t__status", {"service": "api"}, ctx)
    await g.finish_call(begun, succeeded({"name": "api"}))
    assert g.begin_call("t__deploy", {"service": "api"}, ctx).refusal is None
    assert g.begin_call("t__deploy", {"service": "db"}, ctx).refusal is not None


async def test_a_tag_is_expanded_inside_a_group():
    text = BASE + "tags: {approvals: [t__ticket, t__change]}\nrules:\n  t__deploy:\n    requires:\n" \
        "      - {any_of: [{required_call: 'tag:approvals'}, {required_call: t__override}]}\n"
    pol = Policy.model_validate(yaml.safe_load(text))
    assert pol.rules["t__deploy"].requires[0].calls == ["t__ticket", "t__change", "t__override"]


# ---- in complete_when --------------------------------------------------------------------------

def test_a_stage_s_complete_when_takes_the_same_forms():
    text = BASE + """
superflows:
  - name: flow
    stages:
      - name: build
        patterns: [work]
        complete_when:
          - any_of:
              - {required_call: t__ticket}
              - {required_call: t__change}
          - {disqualifying_call: t__tests, result_checks: [{disqualifying_call_result_path: status, equals: failed}]}
"""
    pol = Policy.model_validate(yaml.safe_load(text))
    said = pol.superflows[0].stages[0].complete_when
    assert said[0].group[0] == "any_of" and said[1].disqualifying


# ---- as written ----------------------------------------------------------------------------------

def test_written_back_as_written():
    def back(text):
        return RequireClause.model_validate(yaml.safe_load(text)).model_dump()
    assert back(FAILED % "") == {
        "disqualifying_calls": ["t__tests"], "one_entry_of": None, "one_entry_of_result": False,
        "result_checks": [{"disqualifying_call_result_path": "status", "equals": "failed"}],
        "scope": "execution", "since": None, "note": None}
    group = back(EITHER)
    assert set(group) == {"any_of", "note"} and len(group["any_of"]) == 2
    assert "any_of" not in group["any_of"][0] and "disqualifying" not in group["any_of"][0]
    assert set(back("{all_of: [a, b]}")) == {"all_of"}
    # an ordinary clause dumps as it always did
    assert set(back(TICKET)) & {"any_of", "all_of", "disqualifying", "disqualifying_calls"} == set()
    # and what is written back loads to the same thing
    for text in (FAILED % "", EITHER, "{any_of: [a, {all_of: [b, {disqualifying_call: c}]}]}"):
        once = RequireClause.model_validate(yaml.safe_load(text))
        assert RequireClause.model_validate(once.model_dump()) == once


def test_the_two_kinds_of_clause_are_different_policies():
    def version(clause):
        return version_id(Policy.model_validate(yaml.safe_load(
            BASE + "rules:\n  t__deploy:\n    requires:\n      - " + clause + "\n")))
    assert len({version("{required_call: t__x}"), version("{disqualifying_call: t__x}"),
                version("{any_of: [t__x, t__y]}"), version("{all_of: [t__x, t__y]}"),
                version("{any_of: [t__y, t__x]}")}) == 5


def test_what_each_says_of_itself():
    def said(text):
        return RequireClause.model_validate(yaml.safe_load(text)).describe()
    assert said("{disqualifying_call: t__freeze}") == "NO prior successful call of t__freeze"
    assert said(FAILED % ", scope: session") == (
        "NO prior successful call of t__tests whose result has status == 'failed' "
        "(anywhere in this session)")
    assert said("{any_of: [a, b], note: why}") == (
        "any one of: (1) a prior successful call of a or (2) a prior successful call of b (why)")
    assert said("{all_of: [a, b]}") == (
        "all of: (1) a prior successful call of a and (2) a prior successful call of b")


# ---- what does not load ----------------------------------------------------------------------------

@pytest.mark.parametrize("clause,message", [
    ("{any_of: [a]}", "'any_of' needs at least two entries"),
    ("{any_of: []}", "'any_of' needs at least two entries"),
    ("{all_of: [a]}", "'all_of' needs at least two entries"),
    ("{any_of: [a, b], scope: session}", "beside it only 'note' is written, not 'scope'"),
    ("{any_of: [a, b], required_call: c}", "beside it only 'note' is written"),
    ("{any_of: [a, b], all_of: [c, d]}", "beside it only 'note' is written, not 'all_of'"),
    ("{any_of: [a, {any_of: [b, {any_of: [c, {any_of: [d, e]}]}]}]}", "nested 4 deep; the most is 3"),
    ("{disqualifying_call: a, required_call: b}", "and one of them only; for both, write two clauses"),
    ("{disqualifying_call: a, disqualifying_calls: [b]}", "and one of them only"),
    ("{disqualifying_call: a, min_count: 2}", "has no 'min_count': one such result is enough"),
    ("{disqualifying_call: a, any_result: true}", "has no 'any_result'"),
    ("{disqualifying_call: a, arg_binding: [{required_call_result_path: n, gated_call_arg: s}]}",
     "has no 'arg_binding'.*not written yet"),
    ("{disqualifying_call: a, result_checks: [{disqualifying_call_result_path: '{s}.x', equals: 1}]}",
     "takes no key from an argument"),
    ("{disqualifying_call: a, result_checks: [{required_call_result_path: s, equals: 1}]}",
     "is written 'disqualifying_call_result_path', not 'required_call_result_path'"),
    ("{required_call: a, result_checks: [{disqualifying_call_result_path: s, equals: 1}]}",
     "belongs to a clause written with 'disqualifying_call'"),
    ("{required_call: a, disqualifying: true}", "'disqualifying' is not written; write 'disqualifying_call"),
    ("{forbidden_call: a}", "forbidden_call"),
    ("{not: {required_call: a}}", "not"),
])
def test_what_does_not_load(clause, message):
    with pytest.raises(ValidationError, match=message):
        RequireClause.model_validate(yaml.safe_load(clause))


def test_three_levels_of_groups_load():
    RequireClause.model_validate(yaml.safe_load("{any_of: [a, {all_of: [b, {any_of: [c, d]}]}]}"))


def test_a_changing_tool_s_disqualifying_clause_must_say_how_recent():
    text = BASE + "rules:\n  t__deploy:\n    mutating: true\n    requires:\n      - " + FAILED % "" + "\n"
    with pytest.raises(ValidationError, match="without saying how recent it must be"):
        Policy.model_validate(yaml.safe_load(text))
    Policy.model_validate(yaml.safe_load(text.replace("]}", "], since: ever}")))


def test_an_argument_bound_twice_inside_all_of_is_still_refused():
    seen = "{required_call: t__s, arg_binding: [{required_call_result_path: name, gated_call_arg: service}]}"
    degraded = "{required_call: t__s, result_checks: [{required_call_result_path: health, equals: degraded}]}"
    text = BASE + "rules:\n  t__deploy:\n    requires:\n      - {any_of: [{all_of: [%s, %s]}, t__x]}\n" % (seen, degraded)
    with pytest.raises(ValidationError, match="two clauses on 't__s'"):
        Policy.model_validate(yaml.safe_load(text))
    # as alternatives they are two separate ways through, which is fine
    Policy.model_validate(yaml.safe_load(
        BASE + "rules:\n  t__deploy:\n    requires:\n      - {any_of: [%s, %s]}\n" % (seen, degraded)))


# ---- lint ---------------------------------------------------------------------------------------------

def lint(clause: str, tool: str = "t__deploy") -> list[str]:
    text = BASE.replace('tools: ["t__*"]', "tools: [t__tests, t__deploy]") + \
        f"rules:\n  {tool}:\n    requires:\n      - {clause}\n"
    return [f.message for f in lint_policy(Policy.model_validate(yaml.safe_load(text)))
            if f.code == "DISQUALIFYING_FOR_THE_SESSION"]


def test_a_disqualifying_clause_for_the_whole_session_is_warned_about():
    [message] = lint(FAILED % ", scope: session")
    assert "rule 't__deploy'" in message and "t__tests at session scope" in message
    assert "nothing the model does reopens it" in message
    [inside] = lint("{any_of: [t__other, %s]}" % (FAILED % ", scope: session"))
    assert "t__tests" in inside


@pytest.mark.parametrize("clause", [
    FAILED % "",                                              # this execution only
    FAILED % ", scope: cycle",
    PASSED % ", scope: session",                              # an ordinary requirement
    "{disqualifying_call: t__nobody_calls_this, scope: session}",
])
def test_nothing_is_said_where_the_path_can_reopen_or_was_never_open(clause):
    assert lint(clause) == []


def test_ran_and_none_failed_is_not_taken_for_two_readings_of_one_result():
    """An ordinary clause and a disqualifying one on the same call say
    different things on purpose; lint's "these two were probably meant of
    one result" is for two ordinary clauses."""
    text = BASE + "rules:\n  t__deploy:\n    requires:\n      - %s\n      - %s\n" % (
        PASSED % "", FAILED % "")
    found = [f.code for f in lint_policy(Policy.model_validate(yaml.safe_load(text)))]
    assert "CLAUSES_MAY_USE_DIFFERENT_RESULTS" not in found


def test_a_stage_condition_may_not_bind_an_argument_inside_a_group_either():
    seen = "{required_call: t__s, arg_binding: [{required_call_result_path: name, gated_call_arg: service}]}"
    text = BASE + """
superflows:
  - name: flow
    stages:
      - name: build
        patterns: [work]
        complete_when:
          - {any_of: [%s, t__x]}
""" % seen
    with pytest.raises(ValidationError, match="complete_when"):
        Policy.model_validate(yaml.safe_load(text))


SEEN = "{required_call: t__s, arg_binding: [{required_call_result_path: name, gated_call_arg: service}]}"
DEGRADED = "{required_call: t__s, result_checks: [{required_call_result_path: health, equals: degraded}]%s}"


def loads(*clauses: str) -> Policy:
    return Policy.model_validate(yaml.safe_load(
        BASE + "rules:\n  t__deploy:\n    requires:\n" + "".join(f"      - {c}\n" for c in clauses)))


def test_a_clause_outside_a_group_and_one_inside_it_hold_together():
    """`requires: [A, any_of: [B, C]]` is met by A with B or by A with C, so
    A and B are asked the same question two clauses in a list are."""
    with pytest.raises(ValidationError, match="two clauses on 't__s'"):
        loads(SEEN, "{any_of: [%s, t__x]}" % (DEGRADED % ""))
    with pytest.raises(ValidationError, match="two clauses on 't__s'"):
        loads("{any_of: [t__x, {all_of: [t__y, %s]}]}" % (DEGRADED % ""), SEEN)
    # said to be two results: loads, and the sibling is the one outside
    loads(SEEN, "{any_of: [%s, t__x]}" % (DEGRADED % ", any_result: true"))
    # with no sibling on any way through, 'any_result' has nothing to differ from
    with pytest.raises(ValidationError, match="no other clause on the same call"):
        loads("{any_of: [%s, t__x]}" % (DEGRADED % ", any_result: true"))


def test_lint_looks_for_two_readings_of_one_result_across_a_group():
    healthy = "{required_call: t__s, result_checks: [{required_call_result_path: region, equals: us}]}"
    found = [f for f in lint_policy(loads(healthy, "{any_of: [%s, t__x]}" % (DEGRADED % "")))
             if f.code == "CLAUSES_MAY_USE_DIFFERENT_RESULTS"]
    assert len(found) == 1
    # alternatives are not held together
    assert not [f for f in lint_policy(loads("{any_of: [%s, %s]}" % (healthy, DEGRADED % "")))
                if f.code == "CLAUSES_MAY_USE_DIFFERENT_RESULTS"]


def test_more_ways_through_than_anyone_can_check_do_not_load():
    group = "{any_of: [a, b, c, d]}"
    loads(*[group] * 4)                           # 256 ways
    with pytest.raises(ValidationError, match="more than 256 different ways"):
        loads(*[group] * 5)
