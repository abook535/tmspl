"""How a requires clause is written.

A clause names two calls: the REQUIRED call, the earlier one whose recorded
result is the evidence, and the GATED call, the one asking for permission.
`arg_binding` ties an argument of the gated call to that result;
`result_checks` compares the result with a value written in the policy.
Every line of both must hold on the SAME result."""

import pytest
from pydantic import ValidationError

from chart_bench import Bench
from tmspl.lint import lint_policy
from tmspl.load import parse_policy_text
from tmspl.model import Policy, RequireClause, fingerprint

INSPECT, RESTART = "ops__inspect", "ops__restart"
BILLING = {"name": "billing", "health": "healthy", "region": "us"}
SEARCH = {"name": "search", "health": "degraded", "region": "us"}


def policy(*clauses: str) -> str:
    return """
patterns:
  - name: work
    steps:
      - {tools: [ops__inspect, ops__restart], min_calls: 0}
rules:
  ops__restart:
    requires:
""" + "".join(f"      - {clause}\n" for clause in clauses)


NAMED = "{required_call_result_path: name, gated_call_arg: service}"
DEGRADED = "{required_call_result_path: health, equals: degraded}"
IN_US = "{required_call_result_path: region, equals: us}"

ONE_CLAUSE = ("{required_call: ops__inspect, arg_binding: [%s], "
              "result_checks: [%s]}" % (NAMED, DEGRADED))
BINDS = "{required_call: ops__inspect, arg_binding: [%s]}" % NAMED
CHECKS = "{required_call: ops__inspect, result_checks: [%s]}" % DEGRADED


async def seen_both(text: str):
    """A bench on which billing was seen healthy and search degraded."""
    bench = Bench(text)
    eid = bench.start("work")
    await bench.call(eid, INSPECT, BILLING, service="billing")
    await bench.call(eid, INSPECT, SEARCH, service="search")
    return bench, eid


# ---- every line is judged on the same result ---------------------------------

async def test_two_facts_cannot_be_taken_from_two_results():
    """The hole this plan closes: billing was seen, and SOMETHING was seen
    degraded, but billing was not seen degraded."""
    bench, eid = await seen_both(policy(ONE_CLAUSE))
    [entry] = (await bench.refused(eid, RESTART, "PREREQ_UNMET",
                                   service="billing")).facts["unmet"]
    assert "argument 'service'" in entry["requires"]
    assert "health == 'degraded'" in entry["requires"]
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="checkout")
    await bench.call(eid, RESTART, service="search")


async def test_the_refusal_says_which_lines_held_and_repeats_no_recorded_value():
    bench, eid = await seen_both(policy(ONE_CLAUSE))
    [entry] = (await bench.refused(eid, RESTART, "PREREQ_UNMET",
                                   service="billing")).facts["unmet"]
    detail = entry["detail"]
    assert "0 result(s)" in detail and "SAME result" in detail
    # each line held on one result, though no result met both
    assert "name is this call's 'service'" in detail and "1 result(s)" in detail
    # what the caller sent and what the policy wrote; never what was recorded
    assert "billing" in detail and "degraded" in detail
    assert "healthy" not in detail and "search" not in detail


async def test_several_binding_lines_tie_several_arguments_to_one_result():
    clause = ("{required_call: ops__inspect, arg_binding: ["
              "{required_call_result_path: id, gated_call_arg: volume}, "
              "{required_call_result_path: namespace, gated_call_arg: namespace}]}")
    bench = Bench(policy(clause))
    eid = bench.start("work")
    await bench.call(eid, INSPECT, {"id": "vol-1", "namespace": "staging"}, n=1)
    await bench.call(eid, INSPECT, {"id": "vol-2", "namespace": "prod"}, n=2)
    # vol-1 is real and prod is real, but no one result says vol-1 is in prod
    await bench.refused(eid, RESTART, "PREREQ_UNMET", volume="vol-1",
                        namespace="prod")
    await bench.call(eid, RESTART, volume="vol-1", namespace="staging")


async def test_min_count_counts_the_results_on_which_every_line_holds():
    clause = ("{required_call: ops__inspect, min_count: 2, arg_binding: [%s], "
              "result_checks: [%s]}" % (NAMED, DEGRADED))
    bench, eid = await seen_both(policy(clause))
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="search")
    await bench.call(eid, INSPECT, SEARCH, service="search", again=True)
    await bench.call(eid, RESTART, service="search")


async def test_a_gated_call_without_the_bound_argument_is_refused():
    bench, eid = await seen_both(policy(ONE_CLAUSE))
    [entry] = (await bench.refused(eid, RESTART, "PREREQ_UNMET")).facts["unmet"]
    assert "no 'service' argument to bind" in entry["detail"]


async def test_the_argument_and_the_path_may_have_different_names():
    bench = Bench(policy('{required_call: ops__inspect, arg_binding: '
                         '[{required_call_result_path: "services.*.name", '
                         "gated_call_arg: service}]}"))
    eid = bench.start("work")
    await bench.call(eid, INSPECT, {"services": [{"name": "billing"}, {"name": "search"}]},
                     group="alpha")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="alpha")   # sent, not returned
    await bench.call(eid, RESTART, service="search")


async def test_soft_on_a_binding_line_ignores_case_and_type():
    soft = ("{required_call: ops__inspect, arg_binding: [{required_call_result_path: "
            "name, gated_call_arg: service, soft: true}]}")
    bench, eid = await seen_both(policy(soft))
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="checkout")
    await bench.call(eid, RESTART, service="Billing")
    exact, eid = await seen_both(policy(BINDS))
    await exact.refused(eid, RESTART, "PREREQ_UNMET", service="Billing")


def test_a_wildcard_is_refused_in_a_clause_with_more_than_one_line():
    clause = ('{required_call: ops__inspect, arg_binding: [{required_call_result_path: '
              '"items.*.name", gated_call_arg: service}], result_checks: '
              '[{required_call_result_path: "items.*.health", equals: degraded}]}')
    with pytest.raises(ValidationError, match="more than one line may not use"):
        parse_policy_text(policy(clause))


# ---- the same call in two clauses --------------------------------------------

@pytest.mark.parametrize("clauses", [
    (BINDS, CHECKS),
    (CHECKS, BINDS),
    (ONE_CLAUSE, "{required_call: ops__inspect, result_checks: [%s]}" % IN_US),
    (BINDS, "{required_call: ops__inspect, arg_binding: "
            "[{required_call_result_path: region, gated_call_arg: region}]}"),
], ids=["binds then checks", "checks then binds", "a full clause and a check",
        "two bindings"])
def test_two_clauses_on_one_call_do_not_load_when_one_binds(clauses):
    with pytest.raises(ValidationError) as refused:
        parse_policy_text(policy(*clauses))
    message = str(refused.value)
    assert "two clauses on 'ops__inspect'" in message
    assert "two DIFFERENT results" in message
    assert "ONE clause" in message and "any_result: true" in message


async def test_any_result_says_two_results_are_meant_and_allows_it():
    marked = CHECKS[:-1] + ", any_result: true}"
    bench, eid = await seen_both(policy(BINDS, marked))
    # billing was seen; search, another result, is degraded
    await bench.call(eid, RESTART, service="billing")
    [entry] = (await bench.refused(eid, RESTART, "PREREQ_UNMET",
                                   service="checkout")).facts["unmet"]
    assert "argument 'service'" in entry["requires"]


def test_any_result_with_no_other_clause_on_the_call_does_not_load():
    with pytest.raises(ValidationError, match="no other clause on the same call"):
        parse_policy_text(policy(CHECKS[:-1] + ", any_result: true}"))


def test_two_clauses_that_only_check_values_load_with_a_warning():
    other = "{required_call: ops__inspect, result_checks: [%s]}" % IN_US
    loaded, _ = parse_policy_text(policy(CHECKS, other))
    [finding] = [f for f in lint_policy(loaded)
                 if f.code == "CLAUSES_MAY_USE_DIFFERENT_RESULTS"]
    assert finding.severity == "warning" and "any_result: true" in finding.message
    # saying two results are meant answers the warning
    loaded, _ = parse_policy_text(policy(CHECKS, other[:-1] + ", any_result: true}"))
    assert not [f for f in lint_policy(loaded)
                if f.code == "CLAUSES_MAY_USE_DIFFERENT_RESULTS"]


@pytest.mark.parametrize("clauses", [
    ("ops__inspect", ONE_CLAUSE),                              # "it was called"
    (BINDS, "{required_call: ops__survey, result_checks: [%s]}" % DEGRADED),
    (BINDS, CHECKS[:-1] + ", scope: session}"),                # another scope
], ids=["the bare form", "another call", "another scope"])
def test_what_is_not_two_clauses_on_one_call(clauses):
    parse_policy_text(policy(*clauses))


# ---- how it is written -------------------------------------------------------

def test_a_section_takes_one_line_or_a_list_of_lines():
    one = RequireClause.model_validate({
        "required_call": INSPECT,
        "arg_binding": {"required_call_result_path": "name",
                        "gated_call_arg": "service"},
        "result_checks": {"required_call_result_path": "health",
                          "equals": "degraded"}})
    many = RequireClause.model_validate({
        "required_calls": [INSPECT],
        "arg_binding": [{"required_call_result_path": "name",
                         "gated_call_arg": "service"}],
        "result_checks": [{"required_call_result_path": "health",
                           "equals": "degraded"}]})
    assert one == many and one.model_dump() == many.model_dump()


@pytest.mark.parametrize("clause,told", [
    ("{tool: ops__inspect}", "'tool' is now 'required_call'"),
    ("{tools: [ops__inspect]}", "'tools' is now 'required_calls'"),
    ("{tags: [reads]}", "the separate 'tags' key is gone"),
    ("{required_call: ops__inspect, return: {path: health}}",
     "'return' is now 'result_checks'"),
    ("{required_call: ops__inspect, arg_to_match_return: service}",
     "'arg_to_match_return' is now a line of 'arg_binding'"),
    ("{required_call: ops__inspect, soft_match: true}", "'soft_match' is now 'soft: true'"),
    ("{prev_call: ops__inspect}", "the key is 'required_call'"),
    ("{prereq_call: ops__inspect}", "the key is 'required_call'"),
    ("{needs_call: ops__inspect}", "the key is 'required_call'"),
], ids=["tool", "tools", "tags", "return", "arg_to_match_return", "soft_match",
        "prev_call", "prereq_call", "needs_call"])
def test_an_old_or_guessed_key_is_refused_with_what_to_write(clause, told):
    with pytest.raises(ValidationError) as refused:
        parse_policy_text(policy(clause))
    message = str(refused.value)
    assert told in message
    # and the shape of a clause, so the writer need not look it up
    assert "arg_binding:" in message and "result_checks:" in message


@pytest.mark.parametrize("clause", [
    "{required_call: ops__inspect, path: health}",
    "{required_call: ops__inspect, result_path: health}",
    "{required_call: ops__inspect, required_call_result_path: health}",
    "{required_call: ops__inspect, result_checks: [%s], equals: degraded}" % DEGRADED,
    "{required_call: ops__inspect, gated_call_arg: service}",
], ids=["path", "result_path", "the path key", "equals", "gated_call_arg"])
def test_a_line_s_key_written_beside_the_call_is_refused_and_told_where_it_goes(clause):
    with pytest.raises(ValidationError) as refused:
        parse_policy_text(policy(clause))
    message = str(refused.value)
    assert "cannot sit beside 'required_call'" in message
    assert "a line of 'result_checks'" in message and "a line of 'arg_binding'" in message


@pytest.mark.parametrize("line", ["{path: health}", "{result_path: health}"])
def test_a_shortened_path_key_on_a_line_is_refused_with_the_key_to_write(line):
    clause = "{required_call: ops__inspect, result_checks: [%s]}" % line
    with pytest.raises(ValidationError, match="the key is 'required_call_result_path'"):
        parse_policy_text(policy(clause))


@pytest.mark.parametrize("clause", [
    "{required_call: ops__inspect, arg: service}",
    "{required_call: ops__inspect, bind: service}",
    "{required_call: ops__inspect, returns: {path: service}}",
    "{required_call: ops__inspect, required_calls: [ops__survey]}",
    "{result_checks: [%s]}" % DEGRADED,
    "{required_call: ops__inspect, arg_binding: [{gated_call_arg: service}]}",
    "{required_call: ops__inspect, arg_binding: [{required_call_result_path: name}]}",
    "{required_call: ops__inspect, arg_binding: [{required_call_result_path: name, "
    "gated_call_arg: service, equals: billing}]}",
    "{required_call: ops__inspect, result_checks: [{required_call_result_path: name, "
    "gated_call_arg: service}]}",
], ids=["arg", "bind", "returns", "one call and several", "no call", "no path",
        "no argument", "a comparison on a binding line", "an argument on a check line"])
def test_what_is_not_a_clause_is_refused(clause):
    with pytest.raises(ValidationError):
        parse_policy_text(policy(clause))


def test_a_policy_written_back_out_loads_to_the_same_thing():
    loaded, _ = parse_policy_text(policy(ONE_CLAUSE))
    saved = loaded.model_dump(mode="json")
    [clause] = saved["rules"][RESTART]["requires"]
    assert clause["required_calls"] == [INSPECT]
    assert clause["arg_binding"] == [{"required_call_result_path": "name",
                                      "gated_call_arg": "service", "soft": False}]
    assert clause["result_checks"][0]["equals"] == "degraded"
    again = Policy.model_validate(saved)
    assert fingerprint(again) == fingerprint(loaded)


# ---- where there is no gated call --------------------------------------------

STAGED = """
patterns:
  - {name: look, steps: [{tools: [ops__inspect]}]}
superflows:
  - name: round
    stages:
      - name: one
        patterns: [look]
        complete_when:
          - %s
"""


def test_a_clause_with_result_checks_is_at_home_in_complete_when():
    parse_policy_text(STAGED % CHECKS)


def test_arg_binding_is_refused_in_complete_when():
    with pytest.raises(ValidationError, match="no gated\\s+call"):
        parse_policy_text(STAGED % BINDS)
