"""How a requires clause is written: conditions on an earlier result go under
`return:`, and `arg_to_match_return` names the argument of the gated call that
must match a returned value."""

import pytest
from pydantic import ValidationError

from chart_bench import Bench
from tmspl.load import parse_policy_text
from tmspl.model import Policy, fingerprint

INSPECT, RESTART = "ops__inspect", "ops__restart"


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


MATCH = "{tool: ops__inspect, return: {path: service}, arg_to_match_return: service}"
DEGRADED = "{tool: ops__inspect, return: {path: health, equals: degraded}}"


async def test_a_return_condition_and_an_argument_match_are_both_enforced():
    bench = Bench(policy(MATCH, DEGRADED))
    eid = bench.start("work")
    held = await bench.refused(eid, RESTART, "PREREQ_UNMET", service="billing")
    assert len(held.facts["unmet"]) == 2
    await bench.call(eid, INSPECT, {"service": "billing", "health": "ok"})
    [entry] = (await bench.refused(eid, RESTART, "PREREQ_UNMET",
                                   service="billing")).facts["unmet"]
    assert "health == 'degraded'" in entry["requires"]
    await bench.call(eid, INSPECT, {"service": "search", "health": "degraded"}, n=1)
    # an argument no result returned
    [entry] = (await bench.refused(eid, RESTART, "PREREQ_UNMET",
                                   service="payments")).facts["unmet"]
    assert "argument 'service'" in entry["requires"]
    await bench.call(eid, RESTART, service="billing")


async def test_the_argument_and_the_returned_path_may_have_different_names():
    bench = Bench(policy('{tool: ops__inspect, return: {path: "services.*.name"}, '
                         "arg_to_match_return: service}"))
    eid = bench.start("work")
    await bench.call(eid, INSPECT, {"services": [{"name": "billing"}, {"name": "search"}]},
                     group="alpha")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="alpha")   # sent, not returned
    await bench.call(eid, RESTART, service="search")


@pytest.mark.parametrize("clause", [
    "{tool: ops__inspect, path: health}",
    "{tool: ops__inspect, return: {path: health}, equals: degraded}",
    "{tool: ops__inspect, return: {path: labels}, contains: reviewed}",
], ids=["path", "equals", "contains"])
def test_a_result_key_written_beside_return_is_refused_and_told_where_it_goes(clause):
    with pytest.raises(ValidationError) as refused:
        parse_policy_text(policy(clause))
    message = str(refused.value)
    assert "'path', 'equals' and 'contains' go under 'return:'" in message
    assert "arg_to_match_return: <argument name>" in message


@pytest.mark.parametrize("clause", [
    "{tool: ops__inspect, return: {path: service}, arg: service}",
    "{tool: ops__inspect, bind: service}",
    "{tool: ops__inspect, returns: {path: service}}",
], ids=["arg", "bind", "returns"])
def test_keys_that_are_not_part_of_a_clause_are_refused(clause):
    with pytest.raises(ValidationError):
        parse_policy_text(policy(clause))


def test_an_argument_match_needs_a_return_path():
    with pytest.raises(ValidationError, match="also needs 'return:' with a 'path'"):
        parse_policy_text(policy("{tool: ops__inspect, arg_to_match_return: service}"))


@pytest.mark.parametrize("extra,named", [
    ("return: {path: service, equals: billing}", "'return.equals'"),
    ("return: {path: service, contains: bill}", "'return.contains'"),
    ("return: {path: service}, min_count: 2", "'min_count: 2'"),
    ("return: {path: service, equals: billing}, min_count: 3",
     "'return.equals' and 'min_count: 3'"),
], ids=["equals", "contains", "min_count", "two of them"])
def test_an_argument_match_with_a_second_requirement_does_not_load(extra, named):
    clause = "{tool: ops__inspect, %s, arg_to_match_return: service}" % extra
    with pytest.raises(ValidationError) as refused:
        parse_policy_text(policy(clause))
    message = str(refused.value)
    assert f"sets 'arg_to_match_return' together with {named}." in message
    assert "would not be checked" in message and "Write two clauses" in message
    # the two clauses the message asks for do load
    parse_policy_text(policy(MATCH, DEGRADED))


def test_a_policy_written_back_out_keeps_the_return_spelling():
    loaded, _ = parse_policy_text(policy(MATCH, DEGRADED))
    saved = loaded.model_dump(mode="json")
    match, degraded = saved["rules"][RESTART]["requires"]
    assert match["return"] == {"path": "service", "equals": None, "contains": None}
    assert match["arg_to_match_return"] == "service" and "returns" not in match
    assert degraded["return"]["equals"] == "degraded"
    again = Policy.model_validate(saved)
    assert fingerprint(again) == fingerprint(loaded)
