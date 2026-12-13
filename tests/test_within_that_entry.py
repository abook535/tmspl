"""A collection inside each entry of a collection.

The data is nested, so the clause is nested the same way. Each level names
its collection and has its own lines, read inside that level's entry; the
level below is judged only inside the entry the level above matched. Three
levels of collection in all; a fourth does not load."""

import pytest
from pydantic import ValidationError

from chart_bench import Bench
from tmspl.load import parse_policy_text
from tmspl.model import RequireClause

LIST, RESTART = "ops__list_clusters", "ops__restart_service"

CLUSTERS = {"clusters": [
    {"name": "east", "region": "us", "services": [
        {"name": "billing", "health": "healthy"},
        {"name": "search", "health": "degraded"}]},
    {"name": "west", "region": "eu", "services": [
        {"name": "search", "health": "healthy"}]},
]}
CLAUSE = """
      - required_call: ops__list_clusters
        one_entry_of: clusters
        arg_binding:
          - {required_call_result_path: name, gated_call_arg: cluster}
        within_that_entry:
          one_entry_of: services
          arg_binding:
            - {required_call_result_path: name, gated_call_arg: service}
          result_checks:
            - {required_call_result_path: health, equals: degraded}
"""


def policy(clause: str = CLAUSE, rule: str = "") -> str:
    return f"""
patterns:
  - name: work
    steps:
      - {{tools: [ops__list_clusters, ops__restart_service], min_calls: 0}}
rules:
  ops__restart_service:{rule}
    requires:{clause}"""


async def listed(result, clause: str = CLAUSE):
    bench = Bench(policy(clause))
    eid = bench.start("work")
    await bench.call(eid, LIST, result)
    return bench, eid


async def detail(bench, eid, **args) -> str:
    [entry] = (await bench.refused(eid, RESTART, "PREREQ_UNMET",
                                   **args)).facts["unmet"]
    return entry["detail"]


# ---- the plan's table -----------------------------------------------------------

@pytest.mark.parametrize("cluster,service,allowed", [
    ("east", "search", True),       # search is degraded in east
    ("west", "search", False),      # degraded somewhere, not in the cluster named
    ("east", "billing", False),     # in east, and healthy
    ("north", "search", False),     # no such cluster
])
async def test_the_inner_lines_are_judged_inside_the_entry_that_matched(
        cluster, service, allowed):
    bench, eid = await listed(CLUSTERS)
    if allowed:
        await bench.call(eid, RESTART, cluster=cluster, service=service)
    else:
        await bench.refused(eid, RESTART, "PREREQ_UNMET", cluster=cluster, service=service)


async def test_the_refusal_says_which_lines_held_and_shows_no_recorded_value():
    bench, eid = await listed(CLUSTERS)
    said = await detail(bench, eid, cluster="west", service="search")
    assert "name is this call's 'cluster'=\"west\": 1 result(s)" in said
    assert "name is this call's 'service'=\"search\": 1 result(s)" in said
    assert "health == 'degraded': 0 result(s)" in said
    assert "INSIDE the entry the lines above them matched" in said
    assert "eu" not in said and "healthy" not in said
    # the inner lines are counted only inside a matching outer entry
    said = await detail(bench, eid, cluster="north", service="search")
    assert "'service'=\"search\": 0 result(s)" in said


async def test_two_outer_entries_can_match_and_either_may_hold_the_inner_one():
    twice = {"clusters": [
        {"name": "east", "services": [{"name": "search", "health": "healthy"}]},
        {"name": "east", "services": [{"name": "search", "health": "degraded"}]}]}
    bench, eid = await listed(twice)
    await bench.call(eid, RESTART, cluster="east", service="search")


async def test_dictionaries_nest_as_lists_do_and_their_keys_are_ignored():
    keyed = {"clusters": {"a": {"name": "east", "services": {
        "x": {"name": "search", "health": "degraded"}}}}}
    bench, eid = await listed(keyed)
    await bench.call(eid, RESTART, cluster="east", service="search")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", cluster="a", service="x")


async def test_an_outer_level_may_have_no_lines_of_its_own():
    """'A service of this name is degraded in SOME cluster.'"""
    clause = CLAUSE.replace(
        "        arg_binding:\n          - {required_call_result_path: name, "
        "gated_call_arg: cluster}\n", "")
    bench, eid = await listed(CLUSTERS, clause)
    await bench.call(eid, RESTART, service="search")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="billing")


async def test_the_result_itself_may_be_the_outer_collection():
    clause = CLAUSE.replace("one_entry_of: clusters", "one_entry_of_result: true")
    bench, eid = await listed(CLUSTERS["clusters"], clause)
    await bench.call(eid, RESTART, cluster="east", service="search")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", cluster="west", service="search")


async def test_min_count_counts_results_not_entries():
    clause = CLAUSE.replace("        one_entry_of: clusters",
                            "        min_count: 2\n        one_entry_of: clusters")
    both = {"clusters": [
        {"name": "east", "services": [{"name": "search", "health": "degraded"},
                                      {"name": "search", "health": "degraded"}]}]}
    bench, eid = await listed(both, clause)
    await bench.refused(eid, RESTART, "PREREQ_UNMET", cluster="east", service="search")
    await bench.call(eid, LIST, both, again=True)
    await bench.call(eid, RESTART, cluster="east", service="search")


# ---- shapes that are not what the clause says --------------------------------------

async def test_a_matching_entry_with_no_inner_collection_does_not_pass_and_says_so():
    for services in ("none", None, 7):
        bench, eid = await listed({"clusters": [{"name": "east", "services": services}]})
        said = await detail(bench, eid, cluster="east", service="search")
        assert "1 matching entry held no list or dictionary at 'services'" in said
    bench, eid = await listed({"clusters": [{"name": "east"}]})
    assert "held no list or dictionary at 'services'" in await detail(
        bench, eid, cluster="east", service="search")
    # an entry that did not match is not looked into
    bench, eid = await listed({"clusters": [{"name": "west"}]})
    assert "held no list" not in await detail(bench, eid, cluster="east", service="search")


async def test_a_list_inside_the_inner_entry_is_a_level_that_must_be_named():
    deeper = {"clusters": [{"name": "east", "services": [
        {"name": "search", "pods": [{"health": "degraded"}]}]}]}
    clause = CLAUSE.replace("required_call_result_path: health", "required_call_result_path: pods.health")
    bench, eid = await listed(deeper, clause)
    said = await detail(bench, eid, cluster="east", service="search")
    assert "held a LIST" in said and "within_that_entry" in said


# ---- three levels, and no more --------------------------------------------------------

THREE = """
      - required_call: ops__list_clusters
        one_entry_of: clusters
        arg_binding: [{required_call_result_path: name, gated_call_arg: cluster}]
        within_that_entry:
          one_entry_of: services
          arg_binding: [{required_call_result_path: name, gated_call_arg: service}]
          within_that_entry:
            one_entry_of: pods
            arg_binding: [{required_call_result_path: id, gated_call_arg: pod}]
            result_checks: [{required_call_result_path: state, equals: crashed}]
"""
PODS = {"clusters": [
    {"name": "east", "services": [
        {"name": "search", "pods": [{"id": "p1", "state": "crashed"},
                                    {"id": "p2", "state": "running"}]},
        {"name": "billing", "pods": [{"id": "p2", "state": "crashed"}]}]},
    {"name": "west", "services": [
        {"name": "search", "pods": [{"id": "p2", "state": "crashed"}]}]},
]}


@pytest.mark.parametrize("cluster,service,pod,allowed", [
    ("east", "search", "p1", True),
    ("east", "search", "p2", False),     # crashed under billing, and under west
    ("east", "billing", "p2", True),
    ("west", "search", "p2", True),
    ("west", "billing", "p2", False),
    ("west", "search", "p1", False),
])
async def test_a_third_level(cluster, service, pod, allowed):
    bench, eid = await listed(PODS, THREE)
    args = dict(cluster=cluster, service=service, pod=pod)
    if allowed:
        await bench.call(eid, RESTART, **args)
    else:
        await bench.refused(eid, RESTART, "PREREQ_UNMET", **args)


def test_a_fourth_level_does_not_load():
    four = THREE.replace(
        "            result_checks: [{required_call_result_path: state, equals: crashed}]\n",
        "            within_that_entry:\n"
        "              one_entry_of: containers\n"
        "              result_checks: [{required_call_result_path: state, equals: crashed}]\n")
    with pytest.raises(ValidationError, match="at most 3 levels of collection"):
        parse_policy_text(policy(four))
    parse_policy_text(policy(THREE))


# ---- placeholders: dictionaries keyed by name nest without it -------------------------

BY_KEY = {"east": {"services": {"search": {"health": "degraded"},
                                "billing": {"health": "healthy"}}},
          "west": {"services": {"search": {"health": "healthy"}}}}


async def test_a_path_with_two_placeholders():
    clause = """
      - required_call: ops__list_clusters
        result_checks:
          - {required_call_result_path: "{cluster}.services.{service}.health", equals: degraded}
"""
    bench, eid = await listed(BY_KEY, clause)
    await bench.call(eid, RESTART, cluster="east", service="search")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", cluster="west", service="search")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", cluster="east", service="billing")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", cluster="east", service="none")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", cluster="east")


async def test_the_two_may_be_mixed():
    """Clusters are a list of records; each cluster's services are keyed by
    name alone."""
    mixed = {"clusters": [
        {"name": "east", "services": {"search": {"health": "degraded"}}},
        {"name": "west", "services": {"search": {"health": "healthy"}}}]}
    clause = """
      - required_call: ops__list_clusters
        one_entry_of: clusters
        arg_binding: [{required_call_result_path: name, gated_call_arg: cluster}]
        result_checks:
          - {required_call_result_path: "services.{service}.health", equals: degraded}
"""
    bench, eid = await listed(mixed, clause)
    await bench.call(eid, RESTART, cluster="east", service="search")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", cluster="west", service="search")
    # and a placeholder inside an inner level
    inner = {"clusters": [{"name": "east", "zones": [
        {"zone": "a", "services": {"search": {"health": "healthy"}}},
        {"zone": "b", "services": {"search": {"health": "degraded"}}}]}]}
    clause = """
      - required_call: ops__list_clusters
        one_entry_of: clusters
        arg_binding: [{required_call_result_path: name, gated_call_arg: cluster}]
        within_that_entry:
          one_entry_of: zones
          arg_binding: [{required_call_result_path: zone, gated_call_arg: zone}]
          result_checks:
            - {required_call_result_path: "services.{service}.health", equals: degraded}
"""
    bench, eid = await listed(inner, clause)
    await bench.call(eid, RESTART, cluster="east", zone="b", service="search")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", cluster="east", zone="a", service="search")
    said = await detail(bench, eid, cluster="east", zone="b")
    assert "no 'service' argument" in said


async def test_an_argument_an_inner_line_binds_must_be_sent():
    bench, eid = await listed(CLUSTERS)
    assert "no 'service' argument to bind" in await detail(bench, eid, cluster="east")


# ---- how it is written -------------------------------------------------------------------

def clause_of(text: str) -> RequireClause:
    return parse_policy_text(policy(text))[0].rules[RESTART].requires[0]


def test_it_is_written_back_as_written_and_reads_aloud():
    clause = clause_of(CLAUSE)
    dumped = clause.model_dump()
    assert dumped["within_that_entry"]["one_entry_of"] == "services"
    assert "within_that_entry" not in dumped["within_that_entry"]
    assert RequireClause.model_validate(dumped) == clause
    assert "within_that_entry" not in clause_of(
        "\n      - {required_call: ops__list_clusters}\n").model_dump()
    assert clause.describe() == (
        "a prior successful call of ops__list_clusters whose result has one entry of "
        "'clusters' that has name equal to this call's argument 'cluster'; and, within "
        "that entry, one entry of 'services' that has name equal to this call's "
        "argument 'service', and has health == 'degraded'")
    assert clause.binds and len(clause.levels) == 2


INNER = ("within_that_entry: {one_entry_of: services, "
         "result_checks: [{required_call_result_path: health, equals: degraded}]}")
BAD = {
    "no collection above": (
        "{required_call: ops__list_clusters, %s}" % INNER,
        "must first say which collection"),
    "no collection inside": (
        "{required_call: ops__list_clusters, one_entry_of: clusters, within_that_entry: "
        "{result_checks: [{required_call_result_path: health, equals: degraded}]}}",
        "'within_that_entry' needs 'one_entry_of'"),
    "no lines at the bottom": (
        "{required_call: ops__list_clusters, one_entry_of: clusters, "
        "within_that_entry: {one_entry_of: services}}",
        "innermost 'within_that_entry' has no lines"),
    "a star in an inner path": (
        "{required_call: ops__list_clusters, one_entry_of: clusters, " + INNER.replace(
            "path: health", 'path: "pods.*.health"') + "}",
        "may not use '\\*'"),
    "a star in an outer path": (
        "{required_call: ops__list_clusters, one_entry_of: clusters, "
        'result_checks: [{required_call_result_path: "tags.*", equals: x}], %s}' % INNER,
        "may not use '\\*'"),
    "a star in the inner collection": (
        "{required_call: ops__list_clusters, one_entry_of: clusters, "
        + INNER.replace("one_entry_of: services", 'one_entry_of: "zones.*.services"') + "}",
        "plain keys only"),
    "a placeholder in the inner collection": (
        "{required_call: ops__list_clusters, one_entry_of: clusters, "
        + INNER.replace("one_entry_of: services", 'one_entry_of: "{zone}.services"') + "}",
        "plain keys only"),
    "the result as the inner collection": (
        "{required_call: ops__list_clusters, one_entry_of: clusters, "
        + INNER.replace("one_entry_of: services", "one_entry_of_result: true") + "}",
        "'one_entry_of_result' cannot be written under 'within_that_entry'"),
    "min_count inside": (
        "{required_call: ops__list_clusters, one_entry_of: clusters, "
        + INNER.replace("one_entry_of: services", "one_entry_of: services, min_count: 2") + "}",
        "'min_count' cannot be written under.*said once, on the clause"),
    "since inside": (
        "{required_call: ops__list_clusters, one_entry_of: clusters, "
        + INNER.replace("one_entry_of: services", "one_entry_of: services, since: ever") + "}",
        "'since' cannot be written under"),
    "an old key on an inner line": (
        "{required_call: ops__list_clusters, one_entry_of: clusters, "
        + INNER.replace("required_call_result_path: health", "path: health") + "}",
        "in a line of 'result_checks'"),
    "two inner blocks": (
        "{required_call: ops__list_clusters, one_entry_of: clusters, "
        "within_that_entry: [%s, %s]}" % (("{one_entry_of: services, result_checks: "
                                           "[{required_call_result_path: health}]}",) * 2),
        "within_that_entry"),
}


@pytest.mark.parametrize("clause,message", list(BAD.values()), ids=list(BAD))
def test_what_does_not_load(clause, message):
    with pytest.raises(ValidationError, match=f"(?s){message}"):
        parse_policy_text(policy(f"\n      - {clause}\n"))


def test_what_the_rest_of_the_policy_asks_of_a_clause_looks_inside():
    """A value checked, or an argument bound, at an inner level counts as
    one for the rules about `since`, same-call clauses and loop steps."""
    with pytest.raises(ValidationError, match="since"):
        parse_policy_text(policy(rule="\n    mutating: true"))
    parse_policy_text(policy(CLAUSE.rstrip("\n") + "\n        since: last_mutation\n",
                             rule="\n    mutating: true"))
    with pytest.raises(ValidationError, match="two clauses on"):
        parse_policy_text(policy(CLAUSE + "      - {required_call: ops__list_clusters, "
                                 "result_checks: [{required_call_result_path: ok}]}\n"))
    # ... and a clause whose only lines are at an inner level
    inner_only = CLAUSE.replace(
        "        arg_binding:\n          - {required_call_result_path: name, "
        "gated_call_arg: cluster}\n", "")
    with pytest.raises(ValidationError, match="two clauses on"):
        parse_policy_text(policy(inner_only + "      - {required_call: ops__list_clusters, "
                                 "result_checks: [{required_call_result_path: ok}]}\n"))
    looped = f"""
patterns:
  - name: outer
    steps:
      - loop: {{patterns: [inner]}}
        requires:
          - {{required_call: ops__ping, one_entry_of: clusters, within_that_entry:
              {{one_entry_of: services, arg_binding:
                [{{required_call_result_path: name, gated_call_arg: service}}]}}}}
  - {{name: inner, steps: [{{tools: [ops__ping]}}]}}
"""
    with pytest.raises(ValidationError, match="drop 'arg_binding'"):
        parse_policy_text(looped)
