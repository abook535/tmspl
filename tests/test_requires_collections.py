"""A result that holds a collection, and a path whose key comes from the
gated call.

"The same result" is not enough when one result lists many things.
`one_entry_of` names the collection; every line must then hold on the same
ENTRY. Where records are named only by their dictionary key, a placeholder
in the path (`"{service}.health"`) fills that key from an argument of the
gated call. A path may also be written in full, as a list of steps."""

import pytest
from pydantic import ValidationError

from chart_bench import Bench
from tmspl.load import parse_policy_text
from tmspl.model import Policy, RequireClause, fingerprint

LIST, DELETE, RESTART = "ops__list", "ops__delete_volume", "ops__restart"

VOLUMES = [
    {"id": "vol-1", "namespace": "staging", "attached_to": "none"},
    {"id": "vol-2", "namespace": "prod", "attached_to": "db-0"},
    {"id": "vol-3", "namespace": "prod", "attached_to": "none"},
]
BY_ID = "{required_call_result_path: id, gated_call_arg: volume_id}"
BY_NAMESPACE = "{required_call_result_path: namespace, gated_call_arg: namespace}"
DETACHED = "{required_call_result_path: attached_to, equals: none}"
LINES = f"arg_binding: [{BY_ID}, {BY_NAMESPACE}], result_checks: [{DETACHED}]"


def policy(clause: str, gated: str = DELETE) -> str:
    return f"""
patterns:
  - name: work
    steps:
      - {{tools: [ops__list, {gated}], min_calls: 0}}
rules:
  {gated}:
    requires:
      - {clause}
"""


async def listed(clause: str, result, gated: str = DELETE):
    """A bench on which ops__list has returned `result`."""
    bench = Bench(policy(clause, gated))
    eid = bench.start("work")
    await bench.call(eid, LIST, result)
    return bench, eid


async def detail(bench, eid, tool, **args) -> str:
    [entry] = (await bench.refused(eid, tool, "PREREQ_UNMET",
                                   **args)).facts["unmet"]
    return entry["detail"]


# ---- one entry of a named collection ---------------------------------------

IN_VOLUMES = "{required_call: ops__list, one_entry_of: volumes, %s}" % LINES

# as a list, and as a dictionary of records that each carry their name
SHAPES = {"a list": {"volumes": VOLUMES},
          "a dictionary": {"volumes": {f"k{n}": v for n, v in enumerate(VOLUMES)}}}
each_shape = pytest.mark.parametrize("result", list(SHAPES.values()),
                                     ids=list(SHAPES))


@each_shape
async def test_every_line_holds_on_one_entry(result):
    bench, eid = await listed(IN_VOLUMES, result)
    # vol-2's bindings hold on its entry, and it is attached
    await bench.refused(eid, DELETE, "PREREQ_UNMET",
                        volume_id="vol-2", namespace="prod")
    # vol-1 is in staging: the id is one entry's, the namespace another's
    await bench.refused(eid, DELETE, "PREREQ_UNMET",
                        volume_id="vol-1", namespace="prod")
    await bench.refused(eid, DELETE, "PREREQ_UNMET",
                        volume_id="vol-9", namespace="prod")
    await bench.call(eid, DELETE, volume_id="vol-1", namespace="staging")
    await bench.call(eid, DELETE, volume_id="vol-3", namespace="prod")


async def test_the_refusal_says_the_lines_must_hold_on_the_same_entry():
    bench, eid = await listed(IN_VOLUMES, SHAPES["a list"])
    said = await detail(bench, eid, DELETE, volume_id="vol-1", namespace="prod")
    assert "SAME ENTRY" in said and "0 result(s)" in said
    # what the caller sent and the policy wrote; nothing the result held
    assert "vol-1" in said and "staging" not in said and "db-0" not in said


@pytest.mark.parametrize("result", [VOLUMES, {f"k{n}": v for n, v in enumerate(VOLUMES)}],
                         ids=["a bare list", "a bare dictionary"])
async def test_the_result_itself_may_be_the_collection(result):
    bench, eid = await listed(
        "{required_call: ops__list, one_entry_of_result: true, %s}" % LINES, result)
    await bench.refused(eid, DELETE, "PREREQ_UNMET",
                        volume_id="vol-2", namespace="prod")
    await bench.refused(eid, DELETE, "PREREQ_UNMET",
                        volume_id="vol-1", namespace="prod")
    await bench.call(eid, DELETE, volume_id="vol-3", namespace="prod")


async def test_a_collection_deeper_in_the_result_is_named_by_its_path():
    bench, eid = await listed(
        "{required_call: ops__list, one_entry_of: data.volumes, %s}" % LINES,
        {"data": {"volumes": VOLUMES}})
    await bench.refused(eid, DELETE, "PREREQ_UNMET",
                        volume_id="vol-1", namespace="prod")
    await bench.call(eid, DELETE, volume_id="vol-1", namespace="staging")


async def test_min_count_counts_results_with_such_an_entry():
    clause = "{required_call: ops__list, one_entry_of: volumes, min_count: 2, %s}" % LINES
    bench = Bench(policy(clause))
    eid = bench.start("work")
    await bench.call(eid, LIST, {"volumes": VOLUMES}, n=1)
    # two entries of ONE result are not two results
    await bench.refused(eid, DELETE, "PREREQ_UNMET",
                        volume_id="vol-3", namespace="prod")
    await bench.call(eid, LIST, {"volumes": VOLUMES[:1]}, n=2)   # no vol-3 here
    await bench.refused(eid, DELETE, "PREREQ_UNMET",
                        volume_id="vol-3", namespace="prod")
    await bench.call(eid, LIST, {"volumes": VOLUMES}, n=3)
    await bench.call(eid, DELETE, volume_id="vol-3", namespace="prod")


@pytest.mark.parametrize("result", [{"volumes": "vol-1"}, {"other": VOLUMES}, 7],
                         ids=["a value there", "nothing there", "not an object"])
async def test_a_result_with_no_collection_where_named_does_not_pass(result):
    bench, eid = await listed(IN_VOLUMES, result)
    said = await detail(bench, eid, DELETE, volume_id="vol-1", namespace="staging")
    assert "held no list or dictionary at 'volumes'" in said


async def test_a_list_inside_an_entry_does_not_pass_and_is_explained():
    """A line may not reach into a list inside the entry: that list is a
    level of its own, to be named with `within_that_entry`."""
    clause = ("{required_call: ops__list, one_entry_of: clusters, "
              "arg_binding: [{required_call_result_path: name, gated_call_arg: cluster}], "
              "result_checks: [{required_call_result_path: nodes.state, equals: ready}]}")
    bench, eid = await listed(clause, {"clusters": [
        {"name": "c1", "nodes": [{"state": "ready"}]}]})
    said = await detail(bench, eid, DELETE, cluster="c1")
    assert "held a LIST" in said and "within_that_entry: {one_entry_of: <path>" in said


# ---- without one_entry_of, a collection fails closed -------------------------

async def test_a_path_that_meets_a_list_does_not_pass_and_names_the_key():
    """The author forgot `one_entry_of`. Nothing is inferred: the call is
    refused, and the refusal says what the policy needs."""
    clause = "{required_call: ops__list, %s}" % LINES.replace(
        "path: ", "path: volumes.")
    bench, eid = await listed(clause, {"volumes": VOLUMES})
    said = await detail(bench, eid, DELETE, volume_id="vol-1", namespace="staging")
    assert "held a LIST" in said
    assert "one_entry_of: <path>" in said and "one_entry_of_result: true" in said


async def test_a_one_line_clause_with_a_wildcard_is_as_it_was():
    clause = ('{required_call: ops__list, arg_binding: '
              '[{required_call_result_path: "volumes.*.id", gated_call_arg: volume_id}]}')
    bench, eid = await listed(clause, {"volumes": VOLUMES})
    said = await detail(bench, eid, DELETE, volume_id="vol-9")
    assert "LIST" not in said
    await bench.call(eid, DELETE, volume_id="vol-2")


# ---- records named only by their key: a placeholder ---------------------------

SERVICES = {"billing": {"health": "healthy"}, "search": {"health": "degraded"}}
BY_KEY = ('{required_call: ops__list, result_checks: '
          '[{required_call_result_path: "{service}.health", equals: degraded}]}')
BY_KEY_FULL = """{required_call: ops__list, result_checks: [{required_call_result_path:
          [{key_from_gated_call_arg: service}, {literal_key: health}], equals: degraded}]}"""
each_form = pytest.mark.parametrize("clause", [BY_KEY, BY_KEY_FULL],
                                    ids=["dotted", "list of steps"])


@each_form
async def test_an_argument_fills_the_key(clause):
    bench, eid = await listed(clause, SERVICES, RESTART)
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="billing")   # healthy
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="payments")  # not there
    await bench.call(eid, RESTART, service="search")


@each_form
async def test_the_refusal_names_the_argument_and_not_what_was_there(clause):
    bench, eid = await listed(clause, SERVICES, RESTART)
    said = await detail(bench, eid, RESTART, service="billing")
    assert "key named by this call's 'service'=\"billing\"" in said
    assert "healthy" not in said and "search" not in said


@each_form
async def test_one_level_down(clause):
    clause = clause.replace('"{service}.health"', '"services.{service}.health"').replace(
        "[{key_from", "[{literal_key: services}, {key_from")
    bench, eid = await listed(clause, {"services": SERVICES}, RESTART)
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="billing")
    await bench.call(eid, RESTART, service="search")


@each_form
@pytest.mark.parametrize("sent", ["a.b", "*", "search.health", "{service}"])
async def test_the_argument_is_one_literal_key_and_never_path_syntax(clause, sent):
    """Otherwise a model could steer the lookup: "*" to match any service,
    "a.b" to reach a level down."""
    hidden = {"a": {"b": {"health": "degraded"}}, "search": {"health": "degraded"},
              "billing": {"health": "healthy"}}
    bench, eid = await listed(clause, hidden, RESTART)
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service=sent)
    # ... and a key really spelled that way is found
    bench, eid = await listed(clause, {sent: {"health": "degraded"}}, RESTART)
    await bench.call(eid, RESTART, service=sent)


@each_form
@pytest.mark.parametrize("sent", [["search"], {"k": "search"}, True, None])
async def test_only_text_and_numbers_fill_a_key(clause, sent):
    bench, eid = await listed(clause, {**SERVICES, "True": {"health": "degraded"},
                                       "None": {"health": "degraded"}}, RESTART)
    said = await detail(bench, eid, RESTART, service=sent)
    assert "must be text or a number" in said


@each_form
async def test_a_number_fills_the_key_as_it_is_written(clause):
    bench, eid = await listed(clause, {"7": {"health": "degraded"}}, RESTART)
    await bench.call(eid, RESTART, service=7)


@each_form
async def test_an_argument_that_was_not_sent_does_not_pass(clause):
    bench, eid = await listed(clause, SERVICES, RESTART)
    said = await detail(bench, eid, RESTART, other="search")
    assert "has no 'service' argument" in said


async def test_several_lines_with_one_placeholder_look_at_the_same_entry():
    clause = ('{required_call: ops__list, result_checks: ['
              '{required_call_result_path: "{service}.health", equals: degraded}, '
              '{required_call_result_path: "{service}.owner", equals: kim}]}')
    result = {"billing": {"health": "degraded", "owner": "lee"},
              "search": {"health": "healthy", "owner": "kim"},
              "queue": {"health": "degraded", "owner": "kim"}}
    bench, eid = await listed(clause, result, RESTART)
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="billing")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="search")
    await bench.call(eid, RESTART, service="queue")


# ---- the full form of a path --------------------------------------------------

HOSTS = {"db.internal": {"health": "degraded"}, "api.v2": {"health": "healthy"}}


async def test_a_key_with_a_dot_is_reached_by_the_list_form_only():
    dotted = ("{required_call: ops__list, result_checks: "
              "[{required_call_result_path: db.internal.health, equals: degraded}]}")
    bench, eid = await listed(dotted, HOSTS, RESTART)
    await bench.refused(eid, RESTART, "PREREQ_UNMET")       # read as three levels
    full = ("{required_call: ops__list, result_checks: [{required_call_result_path: "
            "[{literal_key: db.internal}, {literal_key: health}], equals: degraded}]}")
    bench, eid = await listed(full, HOSTS, RESTART)
    await bench.call(eid, RESTART)
    said = RequireClause.model_validate(_yaml(full)).describe()
    assert "'db.internal' > 'health'" in said


async def test_a_literal_star_in_the_list_form_is_a_key_spelled_that_way():
    full = ("{required_call: ops__list, result_checks: [{required_call_result_path: "
            '[{literal_key: "*"}, {literal_key: health}], equals: degraded}]}')
    bench, eid = await listed(full, SERVICES, RESTART)
    await bench.refused(eid, RESTART, "PREREQ_UNMET")       # not "any service"
    bench, eid = await listed(full, {"*": {"health": "degraded"}}, RESTART)
    await bench.call(eid, RESTART)


def _yaml(text: str):
    import yaml
    return yaml.safe_load(text)


def _clause(text: str) -> RequireClause:
    return RequireClause.model_validate(_yaml(text))


def test_a_list_form_path_that_can_be_dotted_is_kept_and_written_back_dotted():
    [line] = _clause(BY_KEY_FULL).result_checks
    assert line.required_call_result_path == "{service}.health"
    assert _clause(BY_KEY_FULL).model_dump() == _clause(BY_KEY).model_dump()
    both = [parse_policy_text(policy(c, RESTART))[0]
            for c in (BY_KEY, BY_KEY_FULL)]
    assert fingerprint(both[0]) == fingerprint(both[1])


def test_a_list_form_path_that_cannot_be_dotted_is_written_back_as_a_list():
    full = ("{required_call: ops__list, one_entry_of: [{literal_key: a.b}], "
            "result_checks: [{required_call_result_path: "
            "[{literal_key: x}, {literal_key: 'y{z'}], equals: 1}]}")
    clause = _clause(full)
    dumped = clause.model_dump(exclude_none=True)
    assert dumped["one_entry_of"] == [{"literal_key": "a.b"}]
    assert dumped["result_checks"][0]["required_call_result_path"] == [
        {"literal_key": "x"}, {"literal_key": "y{z"}]
    assert RequireClause.model_validate(clause.model_dump()) == clause


async def test_one_entry_of_takes_the_list_form_too():
    clause = ("{required_call: ops__list, one_entry_of: [{literal_key: vol.list}], %s}"
              % LINES)
    bench, eid = await listed(clause, {"vol.list": VOLUMES})
    await bench.refused(eid, DELETE, "PREREQ_UNMET",
                        volume_id="vol-1", namespace="prod")
    await bench.call(eid, DELETE, volume_id="vol-1", namespace="staging")


# ---- what does not load ------------------------------------------------------

CHECK = "result_checks: [{required_call_result_path: %s, equals: 1}]"
BIND = "arg_binding: [{required_call_result_path: %s, gated_call_arg: a}]"


@pytest.mark.parametrize("clause,message", [
    # a wildcard where every line must hold on one thing
    ('{required_call: t, %s, %s}' % (BIND % '"items.*.id"', CHECK % "state"),
     "name the\\s+list with 'one_entry_of"),
    ('{required_call: t, one_entry_of: items, %s}' % (CHECK % '"tags.*"'),
     "read inside ONE entry"),
    ('{required_call: t, one_entry_of: "items.*", %s}' % (CHECK % "state"),
     "plain keys only"),
    ('{required_call: t, result_checks: [{required_call_result_path: '
     '"{a}.items.*.state", equals: 1}]}', "ties\\s+the call to ONE entry"),
    # the two collection keys
    ('{required_call: t, one_entry_of: items, one_entry_of_result: true, %s}'
     % (CHECK % "state"), "not both"),
    ("{required_call: t, one_entry_of: items}", "has no lines"),
    ("{required_call: t, one_entry_of_result: true}", "has no lines"),
    ('{required_call: t, one_entry_of: items, within_that_entry: {one_entry_of: nodes}, %s}'
     % (CHECK % "state"), "innermost 'within_that_entry' has no lines"),
    # where a placeholder may not go
    ('{required_call: t, one_entry_of: "{a}.items", %s}' % (CHECK % "state"),
     "plain keys only"),
    ('{required_call: t, %s}' % (BIND % '"{a}.id"'), "belongs in the path of a\\s+'result_checks' line"),
    ('{required_call: t, arg_binding: [{required_call_result_path: '
     '[{key_from_gated_call_arg: a}, {literal_key: id}], gated_call_arg: a}]}',
     "belongs in the path of a\\s+'result_checks' line"),
    # a brace that is not a whole-segment placeholder
    ('{required_call: t, %s}' % (CHECK % '"svc-{a}.health"'), "WHOLE segment"),
    ('{required_call: t, %s}' % (CHECK % '"{a.health"'), "WHOLE segment"),
    ('{required_call: t, %s}' % (CHECK % '"{}.health"'), "WHOLE segment"),
    ('{required_call: t, %s}' % (CHECK % '"{a b}.health"'), "WHOLE segment"),
    # the list form
    ('{required_call: t, %s}' % (CHECK % "[services, health]"),
     "write {literal_key: services}"),
    ('{required_call: t, %s}' % (CHECK % "[{literal_key: a, key_from_gated_call_arg: b}]"),
     "exactly one of"),
    ('{required_call: t, %s}' % (CHECK % "[{}]"), "exactly one of"),
    ('{required_call: t, %s}' % (CHECK % "[{key: a}]"), "key"),
    ('{required_call: t, %s}' % (CHECK % "[]"), "is empty"),
    ('{required_call: t, %s}' % (CHECK % '[{key_from_gated_call_arg: "a.b"}]'),
     "not the name of an argument"),
])
def test_what_does_not_load(clause, message):
    with pytest.raises(ValidationError, match=message):
        _clause(clause)


def test_a_placeholder_needs_a_gated_call():
    staged = """
patterns:
  - {name: build, steps: [{tools: [ops__list]}]}
superflows:
  - name: flow
    stages:
      - name: one
        patterns: [build]
        complete_when:
          - %s
"""
    with pytest.raises(ValidationError, match="any placeholder in a path"):
        parse_policy_text(staged % BY_KEY)
    looped = """
patterns:
  - name: outer
    steps:
      - {tools: [ops__list]}
      - {loop: {patterns: [inner]}, requires: [%s]}
  - {name: inner, steps: [{tools: [ops__restart]}]}
"""
    with pytest.raises(ValidationError, match="any placeholder in a path"):
        parse_policy_text(looped % BY_KEY)


def test_an_http_check_s_expect_takes_no_placeholder():
    text = """
outbound: {allowlist: ["https://c.test"]}
http_checks:
  ok:
    url: https://c.test/v
    expect: {path: "{service}.verdict", equals: pass}
"""
    with pytest.raises(ValidationError, match="no gated call"):
        parse_policy_text(text)


def test_a_placeholder_clause_counts_as_binding_for_the_same_call_rule():
    """It ties the call to one entry, so a second clause on the same call
    could be met by another result."""
    other = "{required_call: ops__list, result_checks: [{required_call_result_path: ok, equals: true}]}"
    two = policy(BY_KEY, RESTART) + f"      - {other}\n"
    with pytest.raises(ValidationError, match="two clauses on 'ops__list'"):
        parse_policy_text(two)
    marked = other[:-1] + ", any_result: true}"
    parse_policy_text(policy(BY_KEY, RESTART) + f"      - {marked}\n")
