"""Evidence that goes out of date: `since`.

A clause used to ask only whether a matching result was EVER recorded, so
one reading let a model restart a service again and again. With
`since: last_mutation` only results recorded after the most recent change
that matters to them count; `since: ever` says one reading is enough. A
clause that checks a value on a tool that changes things must say which."""

import pytest
from pydantic import ValidationError

from chart_bench import Bench
from tmspl.gate import failed, not_run, unknown
from tmspl.lint import lint_policy
from tmspl.load import parse_policy_text

STATUS, RESTART, SCALE, NOTE, TICKET, CLOSE, PING = (
    "ops__get_status", "ops__restart", "ops__scale", "ops__note",
    "ops__get_ticket", "ops__close_ticket", "ops__ping")
DEGRADED = {"name": "api", "health": "degraded"}
HEALTHY = {"name": "api", "health": "healthy"}

HEAD = """
patterns:
  - name: work
    steps:
      - {tools: ["ops__*"], min_calls: 0, max_calls: 40}
  - name: again
    steps:
      - {tools: ["ops__*"], min_calls: 0, max_calls: 40}
"""
CHECK = "result_checks: [{required_call_result_path: health, equals: degraded}]"
BIND = "arg_binding: [{required_call_result_path: name, gated_call_arg: service}]"


def policy(since: str = "since: last_mutation", extra_rules: str = "",
           groups: str = "", lines: str = CHECK) -> str:
    return HEAD + groups + f"""
rules:
  ops__restart:
    mutating: true
    requires:
      - {{required_call: ops__get_status, {lines}{', ' + since if since else ''}}}
  ops__scale: {{mutating: true}}
  ops__note: {{mutating: true}}
  ops__close_ticket:
    mutating: true
    requires:
      - {{required_call: ops__get_ticket, result_checks: [{{required_call_result_path: state, equals: approved}}], since: last_mutation}}
{extra_rules}"""


async def read(text: str):
    """A bench on which the service was read once, and found degraded."""
    bench = Bench(text)
    eid = bench.start("work")
    await bench.call(eid, STATUS, DEGRADED, service="api")
    return bench, eid


# ---- the three behaviours ----------------------------------------------------

async def test_one_reading_allows_one_change_and_then_a_new_reading_is_needed():
    bench, eid = await read(policy())
    await bench.call(eid, RESTART, service="api", n=1)
    refusal = await bench.refused(eid, RESTART, "PREREQ_UNMET", service="api", n=2)
    [entry] = refusal.facts["unmet"]
    assert "recorded since the last change" in entry["requires"]
    assert "1 earlier result(s)" in entry["detail"]
    assert "Call ops__get_status again" in entry["detail"]
    # the same reading call as before is let through: it is not a repeat now
    await bench.call(eid, STATUS, DEGRADED, service="api")
    await bench.call(eid, RESTART, service="api", n=2)


async def test_a_new_reading_must_still_pass_the_checks():
    bench, eid = await read(policy())
    await bench.call(eid, RESTART, service="api", n=1)
    await bench.call(eid, STATUS, HEALTHY, service="api")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="api", n=2)


async def test_the_first_change_of_a_session_needs_nothing_extra():
    bench, eid = await read(policy())
    await bench.call(eid, RESTART, service="api")


@pytest.mark.parametrize("since,lines,second", [
    ("since: last_mutation", CHECK, False),
    ("since: ever", CHECK, True),
    ("", BIND, True),                 # a binding alone need not say, and lasts
    ("since: last_mutation", BIND, False),   # ... unless it says otherwise
], ids=["last_mutation", "ever", "binding only", "binding, last_mutation"])
async def test_what_a_change_does_to_an_earlier_reading(since, lines, second):
    bench, eid = await read(policy(since, lines=lines))
    await bench.call(eid, RESTART, service="api", n=1)
    if second:
        await bench.call(eid, RESTART, service="api", n=2)
    else:
        await bench.refused(eid, RESTART, "PREREQ_UNMET", service="api", n=2)


async def test_min_count_counts_only_readings_that_are_recent_enough():
    text = policy().replace("{required_call: ops__get_status,",
                            "{required_call: ops__get_status, min_count: 2,")
    bench, eid = await read(text)
    await bench.call(eid, STATUS, DEGRADED, service="api", n=2)
    await bench.call(eid, SCALE, n=1)                 # both readings are now old
    await bench.call(eid, STATUS, DEGRADED, service="api", n=3)
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="api")
    await bench.call(eid, STATUS, DEGRADED, service="api", n=4)
    await bench.call(eid, RESTART, service="api")


# ---- it looks across the whole session ----------------------------------------

@pytest.mark.parametrize("since,stands", [("last_mutation", False), ("ever", True)])
async def test_a_change_in_an_earlier_execution_outdates_a_reading(since, stands):
    """The world is shared between executions. A clause with `scope: session`
    sees the earlier execution's reading, and its change too."""
    bench, first = await read(policy(f"since: {since}, scope: session"))
    await bench.call(first, SCALE)                    # a change, after the reading
    bench.recount(first)
    eid = bench.start("again")
    if stands:
        await bench.call(eid, RESTART, service="api")
        return
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="api")
    await bench.call(eid, STATUS, DEGRADED, service="api")
    await bench.call(eid, RESTART, service="api")


async def test_a_change_outside_the_clause_s_scope_still_outdates_its_reading():
    """`scope: execution` narrows which READINGS count, not which changes: a
    child iteration scales the service, and the parent's reading is old."""
    text = """
patterns:
  - name: top
    steps:
      - {tools: [ops__get_status], min_calls: 0, max_calls: 9}
      - {loop: {patterns: [child]}, min_calls: 0}
      - tools: [ops__restart, ops__get_status]
        min_calls: 0
        max_calls: 9
  - {name: child, steps: [{tools: [ops__scale]}]}
rules:
  ops__scale: {mutating: true}
  ops__restart:
    mutating: true
    requires:
      - {required_call: ops__get_status, %s, since: last_mutation}
""" % CHECK
    bench = Bench(text)
    top = bench.start("top")
    await bench.call(top, STATUS, DEGRADED, service="api")
    child = bench.start("child", parent=top)
    await bench.call(child, SCALE)
    bench.recount(child, "close")
    await bench.refused(top, RESTART, "PREREQ_UNMET", service="api")
    await bench.call(top, STATUS, DEGRADED, service="api", again=1)
    await bench.call(top, RESTART, service="api")


async def test_a_change_in_another_session_does_not_count():
    bench, eid = await read(policy())
    elsewhere = bench.start("work", sid=bench.open())
    await bench.call(elsewhere, SCALE)
    await bench.call(eid, RESTART, service="api")


# ---- which endings of a changing call count ------------------------------------

ENDINGS = {"succeeded": None, "unknown": unknown("lost"), "failed": failed("no"),
           "not run": not_run("skipped")}
# evidence_outdated_after as written -> the endings that outdate a reading
SETTINGS = {
    "": {"succeeded", "unknown"},
    "evidence_outdated_after: [succeeded, unknown, failed]":
        {"succeeded", "unknown", "failed"},
    "evidence_outdated_after: [succeeded]": {"succeeded"},
}


@pytest.mark.parametrize("setting", list(SETTINGS), ids=["default", "cautious", "repeatable"])
@pytest.mark.parametrize("ending", list(ENDINGS))
async def test_each_ending_of_a_change_under_each_setting(setting, ending):
    rule = "  ops__scale: {mutating: true%s}" % (", " + setting if setting else "")
    text = policy().replace("  ops__scale: {mutating: true}", rule)
    bench, eid = await read(text)
    if ENDINGS[ending] is None:
        await bench.call(eid, SCALE)
    else:
        await bench.ends(eid, SCALE, ENDINGS[ending])
    if ending in SETTINGS[setting]:
        await bench.refused(eid, RESTART, "PREREQ_UNMET", service="api")
        # ... and the model may look again: the same call is not a repeat
        await bench.call(eid, STATUS, DEGRADED, service="api")
    else:
        # the reading still stands, so asking for it again IS a repeat
        await bench.refused(eid, STATUS, "REPEAT_CALL", service="api")
    await bench.call(eid, RESTART, service="api")


async def test_a_refused_change_outdates_nothing():
    text = policy(extra_rules="  ops__ping: {mutating: true, max_calls_per_session: 0}\n")
    bench, eid = await read(text)
    await bench.refused(eid, PING, "RULE_LIMIT")
    await bench.call(eid, RESTART, service="api")


async def test_a_tool_that_is_not_mutating_outdates_nothing():
    bench, eid = await read(policy())
    await bench.call(eid, PING)
    await bench.call(eid, TICKET, {"state": "approved"})
    await bench.call(eid, RESTART, service="api")


# ---- which changes matter to which readings: mutation_groups --------------------

GROUPS = """
mutation_groups:
  service:
    observed_by: [ops__get_status]
    mutated_by: [ops__restart, ops__scale]
  ticket:
    observed_by: [ops__get_ticket]
    mutated_by: [ops__note, ops__close_ticket]
"""


async def interleaved(groups: str):
    bench, eid = await read(policy(groups=groups))                 # 1 service, observed
    await bench.call(eid, TICKET, {"state": "approved"}, id=42)    # 2 ticket, observed
    await bench.call(eid, NOTE, id=42)                             # 3 ticket, mutated
    return bench, eid


async def test_a_change_outdates_only_its_own_group_s_readings():
    bench, eid = await interleaved(GROUPS)
    await bench.call(eid, RESTART, service="api")                  # 4 the service reading stands
    await bench.refused(eid, CLOSE, "PREREQ_UNMET", id=42)         # 5 the ticket's does not
    await bench.call(eid, TICKET, {"state": "approved"}, id=42)
    await bench.call(eid, CLOSE, id=42)


async def test_with_no_groups_every_change_outdates_every_reading():
    bench, eid = await interleaved("")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="api")
    await bench.refused(eid, CLOSE, "PREREQ_UNMET", id=42)


async def test_a_changing_tool_in_no_group_outdates_every_group():
    groups = GROUPS.replace("[ops__note, ops__close_ticket]", "[ops__close_ticket]")
    bench, eid = await interleaved(groups)             # ops__note is in no group
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="api")
    await bench.refused(eid, CLOSE, "PREREQ_UNMET", id=42)


async def test_a_reading_tool_in_no_group_is_outdated_by_every_change():
    groups = GROUPS.replace("observed_by: [ops__get_status]", "observed_by: [ops__ping]")
    bench, eid = await interleaved(groups)             # get_status is in no group
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="api")


async def test_a_tool_may_change_two_groups():
    groups = GROUPS.replace("[ops__note, ops__close_ticket]",
                            "[ops__note, ops__close_ticket, ops__scale]")
    bench, eid = await read(policy(groups=groups))
    await bench.call(eid, TICKET, {"state": "approved"}, id=42)
    await bench.call(eid, SCALE)                       # the service AND the ticket
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="api")
    await bench.refused(eid, CLOSE, "PREREQ_UNMET", id=42)


async def test_a_reading_tool_in_two_groups_is_outdated_by_either():
    groups = GROUPS.replace("observed_by: [ops__get_ticket]",
                            "observed_by: [ops__get_ticket, ops__get_status]")
    bench, eid = await interleaved(groups)             # a note now touches get_status
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="api")


async def test_groups_take_tags_and_wildcards():
    groups = """
tags: {ticket_changes: [ops__note, ops__close_ticket]}
mutation_groups:
  service: {observed_by: ["ops__get_st*"], mutated_by: [ops__restart, ops__scale]}
  ticket: {observed_by: [ops__get_ticket], mutated_by: ["tag:ticket_changes"]}
"""
    bench, eid = await interleaved(groups)
    await bench.call(eid, RESTART, service="api")
    await bench.refused(eid, CLOSE, "PREREQ_UNMET", id=42)


async def test_a_change_clears_the_repeat_counters_of_its_own_group_only():
    bench, eid = await interleaved(GROUPS)             # a note changed the ticket
    await bench.refused(eid, STATUS, "REPEAT_CALL", service="api")
    await bench.call(eid, TICKET, {"state": "approved"}, id=42)


# ---- in complete_when ----------------------------------------------------------

async def test_complete_when_reads_as_passed_after_the_last_edit():
    text = """
patterns:
  - name: build
    steps:
      - {tools: [ci__edit, ci__test], min_calls: 0, max_calls: 9}
  - {name: ship, steps: [{tools: [ci__ship]}]}
rules:
  ci__edit: {mutating: true}
superflows:
  - name: flow
    stages:
      - name: build
        patterns: [build]
        iterations: {min: 1, max: 5}
        complete_when:
          - {required_call: ci__test, result_checks: [{required_call_result_path: status, equals: passed}], since: last_mutation}
        next: [release]
      - {name: release, patterns: [ship]}
"""
    bench = Bench(text, superflow="flow")
    await bench.one("build", ("ci__test", {"status": "passed"}), ("ci__edit", {}),
                    stage="build")
    assert not bench.try_start("ship", stage="release").ok      # tested before the edit
    await bench.one("build", ("ci__test", {"status": "passed"}), stage="build")
    assert bench.try_start("ship", stage="release").ok


# ---- the author must say which ---------------------------------------------------

MUST = "without saying how recent it must be"
STEP = """
patterns:
  - name: work
    steps:
      - {tools: [ops__get_status]}
      - tools: [%s]
        requires:
          - {required_call: ops__get_status, %s}
rules:
  ops__restart: {mutating: true}
"""


@pytest.mark.parametrize("text", [
    policy(since=""),                                  # on a mutating tool's rule
    STEP % ("ops__restart", CHECK),                    # on a step with a mutating tool
    STEP % ("ops__other, ops__restart", CHECK),
    STEP % ('"ops__re*"', CHECK),                      # ... reached by a wildcard
    # the rule that marks it mutating is another one, matching by wildcard
    HEAD + 'rules:\n  "ops__re*": {mutating: true}\n  ops__restart:\n    requires:\n'
           "      - {required_call: ops__get_status, %s}\n" % CHECK,
], ids=["rule", "step", "step, second tool", "step, wildcard", "wildcard rule"])
def test_a_value_check_on_a_changing_tool_must_say_since(text):
    with pytest.raises(ValidationError, match=MUST) as caught:
        parse_policy_text(text)
    assert "since: last_mutation" in str(caught.value) and "since: ever" in str(caught.value)


@pytest.mark.parametrize("text", [
    policy(since="", lines=BIND),                      # only arg_binding
    STEP % ("ops__restart", BIND),
    STEP % ("ops__other", CHECK),                      # not a mutating tool
    HEAD + "rules:\n  ops__scale: {mutating: true}\n  ops__other:\n    requires:\n"
           "      - {required_call: ops__get_status, %s}\n" % CHECK,
    HEAD + "rules:\n  ops__restart:\n    mutating: true\n    requires: [ops__get_status]\n",
], ids=["rule, binding", "step, binding", "step, not mutating", "rule, not mutating",
        "the bare form"])
def test_where_since_need_not_be_stated(text):
    parse_policy_text(text)


@pytest.mark.parametrize("text,message", [
    (HEAD + "rules:\n  ops__other:\n    requires:\n      - {required_call: ops__get_status, "
            "since: last_mutation}\n", "no rule\\s+in this policy is 'mutating: true'"),
    (policy().replace("since: last_mutation}\n  ops__scale", "since: sometimes}\n  ops__scale"),
     "last_mutation"),
    (policy(extra_rules="  ops__ping: {evidence_outdated_after: [succeeded]}\n"),
     "needs 'mutating: true'"),
    (policy(extra_rules="  ops__ping: {mutating: true, evidence_outdated_after: [unknown]}\n"),
     "must list 'succeeded'"),
    (policy(extra_rules="  ops__ping: {mutating: true, evidence_outdated_after: [not_run]}\n"),
     "succeeded"),
    (policy(groups=GROUPS.replace("ops__restart, ops__scale", "ops__restart, ops__ping")),
     "no rule\\s+says it changes things"),
    (policy(groups=GROUPS.replace("mutated_by: [ops__restart, ops__scale]", "mutated_by: []")),
     "needs both"),
    (policy(groups="\nmutation_groups:\n  service: {observed_by: [ops__get_status]}\n"),
     "needs both"),
    (policy(groups="\nmutation_groups:\n  service: {observed_by: ['tag:none'], "
                   "mutated_by: [ops__scale]}\n"), "tag"),
])
def test_what_does_not_load(text, message):
    with pytest.raises(ValidationError, match=message):
        parse_policy_text(text)
