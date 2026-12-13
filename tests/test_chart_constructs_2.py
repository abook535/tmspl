"""Other policy constructs, second half: sections D07 to D12 of the
permutation chart, each on the chart's own policy fragment (completed only
with what makes it run). Each test names the chart case it covers
(tests/permutations/chart.yaml)."""

import pytest
import yaml
from pydantic import ValidationError

from chart_bench import Bench, held_by_step
from tmspl.gate import CallContext, deliver, failed, succeeded, unknown
from tmspl.lint import lint_policy
from tmspl.load import parse_policy_text
from tmspl.model import Policy, PolicyError

INVALID = (PolicyError, ValidationError)


# ---- D07. bootstrap before work and finalize before close --------------------

BOOTSTRAP = """
bootstrap:
  steps:
    - {tools: [ops__set_scope]}
    - {tools: [ops__set_budget], min_calls: 0}
"""
FINALIZE = """
finalize:
  steps:
    - {tools: [ops__report]}
"""
SURVEY = """
patterns:
  - {name: survey, steps: [{tools: [ops__inspect, ops__look]}]}
"""


def boot_id(bench) -> str:
    return bench.opened["bootstrap"]["execution_id"]


@pytest.mark.covers("D07.3")
@pytest.mark.parametrize("bootstrap", [False, True], ids=["no bootstrap", "bootstrap"])
@pytest.mark.parametrize("finalize", [False, True], ids=["no finalize", "finalize"])
async def test_a_session_with_neither_either_or_both_phases(bootstrap, finalize):
    bench = Bench((BOOTSTRAP if bootstrap else "") + SURVEY + (FINALIZE if finalize else ""))
    assert ("bootstrap" in bench.opened.data) is bootstrap
    if bootstrap:
        assert bench.try_start("survey").code == "BOOTSTRAP_INCOMPLETE"
        await bench.call(boot_id(bench), "ops__set_scope")
    eid = bench.start("survey")
    await bench.call(eid, "ops__inspect")
    bench.recount(eid, "close")

    if not finalize:
        assert bench.gate.finalize_session(bench.sid, "r").code == "NO_FINALIZE"
        closed = bench.gate.close_session(bench.sid, "r")
        assert closed.ok and "finalize" not in closed.data
        return
    assert bench.gate.close_session(bench.sid, "r").code == "FINALIZE_REQUIRED"
    opened = bench.gate.finalize_session(bench.sid, "r")
    assert opened.ok
    assert bench.gate.close_session(bench.sid, "r").code == "FINALIZE_INCOMPLETE"
    await bench.call(opened["finalize"]["execution_id"], "ops__report")
    closed = bench.gate.close_session(bench.sid, "r")
    assert closed.ok and closed["finalize"] == "complete"


@pytest.mark.covers("D07.3")
async def test_a_bootstrap_of_optional_steps_holds_nothing_back():
    bench = Bench(BOOTSTRAP.replace("{tools: [ops__set_scope]}",
                                    "{tools: [ops__set_scope], min_calls: 0}") + SURVEY)
    assert bench.opened["bootstrap"]["execution_id"]       # there is a bootstrap
    started = bench.try_start("survey")        # nothing in it was called
    assert started.ok
    assert [t["event"] for t in started["transitions"]] == ["bootstrap_complete"]
    await bench.call(started["execution_id"], "ops__inspect")


@pytest.mark.covers("D07.3")
async def test_a_finalize_of_optional_steps_must_still_be_opened():
    bench = Bench(SURVEY + FINALIZE.replace("{tools: [ops__report]}",
                                            "{tools: [ops__report], min_calls: 0}"))
    assert bench.gate.close_session(bench.sid, "r").code == "FINALIZE_REQUIRED"
    assert bench.gate.finalize_session(bench.sid, "r").ok
    closed = bench.gate.close_session(bench.sid, "r")      # its one step was never called
    assert closed.ok and closed["finalize"] == "complete"


@pytest.mark.covers("D07.3")
async def test_a_phase_s_tools_are_refused_everywhere_else():
    bench = Bench("adhoc_plans: {enabled: true}\n" + BOOTSTRAP + SURVEY + FINALIZE)
    boot = boot_id(bench)
    await bench.refused(boot, "ops__report", "FINALIZE_ONLY")          # finalize's, in bootstrap
    await bench.call(boot, "ops__set_scope")
    for tool, phase in (("ops__set_budget", "bootstrap"), ("ops__report", "finalize")):
        rejected = bench.try_plan([{"tools": [tool]}])
        assert rejected.code == "PLAN_REJECTED"
        assert f"a {phase} tool" in rejected.error.message     # for being that phase's
    eid = bench.start("survey")
    await bench.refused(eid, "ops__set_budget", "BOOTSTRAP_ONLY")      # in a flow
    await bench.refused(eid, "ops__report", "FINALIZE_ONLY")
    await bench.refused(boot, "ops__set_budget", "BOOTSTRAP_CLOSED")   # the bootstrap is over
    await bench.call(eid, "ops__inspect")
    bench.recount(eid, "close")
    fin = bench.gate.finalize_session(bench.sid, "r")["finalize"]["execution_id"]
    await bench.refused(fin, "ops__set_scope", "BOOTSTRAP_ONLY")       # bootstrap's, in finalize
    await bench.call(fin, "ops__report")


@pytest.mark.covers("D07.3")
@pytest.mark.parametrize("phase", ["bootstrap", "finalize"])
@pytest.mark.parametrize("step", [
    "{loop: {patterns: [survey]}}",
    "{tools: [ops__phase], approval: change}",
    "{approved_by: change, steps: [{tools: [ops__phase]}]}",
], ids=["a loop", "an approval", "an approval block"])
def test_a_phase_takes_no_loop_and_no_approval(phase, step):
    def policy(the_step):
        return ("approvals:\n  change: {}\n" + SURVEY
                + f"{phase}:\n  steps:\n    - {the_step}\n")
    parse_policy_text(policy("{tools: [ops__phase]}"))     # the plain step loads
    with pytest.raises(INVALID):
        parse_policy_text(policy(step))


# ---- D08. approval covers the declared calls and their arguments -------------

D08 = """
approvals:
  change: {max_actions: 2, expires: 300}
patterns:
  - name: change-service
    steps:
      - approved_by: change
        steps:
          - {tools: [ops__apply]}
          - {tools: [ops__verify]}
"""
APPLY_ALPHA = {"tool": "ops__apply", "args": {"group": "alpha"}}
VERIFY = {"tool": "ops__verify", "args": {}}


def declare(bench, eid, actions):
    return bench.gate.declare_bundle(eid, actions, "r")


def decide(bench, eid, actions, approved: bool, note: str = "") -> str:
    reply = declare(bench, eid, actions)
    assert reply.ok, reply.error
    verdict = bench.gate.report_approval(reply["bundle_id"], approved, "sam", note)
    assert verdict["verdict"] == ("approved" if approved else "denied")
    return reply["bundle_id"]


@pytest.mark.covers("D08.1")
async def test_a_block_needs_declaring_and_holds_everything_until_decided():
    bench = Bench(D08)
    eid = bench.start("change-service")
    await bench.refused(eid, "ops__apply", "NOT_IN_BUNDLE", group="alpha")
    reply = declare(bench, eid, [APPLY_ALPHA, VERIFY])
    assert reply.ok
    [request] = reply.due
    assert (request.kind, request.arguments["expires"]) == ("approval", 300)
    assert [{"tool": a["tool"], "args": a["args"]}
            for a in request.arguments["actions"]] == [APPLY_ALPHA, VERIFY]
    # the decision is pending: the declared call the pattern is waiting for is held
    await bench.refused(eid, "ops__apply", "BUNDLE_UNAPPROVED", group="alpha")
    assert declare(bench, eid, [APPLY_ALPHA]).code == "BUNDLE_UNAPPROVED"


@pytest.mark.covers("D08.1")
@pytest.mark.parametrize("note", ["not today", "expired: nobody answered in 300 seconds"],
                         ids=["a denial", "an expiry the host reports"])
async def test_a_denial_or_a_lapse_refuses_the_declared_calls(note):
    bench = Bench(D08)
    eid = bench.start("change-service")
    bundle = decide(bench, eid, [APPLY_ALPHA, VERIFY], approved=False, note=note)
    await bench.refused(eid, "ops__apply", "APPROVAL_DENIED", group="alpha")
    saved = bench.memory.docs["bundle"][bundle]
    assert (saved["status"], saved["decision_note"]) == ("denied", note)


@pytest.mark.covers("D08.2")
async def test_an_approved_call_runs_with_the_arguments_it_was_declared_with():
    bench = Bench(D08)
    eid = bench.start("change-service")
    decide(bench, eid, [APPLY_ALPHA, VERIFY], approved=True)
    # verify before apply
    assert held_by_step(await bench.refused(eid, "ops__verify", "STEP_UNMET"), 1,
                        "change-service")
    # asked for beta: the host is given the alpha that was approved
    await bench.runs(eid, "ops__apply", {"group": "beta"}, {"group": "alpha"})
    await bench.refused(eid, "ops__apply", "NOT_IN_BUNDLE", group="alpha")   # used up
    await bench.call(eid, "ops__verify")


@pytest.mark.covers("D08.2")
async def test_what_was_not_declared_and_what_is_too_much():
    bench = Bench(D08)
    eid = bench.start("change-service")
    apply_beta = {"tool": "ops__apply", "args": {"group": "beta"}}
    too_many = declare(bench, eid, [APPLY_ALPHA, apply_beta, VERIFY])   # three different ones
    assert too_many.code == "BUNDLE_SIZE"
    decide(bench, eid, [APPLY_ALPHA], approved=True)                # verify left out
    await bench.runs(eid, "ops__apply", {}, {"group": "alpha"})
    await bench.refused(eid, "ops__verify", "NOT_IN_BUNDLE")        # a tool of the block, undeclared


def d08_placed(where: str) -> str:
    look, block, wrap = ("{tools: [ops__look]}", "{tools: [ops__apply], approval: change}",
                         "{tools: [ops__wrap]}")
    steps = {"first": [block, wrap], "middle": [look, block, wrap],
             "last": [look, block]}[where]
    return ("approvals:\n  change: {}\npatterns:\n  - name: change-service\n    steps:\n"
            + "".join(f"      - {step}\n" for step in steps))


@pytest.mark.covers("D08.3")
@pytest.mark.parametrize("where", ["first", "middle", "last"])
async def test_a_block_first_in_the_middle_or_last_keeps_the_step_order(where):
    bench = Bench(d08_placed(where))
    eid = bench.start("change-service")
    block = 1 if where == "first" else 2       # where the block's step sits
    if where != "first":                       # the step before the block is ordinary
        held = await bench.refused(eid, "ops__apply", "STEP_UNMET", group="alpha")
        assert held_by_step(held, 1, "change-service")
        assert declare(bench, eid, [APPLY_ALPHA]).code == "STEP_UNMET"
        await bench.call(eid, "ops__look")
    if where != "last":                        # the step after it waits for the block
        held = await bench.refused(eid, "ops__wrap", "STEP_UNMET")
        assert held_by_step(held, block, "change-service")
    await bench.refused(eid, "ops__apply", "NOT_IN_BUNDLE", group="alpha")
    decide(bench, eid, [APPLY_ALPHA], approved=True)
    await bench.runs(eid, "ops__apply", {}, {"group": "alpha"})
    if where != "last":                        # and is ordinary: no declaration
        await bench.call(eid, "ops__wrap", n=1)
    assert bench.recount(eid)["pattern_satisfied"] is True


TWO_APPROVALS = """
approvals:
  change: {}
  signoff: {}
patterns:
  - name: change-service
    steps:
      - {tools: [ops__apply], approval: change}
      - {tools: [ops__verify], approval: %s}
"""


@pytest.mark.covers("D08.3")
async def test_adjacent_steps_under_one_approval_are_declared_together():
    bench = Bench(TWO_APPROVALS % "change")
    eid = bench.start("change-service")
    decide(bench, eid, [APPLY_ALPHA, VERIFY], approved=True)        # one declaration
    assert declare(bench, eid, [VERIFY]).code == "NO_APPROVAL_BLOCK"
    # approved together, but still in step order
    assert held_by_step(await bench.refused(eid, "ops__verify", "STEP_UNMET"), 1,
                        "change-service")
    await bench.runs(eid, "ops__apply", {}, {"group": "alpha"})
    await bench.call(eid, "ops__verify")


@pytest.mark.covers("D08.3")
async def test_adjacent_steps_under_different_approvals_are_declared_apart():
    bench = Bench(TWO_APPROVALS % "signoff")
    eid = bench.start("change-service")
    both = declare(bench, eid, [APPLY_ALPHA, VERIFY])
    assert both.code == "TOOL_NOT_BUNDLEABLE"                       # verify is another approval's
    first = declare(bench, eid, [APPLY_ALPHA])
    assert first.ok and first["approval"] == "change"
    assert bench.gate.report_approval(first["bundle_id"], True)["verdict"] == "approved"
    # the second block cannot be declared before the first one's step is done
    assert declare(bench, eid, [VERIFY]).code == "STEP_UNMET"
    await bench.runs(eid, "ops__apply", {}, {"group": "alpha"})
    await bench.refused(eid, "ops__verify", "NOT_IN_BUNDLE")        # its own block, not declared
    second = declare(bench, eid, [VERIFY])
    assert second.ok and second["approval"] == "signoff"
    assert bench.gate.report_approval(second["bundle_id"], True)["verdict"] == "approved"
    await bench.call(eid, "ops__verify")


# ---- D09. an external verdict must pass before a later call ------------------

D09 = """
outbound:
  allowlist: ["https://checks.example"]
http_checks:
  ready:
    url: https://checks.example/ready
    expect: {path: verdict, equals: pass}
patterns:
  - name: publish
    steps:
      - {tools: [ops__prepare], http_check: ready}
      - {tools: [ops__publish]}
"""
PASS = succeeded({"verdict": "pass"})


async def prepared(bench, eid, n=1):
    """A successful prepare; returns the check it owes."""
    done = await bench.call(eid, "ops__prepare", n=n)
    [due] = done.due
    assert (due.kind, due.linkage, due.http["url"]) == (
        "http", "ready", "https://checks.example/ready")
    return due


@pytest.mark.covers("D09.1")
async def test_a_failed_prepare_owes_no_check():
    bench = Bench(D09)
    eid = bench.start("publish")
    begun = bench.gate.begin_call("ops__prepare", {}, CallContext(eid, "r"))
    assert begun.decision == "allow"
    done = await bench.gate.finish_call(begun, failed("could not prepare"))
    assert done.refusal is None and done.outcome == "failed" and done.due == []
    [row] = bench.memory.calls(execution_id=eid, tool="ops__prepare")
    assert (row["ok"], row["verdict"]) == (False, "allowed")       # recorded, as a failure
    assert bench.gate.due_calls(bench.sid) == []
    assert bench.memory.calls(session_id=bench.sid, tool="validate:ops__prepare") == []


@pytest.mark.covers("D09.1")
@pytest.mark.parametrize("verdict", [
    None, succeeded({"verdict": "reject"}), failed("the checker is down"),
    unknown("timed out"), PASS,
], ids=["pending", "rejecting", "failed", "unknown", "passing"])
async def test_publish_waits_for_a_passing_verdict(verdict):
    bench = Bench(D09)
    eid = bench.start("publish")
    due = await prepared(bench, eid)
    if verdict is not None:
        told = bench.gate.report_check(due.id, verdict)
        assert told["verdict"] == ("pass" if verdict is PASS else "fail")
    if verdict is PASS:
        await bench.call(eid, "ops__publish")
        return
    await held_for_the_verdict(bench, eid, STEP_2)


STEP_2 = {"kind": "step", "pattern": "publish", "step": "step2", "index": 2}


async def held_for_the_verdict(bench, eid, source: dict, scope: str = "execution",
                               tool: str = "ops__publish", **args):
    """`tool` is refused for want of a passing verdict, by `source`, and for
    nothing else."""
    held = await bench.refused(eid, tool, "PREREQ_UNMET", **args)
    assert held.facts["source"] == source
    [entry] = held.facts["unmet"]
    assert (entry["source"], entry["tools"], entry["scope"]) == (
        source, ["validate:ops__prepare"], scope)


@pytest.mark.covers("D09.1")
@pytest.mark.parametrize("passes_first", ["the older", "the newer"])
async def test_publish_waits_for_every_check_that_is_due(passes_first):
    bench = Bench(D09)
    eid = bench.start("publish")
    older = await prepared(bench, eid, n=1)
    newer = await prepared(bench, eid, n=2)
    first, second = (older, newer) if passes_first == "the older" else (newer, older)
    assert bench.gate.report_check(first.id, PASS)["verdict"] == "pass"
    await held_for_the_verdict(bench, eid, STEP_2)                  # one of two passed
    assert bench.gate.report_check(second.id, PASS)["verdict"] == "pass"
    await bench.call(eid, "ops__publish")


@pytest.mark.covers("D09.3")
def test_a_check_outside_the_allowlist_does_not_load():
    parse_policy_text(D09)
    with pytest.raises(PolicyError, match="CHECK_NOT_ALLOWLISTED"):
        parse_policy_text(D09.replace('allowlist: ["https://checks.example"]', 'allowlist: ["https://other.example"]'))


def d09_rule(gates: str, scope: str = "execution") -> str:
    return f"""
outbound:
  allowlist: ["https://checks.example"]
http_checks:
  ready:
    url: https://checks.example/ready
    expect: {{path: verdict, equals: pass}}
patterns:
  - name: publish
    steps:
      - {{tools: [ops__prepare, ops__publish, ops__note], min_calls: 0}}
rules:
  ops__prepare:
    http_check: {{check: ready, gates: [{gates}], scope: {scope}}}
"""


PUBLISH_RULE = {"kind": "rule", "rule": "ops__publish"}


@pytest.mark.covers("D09.3")
@pytest.mark.parametrize("gated,free", [("ops__publish", "ops__note"),
                                        ("ops__note", "ops__publish")])
async def test_a_rule_level_check_holds_the_tool_it_gates_and_no_other(gated, free):
    bench = Bench(d09_rule(gated))
    eid = bench.start("publish")
    due = await prepared(bench, eid)
    await held_for_the_verdict(bench, eid, {"kind": "rule", "rule": gated}, tool=gated)
    await bench.call(eid, free)
    bench.gate.report_check(due.id, PASS)
    await bench.call(eid, gated)


@pytest.mark.covers("D09.3")
@pytest.mark.parametrize("scope,reaches", [("execution", False), ("session", True)])
async def test_a_rule_level_check_s_verdict_reaches_as_far_as_its_scope(scope, reaches):
    bench = Bench(d09_rule("ops__publish", scope))
    earlier = bench.start("publish")
    due = await prepared(bench, earlier)
    bench.gate.report_check(due.id, PASS)                  # it passed, in that execution
    await bench.call(earlier, "ops__publish", n=1)
    bench.recount(earlier)

    eid = bench.start("publish")                           # a later execution, no prepare of its own
    if reaches:
        await bench.call(eid, "ops__publish", n=2)
        return
    await held_for_the_verdict(bench, eid, PUBLISH_RULE, n=2)
    again = await prepared(bench, eid)                     # its own prepare and pass
    bench.gate.report_check(again.id, PASS)
    await bench.call(eid, "ops__publish", n=2)


@pytest.mark.covers("D09.3")
async def test_under_session_scope_a_verdict_still_awaited_holds_later_executions():
    bench = Bench(d09_rule("ops__publish", "session"))
    earlier = bench.start("publish")
    due = await prepared(bench, earlier)                   # never answered there
    bench.recount(earlier)
    eid = bench.start("publish")
    own = await prepared(bench, eid)                       # this execution's own check passes
    assert bench.gate.report_check(own.id, PASS)["verdict"] == "pass"
    # and still the older one, awaited, holds it
    await held_for_the_verdict(bench, eid, PUBLISH_RULE, scope="session")
    assert bench.gate.report_check(due.id, PASS)["verdict"] == "pass"
    await bench.call(eid, "ops__publish")


# ---- D10. tool classification and overlapping rules --------------------------

D10 = """
classification:
  default: gated
  blocked: [ops__delete, ops__all]
  open: [ops__help, ops__all, ops__both]
  logged: [ops__list, ops__all, ops__both]
patterns:
  - name: work
    steps:
      - tools: [ops__apply, ops__inspect, ops__status]
        min_calls: 0
rules:
  "ops__apply*": {max_calls_per_execution: 2}
  ops__apply: {max_calls_per_session: 3, mutating: true}
  ops__status: {repeatable: true}
"""


@pytest.mark.covers("D10.1")
@pytest.mark.parametrize("tool,cls", [
    ("ops__all", "blocked"),       # in all three lists
    ("ops__both", "open"),         # open and logged
    ("ops__list", "logged"),
    ("ops__inspect", "gated"),     # in none: the default
])
async def test_classification_is_blocked_then_open_then_logged_then_the_default(tool, cls):
    bench = Bench(D10)
    assert bench.gate.describe_tool(tool).classification == cls
    eid = bench.start("work")
    if cls == "blocked":
        await bench.refused(eid, tool, "TOOL_BLOCKED")
        return
    done = await bench.call(eid, tool)
    assert done.classification == cls
    rows = bench.memory.calls(tool=tool)                   # open leaves no record
    assert [r["kind"] for r in rows] == ([] if cls == "open" else [cls])


@pytest.mark.covers("D10.1")
@pytest.mark.parametrize("default", ["gated", "logged", "open"])
def test_a_tool_in_no_list_takes_the_default(default):
    bench = Bench("classification:\n  default: %s\n  blocked: [ops__delete]\n" % default)
    assert bench.gate.describe_tool("ops__anything").classification == default
    assert bench.gate.describe_tool("ops__delete").classification == "blocked"


@pytest.mark.covers("D10.1")
async def test_both_matching_rules_cap_apply_each_in_its_own_scope():
    bench = Bench(D10)
    first = bench.start("work")
    await bench.call(first, "ops__apply", n=1)
    await bench.call(first, "ops__apply", n=2)
    capped = await bench.refused(first, "ops__apply", "RULE_LIMIT", n=3)
    assert capped.facts["source"] == {"kind": "rule", "rule": "ops__apply*",
                                      "limit": "max_calls_per_execution"}
    bench.recount(first)
    second = bench.start("work")               # a fresh execution: one more this session
    await bench.call(second, "ops__apply", n=3)
    capped = await bench.refused(second, "ops__apply", "RULE_LIMIT", n=4)
    assert capped.facts["source"] == {"kind": "rule", "rule": "ops__apply",
                                      "limit": "max_calls_per_session"}


@pytest.mark.covers("D10.2")
async def test_a_mutation_lets_other_tools_be_called_again():
    bench = Bench(D10)
    eid = bench.start("work")
    await bench.call(eid, "ops__inspect", x=1)
    await bench.refused(eid, "ops__inspect", "REPEAT_CALL", x=1)
    await bench.call(eid, "ops__apply", n=1)               # mutating, and it succeeded
    await bench.call(eid, "ops__inspect", x=1)             # no longer a repeat
    await bench.refused(eid, "ops__inspect", "REPEAT_CALL", x=1)
    await bench.refused(eid, "ops__apply", "REPEAT_CALL", n=1)     # its own count is kept


@pytest.mark.covers("D10.2")
async def test_a_mutation_that_failed_resets_nothing():
    bench = Bench(D10)
    eid = bench.start("work")
    await bench.call(eid, "ops__inspect", x=1)
    begun = bench.gate.begin_call("ops__apply", {"n": 1}, CallContext(eid, "r"))
    done = await bench.gate.finish_call(begun, failed("could not apply"))
    assert done.refusal is None and done.outcome == "failed"
    await bench.refused(eid, "ops__inspect", "REPEAT_CALL", x=1)


@pytest.mark.covers("D10.2")
async def test_polling_exempts_the_polling_tool_and_resets_nothing():
    bench = Bench(D10)
    eid = bench.start("work")
    await bench.call(eid, "ops__inspect", x=1)
    for _ in range(3):
        await bench.call(eid, "ops__status", x=1)          # identical polls
    await bench.refused(eid, "ops__inspect", "REPEAT_CALL", x=1)   # still a repeat


def d10_vault(redact: str, inject: str) -> str:
    return f"""
patterns:
  - name: work
    steps:
      - tools: [ops__mint, ops__use, ops__echo]
        min_calls: 0
rules:
  ops__mint:
    redact_result: [{redact}]
  ops__use:
    redact_result: [key]
    inject_args:
      key: {{tools: [ops__mint], path: secret, {inject}}}
"""


@pytest.mark.covers("D10.3")
@pytest.mark.parametrize("required", [True, False])
async def test_an_injection_with_no_source_is_refused_only_when_required(required):
    bench = Bench(d10_vault("secret", f"required: {str(required).lower()}"))
    eid = bench.start("work")
    assert bench.gate.describe_tool("ops__use").hidden_params == {"key"}
    if required:
        await bench.refused(eid, "ops__use", "INJECTION_UNRESOLVED", key="made-up")
    else:                                      # run without it; the caller's is dropped
        await bench.runs(eid, "ops__use", {"key": "made-up", "n": 1}, {"n": 1})
    # once there is a source, required or not, it is injected
    await bench.call(eid, "ops__mint", {"secret": "A"})
    await bench.runs(eid, "ops__use", {"key": "made-up", "n": 2}, {"key": "A", "n": 2})


@pytest.mark.covers("D10.3")
@pytest.mark.parametrize("select,given", [("earliest", "A"), ("latest", "B")])
async def test_an_injection_takes_the_earliest_or_the_latest_value(select, given):
    bench = Bench(d10_vault("secret", f"select: {select}"))
    eid = bench.start("work")
    await bench.call(eid, "ops__mint", {"secret": "A"}, n=1)
    await bench.call(eid, "ops__mint", {"secret": "B"}, n=2)
    await bench.runs(eid, "ops__use", {}, {"key": given})


@pytest.mark.covers("D10.3")
@pytest.mark.parametrize("redact", ["secret", "{path: secret, alias: tok, redeem_at: [ops__echo.value]}"],
                         ids=["strip", "alias"])
async def test_a_hidden_value_is_stripped_or_stood_in_for_and_kept_in_store(redact):
    bench = Bench(d10_vault(redact, "required: true"))
    eid = bench.start("work")
    minted = await bench.call(eid, "ops__mint", {"secret": "s3cr3t", "plain": 1})
    [stored] = bench.memory.calls(execution_id=eid, tool="ops__mint")
    assert stored["result"] == {"secret": "s3cr3t", "plain": 1}    # the stored value
    assert "s3cr3t" not in str(minted.result)                      # the model's view
    if redact == "secret":
        assert minted.result == {"plain": 1}
    else:
        token = minted.result["secret"]
        assert token.startswith("tok-") and minted.result["plain"] == 1
        # the stand-in is turned back on the way to another tool
        await bench.runs(eid, "ops__echo", {"value": token}, {"value": "s3cr3t"})
    # either way the real value is what gets injected, and the using tool's
    # echo of it is hidden while the rest of its result is not
    used = await bench.runs(eid, "ops__use", {}, {"key": "s3cr3t"},
                            result={"key": "s3cr3t", "used": True})
    assert used.result == {"used": True}
    [kept] = bench.memory.calls(execution_id=eid, tool="ops__use")
    assert kept["args"] == {"key": "s3cr3t"} and kept["result"]["key"] == "s3cr3t"
    ledger = bench.gate.ledger(bench.sid, eid, page_size=50)       # what the model can read back
    assert {e["tool"] for e in ledger["entries"]} >= {"ops__mint", "ops__use"}
    assert "s3cr3t" not in str(ledger.data)


# ---- D11. a session transition triggers a linked call ------------------------

def d11(when: str = "ok", on_error: str = "warn",
        call: str = "{mcp: audit__record, outside_the_gate: true}", allowlist: str = "") -> str:
    return f"""
{allowlist}
patterns:
  - {{name: survey, steps: [{{tools: [ops__inspect]}}]}}
linkages:
  - name: record-open
    trigger: open_session
    when: {when}
    call: {call}
    map: {{session_id: result.gate_session_id}}
    on_error: {on_error}
"""


@pytest.mark.covers("D11.1")
async def test_opening_a_session_makes_the_audit_call_due_and_nothing_else_does():
    bench = Bench(d11())
    [due] = bench.opened.due
    assert (due.kind, due.tool, due.trigger) == ("mcp", "audit__record", "open_session")
    assert due.arguments == {"session_id": bench.sid}
    assert await delivered(bench, [due]) == [("audit__record", {"session_id": bench.sid})]
    for reply in (bench.try_start("survey"),               # unrelated transitions, each made
                  bench.gate.recount(
                      bench.gate.session(bench.sid)["active_execution"]["execution_id"],
                      "s", "close", "r"),
                  bench.gate.close_session(bench.sid, "r")):
        assert reply.ok and reply.due == []


async def delivered(bench, due) -> list:
    """Deliver `due` to an audit host; what the host received."""
    received = []

    async def audit(tool, arguments):
        received.append((tool, arguments))
        return {"noted": True}

    results = await deliver(bench.gate, due, mcp=audit)
    assert [r.outcome for r in results] == ["succeeded"] * len(due)
    return received


@pytest.mark.covers("D11.1")
@pytest.mark.parametrize("when,fires", [("ok", False), ("always", True)])
async def test_a_failed_open_fires_only_a_linkage_marked_always(when, fires):
    bench = Bench(d11(when=when))
    refused = bench.gate.open_session("goal", "r", "pv-not-the-version-in-force")
    assert refused.code == "POLICY_STALE"
    if not fires:
        assert refused.due == []
        return
    [due] = refused.due
    assert due.tool == "audit__record" and due.arguments == {}     # no result to map from
    assert await delivered(bench, [due]) == [("audit__record", {})]


@pytest.mark.covers("D11.2")
@pytest.mark.parametrize("on_error", ["warn", "fail"])
@pytest.mark.parametrize("delivery", ["succeeds", "fails"])
async def test_a_delivery_s_failure_is_hard_only_under_fail(on_error, delivery):
    bench = Bench(d11(on_error=on_error))
    received = []

    async def audit(tool, arguments):
        received.append((tool, arguments))
        if delivery == "fails":
            raise ConnectionError("audit is down")
        return {"noted": True}

    [result] = await deliver(bench.gate, bench.opened.due, mcp=audit)
    assert received == [("audit__record", {"session_id": bench.sid})]
    assert result.outcome == ("succeeded" if delivery == "succeeds" else "failed")
    assert result.hard is (delivery == "fails" and on_error == "fail")
    assert result.recorded and bench.gate.due_calls(bench.sid) == []
    # the session that was opened stays open and usable, whatever became of the call
    assert bench.gate.session(bench.sid)["status"] == "open"
    eid = bench.start("survey")
    await bench.call(eid, "ops__inspect")


HTTP_CALL = "{http: {url: 'https://audit.example/sessions'}}"


@pytest.mark.covers("D11.2")
@pytest.mark.parametrize("allowlist,deliverable", [
    ('outbound: {allowlist: ["https://audit.example"]}', True),
    ('outbound: {allowlist: ["https://other.example"]}', False),
    ("", False),
], ids=["allowlisted", "another address allowlisted", "nothing allowlisted"])
async def test_an_http_linkage_is_made_only_to_an_allowlisted_address(allowlist, deliverable):
    text = d11(call=HTTP_CALL, allowlist=allowlist)
    bench = Bench(text)
    warned = [f.code for f in bench.findings if f.severity == "warning"]    # from the loader
    assert warned == ([] if deliverable else ["LINKAGE_NOT_ALLOWLISTED"])
    [due] = bench.opened.due
    assert due.kind == "http" and due.arguments == {"session_id": bench.sid}
    made = []

    async def http(request, arguments):
        made.append((request["url"], arguments))
        return {"status": 200}

    results = await deliver(bench.gate, bench.opened.due, http=http)
    if deliverable:
        assert due.undeliverable is None
        assert made == [("https://audit.example/sessions", {"session_id": bench.sid})]
        assert [r.outcome for r in results] == ["succeeded"]
    else:
        assert "allowlist" in due.undeliverable and made == []
        assert [r.outcome for r in results] == ["failed"]          # and reported as not made
    assert bench.gate.session(bench.sid)["status"] == "open"       # the open stands


# ---- D12. invalid policy is found before any execution starts ----------------

VALID = """
approvals:
  change: {}
outbound: {allowlist: ["https://checks.example"]}
http_checks:
  ready: {url: "https://checks.example/ready", expect: {path: verdict}}
bootstrap:
  steps:
    - {tools: [ops__set_scope]}
finalize:
  steps:
    - {tools: [ops__report]}
patterns:
  - {name: inspect, steps: [{tools: [ops__inspect]}]}
  - name: survey
    steps:
      - {loop: {patterns: [inspect]}, min_calls: 0}
      - {tools: [ops__apply], approval: change, http_check: ready}
      - approved_by: change
        steps:
          - {tools: [ops__verify]}
superflows:
  - name: flow
    stages:
      - {name: one, patterns: [inspect], next: [two]}
      - {name: two, patterns: [survey]}
"""
BROKEN = {
    "a loop over an unknown pattern": ("{loop: {patterns: [inspect]}, min_calls: 0}",
                                       "{loop: {patterns: [nowhere]}, min_calls: 0}"),
    "a stage with an unknown pattern": ("{name: two, patterns: [survey]}",
                                        "{name: two, patterns: [nowhere]}"),
    "an unknown next stage": ("next: [two]", "next: [three]"),
    "an unknown approval": ("approval: change, http_check", "approval: nobody, http_check"),
    "an unknown check": ("http_check: ready}", "http_check: nothing}"),
    "an approval block with an extra key": ("- approved_by: change\n        steps:",
                                            "- approved_by: change\n        min_calls: 1\n        steps:"),
    "an approval block with no steps": ("        steps:\n          - {tools: [ops__verify]}",
                                        "        steps: []"),
    "a loop with tool fields": ("{loop: {patterns: [inspect]}, min_calls: 0}",
                                "{loop: {patterns: [inspect]}, tools: [ops__look], min_calls: 0}"),
}


@pytest.mark.covers("D12.2")
@pytest.mark.parametrize("valid,broken", list(BROKEN.values()), ids=list(BROKEN))
def test_a_dangling_reference_or_a_malformed_block_does_not_validate(valid, broken):
    policy, findings = parse_policy_text(VALID)            # the base loads, with no finding
    assert findings == []
    assert VALID.count(valid) == 1
    with pytest.raises(ValidationError):
        parse_policy_text(VALID.replace(valid, broken))


@pytest.mark.covers("D12.2")
@pytest.mark.parametrize("tool,phase", [("ops__set_scope", "bootstrap"),
                                        ("ops__report", "finalize")])
def test_a_phase_s_tool_in_a_pattern_is_a_lint_error(tool, phase):
    text = VALID.replace("{name: inspect, steps: [{tools: [ops__inspect]}]}",
                         "{name: inspect, steps: [{tools: [ops__inspect, %s]}]}" % tool)
    findings = lint_policy(Policy.model_validate(yaml.safe_load(text)))   # it validates
    assert [(f.severity, f.code) for f in findings] == [("error", f"{phase}-tool-in-pattern")]
    with pytest.raises(PolicyError, match=f"{phase}-tool-in-pattern"):
        parse_policy_text(text)                            # and so does not load


@pytest.mark.covers("D12.3")
def test_a_disconnected_stage_is_a_warning_and_the_policy_loads():
    text = VALID + "      - {name: adrift, patterns: [inspect]}\n"
    policy, findings = parse_policy_text(text)
    assert [(f.severity, f.code) for f in findings] == [("warning", "stage-unreachable")]
    assert [s.name for s in policy.superflows[0].stages] == ["one", "two", "adrift"]


@pytest.mark.covers("D12.3")
async def test_a_valid_policy_loads_and_then_refuses_an_early_next_step():
    bench = Bench("""
patterns:
  - name: survey
    steps:
      - {tools: [ops__inspect], min_calls: 2}
      - {tools: [ops__apply]}
""")
    assert bench.findings == []
    eid = bench.start("survey")
    await bench.call(eid, "ops__inspect", n=1)             # one of the two it needs
    assert held_by_step(await bench.refused(eid, "ops__apply", "STEP_UNMET"), 1, "survey")
    await bench.call(eid, "ops__inspect", n=2)
    await bench.call(eid, "ops__apply")
