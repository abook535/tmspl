"""What whoever approves is told about requirements (decided 2026-12-11).

A declaration is checked against the pattern, and a requirement is checked
when the call is made. So a person could approve a call the gate would then
refuse. The declaration still stands, because a requirement may be unmet now
and met by the time the call is made; but the approver, and the model, are
told which declared calls would be refused as things stand, and which will
need a new reading once an earlier declared call has run."""

from chart_bench import Bench

STATUS, RESTART = "ops__get_status", "ops__restart"
POLICY = """
approvals: {change: {}}
patterns:
  - name: fix
    steps:
      - {name: look, tools: [{tool: ops__get_status, stays_callable: true}], max_calls: 5}
      - {name: act, tools: [ops__restart, ops__drain], approval: change, max_calls: 4}
rules:
  ops__restart:
    mutating: true
    requires:
      - required_call: ops__get_status
        arg_binding: [{required_call_result_path: name, gated_call_arg: service}]
        result_checks: [{required_call_result_path: health, equals: degraded}]
        since: last_mutation
"""


def degraded(name: str, **more) -> dict:
    return {"name": name, "health": "degraded", **more}


async def declared(*services: str, read=("api",), policy: str = POLICY, tool: str = RESTART):
    bench = Bench(policy)
    eid = bench.start("fix")
    for name in read:
        await bench.call(eid, STATUS, degraded(name, token="s3cret-value"), service=name)
    reply = bench.gate.declare_bundle(
        eid, [{"tool": tool, "args": {"service": name}} for name in services], "r")
    assert reply.ok, reply.error
    return bench, eid, reply


async def test_nothing_is_said_when_every_requirement_is_met():
    _, _, reply = await declared("api")
    assert reply.due[0].arguments["warnings"] == []
    assert "requirement_warnings" not in reply and "warning" not in reply


async def test_a_call_that_would_be_refused_now_is_declared_and_warned_about():
    bench, eid, reply = await declared("web")                # web was never read
    [warning] = reply.due[0].arguments["warnings"]
    assert (warning["kind"], warning["action"], warning["tool"]) == ("unmet_now", 1, RESTART)
    said = warning["message"]
    for part in (
            "Call 1 of this declaration, ops__restart({\"service\": \"web\"})",
            "would be REFUSED if it were made now",
            "The policy (the rule on 'ops__restart') lets it run only after a prior "
            "successful call of ops__get_status",
            "Against what is recorded so far:",
            "Approving does not waive this",
            "the call runs only if it is met then",
            "makes a qualifying call of ops__get_status after the approval is decided",
            "If nothing changes, this call will not run"):
        assert part in said, part
    # the same refusal the call itself would get, and no recorded value
    assert warning["detail"] in said and "s3cret" not in str(reply.due[0].arguments["warnings"])
    assert "what_to_do" not in warning                       # that is for the model
    # the model is told too, with what to do about it
    [mine] = reply["requirement_warnings"]
    assert mine["message"] == said
    assert "make a qualifying call of ops__get_status before triggering" in mine["what_to_do"]
    assert reply["warning"] == (
        "1 declared call(s) would be refused as things stand: see `requirement_warnings`, "
        "each with `what_to_do`. The declaration stands, and whoever approves is shown the "
        "same warnings. An approval does not waive a requirement")
    # the warning was right, and the way out it named works
    bench.gate.report_approval(reply["bundle_id"], True, "sam", "")
    refusal = await bench.refused(eid, RESTART, "PREREQ_UNMET", service="web")
    assert refusal.facts["unmet"][0]["detail"] == warning["detail"]
    await bench.call(eid, STATUS, degraded("web"), service="web")
    await bench.call(eid, RESTART, service="web")


async def test_each_declared_call_is_judged_on_its_own():
    _, _, reply = await declared("api", "web", "db", read=("api",))
    warnings = reply.due[0].arguments["warnings"]
    assert [(w["kind"], w["action"]) for w in warnings] == [("unmet_now", 2), ("unmet_now", 3)]
    assert reply["warning"].startswith("2 declared call(s) would be refused as things stand")


async def test_a_reading_an_earlier_declared_call_will_outdate():
    """Both were read and found degraded, so both pass now. The restart of
    api will put the reading of web out of date."""
    bench, eid, reply = await declared("api", "web", read=("api", "web"))
    [warning] = reply.due[0].arguments["warnings"]
    assert (warning["kind"], warning["action"]) == ("outdated_by_an_earlier_call", 2)
    for part in ("meets its requirements now",
                 "will stop meeting one once call 1 (ops__restart) has run",
                 "ops__restart changes what that reading describes",
                 "the model has to call ops__get_status again",
                 "What is approved here is the call and its arguments, not that reading"):
        assert part in warning["message"], part
    assert "after call 1 (ops__restart) has run, call ops__get_status again" in \
        reply["requirement_warnings"][0]["what_to_do"]
    assert "1 will need a new reading before they can run" in reply["warning"]
    assert "would be refused" not in reply["warning"]
    # and that is what happens
    bench.gate.report_approval(reply["bundle_id"], True, "sam", "")
    await bench.call(eid, RESTART, service="api")
    await bench.refused(eid, RESTART, "PREREQ_UNMET", service="web")
    await bench.call(eid, STATUS, degraded("web"), service="web")
    await bench.call(eid, RESTART, service="web")


async def test_no_outdating_warning_where_one_reading_is_enough_or_the_change_is_elsewhere():
    ever = POLICY.replace("since: last_mutation", "since: ever")
    _, _, reply = await declared("api", "web", read=("api", "web"), policy=ever)
    assert reply.due[0].arguments["warnings"] == []
    grouped = POLICY + """  ops__drain: {mutating: true}
mutation_groups:
  service: {observed_by: [ops__get_status], mutated_by: [ops__restart]}
  queue: {observed_by: [ops__get_queue], mutated_by: [ops__drain]}
"""
    bench = Bench(grouped)
    eid = bench.start("fix")
    await bench.call(eid, STATUS, degraded("api"), service="api")
    reply = bench.gate.declare_bundle(eid, [
        {"tool": "ops__drain", "args": {"queue": "q"}},
        {"tool": RESTART, "args": {"service": "api"}}], "r")
    assert reply.ok and reply.due[0].arguments["warnings"] == []    # a drain is another concern


async def test_a_requirement_an_earlier_declared_call_may_meet():
    policy = """
approvals: {change: {}}
patterns:
  - name: fix
    steps:
      - {name: act, tools: [ops__drain, ops__restart], approval: change, max_calls: 4}
rules:
  ops__restart:
    requires:
      - required_call: ops__drain
        result_checks: [{required_call_result_path: drained, equals: true}]
"""
    bench = Bench(policy)
    eid = bench.start("fix")
    reply = bench.gate.declare_bundle(eid, [
        {"tool": "ops__drain", "args": {"service": "api"}},
        {"tool": RESTART, "args": {"service": "api"}}], "r")
    [warning] = reply.due[0].arguments["warnings"]
    assert (warning["kind"], warning["action"]) == ("unmet_now", 2)
    assert ("It may come to be met by call 1 of this declaration (ops__drain), which is "
            "listed before it; that depends on what that call returns") in warning["message"]
    assert "after the approval is decided" not in warning["message"]
    assert "trigger call 1 (ops__drain) first" in reply["requirement_warnings"][0]["what_to_do"]
    bench.gate.report_approval(reply["bundle_id"], True, "sam", "")
    await bench.call(eid, "ops__drain", {"drained": True}, service="api")
    await bench.call(eid, RESTART, service="api")


async def test_a_step_s_own_requirement_is_warned_about_and_named():
    policy = POLICY.replace(
        "approval: change, max_calls: 4}",
        "approval: change, max_calls: 4, requires: [{required_call: ops__get_status, "
        "min_count: 2}]}").replace("since: last_mutation", "since: ever")
    _, _, reply = await declared("api", policy=policy)
    [warning] = reply.due[0].arguments["warnings"]
    assert "The policy (the step 'act') lets it run only after 2 prior successful calls" \
        in warning["message"]


async def test_a_hidden_argument_is_not_shown_in_a_warning():
    policy = POLICY + "    hide_params: [token]\n"
    bench = Bench(policy)
    eid = bench.start("fix")
    await bench.call(eid, STATUS, degraded("api"), service="api")
    reply = bench.gate.declare_bundle(
        eid, [{"tool": RESTART, "args": {"service": "web", "token": "tok-12345"}}], "r")
    assert reply.ok, reply.error
    assert "tok-12345" not in str(reply.due[0].arguments) + str(dict(reply))
    assert "not what was approved. 1 declared call(s) would be refused as things stand: see" \
        in reply["warning"]


async def test_a_call_listed_after_it_is_not_counted_on():
    policy = """
approvals: {change: {}}
patterns:
  - name: fix
    steps:
      - {name: act, tools: [ops__drain, ops__restart], approval: change, max_calls: 4}
rules:
  ops__restart:
    requires: [ops__drain]
"""
    bench = Bench(policy)
    reply = bench.gate.declare_bundle(bench.start("fix"), [
        {"tool": RESTART, "args": {"service": "api"}},
        {"tool": "ops__drain", "args": {"service": "api"}}], "r")
    [warning] = reply.due[0].arguments["warnings"]
    assert warning["action"] == 1 and "It may come to be met by" not in warning["message"]
    assert "qualifying call of ops__drain after the approval is decided" in warning["message"]
