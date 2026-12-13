"""A linkage that calls a tool.

Such a call is the gate's own and nothing in the policy is applied to it,
which a policy did not show: a tool could be classed blocked and still be
run by a linkage. It must now say `outside_the_gate: true`, and may not
name a blocked tool.
"""

import pytest
import yaml
from pydantic import ValidationError

from tmspl.lint import lint_policy
from tmspl.load import parse_policy_text
from tmspl.model import Policy

BASE = """
classification:
  default: gated
  blocked: [admin__delete_user, "danger__*"]
outbound: {allowlist: ["https://hooks.test"]}
approvals: {boss: {}}
patterns:
  - name: work
    steps:
      - {tools: [ops__status], max_calls: 5}
rules:
  audit__guarded: {max_calls_per_session: 1, approval: boss}
linkages:
"""


def text(*links: str) -> str:
    return BASE + "".join(f"  - {link}\n" for link in links)


def load(*links: str) -> Policy:
    return Policy.model_validate(yaml.safe_load(text(*links)))


def codes(policy: Policy) -> list[str]:
    return [f.code for f in lint_policy(policy) if f.code.startswith("LINKAGE_")]


OK = "{name: a, trigger: open_session, call: {mcp: audit__note, outside_the_gate: true}}"


@pytest.mark.covers("D22.1")
@pytest.mark.parametrize("call", ["{mcp: audit__note}",
                                  "{mcp: audit__note, outside_the_gate: false}"])
def test_a_linkage_to_a_tool_must_say_it_runs_outside_the_gate(call):
    with pytest.raises(ValidationError) as caught:
        load(f"{{name: a, trigger: open_session, call: {call}}}")
    message = str(caught.value)
    assert "runs OUTSIDE the gate" in message and "'audit__note'" in message
    assert "`outside_the_gate: true`" in message


@pytest.mark.covers("D22.1")
def test_said_so_it_loads_and_runs_as_before():
    policy = load(OK)
    assert policy.linkages[0].call.outside_the_gate is True
    assert codes(policy) == []
    again = Policy.model_validate(policy.model_dump(mode="json"))
    assert again.linkages[0].call.outside_the_gate is True


@pytest.mark.covers("D22.1")
def test_the_flag_is_for_tools_and_not_for_http():
    http = "{http: {url: 'https://hooks.test/x', method: POST}"
    load(f"{{name: h, trigger: open_session, call: {http}}}}}")
    with pytest.raises(ValidationError, match="goes with `mcp`"):
        load(f"{{name: h, trigger: open_session, call: {http}, outside_the_gate: true}}}}")


@pytest.mark.covers("D22.2")
@pytest.mark.parametrize("target", ["admin__delete_user", "danger__wipe"])
def test_a_linkage_may_not_call_a_blocked_tool(target):
    link = (f"{{name: a, trigger: close_session, "
            f"call: {{mcp: {target}, outside_the_gate: true}}}}")
    with pytest.raises(ValidationError) as caught:
        load(link)
    message = str(caught.value)
    assert f"linkage 'a' calls {target!r}" in message
    assert "classes as blocked" in message and "WOULD run" in message
    with pytest.raises(Exception, match="classes as blocked"):
        parse_policy_text(text(link))


@pytest.mark.covers("D22.3")
def test_a_warning_when_the_target_has_a_rule_that_will_not_apply():
    policy = load("{name: a, trigger: open_session, "
                  "call: {mcp: audit__guarded, outside_the_gate: true}}")
    [found] = [f for f in lint_policy(policy) if f.code == "LINKAGE_SKIPS_RULE"]
    assert found.severity == "warning"
    assert "approval, max_calls_per_session" in found.message
    assert "none of that is applied" in found.message


@pytest.mark.covers("D22.4")
@pytest.mark.parametrize("mapping,named", [
    ("{title: args.goal}", "title"),
    ("{payload: args}", "payload"),
    ("{a: args.goal, b: result.gate_session_id, c: args.reason}", "a, c"),
])
def test_a_warning_when_the_call_is_handed_what_the_model_sent(mapping, named):
    policy = load("{name: a, trigger: open_session, "
                  "call: {mcp: audit__note, outside_the_gate: true}, "
                  f"map: {mapping}}}")
    [found] = [f for f in lint_policy(policy)
               if f.code == "LINKAGE_TAKES_MODEL_INPUT"]
    assert f"({named})" in found.message
    assert "each time that call succeeds" in found.message


@pytest.mark.covers("D22.4")
def test_the_warning_says_when_a_refused_call_fires_it_too():
    policy = load("{name: a, trigger: close_session, when: always, "
                  "call: {mcp: audit__note, outside_the_gate: true}, "
                  "map: {why: args.reason}}")
    [found] = [f for f in lint_policy(policy)
               if f.code == "LINKAGE_TAKES_MODEL_INPUT"]
    assert "even when that call is refused" in found.message


@pytest.mark.covers("D22.4")
def test_no_warning_for_values_that_are_not_the_model_s():
    policy = load("{name: a, trigger: open_session, "
                  "call: {mcp: audit__note, outside_the_gate: true}, "
                  "map: {id: result.gate_session_id, kind: 'const:open'}}")
    assert codes(policy) == []
