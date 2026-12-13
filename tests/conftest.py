"""Test wiring for the DSL workspace.

A cut-down copy of stratigate/gateway/tests/conftest.py: the same test policy
and the same `test_policy` / `engine` fixtures, without the gateway app, the
toy upstream or its MCP client. In their place, `host` is a plain-Python host
(tests/host.py) and `client` is an object with the gateway client's
`call_tool(name, args)` shape, so tests ported from the gateway read the same.
"""

import pytest
import yaml

from host import Host, TestClient

from tmspl.engine import Engine
from tmspl.model import Policy
from memory_under_test import Recorder
# The permutation coverage report: these are pytest hooks, picked up by name.
from permutation_coverage import (  # noqa: F401
    pytest_collection_modifyitems, pytest_configure, pytest_runtest_logreport,
    pytest_runtest_logstart, pytest_sessionstart, pytest_terminal_summary,
    pytest_unconfigure)


TEST_POLICY_YAML = """
version: 1
description: test policy
classification:
  default: gated
  blocked: ["toy__delete_volume"]
patterns:
  - name: diagnose-then-fix
    description: triage before remediation
    steps:
      - name: triage
        tools: [toy__get_status, toy__list_alerts]
        min_calls: 1
        max_calls: 4
      - name: remediate
        tools: [toy__restart_service]
        min_calls: 0
        max_calls: 1
        requires:
          - required_call: toy__get_status
            result_checks:
              - {required_call_result_path: health, equals: degraded}
            since: ever
      - name: verify
        tools: [toy__get_status]
        min_calls: 1
  - name: scan-then-check
    description: clause forms - a wildcard path and a containment test
    steps:
      - {name: scan, tools: [toy__list_alerts]}
      - name: check
        tools: [toy__get_status]
        requires:
          - {required_call: toy__list_alerts, result_checks: [{required_call_result_path: '*.severity', equals: high}]}
          - {required_call: toy__list_alerts, result_checks: [{required_call_result_path: 0.service, has_text: d}]}
  - name: scan-then-check-critical
    description: clause forms - a value the alerts never show
    steps:
      - {name: scan, tools: [toy__list_alerts]}
      - name: check
        tools: [toy__get_status]
        requires:
          - {required_call: toy__list_alerts, result_checks: [{required_call_result_path: '*.severity', equals: critical}]}
  - name: gather-twice
    description: clause forms - min_count
    steps:
      - {name: gather, tools: [toy__get_status], max_calls: 5}
      - name: act
        tools: [toy__list_alerts]
        requires: [{required_call: toy__get_status, min_count: 2}]
rules:
  toy__restart_service:
    max_calls_per_session: 2
    mutating: true
    requires:
      - required_call: toy__get_status
        arg_binding:
          - {required_call_result_path: service, gated_call_arg: service}
  toy__request_approval:
    redact_result: ["approval_id"]
  toy__check_approval:
    repeatable: true          # poll-style read: re-checking must not be refused
    inject_args:
      approval_id:
        tools: [toy__request_approval]
        path: approval_id
        match_arg: ticket
        match_path: ticket
  toy__mint_ticket: {}
  toy__open_ticket: {}
  toy__issue_token:
    redact_result:
      - path: secret           # replace the real secret with a stand-in token
        alias: snow
        redeem_at: [toy__use_token.secret]
loop_guard:
  max_calls_per_execution: 12
  max_repeat_identical: 1
adhoc_plans:
  enabled: true
  allowed_tools: ["toy__*"]
  max_steps: 5
approvals:
  change: {max_actions: 3}
wait:
  enabled: true
  max_seconds: 0.05
"""


@pytest.fixture
def test_policy() -> Policy:
    return Policy.model_validate(yaml.safe_load(TEST_POLICY_YAML))


@pytest.fixture
def engine(tmp_path, test_policy):
    store = Recorder()
    eng = Engine(test_policy, store)
    yield eng


@pytest.fixture
def host(engine) -> Host:
    return Host(engine)


@pytest.fixture
def client(host) -> TestClient:
    return TestClient(host)


def unwrap(result):
    """The gateway suite unwraps MCP results. Here results are already plain
    data; kept so ported tests need no edits."""
    return result


async def policy_version(client) -> str:
    return (await client.call_tool("get_policy", {}))["policy_version"]


async def gated_call(client, execution_id: str, tool: str,
                     reason: str = "testing", **tool_args):
    """Call a tool through the host, the way the gateway suite's helper calls
    one through the dispatcher."""
    return await client.call_tool("call_tool", {
        "name": tool,
        "args": {**tool_args, "execution_id": execution_id, "reason": reason},
    })
