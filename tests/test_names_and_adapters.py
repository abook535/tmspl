"""Tool names, tool registration, and the clock and id adapters."""

import pytest
import yaml

from tmspl.engine import Engine
from tmspl.model import Policy
from tmspl.names import is_tool_name, split_tool_name
from tmspl.results import HostError
from memory_under_test import Recorder

POLICY = """
classification: {default: gated, blocked: [ops__delete_volume]}
patterns:
  - {name: work, steps: [{tools: [ops__get_status, ops__restrat]}]}
rules:
  ops__get_status: {max_calls_per_session: 5}
"""


def _policy() -> Policy:
    return Policy.model_validate(yaml.safe_load(POLICY))


# ---- names -----------------------------------------------------------------

@pytest.mark.parametrize("name,expected", [
    ("ops__get_status", ("ops", "get_status")),
    ("local__read", ("local", "read")),
    ("github__repos__list", ("github", "repos__list")),   # first __ only
    ("my_server__tool", ("my_server", "tool")),
    ("a-b__c", ("a-b", "c")),
])
def test_a_name_splits_at_the_first_double_underscore(name, expected):
    assert split_tool_name(name) == expected


@pytest.mark.parametrize("name", [
    "get_status",        # no prefix: that is a session call, not a tool
    "ops_get_status",    # single underscore
    "__tool",            # empty prefix
    "ops__",             # empty tool
    "my___tool",         # prefix "my_" or tool "_tool": cannot tell
    "",
])
def test_a_malformed_name_is_refused(name):
    assert not is_tool_name(name)
    with pytest.raises(HostError):
        split_tool_name(name)


# ---- registration ----------------------------------------------------------

def test_registration_is_optional_and_checks_names():
    engine = Engine(_policy(), Recorder())
    assert engine.registered_tools is None
    assert engine.unregistered_policy_tools() == []      # nothing to compare with
    engine.register_tools(["ops__get_status", "ops__delete_volume", "kb__fetch"])
    assert engine.prefixes == {"ops", "kb"}
    with pytest.raises(HostError):
        engine.register_tools(["ops__get_status", "not_a_tool_name"])
    # a failed registration leaves the earlier one in place
    assert "kb__fetch" in engine.registered_tools


def test_a_policy_naming_a_tool_that_does_not_exist_is_reported():
    engine = Engine(_policy(), Recorder(),
                    tools=["ops__get_status", "ops__restart", "ops__delete_volume"])
    assert engine.unregistered_policy_tools() == ["ops__restrat"]   # the typo


def test_registration_can_be_replaced_when_the_hosts_tools_change():
    engine = Engine(_policy(), Recorder(), tools=["ops__get_status"])
    engine.register_tools(["ops__get_status", "ops__restrat", "ops__delete_volume"])
    assert engine.unregistered_policy_tools() == []


# ---- clock and ids ---------------------------------------------------------

def test_ids_and_times_come_from_the_adapters_when_given():
    ticks = iter(range(1000, 2000))
    counters: dict[str, int] = {}

    def ids(prefix: str) -> str:
        counters[prefix] = counters.get(prefix, 0) + 1
        return f"{prefix}-{counters[prefix]}"

    engine = Engine(_policy(), Recorder(),
                    clock=lambda: float(next(ticks)), ids=ids)
    sid = engine.open_session("g", "r")["gate_session_id"]
    eid = engine.start_execution(sid, "r", "i", pattern_name="work")["execution_id"]
    assert (sid, eid) == ("sess-1", "exec-1")
    ctx = engine.gate_check("ops__get_status", {"execution_id": eid, "reason": "r"})
    engine.record_gated(ctx, ok=True, result={"health": "ok"})
    stamp = engine._executions[eid].calls[-1].ts
    assert 1000 <= stamp < 2000


def test_two_runs_with_the_same_adapters_produce_the_same_ids():
    def run() -> tuple[str, str]:
        n = {"i": 0}

        def ids(prefix: str) -> str:
            n["i"] += 1
            return f"{prefix}-{n['i']}"

        engine = Engine(_policy(), Recorder(), clock=lambda: 0.0, ids=ids)
        sid = engine.open_session("g", "r")["gate_session_id"]
        eid = engine.start_execution(sid, "r", "i", pattern_name="work")["execution_id"]
        return sid, eid

    assert run() == run()


def test_defaults_still_work_with_no_adapters():
    engine = Engine(_policy(), Recorder())
    sid = engine.open_session("g", "r")["gate_session_id"]
    # the whole of a random uuid, not part of one: an id is what a client
    # presents to act in a session
    assert sid.startswith("sess-") and len(sid) == len("sess-") + 32
    assert all(ch in "0123456789abcdef" for ch in sid[5:])


def test_every_kind_of_id_is_the_full_length_and_none_repeat():
    from tmspl.engine import system_id
    made = [system_id(prefix) for prefix in ("sess", "exec", "bundle", "call",
                                             "link", "check") for _ in range(200)]
    assert all(len(i.split("-", 1)[1]) == 32 for i in made)
    assert len(set(made)) == len(made)
