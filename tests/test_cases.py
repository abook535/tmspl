"""Runs the conformance cases in tests/cases/ (format: tests/cases/README.md).

A case scripts what each tool returns, so no tools are needed: the runner goes
through callpath.begin_call / finish_call exactly as a host would.
"""

from pathlib import Path

import pytest
import yaml

from tmspl.callpath import CallContext, begin_call, failed, finish_call, succeeded
from tmspl.engine import Engine
from tmspl.model import Policy
from memory_under_test import Recorder

CASES = sorted((Path(__file__).parent / "cases").glob("*.yaml"))


def _prefixes(doc: dict) -> list[str]:
    return sorted({c["tool"].split("__", 1)[0] for c in doc["calls"]})


def _case(path: Path):
    """A case file as a test, marked with the chart cases its `covers:` names."""
    covers = (yaml.safe_load(path.read_text()) or {}).get("covers") or []
    return pytest.param(path, id=path.stem,
                        marks=[pytest.mark.covers(*covers)] if covers else [])


@pytest.mark.parametrize("path", [_case(p) for p in CASES])
async def test_case(path, tmp_path):
    doc = yaml.safe_load(path.read_text())
    engine = Engine(Policy.model_validate(doc["policy"]),
                    Recorder())
    eid = None
    session = doc.get("session") or {}
    if not session.get("none"):
        sid = engine.open_session(doc["name"], "case")["gate_session_id"]
        if "pattern" in session:
            eid = engine.start_execution(
                sid, "case", "", pattern_name=session["pattern"])["execution_id"]
        else:
            eid = engine.start_execution(
                sid, "case", "", plan_steps=session["plan"])["execution_id"]

    for n, call in enumerate(doc["calls"], 1):
        where = f"{path.name} call {n} ({call['tool']})"
        context = CallContext(
            None if call.get("outside_session") else eid, call.get("reason"))
        expect = call["expect"]
        begun = begin_call(engine, call["tool"], call.get("args"), context)
        if begun.refusal is not None:
            assert {"refuse": begun.refusal.code} == expect, where
            continue

        if begun.answer is not None:
            assert expect == "answer", where
            out = begun.answer
        else:
            assert expect == "allow", where
            if "tool_gets" in call:
                assert begun.arguments == call["tool_gets"], where
            outcome = (failed(call["fails"]) if "fails" in call
                       else succeeded(call.get("returns")))
            out = await finish_call(engine, begun, outcome)
        if "model_sees" in call:
            assert out.result == call["model_sees"], where


def test_there_are_cases():
    assert CASES, "no conformance cases found"
