"""Session memory: the engine keeps everything in the process, and a host may
hand it a memory that is given a document each time a record changes. TMSPL
ships no memory; it checks one against the contract when the gate is built."""

import pytest
import yaml

from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.memory import DOC_VERSION, SAVES, check_memory
from tmspl.model import Policy
from tmspl.results import AdapterError

POLICY = """
classification: {default: gated}
patterns:
  - name: work
    steps:
      - {name: look, tools: [t__look], max_calls: 3}
      - {name: fix, tools: [t__fix], min_calls: 0, approval: change}
      - {name: act, tools: [t__act], max_calls: 9}
approvals: {change: {}}
loop_guard: {max_calls_per_execution: 30, max_repeat_identical: 5}
"""


def _policy() -> Policy:
    return Policy.model_validate(yaml.safe_load(POLICY))


class Recorder:
    """A memory that notes each document it is handed. It has the five saves
    and nothing to read anything back with."""

    def __init__(self):
        self.saves: list[tuple[str, dict]] = []
        self.failing: set[str] = set()

    def _note(self, name, doc):
        if name in self.failing:
            raise OSError(f"{name}: the database is down")
        self.saves.append((name, doc))

    def save_session(self, doc): self._note("save_session", doc)
    def save_execution(self, doc): self._note("save_execution", doc)
    def save_call(self, doc): self._note("save_call", doc)
    def save_bundle(self, doc): self._note("save_bundle", doc)
    def save_policy_version(self, doc): self._note("save_policy_version", doc)

    def latest(self, name, id):
        return [d for n, d in self.saves if n == name and d["id"] == id][-1]


async def _a_session(gate) -> tuple[str, str]:
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    ctx = CallContext(eid, "r")
    await gate.finish_call(gate.begin_call("t__look", {}, ctx), succeeded({"seen": 1}))
    declared = gate.declare_bundle(eid, [{"tool": "t__fix", "args": {"n": 1}}], "r")
    gate.report_approval(declared["bundle_id"], True, by="sam")
    await gate.finish_call(gate.begin_call("t__fix", {}, ctx), succeeded({"fixed": True}))
    assert gate.recount(eid, "done", "continue", "r").ok
    assert gate.close_session(sid, "r").ok
    return sid, eid


# ---- on its own ----------------------------------------------------------------

async def test_with_no_memory_everything_is_kept_in_the_process():
    gate = Gate(_policy(), tools=UNCHECKED)
    sid, _ = await _a_session(gate)
    assert gate.ledger(sid)["total"] > 5
    assert gate.save_failures() == []


async def test_a_new_gate_starts_empty():
    memory = Recorder()
    first = Gate(_policy(), memory, tools=UNCHECKED)
    sid = first.open_session("g", "r", first.policy_version)["gate_session_id"]
    second = Gate(_policy(), memory, tools=UNCHECKED)        # the same memory
    assert second.operator.sessions() == []
    assert second.session(sid).code == "UNKNOWN_SESSION"
    assert first.session(sid).ok                             # the first is untouched


# ---- a memory is handed a document for each change ------------------------------

async def test_a_memory_is_handed_the_whole_record_each_time_it_changes():
    memory = Recorder()
    gate = Gate(_policy(), memory, tools=UNCHECKED)
    sid, eid = await _a_session(gate)
    names = [name for name, _ in memory.saves]
    assert names[0] == "save_policy_version" and names[1] == "save_session"
    assert {"save_session", "save_execution", "save_call", "save_bundle",
            "save_policy_version"} <= set(names)
    # every document carries its id and the shape it has
    assert all("id" in doc and doc["doc_version"] == DOC_VERSION
               for _, doc in memory.saves)
    # the latest document is the record as it is now
    session = memory.latest("save_session", sid)
    assert (session["goal"], session["open_reason"], session["status"]) == ("g", "r", "closed")
    execution = memory.latest("save_execution", eid)
    assert (execution["session_id"], execution["status"], execution["summary"]) \
        == (sid, "recounted", "done")
    assert execution["pattern"]["name"] == "work"
    [bundle_id] = {d["id"] for n, d in memory.saves if n == "save_bundle"}
    assert memory.latest("save_bundle", bundle_id)["actions"] == [
        {"tool": "t__fix", "args": {"n": 1}, "consumed": True}]
    look = next(d for n, d in memory.saves
                if n == "save_call" and d["tool"] == "t__look" and d["ok"])
    assert (look["execution_id"], look["result"]) == (eid, {"seen": 1})
    # one call document for each entry in the engine's own log
    assert names.count("save_call") == len(gate.engine._calls)


async def test_a_call_is_handed_over_once_and_a_policy_version_once():
    memory = Recorder()
    gate = Gate(_policy(), memory, tools=UNCHECKED)
    await _a_session(gate)
    call_ids = [d["id"] for n, d in memory.saves if n == "save_call"]
    assert len(call_ids) == len(set(call_ids))
    gate.operator.load_policy(_policy(), source="again")       # the same content
    assert [n for n, _ in memory.saves].count("save_policy_version") == 1


async def test_what_the_memory_does_to_a_document_does_not_reach_the_engine():
    class Meddler(Recorder):
        def save_call(self, doc):
            if isinstance(doc.get("result"), dict):
                doc["result"]["seen"] = "changed"
            super().save_call(doc)

    gate = Gate(_policy(), Meddler(), tools=UNCHECKED)
    sid, _ = await _a_session(gate)
    [look] = [c for c in gate.engine._calls if c["tool"] == "t__look"]
    assert look["result"] == {"seen": 1}


async def test_every_save_is_optional():
    class CallsOnly:
        def __init__(self):
            self.calls = []

        def save_call(self, doc):
            self.calls.append(doc)

    memory = CallsOnly()
    gate = Gate(_policy(), memory, tools=UNCHECKED)
    await _a_session(gate)
    assert len(memory.calls) == len(gate.engine._calls)
    assert gate.save_failures() == []


# ---- the contract ---------------------------------------------------------------

def test_the_contract_is_five_saves():
    assert set(SAVES) == {"save_session", "save_execution", "save_call",
                          "save_bundle", "save_policy_version"}
    check_memory(Recorder())


def test_a_memory_that_does_not_match_the_contract_stops_the_gate_starting():
    class Wrong:
        def save_sesion(self, doc):                          # misspelt
            pass
        def save_call(self):                                 # takes no document
            pass
        save_bundle = "not callable"

    with pytest.raises(AdapterError) as refused:
        Gate(_policy(), Wrong(), tools=UNCHECKED)
    text = str(refused.value)
    # every problem at once, each named
    assert "Wrong does not match the contract" in text
    assert "save_sesion: not a save TMSPL makes" in text
    assert "save_call: must take one argument" in text
    assert "save_bundle: not callable" in text


def test_a_memory_with_none_of_the_saves_is_refused():
    class Nothing:
        def store(self, doc):
            pass

    with pytest.raises(AdapterError, match="none of the saves"):
        check_memory(Nothing())


# ---- when the memory fails --------------------------------------------------------

async def test_a_failing_memory_does_not_interrupt_the_session():
    memory = Recorder()
    gate = Gate(_policy(), memory, tools=UNCHECKED)
    memory.failing = set(SAVES)                              # everything fails
    opened = gate.open_session("g", "r", gate.policy_version)
    # the call succeeded, and says which saves the memory did not take
    assert opened.ok and not opened.broken
    assert [f["save"] for f in opened.save_failures] == ["save_session", "save_call"]
    assert "the database is down" in opened.save_failures[0]["error"]
    sid = opened["gate_session_id"]
    assert opened.save_failures[0]["id"] == sid
    eid = gate.start_pattern(sid, "work", "r")["execution_id"]
    ctx = CallContext(eid, "r")
    begun = gate.begin_call("t__act", {}, ctx)               # refused: step 1 first
    assert begun.refusal.code == "STEP_UNMET"
    assert [f["save"] for f in begun.save_failures] == ["save_call"]
    begun = gate.begin_call("t__look", {}, ctx)
    assert begun.decision == "allow" and begun.save_failures == []
    done = await gate.finish_call(begun, succeeded({"seen": 1}))
    assert not done.broken and done.result == {"seen": 1}
    assert [f["save"] for f in done.save_failures] == ["save_call"]
    # the session went on exactly as it would have: the engine decides from
    # what it holds itself
    assert gate.begin_call("t__act", {}, ctx).decision == "allow"
    assert gate.ledger(sid)["total"] >= 4
    # and the host can ask for all of them
    everything = gate.save_failures()
    assert len(everything) == gate.engine.memory.failed >= 5
    assert [f["n"] for f in everything] == list(range(1, len(everything) + 1))
    assert gate.save_failures(since=len(everything) - 1) == everything[-1:]


async def test_a_reply_lists_only_the_failures_of_its_own_call():
    memory = Recorder()
    gate = Gate(_policy(), memory, tools=UNCHECKED)
    memory.failing = {"save_session"}
    first = gate.open_session("g", "r", gate.policy_version)
    memory.failing = set()
    second = gate.open_session("g", "r", gate.policy_version)
    assert [f["save"] for f in first.save_failures] == ["save_session"]
    assert second.save_failures == []
    assert len(gate.save_failures()) == 1
