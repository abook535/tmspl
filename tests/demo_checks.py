"""What the chart tests on the demo policy share: the tool names, a world to
run them in, and what counts as proof of an outcome.

"Allowed" is asserted as: let through, the server was asked to run it, and it
succeeded. "Refused" as: the code, and the server was not asked."""

import pytest

from color_status_world import COLORS, World
from memory_under_test import Recorder

READ = {c: f"svc8090__get_{c}_status" for c in COLORS}
FIX = {c: f"svc8090__fix_{c}" for c in COLORS}
REQUEST = "svc8091__request_approval"
CHECK = "svc8091__check_approval"
GUIDE = "svc8090__diagnostic_guideline"
GROUPS = "svc8090__list_groups"


@pytest.fixture
def world():
    memory = Recorder()
    made = World(memory)
    made.memory = memory           # read back by the logging assertions
    return made


async def allowed(world, eid, tool, **args):
    before = len(world.ran(tool))
    done = await world.call(eid, tool, **args)
    assert done.refusal is None, (tool, done.refusal)
    assert done.invoked and done.outcome == "succeeded", (tool, done.error)
    assert len(world.ran(tool)) == before + 1, tool
    return done


async def refused(world, eid, tool, code, **args):
    before = len(world.ran(tool))
    done = await world.call(eid, tool, **args)
    assert done.refusal is not None, f"{tool} was let through"
    assert done.refusal.code == code, (tool, done.refusal.code)
    assert not done.invoked and len(world.ran(tool)) == before, tool
    return done.refusal


# The three requirements a fix must meet, as a refusal lists them.
FIX_STEP = {"kind": "step", "pattern": "diagnose-then-fix", "step": "fix",
            "index": 2}
DIAGNOSE_STEP = {"kind": "step", "pattern": "diagnose-then-fix",
                 "step": "diagnose", "index": 1}
REQUEST_STEP = {"kind": "step", "pattern": "approval-flow", "step": "request",
                "index": 1}


def clause(source: dict, tools, scope: str):
    return (tuple(sorted(source.items())), tuple(sorted(tools)), scope)


def group_clause():
    return clause(FIX_STEP, READ.values(), "execution")


def approval_clause():
    return clause({"kind": "rule", "rule": "svc8090__fix_*"}, [CHECK], "session")


def color_clause(color):
    return clause({"kind": "rule", "rule": FIX[color]}, [READ[color]], "execution")


def missing(refusal) -> list:
    """The unmet requirements of a PREREQ_UNMET refusal, each as (its whole
    source, the tools it wants, its scope). The refusal's own source must be
    that of the first one."""
    unmet = refusal.facts["unmet"]
    assert refusal.facts["source"] == unmet[0]["source"]
    return sorted(clause(u["source"], u["tools"], u["scope"]) for u in unmet)


def held_by(refusal, step: dict) -> bool:
    """A STEP_UNMET refusal names the earlier step, and lists no clauses."""
    return (refusal.code == "STEP_UNMET" and refusal.facts["source"] == step
            and "unmet" not in refusal.facts)


def first_source(clauses: list) -> dict:
    """The source a refusal leads with: the step's clause, then the rules in
    the order the policy writes them (which is the order given here)."""
    return dict(clauses[0][0])


async def fails(world, eid, tool, **args):
    """The call is let through, the server is asked, and the server fails."""
    before = len(world.ran(tool))
    rows_before = len(world.memory.calls(execution_id=eid, tool=tool))
    done = await world.call(eid, tool, **args)
    assert done.refusal is None, (tool, done.refusal)
    assert done.invoked and done.outcome == "failed" and done.error, tool
    assert len(world.ran(tool)) == before + 1, tool
    # and the gate recorded it as a failure, not as unknown or not run
    rows = world.memory.calls(execution_id=eid, tool=tool)
    assert len(rows) == rows_before + 1, "the failed call was not recorded"
    assert (rows[-1]["ok"], rows[-1]["verdict"]) == (False, "allowed"), rows[-1]
    return done


def recount(world, eid, decision: str = "close"):
    reply = world.gate.recount(eid, "done", decision, "test")
    assert reply.ok, reply.error
    return reply


async def settle(gate, begun, outcome=None):
    """Finish a call that was begun by hand; it must be recorded cleanly."""
    from tmspl.gate import succeeded
    outcome = outcome or succeeded({})
    done = await gate.finish_call(begun, outcome)
    assert done.refusal is None and done.outcome == outcome.kind, done
    return done


REAL = object()          # in a Scripted queue: let the server answer itself


class Scripted:
    """A server whose next replies to chosen tools are given by the test:
    a dict is returned as the reply, an exception is raised, REAL passes the
    call through. Once a tool's queue is empty the server answers itself."""

    def __init__(self, server, replies: dict):
        self.server = server
        self.replies = {tool: list(queue) for tool, queue in replies.items()}

    def call(self, tool, args):
        queue = self.replies.get(tool)
        reply = queue.pop(0) if queue else REAL
        if reply is REAL:
            return self.server.call(tool, args)
        if isinstance(reply, Exception):
            raise reply
        return dict(reply)
