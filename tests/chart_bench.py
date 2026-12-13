"""A bench for the chart tests that run on a policy of their own: a gate over
the policy text, one session, and a host that records what it is asked to
run. What counts as proof of an outcome is the same as in demo_checks.py."""

from memory_under_test import Recorder
from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.load import parse_policy_text


class Bench:
    def __init__(self, policy_text: str, superflow: str | None = None):
        self.policy, self.findings = parse_policy_text(policy_text)   # the loader: lint applies
        self.memory = Recorder()
        self.gate = Gate(self.policy, self.memory, tools=UNCHECKED)
        self.ran: list[tuple[str, dict]] = []
        self.opened = None                     # the reply that opened the latest session
        self.sid = self.open(superflow)

    def open(self, superflow: str | None = None) -> str:
        """Open a session. `sid` and `opened` stay those of the first one."""
        reply = self.gate.open_session("goal", "r", self.gate.policy_version, superflow)
        assert reply.ok, reply.error
        if self.opened is None:
            self.opened = reply
        return reply["gate_session_id"]

    # -- executions ---------------------------------------------------------- #
    def try_start(self, pattern: str, parent: str | None = None,
                  stage: str | None = None, sid: str | None = None):
        return self.gate.start_pattern(sid or self.sid, pattern, "r", "",
                                       parent, stage)

    def start(self, pattern: str, parent: str | None = None,
              stage: str | None = None, sid: str | None = None) -> str:
        reply = self.try_start(pattern, parent, stage, sid)
        assert reply.ok, reply.error
        return reply["execution_id"]

    def try_plan(self, steps: list[dict], stage: str | None = None,
                 sid: str | None = None):
        sid = sid or self.sid
        token = self.gate.plan_schema(sid)["plan_token"]
        return self.gate.submit_plan(sid, steps, "r", "", stage, token)

    def recount(self, eid: str, decision: str = "continue", summary: str = "done"):
        reply = self.gate.recount(eid, summary, decision, "r")
        assert reply.ok, reply.error
        return reply

    # -- calls --------------------------------------------------------------- #
    async def send(self, eid: str, tool: str, result, args: dict):
        before = len(self.ran)

        async def host(arguments):
            self.ran.append((tool, dict(arguments)))
            return succeeded(result)

        done = await self.gate.run_call(tool, args, host, CallContext(eid, "r"))
        return done, self.ran[before:]

    async def call(self, eid: str, tool: str, result=None, **args):
        """The call is let through, the host runs it once, and it succeeds."""
        return await self.runs(eid, tool, args, args, result)

    async def runs(self, eid: str, tool: str, sent: dict, received: dict, result=None):
        """As `call`, where the gate is to hand the host other arguments than
        the caller sent (frozen, injected or turned back from a stand-in)."""
        result = {} if result is None else result
        done, ran = await self.send(eid, tool, result, sent)
        assert done.refusal is None, (tool, done.refusal)
        assert done.invoked and done.outcome == "succeeded", (tool, done)
        assert ran == [(tool, received)], (tool, ran)
        return done

    async def ends(self, eid: str, tool: str, outcome, **args):
        """The call is let through and the host reports `outcome` for it
        (failed(...), unknown(...), not_run(...))."""
        async def host(arguments):
            return outcome

        done = await self.gate.run_call(tool, args, host, CallContext(eid, "r"))
        assert done.refusal is None, (tool, done.refusal)
        return done

    async def refused(self, eid: str, tool: str, code: str, **args):
        """The call is refused with `code` and the host is not asked."""
        done, ran = await self.send(eid, tool, {}, args)
        assert done.refusal is not None, f"{tool} was let through"
        assert done.refusal.code == code and ran == [], (tool, done.refusal)
        assert not done.invoked
        return done.refusal

    async def one(self, pattern: str, *calls, decision: str = "continue",
                  stage: str | None = None, summary: str = "done"):
        """One whole top-level iteration: start, make `calls` (each a
        (tool, result) pair), recount. Returns (execution id, the recap)."""
        eid = self.start(pattern, stage=stage)
        for n, (tool, result) in enumerate(calls):
            await self.call(eid, tool, result, n=n)
        return eid, self.recount(eid, decision, summary)


def held_by_step(refusal, index: int, pattern: str | None = None) -> bool:
    """A STEP_UNMET refusal names the earlier step (by position, and by
    pattern when given) and lists no clauses."""
    source = refusal.facts["source"]
    return (refusal.code == "STEP_UNMET" and source["kind"] == "step"
            and source["index"] == index and source["step"] == f"step{index}"
            and (pattern is None or source["pattern"] == pattern)
            and "unmet" not in refusal.facts)
