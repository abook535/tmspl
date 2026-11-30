"""Stand-ins for the two demo servers the color-status scenario is written
for, and a small world that wires them to a Gate.

The real servers live outside tmspl/ (demo-mcp-groups-status and demo-aprover)
and speak MCP over HTTP. These do the same things in memory, with the same
result shapes, so the scenario runs with no network and no MCP.

  svc8090  groups alpha/beta/charlie, each with red/green/blue status files of
           pig/dog/cat/cow entries, each entry {"number": int, "status": bool}.
           status true = a problem. fix_<color> repairs the flagged entries:
           red number+1, green number-2, blue number*3, and clears the flag.
  svc8091  request_approval() mints {"uuid", "approved": false};
           check_approval(uuid) returns the record. A human flips it.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from tmspl.gate import CallContext, CallResult, Gate, succeeded
from tmspl.load import load_policy

ROOT = Path(__file__).resolve().parent.parent
POLICY_FILE = ROOT / "examples" / "policy.yaml"

COLORS = ("red", "green", "blue")
FIX_OPS = {"red": lambda n: n + 1, "green": lambda n: n - 2,
           "blue": lambda n: n * 3}

NUMBERS = {"pig": 13, "dog": 7, "cat": 5, "cow": 20}

# Which entries start flagged (status true), per group and color.
#   alpha    half bad on every color
#   beta     healthy everywhere: nothing to fix
#   charlie  mixed: red half bad, green healthy, blue half bad
FLAGGED = {
    "alpha":   {"red": ("pig", "cat"), "green": ("pig", "cat"),
                "blue": ("pig", "cat")},
    "beta":    {"red": (), "green": (), "blue": ()},
    "charlie": {"red": ("dog", "cow"), "green": (), "blue": ("pig", "dog")},
}


def _entries(flagged) -> dict:
    return {n: {"number": v, "status": n in flagged}
            for n, v in NUMBERS.items()}


class DemoServer:
    """svc8090."""

    def __init__(self):
        self.state = {g: {c: _entries(FLAGGED[g][c]) for c in COLORS}
                      for g in FLAGGED}

    def numbers(self, group: str, color: str) -> dict:
        return {n: e["number"] for n, e in self.state[group][color].items()}

    def flagged(self, group: str, color: str) -> list[str]:
        return [n for n, e in self.state[group][color].items() if e["status"]]

    def _entries(self, group: str, color: str) -> dict:
        if group not in self.state:
            raise ValueError(f"Unknown group {group!r}.")
        return self.state[group][color]

    def get_status(self, color: str, group: str) -> dict:
        entries = self._entries(group, color)
        problems = [n for n, e in entries.items() if e["status"]]
        return {"group": group, "color": color,
                "entries": copy.deepcopy(entries), "problems": problems,
                "healthy": not problems}

    def fix(self, color: str, group: str, name: str | None = None) -> dict:
        entries = self._entries(group, color)
        if name is not None and name not in entries:
            raise ValueError(f"Unknown entry {name!r} in {group}/{color}.")
        targets = [name] if name is not None else \
            [n for n, e in entries.items() if e["status"]]
        changes = []
        for n in targets:
            before = dict(entries[n])
            entries[n]["number"] = FIX_OPS[color](entries[n]["number"])
            entries[n]["status"] = False
            changes.append({"name": n, "before": before,
                            "after": dict(entries[n])})
        return {"group": group, "color": color,
                "fixed": [c["name"] for c in changes], "changes": changes,
                "entries": copy.deepcopy(entries)}

    def call(self, tool: str, args: dict) -> Any:
        if tool == "diagnostic_guideline":
            return {"rules": "status true = problem; fix_<color> repairs it"}
        if tool == "list_groups":
            return {"groups": [{"name": g} for g in self.state],
                    "count": len(self.state)}
        for color in COLORS:
            if tool == f"get_{color}_status":
                return self.get_status(color, **args)
            if tool == f"fix_{color}":
                return self.fix(color, **args)
        raise ValueError(f"no such tool {tool!r}")


class ApprovalServer:
    """svc8091."""

    def __init__(self):
        self.records: dict[str, bool] = {}

    def approve_all(self) -> None:
        """What the human does out of band."""
        for uuid in self.records:
            self.records[uuid] = True

    def call(self, tool: str, args: dict) -> Any:
        if tool == "request_approval":
            uuid = f"approval-{len(self.records) + 1}"
            self.records[uuid] = False
            return {"uuid": uuid, "approved": False}
        if tool == "check_approval":
            uuid = args.get("uuid")
            if uuid not in self.records:
                raise ValueError(f"No approval record found for uuid {uuid!r}.")
            return {"uuid": uuid, "approved": self.records[uuid]}
        raise ValueError(f"no such tool {tool!r}")


TOOLS = (["svc8090__diagnostic_guideline", "svc8090__list_groups"]
         + [f"svc8090__get_{c}_status" for c in COLORS]
         + [f"svc8090__fix_{c}" for c in COLORS]
         + ["svc8091__request_approval", "svc8091__check_approval"])


class World:
    """A host: one Gate over the shipped policy, and the two servers behind
    it. `received` is every call a server was actually asked to run, with the
    arguments it was given, which is what the tests check tools did or did
    not see."""

    def __init__(self, memory=None):
        self.demo = DemoServer()
        self.approver = ApprovalServer()
        self.servers = {"svc8090": self.demo, "svc8091": self.approver}
        self.received: list[tuple[str, dict]] = []
        self.gate = Gate(load_policy(POLICY_FILE), memory, tools=TOOLS)

    def open(self, goal: str = "color status") -> str:
        return self.gate.open_session(
            goal, "test", self.gate.policy_version)["gate_session_id"]

    def start(self, session_id: str, pattern: str) -> str:
        return self.gate.start_pattern(session_id, pattern, "test")["execution_id"]

    def plan(self, session_id: str, steps: list[dict]) -> str:
        """Submit an ad-hoc plan the way a model must: ask for the plan
        schema, then submit with the token it gives."""
        token = self.gate.plan_schema(session_id)["plan_token"]
        return self.gate.submit_plan(session_id, steps, "test",
                                     plan_token=token)["execution_id"]

    def close(self, execution_id: str) -> dict:
        return self.gate.recount(execution_id, "done", "close", "test")

    async def call(self, execution_id: str | None, tool: str,
                   **args) -> CallResult:
        """One tool call through the gate. A tool that raises is recorded as
        failed and comes back as a CallResult with `.error` set."""
        prefix, name = tool.split("__", 1)

        async def invoke(arguments: dict):
            self.received.append((tool, dict(arguments)))
            return succeeded(self.servers[prefix].call(name, arguments))

        context = CallContext(execution_id, "test") if execution_id else None
        try:
            return await self.gate.run_call(tool, args, invoke, context)
        except ValueError as exc:
            return CallResult(tool, "gated", True, None, error=str(exc),
                              outcome="failed")

    def ran(self, tool: str) -> list[dict]:
        return [a for t, a in self.received if t == tool]

    async def get_approved(self, session_id: str) -> None:
        """Run the approval-flow pattern to an approved check, and close it."""
        eid = self.start(session_id, "approval-flow")
        requested = await self.call(eid, "svc8091__request_approval")
        assert requested.refusal is None and requested.outcome == "succeeded", requested
        self.approver.approve_all()
        checked = await self.call(eid, "svc8091__check_approval")
        assert checked.refusal is None and checked.outcome == "succeeded", checked
        assert checked.result["approved"] is True, checked
        closed = self.close(eid)
        assert closed.ok, closed.error
