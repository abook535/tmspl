"""A plain-Python host for the engine: no MCP, no web server, no gateway.

It does the three things any host must do:

  * hold some tools and run them (the fake tools below);
  * present every tool call through Gate.run_call;
  * expose the session calls to whoever is driving (here, the tests).

`TestClient.call_tool(name, args)` takes the same names and arguments the
gateway's MCP surface does, so a test written against the gateway's client
reads the same here. That is a convenience for porting, not part of TMSPL.

Where this host shapes something its own way, it copies the gateway's LAZY
route (see notes/GATEWAY-CALL-ROUTES.md): a gated call answers
{"result": ..., "stratigate": status}.
"""

from __future__ import annotations

import asyncio
import inspect
from typing import Any, Callable

from tmspl.engine import Engine
from tmspl.gate import CallContext, Gate, Outcome, failed, succeeded
from tmspl.results import Refuse, Refused, Reply
from tmspl.wording import GATEWAY, with_text

# This host puts the session reference inside call_tool's arguments, as the
# gateway does. That is this host's choice; TMSPL is handed it separately.
EXEC_ARG = "execution_id"
REASON_ARG = "reason"

PREFIX = "toy"


def build_toy_tools() -> dict[str, Callable[..., Any]]:
    """The same fake tools as the gateway suite's toy upstream."""
    counter = {"n": 0}

    def get_status(service: str = "db") -> dict:
        return {"service": service,
                "health": "degraded" if service == "db" else "ok"}

    def list_alerts(area: str = "") -> list[dict]:
        return [{"id": "a1", "severity": "high", "service": "db"}]

    def restart_service(service: str) -> dict:
        return {"service": service, "restarted": True}

    def delete_volume(name: str) -> dict:
        return {"deleted": name}

    def request_approval(ticket: str) -> dict:
        return {"ticket": ticket, "approval_id": f"ap-{ticket}-7f3a",
                "status": "pending"}

    def check_approval(ticket: str, approval_id: str = "") -> dict:
        if approval_id == f"ap-{ticket}-7f3a":
            return {"ticket": ticket, "approved": True}
        return {"ticket": ticket, "approved": False,
                "error": "bad or missing approval id"}

    def mint_ticket(note: str = "") -> dict:
        counter["n"] += 1
        return {"ticket_id": f"T-{counter['n']}", "status": "open", "note": note}

    def open_ticket(note: str = "", ticket_id: str = "") -> dict:
        if ticket_id:
            return {"ticket_id": ticket_id, "status": "open", "note": note,
                    "updated": True}
        counter["n"] += 1
        return {"ticket_id": f"T-{counter['n']}", "status": "open", "note": note}

    def issue_token() -> dict:
        counter["n"] += 1
        return {"secret": f"SNOW-SECRET-{counter['n']}", "kind": "snow"}

    def use_token(secret: str) -> dict:
        return {"received": secret, "is_real": secret.startswith("SNOW-SECRET-")}

    def act_one(target: str = "") -> dict:
        return {"action": "one", "target": target}

    def act_two(target: str = "") -> dict:
        return {"action": "two", "target": target}

    fns = [get_status, list_alerts, restart_service, delete_volume,
           request_approval, check_approval, mint_ticket, open_ticket,
           issue_token, use_token, act_one, act_two]
    return {f"{PREFIX}__{fn.__name__}": fn for fn in fns}


class Host:
    def __init__(self, engine: Engine,
                 tools: dict[str, Callable[..., Any]] | None = None):
        # The tests build an Engine themselves (as they did against the
        # gateway); wrap it. A real host would build a Gate directly.
        self.gate = Gate.__new__(Gate)
        self.gate.engine = engine
        from tmspl.gate import Operator
        self.gate.operator = Operator(engine, self.gate)
        self.gate._stops = {}
        self.tools = dict(tools if tools is not None else build_toy_tools())
        self.invocations: list[tuple[str, dict]] = []   # what tools really received
        self.events: list[dict] = []                    # session events that fell due

    @property
    def engine(self) -> Engine:
        return self.gate.engine

    @engine.setter
    def engine(self, engine: Engine) -> None:
        # test_resume swaps in a new engine on the same memory
        from tmspl.gate import Operator
        self.gate.engine = engine
        self.gate.operator = Operator(engine, self.gate)
        self.gate._stops = {}

    # ---- tool calls -------------------------------------------------------

    async def _effects(self, events: list) -> None:
        self.events.extend(events)

    async def call(self, tool: str, args: dict | None = None,
                   execution_id: str | None = None,
                   reason: str | None = None):
        fn = self.tools.get(tool)
        if fn is None:
            raise ValueError(f"Unknown tool {tool!r}.")

        async def invoke(effective: dict) -> Any:
            self.invocations.append((tool, dict(effective)))
            out = fn(**effective)
            out = await out if inspect.isawaitable(out) else out
            # This host's convention: a toy tool that returns says it
            # succeeded, unless it returned an explicit outcome. A tool that
            # raises is reported as failed by run_call.
            return out if isinstance(out, Outcome) else succeeded(out)

        out = await self.gate.run_call(tool, args, invoke,
                                       CallContext(execution_id, reason),
                                       self._effects)
        if out.refusal is not None:
            # This host's way of telling its caller: raise. (The gateway would
            # turn it into an MCP tool error.) TMSPL itself returned a value.
            raise Refused(out.refusal)
        return out

    # ---- session calls ----------------------------------------------------

    def _note(self, result: Any) -> Any:
        result = self._plain(result)
        if isinstance(result, dict):
            self.events.extend(result.get("transitions") or [])
        return result

    @staticmethod
    def _plain(reply: Any) -> Any:
        """TMSPL returns a Reply and does not raise. THIS host's way of
        telling its caller about a refusal is to raise (the gateway would
        turn it into an MCP tool error), so it does that here."""
        if not isinstance(reply, Reply):
            return reply
        if not reply.ok:
            if reply.exception is not None and reply.broken:
                raise reply.exception
            # This host shows its model text, in the gateway's names.
            error = reply.error
            raise Refused(Refuse(error.code, error.message,
                                 with_text(error.facts, GATEWAY)))
        return with_text(reply.data, GATEWAY)

    async def control(self, name: str, a: dict) -> Any:
        g = self.gate
        if name == "get_policy":
            return {"policy_version": g.policy_version}
        if name == "open_session":
            return self._note(g.open_session(
                a["goal"], a["reason"], a.get("policy_version", ""),
                a.get("superflow") or None))
        if name == "declare_superflow":
            return self._note(g.declare_superflow(
                a["gate_session_id"], a["superflow"], a["reason"]))
        if name == "execute_pattern":
            return self._note(g.start_pattern(
                a["gate_session_id"], a["pattern"], a["reason"],
                a.get("intent", ""), a.get("parent_execution_id") or None,
                a.get("stage") or None))
        if name == "submit_plan":
            # A plan needs the token that comes with the plan schema. This
            # host asks for the schema on the model's behalf when the test
            # did not (a test about the token itself passes one).
            token = a.get("plan_token")
            if token is None:
                token = self._plain(g.plan_schema(a["gate_session_id"]))["plan_token"]
            return self._note(g.submit_plan(
                a["gate_session_id"], a["steps"], a["reason"],
                a.get("intent", ""), a.get("stage") or None, token))
        if name == "plan_schema":
            return self._plain(g.plan_schema(a["gate_session_id"]))
        if name == "recount":
            return self._note(g.recount(
                a["execution_id"], a["summary"], a["decision"], a["reason"],
                a.get("resume_note", "")))
        if name == "resume_execution":
            return self._note(g.resume(a["execution_id"], a["reason"]))
        if name == "declare_actions":
            return self._note(g.declare_bundle(
                a["execution_id"], a["actions"], a["reason"]))
        if name == "wait":
            plan = self._plain(g.prepare_wait(a["execution_id"], a["reason"],
                                              a.get("seconds")))
            await asyncio.sleep(plan["seconds"])        # the host does the waiting
            return {"waited_seconds": plan["seconds"],
                    "status": "max_wait_reached",
                    "execution_id": a["execution_id"]}
        if name == "get_session":
            return self._plain(g.session(a["gate_session_id"]))
        if name == "get_ledger":
            return self._plain(g.ledger(
                a["gate_session_id"], a.get("execution_id") or None,
                a.get("tool") or None, a.get("page", 1), a.get("page_size", 20)))
        if name == "finalize_session":
            return self._note(g.finalize_session(a["gate_session_id"], a["reason"]))
        if name == "close_session":
            return self._note(g.close_session(
                a["gate_session_id"], a["reason"], a.get("force", False)))
        raise ValueError(f"Unknown tool {name!r}.")


class TestClient:
    """Looks like the gateway suite's MCP client, backed by a Host."""

    __test__ = False   # not a test class

    def __init__(self, host: Host):
        self.host = host

    async def call_tool(self, name: str, args: dict | None = None) -> Any:
        args = dict(args or {})
        if name == "call_tool":
            inner = dict(args.get("args") or {})
            execution_id = inner.pop(EXEC_ARG, None)
            reason = inner.pop(REASON_ARG, None)
            out = await self.host.call(args["name"], inner, execution_id, reason)
            if out.classification == "gated":
                return {"result": out.result, "stratigate": out.status}
            return out.result
        return await self.host.control(name, args)
