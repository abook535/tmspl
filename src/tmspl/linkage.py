"""Linkages: calls to outside systems that fall due when a session changes.

A policy's `linkages` tie other systems into the process: when a session is
opened, an iteration recounted, a stage entered, some other call is to be made
(an MCP tool, or an HTTP request) with arguments built from the event.

TMSPL never makes that call. It decides WHICH calls are due, builds each one,
records that it is owed, and hands it to the host as a `DueCall`. The host
makes the call and reports how it went. This module holds the part that must
be the same in every host: turning an event into the call's arguments.

    for due in reply.due:                 # also begun.due, gate.due_calls()
        ...make the call...
        gate.report_linkage(due.id, succeeded(result))

or, with the helper, `await deliver(gate, reply.due, mcp=..., http=...)`.
"""

from __future__ import annotations

import json
import string
from dataclasses import dataclass
from typing import Any, Awaitable, Callable
from urllib.parse import quote

from .model import Linkage

# What the host's own name for a session call is, in the language. A policy's
# `trigger` uses the names on the left.
ARG_NAMES = {
    "open_session": {"goal": "goal", "reason": "reason",
                     "superflow": "superflow"},
    "declare_superflow": {"session_id": "gate_session_id",
                          "superflow": "superflow", "reason": "reason"},
    "execute_pattern": {"session_id": "gate_session_id",
                        "pattern_name": "pattern", "intent": "intent",
                        "reason": "reason",
                        "parent_execution_id": "parent_execution_id",
                        "stage": "stage"},
    "submit_plan": {"session_id": "gate_session_id", "plan_steps": "steps",
                    "intent": "intent", "reason": "reason", "stage": "stage"},
    "recount": {"execution_id": "execution_id", "summary": "summary",
                "decision": "decision", "reason": "reason",
                "resume_note": "resume_note"},
    "resume_execution": {"execution_id": "execution_id", "reason": "reason"},
    "declare_actions": {"execution_id": "execution_id", "actions": "actions",
                        "reason": "reason"},
    "finalize_session": {"session_id": "gate_session_id", "reason": "reason"},
    "close_session": {"session_id": "gate_session_id", "reason": "reason",
                      "force": "force"},
}


@dataclass(frozen=True)
class DueCall:
    """One call to an outside system that the host is now to make."""
    id: str                      # give this to the receiver, to ignore repeats
    linkage: str                 # the linkage's (or the http check's) name in the policy
    trigger: str                 # the event that made it due
    kind: str                    # "mcp" | "http" | "approval" (a request for
                                 # the host to put to an approver; its
                                 # `arguments` are what the approver is shown,
                                 # and the decision goes to gate.report_approval)
    arguments: dict              # built from the event by the linkage's `map`
    tool: str | None = None      # mcp: the "<prefix>__<tool-name>" to call
    http: dict | None = None     # http: method, url, headers, send, timeout
    on_error: str = "warn"       # "fail": a failure is to be shown to the caller
    session_id: str | None = None
    execution_id: str | None = None
    # Set when the call cannot be made at all (its tool is not one the host
    # has, its address is not allowed, its address could not be completed).
    # It is already recorded as failed; there is nothing to make or report.
    undeliverable: str | None = None
    # Set when this is an http_check and not a linkage: the tool whose result
    # is being checked. Its reply goes to gate.report_check, which judges it.
    check: str | None = None

    def describe(self) -> str:
        return f"{self.kind}:{self.tool}" if self.kind == "mcp" else "http"


def _source(spec: str, spaces: dict) -> tuple[Any, bool]:
    """One `map` source against {"args": ..., "result": ...}. Returns
    (value, found); not found means the key is left out, not sent as null."""
    if spec.startswith("const:"):
        literal = spec[len("const:"):]
        try:
            return json.loads(literal), True
        except (json.JSONDecodeError, ValueError):
            return literal, True
    root, _, path = spec.partition(".")
    if root not in ("args", "result"):
        root, path = "args", spec          # a bare path reads from args
    base = spaces.get(root)
    if base is None:
        return None, False
    if not path:
        return base, True
    current: Any = base
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None, False
    return current, True


def build_arguments(link: Linkage, args: dict | None, result: Any) -> dict:
    """Apply a linkage's `map`. `result` is None when the triggering call was
    refused (`when: always`): nothing under `result.` is then found, and
    those keys are left out."""
    spaces = {"args": dict(args or {}),
              "result": result if isinstance(result, dict) else None}
    out: dict[str, Any] = {}
    for key, spec in link.map.items():
        value, found = _source(spec, spaces)
        if found:
            out[key] = value
    return out


def fill_url(template: str, values: dict) -> str:
    """Complete an address that has {placeholders}. Every value put in is
    percent-encoded, so nothing a model supplied can change the address's
    host or path. Raises ValueError when it cannot be completed: an address
    is never sent with a placeholder still in it."""
    out: list[str] = []
    try:
        parsed = list(string.Formatter().parse(template))
    except ValueError as exc:
        raise ValueError(f"the address {template!r} is not well formed: {exc}")
    for text, name, spec, conversion in parsed:
        out.append(text)
        if name is None:
            continue
        if spec or conversion or not name or name not in values:
            raise ValueError(
                f"the address needs {{{name}}}, which the linkage's map did "
                "not produce")
        value = values[name]
        if isinstance(value, (dict, list)) or value is None:
            raise ValueError(
                f"{{{name}}} in the address must be a single value, not "
                f"{type(value).__name__}")
        if isinstance(value, bool):
            value = "true" if value else "false"
        out.append(quote(str(value), safe=""))
    return "".join(out)


@dataclass
class Delivered:
    """How one due call went, as `deliver` reports it."""
    due: DueCall
    outcome: str                 # succeeded | failed | unknown
    result: Any = None
    error: str | None = None
    recorded: bool = True        # False when memory would not take the report

    @property
    def hard(self) -> bool:
        """A failure the policy says must be shown to the caller."""
        return self.outcome != "succeeded" and self.due.on_error == "fail"


McpCaller = Callable[[str, dict], Awaitable[Any]]
HttpCaller = Callable[[dict, dict], Awaitable[Any]]


async def deliver(gate: Any, due: list[DueCall], *,
                  mcp: McpCaller | None = None,
                  http: HttpCaller | None = None) -> list[Delivered]:
    """Make each due call with the host's two functions and report it.

      mcp(tool, arguments)       -> the tool's result
      http(request, arguments)   -> the reply; `request` has method, url,
                                    headers, send ("json" | "query"), timeout,
                                    and `id` to pass on as an idempotency key

    An approval request (kind "approval") is not a call and is left alone.
    Every call is attempted, whatever happened to the one before. A function
    that raises is a failed call; a cancelled one is reported as unknown and
    the cancellation raised again. A kind with no function given is reported
    as failed. Nothing here is raised for a call that failed: look at each
    result, and at `.hard` for the ones the policy says the caller must see.
    """
    from .callpath import failed, succeeded, unknown
    out: list[Delivered] = []
    for call in due:
        if call.kind == "approval":
            continue        # not a call to make: the host asks its approver
        if call.undeliverable:
            out.append(Delivered(call, "failed", error=call.undeliverable))
            continue
        try:
            if call.kind == "mcp":
                if mcp is None:
                    raise RuntimeError("this host has no way to call an MCP tool "
                                       "for a linkage")
                result = await mcp(call.tool, dict(call.arguments))
            else:
                if http is None:
                    raise RuntimeError("this host has no way to make an HTTP "
                                       "request for a linkage")
                result = await http({**call.http, "id": call.id},
                                    dict(call.arguments))
            done = Delivered(call, "succeeded", result=result)
            report = succeeded(result)
        except Exception as exc:
            text = str(exc) or type(exc).__name__
            done, report = Delivered(call, "failed", error=text), failed(text)
        except BaseException as exc:
            try:
                (gate.report_check if call.check else gate.report_linkage)(
                    call.id, unknown(f"interrupted: {type(exc).__name__}"))
            except Exception:
                pass
            raise
        try:
            if call.check:
                gate.report_check(call.id, report)
            else:
                gate.report_linkage(call.id, report)
        except Exception as exc:
            # The call was made; only the record of it is missing. It stays
            # in gate.due_calls() and must NOT be made again on that account.
            done.recorded = False
            done.error = (done.error or "") + f" (not recorded: {exc})"
        out.append(done)
    return out


__all__ = ["DueCall", "Delivered", "deliver", "build_arguments", "fill_url",
           "ARG_NAMES"]
