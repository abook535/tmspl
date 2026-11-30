"""Turning what TMSPL returns into text. Optional: nothing in TMSPL calls this.

TMSPL describes a call the caller could make next as DATA, in its own names
(the methods of Gate):

    {"call": "recount",
     "args":  {"execution_id": "exec-1", "decision": "close"},
     "needs": {"summary": "what happened", "reason": "why"}}

A host that shows such a suggestion to a model usually wants one line of
text, in the names ITS tools go by. `call_text` writes that line. `with_text`
adds the lines to a whole result or refusal.

    names = Names(calls={"start_pattern": "execute_pattern"},
                  args={"session_id": "gate_session_id"})
    call_text(suggestion, names)
    # execute_pattern(gate_session_id="sess-1", pattern="<name>", ...)

GATEWAY is the set of names Stratigate's gateway uses, so that it gets back
text in the names its model already knows.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

__all__ = ["Names", "GATEWAY", "PLAIN", "call_text", "with_text"]


@dataclass(frozen=True)
class Names:
    """What a host calls things. Anything not listed keeps TMSPL's name."""
    calls: dict = field(default_factory=dict)       # session call -> host's name
    args: dict = field(default_factory=dict)        # argument -> host's name
    # The names under which a host passes the session reference with a TOOL
    # call. None = it travels some other way, so it is left out of the text.
    tool_context: dict | None = None


PLAIN = Names()

GATEWAY = Names(
    calls={"read_policy": "get_policy", "start_pattern": "execute_pattern",
           "resume": "resume_execution", "declare_bundle": "declare_actions",
           "prepare_wait": "wait", "ledger": "get_ledger",
           "session": "get_session"},
    args={"session_id": "gate_session_id"},
    tool_context={"execution_id": "execution_id", "reason": "reason"},
)

# The order arguments are written in, per call. Anything else follows, in
# the order it was given.
_ORDER = {
    "open_session": ["goal", "reason", "policy_version", "superflow"],
    "declare_superflow": ["session_id", "superflow", "reason"],
    "start_pattern": ["session_id", "pattern", "parent_execution_id", "stage",
                      "intent", "reason"],
    "plan_schema": ["session_id"],
    "submit_plan": ["session_id", "steps", "plan_token", "stage", "intent",
                    "reason"],
    "recount": ["execution_id", "summary", "decision", "reason", "resume_note"],
    "resume": ["execution_id", "reason"],
    "declare_bundle": ["execution_id", "actions", "reason"],
    "prepare_wait": ["execution_id", "reason", "seconds"],
    "finalize_session": ["session_id", "reason"],
    "close_session": ["session_id", "reason", "force"],
}


def _blank(note: str, choices: Any) -> str:
    if choices is not None:
        return f"<one of {list(choices)}>"
    return "..." if note in ("", "...") else f"<{note}>"


def call_text(suggestion: dict, names: Names = PLAIN) -> str:
    """One line of text for a suggested call."""
    call = suggestion.get("call", "")
    needs = suggestion.get("needs") or {}
    choices = suggestion.get("choices") or {}

    if call == "tool":
        # One line of text names ONE tool, the first, as an example; the
        # data lists them all.
        tools = suggestion.get("tools") or []
        head = tools[0] if tools else "<a tool allowed now>"
        parts = ["<its own args>"]
        if names.tool_context is not None:
            context = suggestion.get("context") or {}
            parts.append(f'{names.tool_context.get("execution_id", "execution_id")}'
                         f'="{context.get("execution_id", "...")}"')
            parts.append(f'{names.tool_context.get("reason", "reason")}="..."')
        return f"{head}({', '.join(parts)})"

    args = suggestion.get("args") or {}
    given = list(args) + [k for k in needs if k not in args]
    ordered = ([k for k in _ORDER.get(call, []) if k in given]
               + [k for k in given if k not in _ORDER.get(call, [])])
    parts = []
    for key in ordered:
        shown = names.args.get(key, key)
        if key in args:
            value = args[key]
            parts.append(f'{shown}="{value}"' if isinstance(value, str)
                         else f"{shown}={json.dumps(value, default=str)}")
        elif key == "steps":
            parts.append(f"{shown}=[...]")
        else:
            parts.append(f'{shown}="{_blank(needs[key], choices.get(key))}"')
    return f"{names.calls.get(call, call)}({', '.join(parts)})"


def with_text(result: Any, names: Names = PLAIN) -> Any:
    """A copy of a result (a Reply's data, or a refusal's facts) with a line
    of text beside each suggested call, wherever one appears, at any depth:
    `next_call` gains `next_call_template`, and `next_calls` gains
    `next_call_templates`. Nothing else is changed, and the original is not
    touched. Given a Reply, the text is added to its data (or, if it failed,
    to its error's facts) and a plain dict is returned.

    The text is a convenience line. It is close to, but not everywhere
    identical with, what Stratigate's gateway used to print: where several
    tools could be called it names the first."""
    data = getattr(result, "data", None)
    if data is not None and hasattr(result, "ok"):          # a Reply
        return with_text(result.data if result.ok else result.error.facts, names)
    if isinstance(result, list):
        return [with_text(item, names) for item in result]
    if not isinstance(result, dict):
        return result
    out = {}
    for key, value in result.items():
        if key in ("next_call", "provenance") and isinstance(value, dict) \
                and "call" in value:
            out[key] = value                     # the suggestion itself: as is
        else:
            out[key] = with_text(value, names)
    if isinstance(out.get("next_call"), dict):
        out["next_call_template"] = call_text(out["next_call"], names)
    if isinstance(out.get("next_calls"), list):
        out["next_call_templates"] = [call_text(c, names)
                                      for c in result["next_calls"]]
        out["next_calls"] = result["next_calls"]
    return out
