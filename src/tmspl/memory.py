"""Session memory: optional, and write-only.

TMSPL keeps everything it decides from on its own objects, in the process.
That is all it needs to run:

    gate = Gate(policy, tools=[...])          # nothing leaves the process

A host that wants a record somewhere else (a database, a log, another
service) hands the gate a MEMORY: any object with one or more of these five
methods, one per kind of record. Each is handed the record's whole current
state, as a plain document, every time the record changes:

    save_session(doc)          opened, moved stage, repinned, closed
    save_execution(doc)        started, moved step, looped, suspended, resumed, ended
    save_call(doc)             one entry in the call log; saved once, never changed
    save_bundle(doc)           declared, an action used up
    save_policy_version(doc)   a policy version, when it is first loaded

Every document carries its own "id" and a "doc_version" (the shape of the
documents; it changes when they do). Other records are referred to by id
("session_id", "execution_id"). A host keeps the latest document for each id;
how and where is the host's business.

    gate = Gate(policy, memory=my_memory, tools=[...])

What a memory is, and is not:

- Every method is optional. A save the memory does not have is skipped.
- A method named save_<something> that is not one of the five stops the gate
  starting: a misspelt save would otherwise save nothing, silently.
- TMSPL never reads from it, and a new gate always starts empty. Surviving a
  restart is the host's business.
- If a save fails, the session carries on. The failure is reported to the
  host (on the reply of the call that caused it, and in
  `gate.save_failures()`); what to do about it is the host's decision.
"""

from __future__ import annotations

import copy
import inspect
import os
import sys
import time
from collections import deque
from typing import Any, Callable, Protocol

from .results import AdapterError

DOC_VERSION = 1
KINDS = ("session", "execution", "call", "bundle", "policy_version")
SAVES = tuple(f"save_{kind}" for kind in KINDS)


# Debug tracing: set TMSPL_TRACE=1 (or true, yes, on) to print what the
# engine and memory do as tool calls go through. Anything else, "false" and
# "off" included, leaves it off. Goes to stderr, so an MCP server talking
# over stdout is not disturbed.
#
# A trace line names things (a tool, an id, an outcome) and never carries
# what a record holds: arguments, results and the policy are real values,
# some of them hidden from the model, and stderr is read more widely than
# the record is.
def trace_wanted(value: str | None) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes", "on")


TRACE = trace_wanted(os.environ.get("TMSPL_TRACE"))


def _named(kind: str, doc: dict) -> str:
    """A saved record as a trace line may show it: which record, not what
    is in it."""
    keys = ("id", "session_id", "execution_id", "tool", "kind", "status",
            "verdict", "ok")
    return " ".join(f"{k}={doc[k]}" for k in keys
                    if isinstance(doc.get(k), (str, int, bool)))


def trace(where: str, *parts: Any) -> None:
    if TRACE:
        line = " ".join(str(p) for p in parts)
        print(f"[tmspl {where}] {line[:300]}", file=sys.stderr, flush=True)


class Memory(Protocol):
    """The contract. A memory implements any of these; each takes the
    record's whole current state as a plain document. What it returns is
    ignored."""

    def save_session(self, doc: dict) -> None: ...
    def save_execution(self, doc: dict) -> None: ...
    def save_call(self, doc: dict) -> None: ...
    def save_bundle(self, doc: dict) -> None: ...
    def save_policy_version(self, doc: dict) -> None: ...


def check_memory(memory: Any) -> None:
    """Run when a gate is built. Refuses a memory with none of the saves, a
    save_ method that is not one of them, or a save that cannot be handed a
    document. Every problem is listed at once."""
    problems: list[str] = []
    for name in dir(memory):
        if name.startswith("save_") and name not in SAVES:
            problems.append(f"{name}: not a save TMSPL makes "
                            f"(they are {', '.join(SAVES)})")
    present = [name for name in SAVES if hasattr(memory, name)]
    if not present:
        problems.append(f"it has none of the saves ({', '.join(SAVES)})")
    for name in present:
        found = getattr(memory, name)
        if not callable(found):
            problems.append(f"{name}: not callable")
            continue
        try:
            signature = inspect.signature(found)
        except (TypeError, ValueError):
            continue                       # cannot be inspected; taken on trust
        try:
            signature.bind({})
        except TypeError as exc:
            problems.append(f"{name}: must take one argument, the document "
                            f"({exc})")
    if problems:
        raise AdapterError(
            f"memory {type(memory).__name__} does not match the contract "
            "(tmspl.memory.Memory): " + "; ".join(problems))


class Saves:
    """Hands each document to the host's memory, when there is one, and
    notes the saves it did not take. Not safe for two threads at once: the
    engine hands it one save at a time."""

    def __init__(self, memory: Any = None,
                 clock: Callable[[], float] | None = None):
        if memory is not None:
            check_memory(memory)
        self._memory = memory
        self._clock = clock or time.time
        # Saves the memory did not take: the last 1000, and how many ever.
        self._failures: deque[dict] = deque(maxlen=1000)
        self._failed = 0

    def save(self, kind: str, doc: dict) -> None:
        if TRACE:
            trace("memory", "save", kind, _named(kind, doc))
        if self._memory is None:
            return
        name = f"save_{kind}"
        method = getattr(self._memory, name, None)
        if method is None:
            return
        try:
            # The memory gets its own copy: what it does to the document
            # cannot reach the engine's record.
            method(copy.deepcopy(doc))
        except Exception as exc:
            self._failed += 1
            self._failures.append({
                "n": self._failed, "save": name, "id": doc.get("id"),
                "error": f"{type(exc).__name__}: {exc}",
                "at": self._clock()})

    @property
    def failed(self) -> int:
        """How many saves the memory has failed to take, ever."""
        return self._failed

    def failures(self, since: int = 0) -> list[dict]:
        """Saves the memory did not take, oldest first: which save, the
        record's id, the error, and when. `since` leaves out the first that
        many."""
        return [dict(f) for f in self._failures if f["n"] > since]
