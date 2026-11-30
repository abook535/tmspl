"""What TMSPL hands back, and what it raises. No host library is involved.

Three answers to "may this tool call go ahead?" (see callpath.begin_call):

    allow    run the tool, with the arguments TMSPL gives back
    answer   do not run the tool; here is the result to give the model
    refuse   do not run the tool; here is why (a Refuse value)

A refusal is one of the normal answers, not a fault. Inside the engine it is
still raised, as `Refused`, so a refusal deep in a check unwinds cleanly; the
call path catches it and hands the host a `Refuse` value.

Session calls (open, start a pattern, submit a plan, recount, resume, declare
a bundle, wait, finalize, close, and reading a session back) do not raise
either. Each returns a `Reply`: `reply.ok` says whether it worked, and when it
did not, `reply.error` is a `Refuse` with a code. Two kinds of code:

    refused   the session's rules say no (wrong order, a limit, bad input).
              The session is intact; do what the reply says and carry on.
    broken    the session itself could not be worked on: its memory failed
              (SESSION_MEMORY_FAILED) or the engine hit a fault
              (SESSION_FAULT). `reply.broken` is True. Stop using the session
              on this gate; see each code's recovery.
    misused   the host made the call wrongly (SESSION_MISUSED): a wrong type,
              a missing argument. `reply.misused` is True. Nothing changed.

Exceptions are left for things outside a session: `PolicyError` (in model.py)
for an invalid policy, `HostError` when the host builds or wires the gate
wrongly, `AdapterError` when the host's memory does not match the contract.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Refuse:
    """A refusal, as data."""
    code: str
    message: str
    facts: dict = field(default_factory=dict)   # hint, recovery, allowed_now, ...

    def as_payload(self) -> dict:
        return {"stratigate_refusal": self.code, "message": self.message,
                **self.facts}


# The codes that mean a call could not be carried out because TMSPL itself
# failed, as distinct from the call being refused by the session's rules.
# Each is reported on the call that hit it. The session is not locked.
BREAKAGES = frozenset({
    "SESSION_MEMORY_FAILED",     # TMSPL refused to record something
    "SESSION_FAULT",             # the engine failed unexpectedly during the call
})

# Not a breakage and not a refusal: the HOST made the call in a way that
# cannot work (a wrong type, a missing argument). Nothing was changed.
MISUSE = "SESSION_MISUSED"


class Reply:
    """What a session call returns. It never raises for a refusal or for a
    broken session; it says so here.

        reply = gate.start_pattern(session_id, "diagnose", "why")
        if not reply.ok:
            reply.code          # e.g. "ACTIVE_EXECUTION_EXISTS"
            reply.broken        # True when the session itself is broken
            reply.misused       # True when the host made the call wrongly
            reply.error         # the full Refuse: code, message, facts
        else:
            reply["execution_id"]

    When ok, a Reply reads like the result mapping it carries (`reply[key]`,
    `reply.get(key)`, `key in reply`, `reply.data`). When not ok, reading a
    result key is a mistake in the host's code and raises HostError, so a
    failed call can never be mistaken for a successful one that happened to
    lack a key.
    """

    __slots__ = ("ok", "data", "error", "exception", "due", "save_failures")

    def __init__(self, data: dict | None = None, error: "Refuse | None" = None,
                 exception: BaseException | None = None):
        self.ok = error is None
        self.data = dict(data or {}) if error is None else {}
        self.error = error
        self.exception = exception      # the original fault, when broken
        # Outside calls (the policy's linkages) this session call made due.
        # For the host to make and report (gate.report_linkage); not part of
        # what the model is shown.
        self.due: list = []
        # Saves this call made that the host's memory did not take. The
        # session is unaffected (the engine holds its own record); what to do
        # about the memory is the host's decision.
        self.save_failures: list = []

    @property
    def code(self) -> str | None:
        return None if self.error is None else self.error.code

    @property
    def broken(self) -> bool:
        """The session itself is broken (memory failed, or an engine fault)."""
        return self.error is not None and self.error.code in BREAKAGES

    @property
    def misused(self) -> bool:
        """The host made the call wrongly; the session was not changed."""
        return self.error is not None and self.error.code == MISUSE

    def _need_ok(self) -> None:
        if not self.ok:
            raise HostError(
                f"this session call did not succeed ({self.error.code}: "
                f"{self.error.message}). Check `reply.ok` before reading its "
                "result")

    def __getitem__(self, key):
        self._need_ok()
        return self.data[key]

    def get(self, key, default=None):
        self._need_ok()
        return self.data.get(key, default)

    def __contains__(self, key) -> bool:
        return self.ok and key in self.data

    def __iter__(self):
        self._need_ok()
        return iter(self.data)

    def keys(self):
        self._need_ok()
        return self.data.keys()

    def items(self):
        self._need_ok()
        return self.data.items()

    def __bool__(self) -> bool:
        return self.ok

    def __repr__(self) -> str:
        return (f"Reply(ok=True, data={self.data!r})" if self.ok
                else f"Reply(ok=False, code={self.error.code!r})")


def breakage(exc: BaseException, call: str, **facts) -> Refuse:
    """The Refuse that reports a broken session: memory failed, or the
    engine did. One place decides which, for session calls and tool calls
    alike."""
    from .refusals import recovery_for
    # The engine raises AdapterError only when it refuses to record
    # something (an id already in use), so this is exact, not a guess from
    # the kind of exception.
    code = ("SESSION_MEMORY_FAILED"
            if isinstance(exc, AdapterError) else "SESSION_FAULT")
    return Refuse(code, f"{call}: {type(exc).__name__}: {exc}",
                  {"call": call, "exception": type(exc).__name__,
                   "detail": str(exc), "recovery": recovery_for(code), **facts})


class Refused(Exception):
    """A refusal, raised. `str()` is the JSON payload, so a host that turns it
    into its own error type can pass the text straight through."""

    def __init__(self, refusal: Refuse):
        self.refusal = refusal
        super().__init__(json.dumps(refusal.as_payload(), default=str))

    @property
    def code(self) -> str:
        return self.refusal.code


class AdapterError(Exception):
    """The host's memory does not match the contract, or an id the id
    source gave is already in use."""


class HostError(Exception):
    """The host used the engine wrongly, such as finishing a call twice."""

