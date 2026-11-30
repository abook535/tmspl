"""The memory the tests hand a gate or an engine, and a way to read the
engine's own call log.

`Recorder` implements all six saves and keeps the latest document for each
id, so a test can read back exactly what the engine handed its memory.
"""

from tmspl.memory import KINDS


class Recorder:
    def __init__(self):
        self.docs: dict[str, dict] = {kind: {} for kind in KINDS}

    def save_session(self, doc): self.docs["session"][doc["id"]] = doc
    def save_execution(self, doc): self.docs["execution"][doc["id"]] = doc
    def save_call(self, doc): self.docs["call"][doc["id"]] = doc
    def save_bundle(self, doc): self.docs["bundle"][doc["id"]] = doc
    def save_policy_version(self, doc): self.docs["policy_version"][doc["id"]] = doc

    def calls(self, session_id=None, execution_id=None, tool=None,
              verdict=None) -> list[dict]:
        """The call documents handed over, in order, filtered."""
        return _matching(self.docs["call"].values(), session_id,
                         execution_id, tool, verdict)


def _matching(rows, session_id, execution_id, tool, verdict) -> list[dict]:
    return [dict(r) for r in rows
            if (not session_id or r["session_id"] == session_id)
            and (not execution_id or r["execution_id"] == execution_id)
            and (not tool or r["tool"] == tool)
            and (not verdict or r["verdict"] == verdict)]


def logged_calls(engine, session_id=None, execution_id=None, tool=None,
                 verdict=None) -> tuple[list[dict], int]:
    """The engine's own call log, filtered: (entries, how many)."""
    rows = _matching(engine._calls, session_id, execution_id, tool, verdict)
    return rows, len(rows)
