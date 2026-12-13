"""A minimal agent harness using TMSPL. Run it:  python examples/harness.py

It shows the whole of what a host has to do, in about a hundred lines:

  * own some tools (two local ones here, under the prefix "local");
  * build a Gate from a policy and register the tools;
  * drive the session itself: this harness opens the session, starts the
    pattern and recounts. The "model" is never shown those steps;
  * send every tool call the model asks for through gate.run_call.

The "model" is a scripted list of tool requests, so the example runs with no
model and no network. Swap `scripted_model` for a real model loop and nothing
else changes.
"""

from __future__ import annotations

import asyncio

from tmspl.gate import CallContext, Gate, Outcome, failed, succeeded
from tmspl.load import parse_policy_text

POLICY = """
description: read a file before you change it
classification:
  default: gated
  blocked: [local__delete_everything]
patterns:
  - name: read-then-write
    steps:
      - {name: read, tools: [local__read_file], min_calls: 1, max_calls: 3}
      - name: write
        tools: [local__write_file]
        requires:
          # only write to a path that was actually read in this pattern
          - required_call: local__read_file
            arg_binding:
              - {required_call_result_path: path, gated_call_arg: path}
            note: read the file first; only write to a file you have read
"""

FILES = {"notes.txt": "buy milk"}


def read_file(path: str) -> dict:
    return {"path": path, "text": FILES[path]}


def write_file(path: str, text: str) -> dict:
    FILES[path] = text
    return {"path": path, "written": len(text)}


def delete_everything() -> dict:
    FILES.clear()
    return {"deleted": True}


TOOLS = {
    "local__read_file": read_file,
    "local__write_file": write_file,
    "local__delete_everything": delete_everything,
}

# What a model might ask for, in order: (tool, arguments, its stated reason)
scripted_model = [
    ("local__delete_everything", {}, "start fresh"),
    ("local__write_file", {"path": "notes.txt", "text": "buy oat milk"}, "fix the note"),
    ("local__read_file", {"path": "notes.txt"}, "see what is there"),
    ("local__write_file", {"path": "other.txt", "text": "x"}, "write somewhere else"),
    ("local__write_file", {"path": "notes.txt", "text": "buy oat milk"}, "fix the note"),
]


async def run() -> list[str]:
    policy, _warnings = parse_policy_text(POLICY)
    gate = Gate(policy, tools=TOOLS)                # in-memory session memory

    # The harness drives the session. A host could instead offer these to the
    # model as tools; TMSPL does not mind which.
    #
    # A session call never raises to say no. It returns a reply: check
    # `reply.ok`, and when it is not, `reply.code` says why. One kind is
    # different: `reply.broken` means TMSPL itself failed on that call (a
    # defect). The session is still open; this example chooses to stop.
    session = gate.open_session("tidy the notes", "user asked",
                                policy_version=gate.policy_version)
    if not session.ok:
        raise SystemExit(f"could not open a session: {session.code}")
    sid = session["gate_session_id"]
    execution = gate.start_pattern(sid, "read-then-write", "user asked",
                                   intent="correct the shopping note")
    if not execution.ok:
        raise SystemExit(f"could not start the pattern: {execution.code}")
    eid = execution["execution_id"]

    log: list[str] = []
    for tool, args, reason in scripted_model:
        async def invoke(effective: dict, _tool=tool):
            # Really run the tool, then SAY how it ended. TMSPL does not
            # guess: a returned value is not assumed to be a success. If your
            # tools signal failure in the value itself (an MCP result with
            # isError set, a {"error": ...} dictionary), turn that into
            # failed(...) here. An exception is recorded as failed for you.
            result = TOOLS[_tool](**effective)
            if isinstance(result, dict) and result.get("error"):
                return failed(str(result["error"]))
            return succeeded(result)

        out = await gate.run_call(tool, args, invoke, CallContext(eid, reason))
        if out.broken:
            # Not a refusal: TMSPL failed on this call. The session is still
            # open; a host decides whether to carry on. This example stops.
            raise SystemExit(f"TMSPL failed on a call: {out.refusal.code}")
        if out.refusal is not None:
            # Give the model the refusal; it says what to do instead.
            note = out.refusal.facts.get("recovery", "")
            log.append(f"REFUSED {tool}: {out.refusal.code}")
            print(f"  refused  {tool:<26} {out.refusal.code}\n"
                  f"           -> {note[:90]}")
        elif out.outcome != "succeeded":
            # The tool was reached (or may have been) and did not succeed.
            # Tell the model so; do not show it an empty result as if it ran.
            log.append(f"FAILED {tool}: {out.outcome}")
            print(f"  {out.outcome:<8} {tool:<26} {out.error}")
        else:
            log.append(f"RAN {tool}")
            print(f"  ran      {tool:<26} {out.result}")

    recap = gate.recount(eid, "note corrected", "close", "done")
    if not recap.ok:
        raise SystemExit(f"could not recount: {recap.code}")
    closed = gate.close_session(sid, "done")
    if not closed.ok:
        raise SystemExit(f"could not close the session: {closed.code}")
    print(f"\n  pattern satisfied: {recap['pattern_satisfied']}"
          f"   refused attempts: {len(recap['blocked_attempts'])}"
          f"   file now: {FILES['notes.txt']!r}")
    log.append(f"SATISFIED {recap['pattern_satisfied']}")
    return log


if __name__ == "__main__":
    asyncio.run(run())
