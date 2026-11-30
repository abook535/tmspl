# TMSPL workspace

TMSPL (tool-mylin-sequence-policy-language) is the working name for the policy DSL. It is
not the final public name.

TMSPL is a policy language for the tool calls an agent makes, and the engine that
enforces it. It was taken out of Stratigate's gateway so that any host can embed it: an
agent harness, an MCP proxy, or a single MCP server.

## What a policy looks like

A policy sorts the tools into kinds, names the sequences an agent may follow
(`patterns`), and attaches conditions to individual tools (`rules`).

```yaml
version: 1
description: Look at a service before you touch it. Restart only with sign-off.

# Every tool is one of four kinds.
classification:
  default: gated                     # may only be called inside a pattern
  open:    [ops__runbook]            # free to call, not recorded
  logged:  [ops__list_services]      # free to call, recorded
  blocked: [ops__delete_service]     # never callable

# A pattern is a sequence the agent commits to before it starts calling.
patterns:
  - name: inspect-then-restart
    description: Read a service's status, then optionally restart it.
    steps:
      - name: inspect
        tools: [ops__get_status, ops__get_logs]
        min_calls: 1
        max_calls: 10
      - name: restart
        tools: [ops__restart]
        min_calls: 0
        max_calls: 2
        requires:
          - tools: [ops__get_status]
            return: {path: service}
            arg_to_match_return: service
            note: only restart a service whose status you read in this execution

  - name: inspect-only
    description: Read and change nothing. A restart attempted here is refused.
    steps:
      - name: inspect
        tools: [ops__get_status, ops__get_logs]
        min_calls: 1
        max_calls: 10

  - name: get-sign-off
    description: Ask for approval, then check whether it was given.
    steps:
      - {name: request, tools: [tickets__request_approval], min_calls: 1, max_calls: 1}
      - {name: check, tools: [tickets__check_approval], min_calls: 0, max_calls: 5}

# A rule belongs to a tool, so it holds in every pattern.
rules:
  ops__restart:
    requires:
      - tools: [tickets__check_approval]
        return: {path: approved, equals: true}
        scope: session
        note: a restart needs an approved sign-off from this session
  tickets__check_approval:
    repeatable: true                 # polling: the same call may be repeated
  ops__get_logs:
    redact_result: [auth_header]     # the agent never sees this field
```

With this policy:

- `ops__restart` in `inspect-only` is refused (`NOT_IN_PATTERN`), and
  `ops__delete_service` is refused everywhere (`TOOL_BLOCKED`).
- In `inspect-then-restart`, a restart is refused (`PREREQ_UNMET`) until the session
  has an approved sign-off, and after that still refused for any service whose
  status was not read in that execution.
- Each refusal comes with a hint saying what to do instead, such as which call to
  make first.

Every construct is covered in [`POLICY-AUTHORING.md`](POLICY-AUTHORING.md), and
[`examples/`](examples/) has longer policies.

## Try it

```sh
uv sync
uv run python examples/harness.py     # a whole session, no model, no network
uv run pytest
```

## Using it

```python
from tmspl.gate import Gate, CallContext
from tmspl.load import parse_policy_text

policy, warnings = parse_policy_text(open("policy.yaml").read())
gate = Gate(policy, tools=["local__read_file", "local__write_file"])

session = gate.open_session("goal", "reason", policy_version=gate.policy_version)
execution = gate.start_pattern(session["gate_session_id"], "read-then-write", "reason")

out = await gate.run_call("local__read_file", {"path": "notes.txt"}, invoke,
                          CallContext(execution["execution_id"], "why"))
if out.refusal:      # refused: nothing was run
    ...
```

`examples/harness.py` is the full version of this. How to write a policy is in
[`POLICY-AUTHORING.md`](POLICY-AUTHORING.md).

## Layout

| Path | What |
|---|---|
| `src/tmspl/` | The package. `gate.py` is the interface a host uses |
| `examples/` | Example policies and the example harness |
| `tests/` | Tests, a plain-Python test host, a recording test memory, conformance cases |
