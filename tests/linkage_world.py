"""The policy the linkage tests share."""

import yaml

from tmspl.model import Policy

POLICY = """
classification: {default: gated}
outbound: {allowlist: ["https://obs.test"]}
patterns:
  - name: work
    steps:
      - {name: look, tools: [t__look]}
      - {name: chase, loop: {patterns: [lead]}, min_calls: 1, max_calls: 3}
      - {name: wrap, tools: [t__report]}
  - name: lead
    steps:
      - {name: fetch, tools: [t__fetch]}
linkages:
  - name: audit-open
    trigger: open_session
    call: {mcp: audit__open_record, outside_the_gate: true}
    map:
      external_id: result.gate_session_id
      goal: args.goal
      why: args.reason
      source: "const:tmspl"
      count: "const:3"
      missing: result.no_such_key
    on_error: fail
  - name: note-open
    trigger: open_session
    call: {mcp: audit__note, outside_the_gate: true}
    map: {everything: args}
  - name: recount-http
    trigger: recount
    call:
      http:
        method: POST
        url: "https://obs.test/it/{id}"
        headers: {X-Source: "tests"}
        send: json
        timeout: 8
    map: {id: args.execution_id, outcome: args.decision, note: args.summary}
    when: always
  - name: loop-in
    trigger: loop_enter
    call: {mcp: audit__loop, outside_the_gate: true}
    map: {parent: args.execution_id, event: result.event}
  - name: loop-out
    trigger: loop_exit
    call: {mcp: audit__loop, outside_the_gate: true}
    map: {parent: args.execution_id, event: args.event}
  - name: started
    trigger: execute_pattern
    call: {mcp: audit__start, outside_the_gate: true}
    map: {pattern: args.pattern, execution: result.execution_id, session: args.gate_session_id}
"""

TOOLS = ["t__look", "t__fetch", "t__report", "audit__open_record",
         "audit__note", "audit__loop", "audit__start"]


def policy(text: str = POLICY) -> Policy:
    return Policy.model_validate(yaml.safe_load(text))
