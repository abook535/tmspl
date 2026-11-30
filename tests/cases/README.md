# Conformance cases (first draft of the format)

One YAML file per case. A case needs no real tools: it scripts what each tool
returns. The runner is `tests/test_cases.py`.

```yaml
name: one line saying what the case shows
policy: { ... }                 # a policy document, inline
covers: [A.1, C.3]              # optional: permutation chart cases this case covers
                                # (ids from tests/permutations/chart.yaml)
session:                        # how the session gets to the point of calling tools
  pattern: <pattern name>       # start this named pattern, or
  plan: [ {step}, ... ]         # submit this ad-hoc plan, or
  none: true                    # no session at all
calls:
  - tool: prefix__name
    args: { ... }               # the tool's own arguments
    reason: why                 # omit for no reason
    outside_session: true       # omit to send the call in the session's execution
    returns: { ... }            # what the tool returns if it is run, or
    fails: "text"               # the tool is run and the host reports a failure
    expect: allow | answer | {refuse: CODE}
    tool_gets: { ... }          # optional: the arguments the tool must be run with
    model_sees: { ... }         # optional: the result the model may see
```

`expect` is one of:

- `allow`: the tool is run;
- `answer`: the tool is not run and a stored result is given;
- `refuse: CODE`: the tool is not run and the call is refused with this code.

Only codes are compared, never refusal wording.

The format will grow (session calls between tool calls, effects, closing and
reopening memory). It records the engine's behaviour as it is today.
