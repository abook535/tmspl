# Untested cases

Behaviour the permutation tests are known not to check. `REPORT.md` shows which combinations a test ran; this file lists what those tests leave unproven even though the combination counts as exercised. Add to the end; remove an entry when a test covers it.

## Step combinations (`tests/test_chart_combinations.py`), recorded 2026-11-28

1. **An optional step with an `http_check` that is skipped.** The step `{tools: ["ops__apply_*"], min_calls: 0, max_calls: 1, requires: [...], http_check: ready, approval: change}` is tested only at its maximum: one call runs and a second is refused. No test here skips the step and then tries the next one, so the minimum of zero is not shown. Skipping it runs into finding 2 in `REGISTRATION.md`: later steps are refused for want of a verdict. That finding is pinned by its own test, but not for a step that also carries an approval and a `requires` clause.

2. **A binding clause on a step under an approval, with an entity that was not inspected.** The tests declare and approve calls for entity `a`, which was inspected, and show the binding clause holds the call until the inspect is made. They never try an entity that was not inspected. Sending a different entity at call time proves nothing, because the approved arguments replace what the caller sends. The untested case is declaring and approving a call for an uninspected entity, then making it.

3. **Whether each test goes red when the engine is broken.** The 50 step combination tests and the 68 clause tests (below) were written against the engine as it behaves and all but one passed on the first run. None has been checked by breaking the engine (ignoring a step's `requires`, its `max_calls`, its `count`, its approval or its check) to confirm the test fails. Earlier tranches got this from the Codex review described in `notes/PERMUTATION-HANDOFF.md`; this file has not had one.

## `requires` clause combinations (`tests/test_chart_combinations.py`), recorded 2026-11-28

4. **Resolved 2026-11-28: `arg` together with `equals`, `contains` or a `min_count` above one.** The author decided such a clause does not load. The `requires` format changed at the same time: conditions on an earlier result go under `return:`, `arg` is now `arg_to_match_return`, and `bind` is gone. `tests/test_requires_format.py` shows the refusal and its message. The three combinations are no longer valid, so clause coverage is 239 of 239. Still undecided, from the handoff: `equals` and the argument match ignore case and surrounding spaces; `contains` on a string is a substring test (`contains: reviewed` passes on `"unreviewed"`); `equals: null` cannot be written and silently becomes an existence check.

5. **A count of two split across the scope's edge.** For the clauses with `min_count: 2` and a scope wider than the execution, the tests place both results inside the scope (the call runs) or both outside it (the call is held), and one result inside alone (held). They never place one inside and one outside together.

6. **Wider placements than the nearest one.** Each scope is tested at one place inside it and one place just outside it: `session` against another session, `ancestors` in the parent against a sibling, `subtree` in the consumer's own child against its parent, `stage` against the stage before, `cycle` against the cycle before. Other placements (a grandparent, an earlier visit to the same stage) are covered for single-tool clauses by `tests/test_chart_constructs.py` but not for the clause shapes here.

## Open questions

Questions raised and not yet answered. Not gaps in the tests.

1. **`min_count: 2` on one clause but not on another clause for the same tool** (asked by the author 2026-11-28, to be answered later). In the author's words: "what are the implications of saying min_count: 2 in one required object for a call, but not other object of the call of the same name, second saying min count 2 required, does that mean a call would have needed to be made twice?"

   The situation in question, as a policy:

   ```yaml
   rules:
     ops__restart:
       requires:
         - tool: ops__inspect
           return:
             path: service
           arg_to_match_return: service
         - tool: ops__inspect
           return:
             path: health
             equals: degraded
           min_count: 2
   ```
