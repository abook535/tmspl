# Untested cases

> **Converted 2026-12-11 to the current `requires` clause.** The examples are in the current spelling. Dated entries that describe an earlier format change keep the words of their date.

Behaviour the permutation tests are known not to check. `REPORT.md` shows which combinations a test ran; this file lists what those tests leave unproven even though the combination counts as exercised. Add to the end; remove an entry when a test covers it.

## Step combinations (`tests/test_chart_combinations.py`), recorded 2026-11-28

1. **An optional step with an `http_check` that is skipped.** The step `{tools: ["ops__apply_*"], min_calls: 0, max_calls: 1, requires: [...], http_check: ready, approval: change}` is tested only at its maximum: one call runs and a second is refused. No test here skips the step and then tries the next one, so the minimum of zero is not shown. Skipping it runs into finding 2 in `REGISTRATION.md`: later steps are refused for want of a verdict. That finding is pinned by its own test, but not for a step that also carries an approval and a `requires` clause.

2. **A binding clause on a step under an approval, with an entity that was not inspected.** The tests declare and approve calls for entity `a`, which was inspected, and show the binding clause holds the call until the inspect is made. They never try an entity that was not inspected. Sending a different entity at call time proves nothing, because the approved arguments replace what the caller sends. The untested case is declaring and approving a call for an uninspected entity, then making it.

3. **Whether each test goes red when the engine is broken.** The 50 step combination tests and the 68 clause tests (below) were written against the engine as it behaves and all but one passed on the first run. None has been checked by breaking the engine (ignoring a step's `requires`, its `max_calls`, its `count`, its approval or its check) to confirm the test fails. Earlier tranches got this from a separate code review; this file has not had one.

## `requires` clause combinations (`tests/test_chart_combinations.py`), recorded 2026-11-28

4. **Resolved 2026-11-28: `arg` together with `equals`, `contains` or a `min_count` above one.** The author decided such a clause does not load. The `requires` format changed at the same time: conditions on an earlier result go under `return:`, `arg` is now `arg_to_match_return`, and `bind` is gone. `tests/test_requires_format.py` shows the refusal and its message. The three combinations are no longer valid, so clause coverage is 239 of 239. Decided 2026-12-10 (chart D18): `equals` and the argument match are exact, and `soft_equals` / `soft_match: true` ask for the old lenient comparison. Still undecided, from the handoff: `contains` on a string is a substring test (`contains: reviewed` passes on `"unreviewed"`); `equals: null` cannot be written and silently becomes an existence check. **2026-12-11:** the clause was rewritten again; a binding and value checks now sit in one clause and are judged on one result (`tests/test_requires_format.py`), and one entry of a collection (`tests/test_requires_collections.py`). `equals: null` is now a real comparison and `exists: false` can be written (`tests/test_null_and_exists.py`). `contains` is gone: `has_item` and `has_text` replace it and convert nothing (`tests/test_has_item_and_has_text.py`). In `tests/test_chart_combinations.py` the clauses that state `since` at a scope other than `execution` are run with no change between the reading and the apply; what a change does is in `tests/test_since.py`.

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
         - required_call: ops__inspect
           arg_binding:
             - {required_call_result_path: service, gated_call_arg: service}
         - required_call: ops__inspect
           result_checks:
             - {required_call_result_path: health, equals: degraded}
           min_count: 2
           any_result: true
   ```

   **Answered 2026-12-11.** Yes: the second clause needs two results that say degraded. The two clauses are independent facts, so those two results need not be about the service being restarted; that is why the policy now loads only with `any_result: true` on one of them. To mean "this service was found degraded twice", put both lines in one clause with `min_count: 2`: `min_count` counts the results on which every line holds.
