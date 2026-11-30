# Registering tests against the permutation chart

2026-11-26. All 112 cases in [chart.yaml](chart.yaml) are registered. Which tests cover which case is in [REPORT.md](REPORT.md), rewritten by every full run. This file records the rule used and what the tests turned up. The plan for them is [notes/PERMUTATION-TEST-PLAN.md](../../notes/PERMUTATION-TEST-PLAN.md).

History: a first pass registered 47 existing tests. A Codex review withdrew 17 and added 1. The plan's stricter rules then withdrew the 6 it had objected to and I had kept (S09.2, S06.1, DEMO.7, S01.1, P02.2, E06.1), and S10.2 stopped being a case (it states no outcome; the chart now has 112). Sections A to D, DEMO, FIX, S01 to S11, E01 to E07, P01 to P06 and D01 to D12 have since been covered by tests written for them.

## The rule

A test is registered for a case with `@pytest.mark.covers("<id>")`, or a `covers:` list in a YAML case under `tests/cases/`.

1. The test sets up the same policy construct and situation as the case and asserts the outcome the case states. Tool names, pattern names and exact numbers may differ from the chart's fragment. A refusal or lint code named by the case must be the same one.
2. A case usually states several things. It is registered only when the tests registered for it, between them, assert every one. For a table row, every cell counts. "Vary X through a, b, c" needs each value.
3. A case that is only partly asserted is not registered. It is listed below with what is missing.
4. Where a structural detail of the case differs in the test (the required tool sits in an earlier step, not the same step), the case is not registered.

A case counts as covered only when every test registered for it passes, since they cover it between them. A mark on a parametrized test applies to every parameter value. `test_every_pairing_of_one_read_and_one_fix` is marked per `read` value, so FIX.6, FIX.7 and FIX.8 each depend on their own color.

## Where each section's tests are

### Basic patterns

All covered since 2026-11-25 by `tests/test_chart_basic_patterns.py`, written for sections A to D on the chart's own policy fragments.


### Demo policy

All covered since 2026-11-26 by `tests/test_chart_demo.py`. FIX.6 to FIX.8 and FIX.13 remain on `tests/test_color_status.py`.

### Step order and limits

All covered since 2026-11-26 by `tests/test_chart_steps.py`. S02.2, S03.2, S07.2, S08.1, S11.1 and S11.2 remain on earlier tests.

### Evidence, approval and tool results

All covered since 2026-11-26 by `tests/test_chart_evidence.py`.

### Ad-hoc plans and session state

All covered since 2026-11-26 by `tests/test_chart_plans.py`. P01.1 and P05.1 remain on earlier tests.

### Other policy constructs

All covered since 2026-11-26: D01 to D06 by `tests/test_chart_constructs.py`, D07 to D12 by `tests/test_chart_constructs_2.py`. D03.3, D04.3, D07.1, D07.2, D09.2 and D12.1 remain on earlier tests.


## Found while writing the tests

Not disagreements with the chart: the chart is silent on these. Each is pinned by a test as the engine behaves today.

- **A shared tool can make a pattern impossible to finish (D01.2).** When the first step has no `max_calls` and also takes the only tool of the second step, every call of that tool lands in the first step, so the second step's minimum is never met. The policy loads without a lint finding.
- **A loop a child closed can be entered again (D03.2).** A child's `close` ends the loop and returns the parent to its step, but while the loop step has iterations left a new child may start in it.
- **`measure: value` on a list gives no target (D06.2).** The stage falls back to its fixed minimum, as it does when the evidence is missing.
- **A tool a check gates cannot run until a check has passed (D09.3).** A tool named in a rule's `gates` is refused when the checked tool was never called in scope, not only while a verdict is awaited or failed.
- **Skipping an optional checked step blocks the rest of the pattern (D09).** With `http_check` on a step that has `min_calls: 0`, a later step is refused for want of a verdict even when the checked step was never used. The policy loads without a lint finding.
- **While an approval is pending, a later step's tool is refused for step order, not for the approval (D08.1).** `STEP_UNMET` comes before `BUNDLE_UNAPPROVED`.
- **A declaration refused for step order does not say which step (D08.3).** `declare_bundle` before an earlier step is met returns `STEP_UNMET` with no `source`, where a tool call refused the same way names the step.
