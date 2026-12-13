"""The behavioural fingerprint (tests/corpus_behaviour.py) measures what a
policy DECIDES. These tests guard the probe itself: a fingerprint that
measured nothing would pass forever.
"""

from pathlib import Path

from corpus_behaviour import concrete_tools, fingerprint_policy, probe_pattern
from tmspl.load import load_policy
from tmspl.model import RequireClause

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "policy.example.yaml"


# --------------------------------------------------------------------------- #
# Guard the guard: a fingerprint that measures nothing would pass forever      #
# --------------------------------------------------------------------------- #

def test_the_fingerprint_actually_exercises_the_engine():
    """A probe run that refused everything (or ran nothing) would be stable and
    worthless. Require real forward progress and real refusals."""
    pol = load_policy(EXAMPLE)
    fingerprint = fingerprint_policy(pol)

    outcomes = [step["outcome"]
                for run in fingerprint["patterns"].values() for step in run]
    assert any(o.startswith("step:") for o in outcomes), \
        "no probe ever advanced a pattern — the fingerprint measures nothing"
    assert any(o.startswith("refused:") for o in outcomes), \
        "no probe was ever refused — ordering is not being exercised"
    assert fingerprint["classification"], "no tools classified"


def test_weakening_a_redundant_guard_is_still_caught():
    """Regression for a real blind spot found while building this.

    The probe walks ONE path per pattern, so removing a step's `requires` while
    a global rule still gates the same tool leaves every probe outcome
    byte-identical — the call is refused either way, for the same code. A
    change could quietly strip half a policy's prerequisites and the
    transcript would not blink.

    The resolved-content half of the fingerprint is what catches it. This test
    asserts BOTH halves of that: the transcript is genuinely blind here, and
    the fingerprint as a whole is not.
    """
    baseline = fingerprint_policy(load_policy(EXAMPLE))

    weakened_policy = load_policy(EXAMPLE)
    stripped = 0
    for pattern in weakened_policy.patterns:
        for step in pattern.steps:
            stripped += len(step.requires)
            step.requires = []
    assert stripped, "the example policy has no step-level requires to strip"
    weakened = fingerprint_policy(weakened_policy)

    assert weakened["patterns"] == baseline["patterns"], (
        "the transcript is expected to be blind to this — if it now differs, "
        "this test has stopped guarding what it was written for")
    assert weakened != baseline, (
        "stripping every step-level `requires` went undetected — the "
        "resolved-content half of the fingerprint is not doing its job")


def test_ordering_is_what_the_probe_measures():
    """Named explicitly so the intent survives: jumping to the last step must
    be refused, and returning to step 1 after advancing must be refused."""
    pol = load_policy(EXAMPLE)
    run = probe_pattern(pol, "gather-checkpoint-remediate-close", ["ops"])
    by_probe = {step["probe"]: step["outcome"] for step in run}

    assert by_probe["jump-ahead"] == "refused:STEP_UNMET"
    assert by_probe["backtrack"] == "refused:STEP_PASSED"
    assert by_probe["step-1.1"].startswith("step:")
    assert by_probe["recount"] == "satisfied:True"


# --------------------------------------------------------------------------- #
# Loop steps and superflows                                                   #
# --------------------------------------------------------------------------- #

def test_concrete_tools_reach_loop_children_and_superflow_stages():
    """The probes classify every tool concrete_tools finds, so a tool a policy
    can only reach through a loop child, or names only in a superflow stage,
    must still be found — or a migration could reclassify it unseen."""
    pol = load_policy(ROOT / "examples" / "policy.superflow.example.yaml")
    tools = concrete_tools(pol)
    # kb__fetch / kb__verify are reachable only as child iterations of
    # work-lead's loop step.
    assert {"kb__fetch", "kb__verify", "kb__claim_lead", "kb__report_lead",
            "kb__commit_plan", "kb__write_debrief"} <= set(tools)

    flow = pol.superflow("investigation")
    flow.stages[1].min_from.tools = ["kb__count_leads"]
    flow.stages[2].complete_when = [RequireClause(required_calls=["kb__sign_off"])]
    assert {"kb__count_leads", "kb__sign_off"} <= set(concrete_tools(pol))


def test_a_policy_with_loops_and_superflows_can_be_fingerprinted():
    """Not a frozen-corpus member yet (schema 3 is current) — this only proves
    the probe harness copes with a loop step when one is added."""
    fingerprint = fingerprint_policy(
        load_policy(ROOT / "examples" / "policy.superflow.example.yaml"))
    assert set(fingerprint["patterns"]) == {
        "strategy", "work-lead", "chase-source", "debrief"}
    chase = {s["probe"]: s["outcome"] for s in fingerprint["patterns"]["work-lead"]}
    assert chase["step-2"] == "skipped:no-concrete-tool"   # the loop step
