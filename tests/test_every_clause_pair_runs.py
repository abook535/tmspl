"""Every pairwise case of a `requires` clause is loaded and judged.

The combination counter (tools/claudes-combinatorics-counter.py) knows the
classes of every field of a clause and picks a set of clauses that between
them hold every pair of classes able to occur together. This test writes a
policy for each, makes the gated call, and checks the answer that follows
from the clause's kind alone. A class added to the counter is exercised
here without a case written by hand; what each class MEANS is checked by
the tests written for it."""

import yaml

from permutation_coverage import _load_counter
from tmspl.gate import UNCHECKED, CallContext, Gate, succeeded
from tmspl.model import Policy, RequireClause

BASE = {
    "classification": {"default": "gated"},
    "loop_guard": {"max_repeat_identical": 9},
    "patterns": [{"name": "work", "steps": [
        {"name": "all", "tools": ["ops__*"], "max_calls": 9}]}],
}


def _policy(clause: dict, labels: dict) -> dict:
    requires = [clause]
    if labels["any_result"] == "yes":
        leaf = clause
        while "any_of" in leaf or "all_of" in leaf:
            leaf = (leaf.get("any_of") or leaf.get("all_of"))[0]
        if not leaf.get("arg_binding") and not leaf.get("result_checks"):
            # a clause that says nothing of the result has no result to
            # differ in; give it a line
            leaf["result_checks"] = [{"required_call_result_path": "health"}]
        # 'any_result' says this clause may be met by another result than a
        # sibling clause on the same call; so there has to be a sibling
        requires.append({"required_calls": clause_calls(clause),
                         "scope": leaf.get("scope", "execution"),
                         "result_checks": [{"required_call_result_path": "other"}]})
    return {**BASE, "rules": {
        "ops__change": {"mutating": True},
        "ops__apply": {"requires": requires}}}


def clause_calls(clause: dict) -> list[str]:
    return RequireClause.model_validate(clause).leaves()[0].required_calls


def _expected(labels: dict, other_ran: bool) -> bool:
    """Whether the call is let through, with nothing recorded but (when
    `other_ran`) one call of the group's second entry."""
    first = labels["disqualifying"] == "yes"        # holds while nothing is found
    if labels["all_of"] == "an entry":
        first = first and other_ran
    if labels["any_of"] == "an entry":
        first = first or other_ran
    return first and labels["any_result"] == "no"   # the sibling is never met


async def test_every_pairwise_case_of_a_clause():
    counter = _load_counter()
    wrong = []
    rows = counter.pairwise(RequireClause)
    assert len(rows) > 50
    for row in rows:
        labels = row.as_dict()
        clause = counter.document(RequireClause, labels)
        gate = Gate(Policy.model_validate(_policy(clause, labels)), None, tools=UNCHECKED)
        sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
        ctx = CallContext(gate.start_pattern(sid, "work", "r")["execution_id"], "r")
        args = {"group": "g", "region": "r"}

        def through() -> bool:
            return gate.begin_call("ops__apply", args, ctx).refusal is None

        if through() is not _expected(labels, False):
            wrong.append(("nothing recorded", yaml.safe_dump(clause)))
        if labels["required_calls"] == "glob":
            continue                    # 'ops__*' would be met by the other call too
        begun = gate.begin_call("ops__other", {}, ctx)
        await gate.finish_call(begun, succeeded({}))
        if through() is not _expected(labels, True):
            wrong.append(("the other entry met", yaml.safe_dump(clause)))
    assert not wrong, wrong[:3]
