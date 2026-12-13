"""`equals: null` and `exists`.

"Not written" and "written as null" used to be the same thing, so a path
with `equals: null` meant no more than the path alone, and "nothing is
there" could not be written at all.

  a path alone            something is at the path; null counts
  equals: null            something is at the path, and it is null
  exists: false           nothing is at the path
  exists: true            the written-out form of a path alone

A key present with the value null EXISTS: the upstream sent it."""

import pytest
import yaml
from pydantic import ValidationError

from test_hard_and_soft_equals import (BASE, STATE, _gate, _ran, _refused,
                                       _verdict)
from tmspl.model import CheckLine, Expect, Policy, RequireClause, fingerprint

NULL, MISSING, VALUE = {"state": None}, {"other": 1}, {"state": "ready"}

# what is written, and whether each of the three results meets it
ROWS = {
    "a path alone": ("", {"null": True, "missing": False, "a value": True}),
    "exists: true": ("exists: true", {"null": True, "missing": False, "a value": True}),
    "equals: null": ("equals: null", {"null": True, "missing": False, "a value": False}),
    "hard_equals: null": ("hard_equals: null",
                          {"null": True, "missing": False, "a value": False}),
    "soft_equals: null": ("soft_equals: null",
                          {"null": True, "missing": False, "a value": False}),
    "exists: false": ("exists: false", {"null": False, "missing": True, "a value": False}),
}
RESULTS = {"null": NULL, "missing": MISSING, "a value": VALUE}
CASES = [(written, RESULTS[name], met)
         for written, outcomes in ROWS.values() for name, met in outcomes.items()]
IDS = [f"{row} against {name}" for row, (_, outcomes) in ROWS.items()
       for name in outcomes]


@pytest.mark.parametrize("written,result,met", CASES, ids=IDS)
async def test_a_result_check(written, result, met):
    gate, ctx = _gate(STATE % written)
    await _ran(gate, ctx, "t__status", {"n": 1}, result)
    assert (_refused(gate, ctx, "t__act", {}) is None) is met


@pytest.mark.parametrize("written,result,met", CASES, ids=IDS)
async def test_an_http_check_s_expect(written, result, met):
    reply = {"verdict": result["state"]} if "state" in result else result
    assert await _verdict(written, reply) == ("pass" if met else "fail")


async def test_one_result_that_meets_it_is_enough_whatever_the_others_hold():
    gate, ctx = _gate(STATE % "exists: false")
    await _ran(gate, ctx, "t__status", {"n": 1}, VALUE)
    assert _refused(gate, ctx, "t__act", {}) == "PREREQ_UNMET"
    await _ran(gate, ctx, "t__status", {"n": 2}, MISSING)
    await _ran(gate, ctx, "t__act", {})


async def test_a_null_inside_one_entry_of_a_collection():
    """The plan's volume example: delete only a volume attached to nothing."""
    rules = """  t__delete:
    requires:
      - required_call: t__list
        one_entry_of: volumes
        arg_binding: [{required_call_result_path: id, gated_call_arg: id}]
        result_checks: [{required_call_result_path: attached_to, equals: null}]
"""
    gate, ctx = _gate(rules)
    await _ran(gate, ctx, "t__list", {}, {"volumes": [
        {"id": "v1", "attached_to": None}, {"id": "v2", "attached_to": "db-0"},
        {"id": "v3"}]})
    assert _refused(gate, ctx, "t__delete", {"id": "v2"}) == "PREREQ_UNMET"
    assert _refused(gate, ctx, "t__delete", {"id": "v3"}) == "PREREQ_UNMET"   # not sent
    await _ran(gate, ctx, "t__delete", {"id": "v1"})


async def test_a_path_that_was_not_read_is_not_absent():
    """`exists: false` under a list the clause did not name: the path found
    nothing because it could not be read, which proves nothing."""
    rules = """  t__act:
    requires:
      - required_call: t__status
        result_checks:
          - {required_call_result_path: items.lock, exists: false}
          - {required_call_result_path: ok, equals: true}
"""
    gate, ctx = _gate(rules)
    await _ran(gate, ctx, "t__status", {"n": 1},
               {"ok": True, "items": [{"lock": "held"}]})
    assert _refused(gate, ctx, "t__act", {}) == "PREREQ_UNMET"
    await _ran(gate, ctx, "t__status", {"n": 2}, {"ok": True, "items": {}})
    await _ran(gate, ctx, "t__act", {})


# ---- written back as written ---------------------------------------------------

def _policy(written: str) -> Policy:
    return Policy.model_validate(yaml.safe_load(BASE + "rules:\n" + STATE % written))


def test_each_way_of_writing_a_check_has_its_own_fingerprint():
    prints = {row: fingerprint(_policy(written)) for row, (written, _) in ROWS.items()}
    assert prints["hard_equals: null"] == prints["equals: null"]   # one spelling
    del prints["hard_equals: null"]
    assert len(set(prints.values())) == len(prints)


@pytest.mark.parametrize("written", [w for w, _ in ROWS.values()] + ["equals: ready"],
                         ids=[*ROWS, "equals: ready"])
def test_a_dumped_policy_loads_back_to_the_same_thing(written):
    policy = _policy(written)
    for dumped in (policy.model_dump(), policy.model_dump(mode="json"),
                   yaml.safe_load(policy.model_dump_json())):
        again = Policy.model_validate(dumped)
        assert fingerprint(again) == fingerprint(policy)
        [line] = again.rules["t__act"].requires[0].result_checks
        assert line.comparator == policy.rules["t__act"].requires[0].result_checks[0].comparator


def test_a_line_is_dumped_with_its_path_and_the_one_comparison_written():
    def dumped(text):
        return CheckLine.model_validate(yaml.safe_load(text)).model_dump()
    assert dumped("{required_call_result_path: s}") == {"required_call_result_path": "s"}
    assert dumped("{required_call_result_path: s, equals: null}") == {
        "required_call_result_path": "s", "equals": None}
    assert dumped("{required_call_result_path: s, exists: false}") == {
        "required_call_result_path": "s", "exists": False}
    assert dumped("{required_call_result_path: s, soft_equals: a}") == {
        "required_call_result_path": "s", "soft_equals": "a"}
    # ... and when defaults are left out, as the gateway's policy view does
    line = CheckLine.model_validate({"required_call_result_path": "s", "equals": None})
    assert line.model_dump(exclude_defaults=True)["equals"] is None
    assert Expect.model_validate({"path": "v", "equals": None}).model_dump() == {
        "path": "v", "equals": None}


def test_an_http_check_s_null_reaches_the_clause_built_from_it():
    text = BASE + """outbound: {allowlist: ["https://c.test"]}
http_checks:
  ok: {url: "https://c.test/v", expect: {path: error, equals: null}}
rules:
  t__change:
    http_check: {check: ok, gates: [t__land]}
"""
    policy = Policy.model_validate(yaml.safe_load(text))
    [clause] = policy.rules["t__land"].requires
    assert clause.result_checks[0].comparator == ("equals", None)


def test_what_a_clause_says_of_itself():
    def said(written):
        return RequireClause.model_validate(yaml.safe_load(
            "{required_call: t, result_checks: [{required_call_result_path: s, %s}]}"
            % written)).describe()
    assert "has s == None" in said("equals: null")
    assert "has nothing at 's'" in said("exists: false")
    assert "contains the path 's'" in said("exists: true")


# ---- what does not load ------------------------------------------------------

@pytest.mark.parametrize("written,message", [
    ("exists: false, equals: null", "a line makes one comparison"),
    ("exists: true, has_text: a", "a line makes one comparison"),
    ("equals: null, soft_equals: null", "a line makes one comparison"),
    ("equals: null, hard_equals: null", "mean the same"),
    ("exists: null", "'exists' is true"),
    ("exists: maybe", "bool"),
])
def test_what_does_not_load(written, message):
    with pytest.raises(ValidationError, match=message):
        _policy(written)
    with pytest.raises(ValidationError, match=message):
        Expect.model_validate(yaml.safe_load("{path: v, %s}" % written))
