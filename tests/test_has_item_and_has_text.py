"""`has_item` and `has_text` replace `contains`.

`contains` was Python's `in`, which is three tests under one name: a
substring of text, an item of a list (where True counts as 1), and a key of
a mapping. `contains: reviewed` passed on "unreviewed".

  has_item: x    the value is a LIST and one item is exactly x
  has_text: x    the value is TEXT and x appears in it

Nothing is converted: a value of the other kind does not pass."""

import pytest
import yaml
from pydantic import ValidationError

from test_hard_and_soft_equals import STATE, _gate, _ran, _refused, _verdict
from tmspl.model import Expect, Policy, RequireClause

# (what is written, the value at the path, whether it holds)
ROWS = [
    ("has_item: reviewed", ["draft", "reviewed"], True),
    ("has_item: reviewed", ["unreviewed"], False),          # not a substring test
    ("has_item: reviewed", ["Reviewed"], False),            # exact, as equals is
    ("has_item: reviewed", "reviewed", False),              # text is not a list
    ("has_item: reviewed", {"reviewed": "no"}, False),      # nor are a mapping's keys
    ("has_item: reviewed", [], False),
    ("has_item: reviewed", [["reviewed"]], False),          # an item, not inside one
    ("has_item: 1", [True], False),                         # true is not 1
    ("has_item: 1", [1.0], True),                           # as equals: 1 and 1.0
    ("has_item: '80'", [80], False),
    ("has_item: 80", [80], True),
    ("has_item: null", ["a", None], True),
    ("has_item: null", ["a"], False),
    ("has_item: {a: 1}", [{"a": 1}], True),
    ("has_text: reviewed", "unreviewed", True),             # a substring test, by name
    ("has_text: reviewed", "peer reviewed today", True),
    ("has_text: reviewed", "Reviewed", False),              # case counts
    ("has_text: 'a b'", "a  b", False),                     # and spaces
    ("has_text: reviewed", ["reviewed"], False),            # a list is not text
    ("has_text: reviewed", {"reviewed": 1}, False),
    ("has_text: '8'", 80, False),                           # nothing is converted
    ("has_text: ''", "anything", True),
    ("has_text: reviewed", None, False),
]
IDS = [f"{written} against {value!r}" for written, value, _ in ROWS]


@pytest.mark.parametrize("written,value,holds", ROWS, ids=IDS)
async def test_a_result_check(written, value, holds):
    gate, ctx = _gate(STATE % written)
    await _ran(gate, ctx, "t__status", {"n": 1}, {"state": value})
    assert (_refused(gate, ctx, "t__act", {}) is None) is holds


@pytest.mark.parametrize("written,value,holds", ROWS, ids=IDS)
async def test_an_http_check_s_expect(written, value, holds):
    assert await _verdict(written, {"verdict": value}) == ("pass" if holds else "fail")


async def test_has_item_under_a_wildcard_looks_in_each_list():
    gate, ctx = _gate(STATE.replace("path: state", 'path: "items.*.labels"')
                      % "has_item: reviewed")
    await _ran(gate, ctx, "t__status", {"n": 1},
               {"items": [{"labels": ["draft"]}, {"labels": "reviewed"}]})
    assert _refused(gate, ctx, "t__act", {}) == "PREREQ_UNMET"
    await _ran(gate, ctx, "t__status", {"n": 2},
               {"items": [{"labels": ["draft"]}, {"labels": ["reviewed"]}]})
    await _ran(gate, ctx, "t__act", {})


def test_what_a_clause_says_of_itself():
    def said(written):
        return RequireClause.model_validate(yaml.safe_load(
            "{required_call: t, result_checks: [{required_call_result_path: s, %s}]}"
            % written)).describe()
    assert "has the item 'x' in the list at s" in said("has_item: x")
    assert "has the text 'x' in s" in said("has_text: x")


async def test_an_http_check_says_what_the_reply_lacked():
    from test_hard_and_soft_equals import CHECK, CHECKED
    from tmspl.gate import succeeded
    gate, ctx = _gate(CHECKED, CHECK % "has_item: lint")
    begun = gate.begin_call("t__change", {}, ctx)
    [due] = (await gate.finish_call(begun, succeeded({}))).due
    said = gate.report_check(due.id, succeeded({"verdict": ["tests"]}))
    assert said["verdict"] == "fail"
    assert "does not have the item 'lint'" in str(said)


# ---- what does not load ------------------------------------------------------

@pytest.mark.parametrize("written,message", [
    ("contains: a", "'contains' is gone.*has_item.*has_text"),
    ("has_text: 7", "is not text"),
    ("has_text: [a]", "is not text"),
    ("has_text: null", "is not text"),
    ("has_text: true", "is not text"),
    ("has_item: a, has_text: a", "a line makes one comparison"),
    ("has_item: a, equals: a", "a line makes one comparison"),
    ("has_text: a, exists: true", "a line makes one comparison"),
    ("soft_has_item: a", "soft_has_item"),                  # no soft forms
])
def test_what_does_not_load(written, message):
    with pytest.raises(ValidationError, match=message):
        Policy.model_validate(yaml.safe_load(
            "classification: {default: gated}\nrules:\n" + STATE % written))
    with pytest.raises(ValidationError, match=message):
        Expect.model_validate(yaml.safe_load("{path: v, %s}" % written))
