"""More comparisons a line can make.

  not_equals     something is there, and it is not exactly the given value
  one_of         exactly one of the listed values
  at_least       a number, not below the bound          (also `gte`)
  at_most        a number, not above the bound          (also `lte`)
  above          a number, greater than the bound       (also `gt`)
  below          a number, less than the bound          (also `lt`)
  like           text matching the pattern as a whole; "*" is the wildcard
  matches_regex  text in which the regular expression is found

Nothing is converted, and a value of the wrong kind does not pass."""

import pytest
import yaml
from pydantic import ValidationError

from test_hard_and_soft_equals import STATE, _gate, _ran, _refused, _verdict
from tmspl.model import REGEX_VALUE_CAP, Expect, Policy, RequireClause, version_id

RULES = "classification: {default: gated}\nrules:\n"

# (what is written, the value at the path, whether it holds)
ROWS = [
    ("not_equals: failed", "passed", True),
    ("not_equals: failed", "failed", False),
    ("not_equals: failed", "Failed", True),                 # exact, as equals is
    ("not_equals: null", "x", True),                        # there, and not null
    ("not_equals: null", None, False),
    ("not_equals: 1", True, True),                          # true is not 1
    ("not_equals: 1", 1.0, False),                          # 1 and 1.0 are equal
    ("not_equals: '7'", 7, True),                           # nothing is converted
    ("one_of: [dev, staging]", "dev", True),
    ("one_of: [dev, staging]", "staging", True),
    ("one_of: [dev, staging]", "prod", False),
    ("one_of: [dev, staging]", "Dev", False),
    ("one_of: [dev, staging]", ["dev"], False),             # the value, not a list of it
    ("one_of: [1, 2]", "1", False),
    ("one_of: [1, 2]", True, False),
    ("one_of: [1, 2]", 2, True),
    ("one_of: [null, a]", None, True),
    ("at_most: 10", 7, True),
    ("at_most: 10", 10, True),                              # the bound is included
    ("at_most: 10", 11, False),
    ("at_most: 10", 10.5, False),
    ("at_most: 10", "7", False),                            # text is not a number
    ("at_most: 10", True, False),                           # nor is a boolean
    ("at_most: 10", None, False),
    ("at_most: 10", [7], False),
    ("at_least: 80", 80, True),
    ("at_least: 80", 79.9, False),
    ("at_least: 80", 100, True),
    ("at_least: 80", "90", False),
    ("at_least: 0", False, False),
    ("above: 10", 10, False),                               # the bound is not included
    ("above: 10", 10.01, True),
    ("above: 10", "11", False),
    ("below: 0.05", 0.05, False),
    ("below: 0.05", 0.049, True),
    ("below: 0.05", -3, True),
    ("below: 1", False, False),
    ("like: 'staging-*'", "staging-api", True),
    ("like: 'staging-*'", "staging-", True),                # "*" may stand for nothing
    ("like: 'staging-*'", "Staging-api", False),            # case counts
    ("like: 'staging-*'", "prod-staging-api", False),       # the whole value
    ("like: 'staging-*'", "staging-a\nb", True),            # across a line break
    ("like: '*-prod'", "eu-prod", True),
    ("like: '*-prod'", "eu-prod-2", False),
    ("like: 'a*b*c'", "a-b-c", True),
    ("like: 'a*b*c'", "abc", True),
    ("like: 'a*b*c'", "acb", False),
    ("like: prod", "prod", True),                           # no wildcard: equals
    ("like: prod", "prod2", False),
    ("like: 'a.c'", "abc", False),                          # "." is a full stop
    ("like: 'a?c'", "abc", False),                          # and "?" a question mark
    ("like: 'a?c'", "a?c", True),
    ("like: '[ab]'", "a", False),
    ("like: '7*'", 71, False),                              # a number is not text
    ("like: '*'", "", True),
    ("like: '*'", None, False),
    ("matches_regex: 'TICKET-[0-9]+'", "see TICKET-42 please", True),   # found anywhere
    ("matches_regex: 'TICKET-[0-9]+'", "TICKET-x", False),
    ("matches_regex: '^dev-[a-z]+$'", "dev-api", True),
    ("matches_regex: '^dev-[a-z]+$'", "prod-dev-api", False),           # anchored by the writer
    ("matches_regex: '^dev-[a-z]+$'", "dev-api-2", False),
    ("matches_regex: 'dev'", "DEV", False),                 # case counts
    ("matches_regex: '(?i)dev'", "DEV", True),              # unless the pattern says not
    ("matches_regex: '[0-9]+'", 42, False),                 # a number is not text
    ("matches_regex: 'a'", ["a"], False),
    ("matches_regex: ''", "", True),
    ("matches_regex: 'a'", None, False),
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


@pytest.mark.parametrize("written", sorted({w.split(":")[0] for w, _, _ in ROWS}))
async def test_nothing_at_the_path_fails_each_of_them(written):
    """`not_equals` included: it asks for something that is there."""
    value = {"one_of": "[a]", "like": "a", "matches_regex": "a"}.get(written, "1")
    gate, ctx = _gate(STATE % f"{written}: {value}")
    await _ran(gate, ctx, "t__status", {"n": 1}, {"other": 1})
    assert _refused(gate, ctx, "t__act", {}) == "PREREQ_UNMET"


# ---- the short spellings -------------------------------------------------------

@pytest.mark.parametrize("short,plain", [("gte", "at_least"), ("lte", "at_most"),
                                         ("gt", "above"), ("lt", "below")])
async def test_a_short_spelling_is_the_same_comparison(short, plain):
    gate, ctx = _gate(STATE % f"{short}: 10")
    await _ran(gate, ctx, "t__status", {"n": 1}, {"state": 10})
    assert (_refused(gate, ctx, "t__act", {}) is None) is (plain in ("at_least", "at_most"))
    line = RequireClause.model_validate(
        {"required_call": "t", "result_checks": [
            {"required_call_result_path": "s", short: 10}]}).result_checks[0]
    assert line.comparator == (plain, 10)
    # stored, shown back and fingerprinted as the plain word
    assert line.model_dump() == {"required_call_result_path": "s", plain: 10}
    assert Expect.model_validate({"path": "s", short: 10}).model_dump() == {
        "path": "s", plain: 10}


def test_a_short_and_a_plain_spelling_give_one_policy_version():
    def version(written):
        return version_id(Policy.model_validate(yaml.safe_load(RULES + STATE % written)))
    assert version("lte: 10") == version("at_most: 10")
    assert version("lte: 10") != version("lt: 10")


# ---- the regex cap --------------------------------------------------------------

async def test_text_longer_than_the_cap_does_not_pass_a_regex():
    at_cap, over = "a" * REGEX_VALUE_CAP, "a" * (REGEX_VALUE_CAP + 1)
    for value, holds in ((at_cap, True), (over, False)):
        gate, ctx = _gate(STATE % "matches_regex: 'a'")
        await _ran(gate, ctx, "t__status", {"n": 1}, {"state": value})
        assert (_refused(gate, ctx, "t__act", {}) is None) is holds
    # the cap is the regex's alone: `like` reads the whole of a long value
    gate, ctx = _gate(STATE % "like: 'a*'")
    await _ran(gate, ctx, "t__status", {"n": 1}, {"state": over})
    assert _refused(gate, ctx, "t__act", {}) is None


# ---- under a wildcard: some entry meets it, as for every comparison -------------

async def test_under_a_wildcard_one_entry_has_to_meet_it():
    gate, ctx = _gate(STATE.replace("path: state", 'path: "runs.*.coverage"')
                      % "at_least: 80")
    await _ran(gate, ctx, "t__status", {"n": 1},
               {"runs": [{"coverage": 40}, {"coverage": "95"}]})
    assert _refused(gate, ctx, "t__act", {}) == "PREREQ_UNMET"
    await _ran(gate, ctx, "t__status", {"n": 2},
               {"runs": [{"coverage": 40}, {"coverage": 95}]})
    await _ran(gate, ctx, "t__act", {})


# ---- what is said -----------------------------------------------------------------

def test_what_a_clause_says_of_itself():
    def said(written):
        return RequireClause.model_validate(yaml.safe_load(
            "{required_call: t, result_checks: [{required_call_result_path: s, %s}]}"
            % written)).describe()
    assert "has s != 'x'" in said("not_equals: x")
    assert "has s one of ['a', 'b']" in said("one_of: [a, b]")
    assert "has s at least 80" in said("at_least: 80")
    assert "has s at most 10" in said("lte: 10")             # in the plain words
    assert "has s above 1" in said("gt: 1")
    assert "has s below 0.5" in said("below: 0.5")
    assert "has s like 'a-*'" in said("like: 'a-*'")
    assert "has s matching the regex '^a$'" in said("matches_regex: '^a$'")


async def test_an_http_check_says_what_the_reply_held_and_what_was_asked():
    from test_hard_and_soft_equals import CHECK, CHECKED
    from tmspl.gate import succeeded
    gate, ctx = _gate(CHECKED, CHECK % "at_most: 10")
    begun = gate.begin_call("t__change", {}, ctx)
    [due] = (await gate.finish_call(begun, succeeded({}))).due
    said = gate.report_check(due.id, succeeded({"verdict": 50}))
    assert said["verdict"] == "fail"
    assert "is 50, which does not meet 'at_most: 10'" in str(said)


# ---- what does not load ------------------------------------------------------------

@pytest.mark.parametrize("written,message", [
    ("at_most: '10'", "'at_most' compares numbers, and '10' is not a number"),
    ("at_least: true", "'at_least' compares numbers, and True is not a number"),
    ("above: [1]", "'above' compares numbers"),
    ("below: null", "'below' compares numbers, and None is not a number"),
    ("gte: ten", "'at_least' compares numbers, and 'ten' is not a number"),
    ("like: 7", "'like' takes a text pattern.*7 is not text"),
    ("like: [a]", "'like' takes a text pattern"),
    ("one_of: []", "'one_of' takes a list of the values allowed"),
    ("one_of: dev", "one_of"),
    ("one_of: null", "'one_of' takes a list of the values allowed"),
    ("matches_regex: '(unclosed'", "the pattern '\\(unclosed' is not a regular expression"),
    ("matches_regex: 7", "'matches_regex' takes a regular expression as text"),
    ("gte: 1, at_least: 1", "'gte' and 'at_least' mean the same; write one of them"),
    ("lt: 1, below: 2", "'lt' and 'below' mean the same"),
    ("at_least: 1, at_most: 9", "a line makes one comparison, not 'at_least' and 'at_most'"),
    ("gt: 1, lte: 9", "a line makes one comparison, not 'at_most' and 'above'"),
    ("one_of: [a], equals: a", "a line makes one comparison"),
    ("like: a, matches_regex: a", "a line makes one comparison"),
    ("not_equals: a, exists: true", "a line makes one comparison"),
    ("ne: a", "ne"),
    ("regex: a", "regex"),
])
def test_what_does_not_load(written, message):
    with pytest.raises(ValidationError, match=message):
        Policy.model_validate(yaml.safe_load(RULES + STATE % written))
    with pytest.raises(ValidationError, match=message):
        Expect.model_validate(yaml.safe_load("{path: verdict, %s}" % written))


@pytest.mark.parametrize("key", ["not_equals", "one_of", "at_least", "at_most",
                                 "above", "below", "like", "matches_regex",
                                 "gte", "lte", "gt", "lt"])
def test_a_comparison_written_on_the_clause_is_pointed_to_its_line(key):
    with pytest.raises(ValidationError, match="result_checks"):
        RequireClause.model_validate({"required_call": "t", key: 1})
