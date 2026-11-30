"""The refusal catalogue (ROADMAP D3).

Refusals are how the DSL explains itself to a caller that cannot read the
policy, so the catalogue has to stay complete: a code raised in the engine but
missing from `refusals.py` is a refusal with no way forward, which is exactly
the dead end D3 set out to remove.

The completeness check parses the source rather than trusting a hand-kept list,
because a hand-kept list is what drifts.
"""

import ast
import json
import re
from pathlib import Path

import pytest
from tmspl.results import Refused

from tmspl.engine import Engine, refuse
from tmspl.model import Policy
from tmspl.refusals import REFUSALS, recovery_for
from memory_under_test import Recorder

ROOT = Path(__file__).resolve().parent.parent

# Modules that raise refusals at the gate boundary.
SOURCES = ("src/tmspl/engine.py", "src/tmspl/callpath.py")
RAISERS = {"refuse", "_gate_refuse", "record_blocked_attempt"}
CODE_RE = re.compile(r"^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$")


def _codes_raised() -> dict[str, str]:
    """Every refusal code the source can emit -> where it was found.

    Two spellings are in use and both must be caught: a literal passed to a
    raiser, and a `(CODE, message, extra)` tuple built first and splatted in
    later (how the step-progress blockers are written). Missing the tuple form
    is how STEP_UNMET and STEP_EXHAUSTED hid from a first pass at this.
    """
    found: dict[str, str] = {}
    for name in SOURCES:
        path = ROOT / name
        tree = ast.parse(path.read_text())

        def note(value, lineno, _name=name):
            if isinstance(value, str) and CODE_RE.match(value):
                found.setdefault(value, f"{_name}:{lineno}")

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = getattr(node.func, "attr", None) or getattr(
                    node.func, "id", None)
                if fn in RAISERS:
                    for arg in node.args:
                        if isinstance(arg, ast.Constant):
                            note(arg.value, node.lineno)
                            break
                    for kw in node.keywords:
                        if kw.arg == "code" and isinstance(kw.value, ast.Constant):
                            note(kw.value.value, node.lineno)
            elif isinstance(node, ast.Tuple) and len(node.elts) in (2, 3):
                first = node.elts[0]
                if isinstance(first, ast.Constant):
                    note(first.value, node.lineno)
    return found


RAISED = _codes_raised()


def test_the_extractor_actually_finds_refusals():
    """If the parse silently found nothing, both checks below would pass
    vacuously and the catalogue could rot untouched."""
    assert len(RAISED) > 25, f"only found {len(RAISED)} codes — parser broken?"
    for expected in ("STEP_UNMET", "STEP_EXHAUSTED", "PREREQ_UNMET",
                     "TOOL_BLOCKED", "NO_EXECUTION"):
        assert expected in RAISED, f"{expected} not found by the extractor"


def test_every_refusal_the_engine_can_raise_is_catalogued():
    missing = {code: where for code, where in RAISED.items()
               if code not in REFUSALS}
    assert not missing, (
        "refusal codes raised but not catalogued in refusals.py — each of "
        "these reaches a caller with no way forward:\n  "
        + "\n  ".join(f"{code}  ({where})" for code, where in sorted(missing.items())))


def test_the_catalogue_has_no_dead_entries():
    """A code nobody raises is documentation for something that cannot
    happen — it misleads whoever reads the catalogue next."""
    # The breakage codes are not refusals the engine raises: the Gate
    # produces them when a session call fails (tests/test_session_replies.py
    # shows each one happening).
    from tmspl.results import BREAKAGES
    from tmspl.results import MISUSE
    dead = sorted(set(REFUSALS) - set(RAISED) - BREAKAGES - {MISUSE})
    assert not dead, f"catalogued but never raised: {dead}"
    assert BREAKAGES | {MISUSE} <= set(REFUSALS), "a code has no catalogue entry"


@pytest.mark.parametrize("code", sorted(REFUSALS))
def test_each_entry_says_what_it_means_and_how_to_proceed(code):
    entry = REFUSALS[code]
    assert entry.meaning.strip(), f"{code} has no meaning"
    assert entry.recovery.strip(), f"{code} has no recovery"
    # A "recovery" that only restates the refusal is the dead end we are
    # trying to remove, so require it to actually direct an action.
    assert len(entry.recovery.split()) >= 5, f"{code} recovery is too thin"
    assert entry.meaning.endswith("."), f"{code} meaning should be a sentence"


# --------------------------------------------------------------------------- #
# The payload a caller actually receives                                       #
# --------------------------------------------------------------------------- #

def test_refuse_attaches_the_catalogued_recovery():
    payload = json.loads(str(refuse("STEP_PASSED", "you moved past it")))
    assert payload["stratigate_refusal"] == "STEP_PASSED"
    assert payload["message"] == "you moved past it"
    assert payload["recovery"] == recovery_for("STEP_PASSED")


def test_a_call_site_hint_composes_with_the_recovery():
    """The hint is what only that call site knows; the recovery is the general
    shape of the way out. A caller should get both."""
    payload = json.loads(str(refuse(
        "STEP_UNMET", "step 2 needs 1 more call",
        hint="call ops__get_status once more")))
    assert payload["hint"] == "call ops__get_status once more"
    assert payload["recovery"] == recovery_for("STEP_UNMET")


def test_an_explicit_recovery_wins():
    payload = json.loads(str(refuse("STEP_UNMET", "m", recovery="do this instead")))
    assert payload["recovery"] == "do this instead"


def test_an_uncatalogued_code_degrades_quietly():
    """An unknown code must still produce a well-formed refusal — no crash,
    and no empty `recovery` key pretending to be guidance."""
    payload = json.loads(str(refuse("NOT_A_REAL_CODE", "m")))
    assert payload["stratigate_refusal"] == "NOT_A_REAL_CODE"
    assert "recovery" not in payload


def test_a_real_gated_refusal_carries_recovery_end_to_end():
    """Through the engine, not just the helper — this is what an LLM sees."""
    pol = Policy.model_validate({
        "version": 2,
        "classification": {"default": "gated"},
        "patterns": [{"name": "p", "steps": [
            {"name": "look", "tools": ["ops__get_status"], "min_calls": 1},
            {"name": "act", "tools": ["ops__restart"]},
        ]}],
    })
    engine = Engine(pol, Recorder())
    sid = engine.open_session("g", "r")["gate_session_id"]
    eid = engine.start_execution(sid, "r", "i",
                                 pattern_name="p")["execution_id"]
    with pytest.raises(Refused) as exc:
        engine.gate_check("ops__restart",
                          {"execution_id": eid, "reason": "jump ahead"})
    payload = json.loads(str(exc.value))
    assert payload["stratigate_refusal"] == "STEP_UNMET"
    assert payload["recovery"] == recovery_for("STEP_UNMET")
