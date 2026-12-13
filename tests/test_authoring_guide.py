"""The authoring guide's examples must actually work.

A guide whose snippets do not load is worse than no guide: it teaches a
spelling the engine rejects, and the reader blames themselves. These tests run
every YAML block in POLICY-AUTHORING.md through the real validator and linter.
"""

import re
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from tmspl.model import Policy, RequireClause
from tmspl.lint import lint_policy

GUIDE = Path(__file__).resolve().parent.parent / "POLICY-AUTHORING.md"
FENCE = re.compile(r"```yaml\n(.*?)```", re.DOTALL)

BLOCKS = [(i, text) for i, text in enumerate(FENCE.findall(GUIDE.read_text()))]

# A block the guide presents as a mistake opens with this comment.
REFUSED = "# DOES NOT LOAD"


def test_the_guide_shows_a_mistake_that_is_refused():
    assert any(text.lstrip().startswith(REFUSED) for _, text in BLOCKS)


def test_the_guide_exists_and_has_examples():
    assert GUIDE.exists(), "POLICY-AUTHORING.md is missing"
    assert len(BLOCKS) >= 4, f"only {len(BLOCKS)} yaml blocks — extractor broken?"


@pytest.mark.parametrize("index,text", BLOCKS, ids=lambda v: str(v)[:20])
def test_every_yaml_block_parses(index, text):
    parsed = yaml.safe_load(text)
    assert isinstance(parsed, dict), f"block {index} is not a mapping"


@pytest.mark.parametrize("index,text", BLOCKS, ids=lambda v: str(v)[:20])
def test_every_yaml_block_is_valid_dsl(index, text):
    """Fragments are wrapped into the smallest policy that gives them meaning;
    whole policies are validated as-is. Either way the real models decide."""
    parsed = yaml.safe_load(text)

    if text.lstrip().startswith(REFUSED):
        # The guide shows this as a mistake. It has to BE one: placed on a
        # rule, the policy must be refused.
        assert set(parsed) == {"requires"}, "a refused example is a requires list"
        with pytest.raises(ValidationError):
            Policy.model_validate({
                "version": 2, "classification": {"default": "gated"},
                "rules": {"ops__act": {"requires": parsed["requires"]}}})
        return

    if set(parsed) == {"requires"}:
        for entry in parsed["requires"]:
            RequireClause.model_validate(entry)
        # ... and together, as the clauses of one rule
        Policy.model_validate({
            "version": 2, "classification": {"default": "gated"},
            "rules": {"ops__act": {"requires": parsed["requires"]}}})
        return

    parsed.setdefault("version", 2)
    parsed.setdefault("classification", {}).setdefault("default", "gated")
    policy = Policy.model_validate(parsed)

    errors = [f for f in lint_policy(policy) if f.severity == "error"]
    assert not errors, (
        f"guide block {index} is structurally valid but LINT-REFUSED — the "
        "guide would be teaching a policy the gate rejects at boot:\n  "
        + "\n  ".join(f"[{e.code}] {e.message}" for e in errors))


def test_the_guides_internal_links_resolve():
    """A guide full of dead links stops being the entry point it claims to be."""
    text = GUIDE.read_text()
    targets = re.findall(r"\]\((?!https?:)([^)#]+)\)", text)
    assert targets, "no relative links found — extractor broken?"
    missing = [t for t in targets if not (GUIDE.parent / t).resolve().exists()]
    assert not missing, f"dead links in the authoring guide: {missing}"


def test_the_guide_is_linked_from_the_readme():
    readme = (GUIDE.parent / "README.md").read_text()
    assert "POLICY-AUTHORING" in readme, (
        "the authoring guide is not linked from README.md — a guide nobody "
        "can find does not count as shipped")
