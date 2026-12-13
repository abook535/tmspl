"""Which permutations did the tests cover? Reported after a full run.

Two kinds of coverage, kept apart because they mean different things:

  declared   A test says which chart cases it covers:

                 @pytest.mark.covers("S03.1", "S06.2")

             or, in a conformance case under tests/cases/, a `covers:` list.
             The ids are those in tests/permutations/chart.yaml; an id that is
             not there stops the run. A case counts as covered when EVERY
             test naming it passes: they cover it between them. This is a
             claim made by the tests' author.

  observed   Nothing is declared. While the tests run, this module watches
             the engine and notes
               - a step when a call is let through at it, when a refusal
                 names it as its source, or (a loop step) when a child
                 iteration has started in it;
               - a `requires` clause when it is evaluated for a call;
               - every refusal code built.
             Steps and clauses are sorted into the classes of
             tools/claudes-combinatorics-counter.py. What a test did while
             it was failing is not counted. This shows that a combination
             was exercised, not that its outcome was checked.

             Known limits. A refusal credits the step it names, which for
             STEP_UNMET is the earlier step that held the call back. A step
             whose only refusals came from a rule, an approval or the repeat
             guard is not noted. Stage `complete_when` clauses and the
             clauses the loader adds for an http_check are not noted. Once
             tags are expanded, a tool written as `tag:<name>` in `tools`
             reads as a literal, and a literal that a sibling tag also names
             reads as coming from the tag.

The report is written to tests/permutations/REPORT.md and summarised at the
end of the run. It is made only when the whole suite ran: a run narrowed to
some files, or with -k / -m, would show nearly everything as not covered.
The hooks are imported by tests/conftest.py.
"""

from __future__ import annotations

import importlib.util
import sys
from collections import defaultdict
from pathlib import Path

import pytest
import yaml

from tmspl import results
from tmspl.engine import Engine
from tmspl.model import RequireClause, StepDef
from tmspl.refusals import REFUSALS

HERE = Path(__file__).parent
CHART = HERE / "permutations" / "chart.yaml"
REPORT = HERE / "permutations" / "REPORT.md"
COUNTER = HERE.parent / "tools" / "claudes-combinatorics-counter.py"


def _load_counter():
    name = "claudes_combinatorics_counter"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, COUNTER)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module          # dataclasses look the module up
        spec.loader.exec_module(module)
    return sys.modules[name]


def chart_cases() -> dict[str, dict]:
    """Every case of the chart by id, with its section's id and title."""
    out: dict[str, dict] = {}
    for group in yaml.safe_load(CHART.read_text())["groups"]:
        for section in group["sections"]:
            for case in section.get("cases", []):
                if case["id"] in out:
                    raise ValueError(f"{CHART.name}: id {case['id']!r} is used twice")
                out[case["id"]] = {"section": section["id"],
                                   "title": section["title"], **case}
    return out


class _Seen:
    """What has been observed. `pending` is the test now running; it is kept
    only if that test passes."""

    def __init__(self):
        self.kept = {"step": set(), "clause": set(), "code": set()}
        self.pending = {"step": set(), "clause": set(), "code": set()}

    def start_test(self):
        for bucket in self.pending.values():
            bucket.clear()

    def keep(self):
        for kind, bucket in self.pending.items():
            self.kept[kind] |= bucket


class Coverage:
    def __init__(self):
        self.cases = chart_cases()
        self.counter = _load_counter()
        self.seen = _Seen()
        self.declared: dict[str, tuple[str, ...]] = {}       # test -> case ids
        self.passed: set[str] = set()                         # tests that passed
        self._undo: list = []

    # -- observed ------------------------------------------------------------ #
    def watch(self):
        counter, seen = self.counter, self.seen

        def patch(owner, name, wrapper):
            original = getattr(owner, name)
            setattr(owner, name, wrapper(original))
            self._undo.append(lambda: setattr(owner, name, original))

        def note_step(engine, ex, index):
            try:
                step = ex.pattern.steps[index]
                pol = engine._policy_for_ex(ex)
                protected = step.loop is None and any(
                    rule.approval is not None
                    and (key in step.tools or step.matches(key))
                    for key, rule in pol.rules.items())
                seen.pending["step"] |= counter.pairs_of(
                    StepDef, counter.classify_step(step, frozenset(), protected))
            except Exception:          # watching must never break a test
                pass

        # A step is exercised when a call is let through at it ...
        def admit(original):
            def _admit(engine, *args, **kwargs):
                ctx = original(engine, *args, **kwargs)
                note_step(engine, ctx.execution, ctx.step_index)
                return ctx
            return _admit

        # ... or refused by it (a refusal that names a step as its source).
        def gate_refuse(original):
            def _gate_refuse(engine, ex, *args, **extra):
                source = extra.get("source") or {}
                if source.get("kind") == "step" and "index" in source:
                    note_step(engine, ex, source["index"] - 1)
                return original(engine, ex, *args, **extra)
            return _gate_refuse

        # A loop step is exercised when a child iteration has started in it.
        def start_execution(original):
            def start(engine, *args, **kwargs):
                out = original(engine, *args, **kwargs)
                try:
                    child = engine._executions[out["execution_id"]]
                    if child.parent_id is not None:
                        note_step(engine, engine._executions[child.parent_id],
                                  child.parent_step)
                except Exception:
                    pass
                return out
            return start

        # A clause is exercised when it is evaluated for a call.
        def clause_satisfied(original):
            def _clause_satisfied(engine, ex, clause, args):
                answer = original(engine, ex, clause, args)
                try:
                    for leaf, inside in counter.leaves_in_groups(clause):
                        if counter.written_clauses([leaf]):
                            seen.pending["clause"] |= counter.pairs_of(
                                RequireClause, counter.classify_clause(
                                    leaf, frozenset(), inside))
                except Exception:
                    pass
                return answer
            return _clause_satisfied

        # A refusal code is noted when the refusal is built. The engine
        # raises every refusal it builds, so this is the codes raised, plus
        # any a test builds by hand.
        def refuse_init(original):
            def __init__(refusal, code, *args, **kwargs):
                seen.pending["code"].add(code)
                original(refusal, code, *args, **kwargs)
            return __init__

        patch(Engine, "_admit", admit)
        patch(Engine, "_gate_refuse", gate_refuse)
        patch(Engine, "start_execution", start_execution)
        patch(Engine, "_clause_satisfied", clause_satisfied)
        patch(results.Refuse, "__init__", refuse_init)

    def unwatch(self):
        while self._undo:
            self._undo.pop()()

    # -- the report ---------------------------------------------------------- #
    def report(self) -> tuple[str, list[str]]:
        """(the report as Markdown, its summary lines)."""
        counter = self.counter
        rows = []
        # A case is covered when every test that declares it passed: the
        # tests cover it between them, so one of them failing leaves a gap.
        declaring: dict[str, list[str]] = defaultdict(list)
        for test, ids in self.declared.items():
            for case_id in ids:
                declaring[case_id].append(test)
        covered = {case_id: tests for case_id, tests in declaring.items()
                   if all(t in self.passed for t in tests)}

        def row(name, have, total):
            share = f"{100 * have // total}%" if total else "-"
            rows.append((name, have, total, share))

        row("Chart cases declared by tests that all pass", len(covered),
            len(self.cases))
        pairs = {}
        for kind, model, name in (("step", StepDef, "Step combinations exercised"),
                                  ("clause", RequireClause,
                                   "`requires` clause combinations exercised")):
            possible = counter.valid_pairs(model)
            pairs[kind] = (possible, self.seen.kept[kind] & possible)
            row(name, len(pairs[kind][1]), len(possible))
        codes = set(REFUSALS)
        row("Refusal codes raised", len(self.seen.kept["code"] & codes),
            len(codes))

        out = ["# Permutation coverage report", "",
               "Written by a full test run (tests/permutation_coverage.py). "
               "Do not edit by hand.", "",
               "| Measure | Covered | Of | Share |", "|---|---:|---:|---:|"]
        out += [f"| {n} | {h} | {t} | {s} |" for n, h, t, s in rows]
        out += ["",
                "A chart case is covered when every test that names it passes. The "
                "other three are observed while the tests run: they show a "
                "combination was exercised, not that its outcome was checked.", ""]

        out += ["## Chart cases no test declares", ""]
        by_section: dict[str, list[str]] = defaultdict(list)
        for case_id, case in self.cases.items():
            if case_id not in covered:
                by_section[f"{case['section']}: {case['title']}"].append(case_id)
        out += [f"- **{section}**: {', '.join(ids)}"
                for section, ids in by_section.items()] or ["None."]

        out += ["", "## Chart cases declared, and by which tests", ""]
        out += [f"- **{case_id}**: {', '.join(sorted(covered[case_id]))}"
                for case_id in self.cases if case_id in covered] or ["None."]

        for kind, title in (("step", "Step combinations no test exercised"),
                            ("clause", "`requires` clause combinations no test exercised")):
            possible, have = pairs[kind]
            out += ["", f"## {title}", ""]
            out += [f"- {a[0]}={a[1]} with {b[0]}={b[1]}"
                    for a, b in sorted(possible - have)] or ["None."]

        out += ["", "## Refusal codes no test raised", ""]
        out += [f"- {code}" for code in sorted(codes - self.seen.kept["code"])
                ] or ["None."]
        summary = [f"{n}: {h} of {t} ({s})" for n, h, t, s in rows]
        return "\n".join(out) + "\n", summary


# --------------------------------------------------------------------------- #
# pytest hooks (imported by conftest.py)
# --------------------------------------------------------------------------- #
_KEY = pytest.StashKey[Coverage]()


def _whole_suite(config) -> bool:
    option = config.option
    if hasattr(config, "workerinput") or getattr(option, "numprocesses", None):
        return False            # split across processes: nothing to add up
    if option.collectonly or option.keyword or option.markexpr \
            or getattr(option, "lf", False):
        return False
    source = getattr(config, "args_source", None)
    if source is not None:
        return source.name == "TESTPATHS"
    return list(config.args) == list(config.getini("testpaths"))


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "covers(*case_ids): the permutation chart cases "
                   "(tests/permutations/chart.yaml) this test covers")
    coverage = Coverage()
    config.stash[_KEY] = coverage
    coverage.watch()


def pytest_unconfigure(config):
    coverage = config.stash.get(_KEY, None)
    if coverage is not None:
        coverage.unwatch()


def pytest_collection_modifyitems(config, items):
    coverage = config.stash[_KEY]
    unknown = []
    for item in items:
        ids = tuple(i for mark in item.iter_markers("covers") for i in mark.args)
        if ids:
            coverage.declared[item.nodeid] = ids
            unknown += [f"{item.nodeid}: {i!r}" for i in ids
                        if i not in coverage.cases]
    if unknown:
        raise pytest.UsageError(
            "covers() names cases that are not in tests/permutations/"
            "chart.yaml:\n  " + "\n  ".join(unknown))


def pytest_runtest_logstart(nodeid, location):
    coverage = _current.get("coverage")
    if coverage is not None:
        coverage.seen.start_test()


def pytest_runtest_logreport(report):
    coverage = _current.get("coverage")
    if coverage is None or report.when != "call" or not report.passed:
        return
    coverage.seen.keep()
    coverage.passed.add(report.nodeid)


# logstart / logreport are not given the config; the session hands it over.
_current: dict = {}


def pytest_sessionstart(session):
    _current["coverage"] = session.config.stash[_KEY]


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    coverage = config.stash[_KEY]
    terminalreporter.section("permutation coverage")
    if exitstatus not in (pytest.ExitCode.OK, pytest.ExitCode.TESTS_FAILED):
        terminalreporter.write_line(
            "not reported: the run did not get as far as finishing its tests")
        return
    if not _whole_suite(config):
        terminalreporter.write_line(
            "not reported: this was not a run of the whole suite")
        return
    text, summary = coverage.report()
    REPORT.write_text(text)
    for line in summary:
        terminalreporter.write_line(line)
    terminalreporter.write_line(f"report: {REPORT}")
