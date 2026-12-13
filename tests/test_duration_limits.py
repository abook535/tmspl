"""A policy cannot make the host wait longer than a fixed ceiling (the
three durations a policy sets once had a lower bound and no upper one)."""

import pytest
from pydantic import ValidationError

from tmspl.model import MAX_OUTSIDE_CALL_SECONDS, MAX_WAIT_SECONDS, Policy

BASE = {"version": 1, "classification": {"default": "gated"},
        "outbound": {"allowlist": ["https://c.test"]}}


def _check(timeout):
    return {**BASE, "http_checks": {"c": {
        "url": "https://c.test/v", "timeout": timeout,
        "expect": {"path": "verdict", "equals": "pass"}}}}


def _linkage(timeout):
    return {**BASE, "linkages": [{
        "name": "tell", "trigger": "recount",
        "call": {"http": {"url": "https://c.test/hook", "timeout": timeout}}}]}


def _wait(seconds):
    return {**BASE, "wait": {"enabled": True, "max_seconds": seconds}}


def test_the_ceilings_are_what_the_guide_says():
    assert (MAX_OUTSIDE_CALL_SECONDS, MAX_WAIT_SECONDS) == (60.0, 300.0)


@pytest.mark.parametrize("build,ceiling", [
    (_check, MAX_OUTSIDE_CALL_SECONDS), (_linkage, MAX_OUTSIDE_CALL_SECONDS),
    (_wait, MAX_WAIT_SECONDS)])
def test_a_duration_at_the_ceiling_loads_and_one_past_it_does_not(build, ceiling):
    Policy.model_validate(build(ceiling))
    Policy.model_validate(build(1))
    for too_long in (ceiling + 0.001, ceiling * 10, 86400, float("inf")):
        with pytest.raises(ValidationError, match="less than or equal to"):
            Policy.model_validate(build(too_long))


@pytest.mark.parametrize("build", [_check, _linkage, _wait])
def test_a_duration_still_has_to_be_more_than_nothing(build):
    for bad in (0, -1):
        with pytest.raises(ValidationError):
            Policy.model_validate(build(bad))


def test_the_defaults_are_inside_the_ceilings():
    pol = Policy.model_validate({**BASE, "wait": {"enabled": True},
                                 "http_checks": {"c": {
                                     "url": "https://c.test/v",
                                     "expect": {"path": "verdict", "equals": "pass"}}}})
    assert pol.http_checks["c"].timeout <= MAX_OUTSIDE_CALL_SECONDS
    assert pol.wait.max_seconds <= MAX_WAIT_SECONDS


def test_a_wait_s_default_cannot_get_round_the_ceiling():
    with pytest.raises(ValidationError):
        Policy.model_validate({**BASE, "wait": {
            "enabled": True, "max_seconds": 10, "default_seconds": 9999}})
