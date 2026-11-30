"""Durability: a process restart (new Engine on the same SQLite file) is a
non-event — sessions, executions, step position, remembered results, and
loop-guard fingerprints all survive and keep gating correctly (PLAN.md L1)."""

import pytest
from tmspl.results import Refused

from tmspl.engine import Engine
from conftest import gated_call, unwrap, policy_version




