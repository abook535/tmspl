"""Tool names.

Every real tool a host registers is named "<prefix>__<tool-name>". The prefix
says where the tool comes from: an upstream server in an MCP proxy, the
server's own name inside an MCP server, or anything a harness chooses
("local" will do). A policy matches these names as plain strings.

The name is split at the FIRST double underscore only, so a tool name may
itself contain double underscores: "github__repos__list" is prefix "github",
tool "repos__list".

Names with no prefix are not tools. They are TMSPL's own session calls, which
a policy does not classify.
"""

from __future__ import annotations

from .results import HostError

SEPARATOR = "__"


def split_tool_name(name: str) -> tuple[str, str]:
    """"<prefix>__<tool-name>" -> (prefix, tool-name). Raises HostError when
    the name is not a well-formed tool name."""
    if not isinstance(name, str) or SEPARATOR not in name:
        raise HostError(
            f"{name!r} is not a tool name: expected \"<prefix>__<tool-name>\"")
    if ":" in name:
        raise HostError(
            f"{name!r}: a tool name may not contain a colon. A colon marks a "
            "reference in a policy, such as \"tag:<name>\"")
    prefix, tool = name.split(SEPARATOR, 1)
    if not prefix:
        raise HostError(f"{name!r} has an empty prefix")
    if prefix.endswith("_"):
        raise HostError(
            f"{name!r}: a prefix may not end with an underscore, or the name "
            "cannot be split unambiguously")
    if not tool:
        raise HostError(f"{name!r} has an empty tool name")
    if tool.startswith("_"):
        raise HostError(
            f"{name!r}: the tool name may not start with an underscore, or "
            "the name cannot be split unambiguously")
    return prefix, tool


def is_tool_name(name: str) -> bool:
    try:
        split_tool_name(name)
    except HostError:
        return False
    return True
