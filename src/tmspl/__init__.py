"""TMSPL: a policy language for the tool calls an agent makes, and the engine
that enforces it. Working name; see README."""

from importlib.metadata import PackageNotFoundError, version as _version

try:
    __version__ = _version("tmspl")
except PackageNotFoundError:          # run from a source tree, not installed
    __version__ = "0.0.0+source"

