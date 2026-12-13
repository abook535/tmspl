"""Which outside addresses a policy allows: `outbound.allowlist`.

An entry is a host, with an optional path under it, and NO wildcards:

    https://api.example.com          anything on this host
    https://obs.example.com/it/      only addresses under /it/ on this host

An address is allowed when its scheme, host and port equal an entry's and its
path is the entry's path or below it. Nothing else counts: not the query, not
a user name.

The list used to be matched as text with `*`, where `*` stood for any
characters at all. `https://api.example.com*` then allowed
`https://api.example.com.evil.net/`, and `https://*.example.com/*` allowed
`https://evil.net/x.example.com/`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_PORTS = {"http": 80, "https": 443}
_WILD = set("*?[]{}")
_DOT = re.compile(r"%2e", re.IGNORECASE)


@dataclass(frozen=True)
class Address:
    scheme: str
    host: str
    port: int
    path: str            # always begins with "/"

    def under(self, entry: "Address") -> bool:
        if (self.scheme, self.host, self.port) != (entry.scheme, entry.host, entry.port):
            return False
        if entry.path == "/":
            return True
        if entry.path.endswith("/"):
            return self.path.startswith(entry.path)
        return self.path == entry.path or self.path.startswith(entry.path + "/")


def parse(url: str) -> Address:
    """The parts of an address that decide where a request goes. Raises
    ValueError for anything that does not have one plain reading."""
    if not isinstance(url, str) or not url:
        raise ValueError("an address is text")
    if any(ch.isspace() or ord(ch) < 32 or ch == "\\" for ch in url):
        raise ValueError("it contains a space, a control character or a backslash")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    scheme = parts.scheme.lower()
    if scheme not in _PORTS:
        raise ValueError("it must begin http:// or https://")
    if "@" in parts.netloc:
        raise ValueError("it has a user name before the host ('@')")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host or "%" in host:
        raise ValueError("it has no host name")
    path = parts.path or "/"
    if any(seg in (".", "..") for seg in _DOT.sub(".", path).split("/")):
        raise ValueError("its path has a '.' or '..' step")
    return Address(scheme, host, port if port is not None else _PORTS[scheme], path)


def entry_problem(entry: str) -> str | None:
    """Why this cannot be an allowlist entry, or None when it can."""
    if not isinstance(entry, str) or not entry:
        return "an entry is an address, like https://api.example.com"
    wild = sorted(_WILD & set(entry))
    if wild:
        return (f"it contains {' '.join(wild)}. An entry has no wildcards and "
                "no placeholders: name the host, and a path if only part of "
                "the host is meant (https://api.example.com/hooks/)")
    try:
        parts = urlsplit(entry)
        parse(entry)
    except ValueError as exc:
        return str(exc)
    if parts.query or parts.fragment or "#" in entry or entry.endswith("?"):
        return "an entry ends at its path: no '?' and no '#'"
    return None


def allowed(url: str, allowlist: list[str]) -> bool:
    try:
        address = parse(url)
    except ValueError:
        return False
    for entry in allowlist:
        try:
            if address.under(parse(entry)):
                return True
        except ValueError:
            continue                 # a bad entry allows nothing
    return False
