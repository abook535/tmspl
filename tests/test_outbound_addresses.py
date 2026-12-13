"""`outbound.allowlist` names hosts, with an optional path, and has no
wildcards (it was once matched as text with `*`, so a pattern could allow
hosts its author never meant)."""

import pytest
from pydantic import ValidationError

from tmspl import addresses
from tmspl.model import OutboundConfig, Policy


def allows(entries, url):
    return OutboundConfig(allowlist=entries).allows(url)


# ---- what an entry allows ------------------------------------------------------

@pytest.mark.parametrize("url", [
    "https://api.example.com", "https://api.example.com/",
    "https://api.example.com/v1/x", "https://api.example.com/v1/x?q=1&r=/y",
    "https://API.Example.COM/v1", "https://api.example.com:443/v1",
    "https://api.example.com./v1"])
def test_a_host_entry_allows_anything_on_that_host(url):
    assert allows(["https://api.example.com"], url)


@pytest.mark.parametrize("url", [
    "https://api.example.com.evil.net/steal",      # the host runs on
    "https://api.example.com@evil.net/",           # a user name, then another host
    "https://evil.net/api.example.com/",           # the name is only in the path
    "https://evil.net/?https://api.example.com/",  # or only in the query
    "https://sub.api.example.com/", "https://example.com/",
    "http://api.example.com/",                     # another scheme
    "https://api.example.com:8443/",               # another port
    "ftp://api.example.com/", "//api.example.com/", "api.example.com/x", "",
    "https://api.example.com\\@evil.net/", "https://api.example.com /x",
    "https://api.example.com:notaport/"])
def test_a_host_entry_allows_no_other_host(url):
    assert not allows(["https://api.example.com"], url)


def test_the_addresses_the_old_patterns_let_through_are_refused():
    """Each of these matched a `*` pattern that read as one host."""
    for url in ("https://api.example.com.evil.net/steal",
                "https://api.example.com@evil.net/",
                "https://evil.net/x.example.com/y",
                "https://api.example.com/v1/../admin"):
        assert not allows(["https://api.example.com/v1/"], url)


@pytest.mark.parametrize("entry", ["https://obs.test/it", "https://obs.test/it/"])
def test_a_path_entry_allows_that_path_and_below(entry):
    assert allows([entry], "https://obs.test/it/42")
    assert allows([entry], "https://obs.test/it/42/more?x=1")
    assert not allows([entry], "https://obs.test/")
    assert not allows([entry], "https://obs.test/other")
    assert not allows([entry], "https://obs.test/item")        # not a step of the path
    assert not allows([entry], "https://obs.test/It/42")       # a path's case counts


def test_a_path_entry_without_a_slash_also_allows_the_path_itself():
    assert allows(["https://obs.test/it"], "https://obs.test/it")
    assert not allows(["https://obs.test/it/"], "https://obs.test/it")


@pytest.mark.parametrize("url", [
    "https://obs.test/it/../admin", "https://obs.test/it/./x",
    "https://obs.test/it/%2e%2e/admin", "https://obs.test/it/%2E%2e/admin",
    "https://obs.test/it/.."])
def test_a_path_that_steps_back_is_refused_not_worked_out(url):
    assert not allows(["https://obs.test/it/"], url)
    assert not allows(["https://obs.test"], url)


def test_a_port_is_the_scheme_s_own_unless_the_entry_names_one():
    assert allows(["http://c.test:8080"], "http://c.test:8080/v")
    assert not allows(["http://c.test:8080"], "http://c.test/v")
    assert allows(["http://c.test"], "http://c.test:80/v")


def test_an_empty_list_allows_nothing():
    assert not allows([], "https://api.example.com/")


def test_any_entry_may_allow_it():
    entries = ["https://a.test", "https://b.test/hooks/"]
    assert allows(entries, "https://b.test/hooks/1")
    assert not allows(entries, "https://b.test/other")


# ---- what an entry may be ------------------------------------------------------

@pytest.mark.parametrize("entry,why", [
    ("https://api.example.com/*", "no wildcards"),
    ("https://*.example.com", "no wildcards"),
    ("https://api.example.com*", "no wildcards"),
    ("https://api.example.co?", "no wildcards"),
    ("https://[ab].example.com", "no wildcards"),
    ("https://{host}/hook", "no wildcards"),
    ("api.example.com", "http:// or https://"),
    ("ftp://api.example.com", "http:// or https://"),
    ("https://user@api.example.com", "user name"),
    ("https://api.example.com/a/../b", "'..'"),
    ("https://api.example.com/hook#top", "no '?' and no '#'"),
    ("https://", "no host name"), ("", "an entry is an address")])
def test_an_entry_that_is_not_a_plain_address_does_not_load(entry, why):
    with pytest.raises(ValidationError) as caught:
        Policy.model_validate({"version": 1, "outbound": {"allowlist": [entry]}})
    assert why in str(caught.value)


def test_a_filled_in_host_can_only_be_a_listed_host():
    """A placeholder in the host part is filled from call data. Whatever it
    is filled with must then BE a listed host."""
    from tmspl.linkage import fill_url
    entries = ["https://eu.example.com", "https://us.example.com"]
    template = "https://{region}.example.com/hook"
    assert allows(entries, fill_url(template, {"region": "eu"}))
    for value in ("evil.net/x", "evil.net#", "evil.net?", "eu.example.com.evil.net",
                  "eu.example.com@evil.net", "evil"):
        assert not allows(entries, fill_url(template, {"region": value})), value
    assert not allows(entries, fill_url("https://{host}/hook", {"host": "evil.net"}))


def test_parse_gives_the_parts_that_decide_where_a_request_goes():
    assert addresses.parse("HTTPS://Api.Example.com/V1?x=1") == addresses.Address(
        "https", "api.example.com", 443, "/V1")
