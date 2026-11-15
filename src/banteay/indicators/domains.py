"""The organisation behind a host name: `caraga.dotr.gov.ph` -> `dotr.gov.ph` (ADR 0052).

A breach or a news story is about the organisation's registered domain, not about one of its hosts: a
search for `caraga.dotr.gov.ph` should find what is said about `dotr.gov.ph` (the Department of
Transportation) as well. That needs the *registrable* domain, which depends on the public-suffix list.

The full list is a 10,000-line moving target and a dependency; this module does not carry it. It knows
the one shape that matters for telling the registrable domain from its parent: a two-letter country TLD
under a generic second-level label (`gov.ph`, `com.au`, `co.uk`, `ac.jp`). Everything else is a plain TLD.
It is wrong for a few odd suffixes (`blogspot.com`, `github.io`): there it returns the provider's own
domain as the parent, which no breach story names, so the cost is a search that finds nothing, not a wrong
claim. Pure, no I/O.
"""

from __future__ import annotations

#: Second-level labels a country TLD hangs organisations under (`gov.ph`, `co.uk`, `com.au`, `go.jp`).
_SECOND_LEVEL = frozenset({"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go", "mil", "nic", "gob", "gouv",
                           "sch", "ltd", "plc", "nhs", "police"})


def registrable_domain(host: str) -> str | None:
    """`caraga.dotr.gov.ph` -> `dotr.gov.ph`; `www.example.com` -> `example.com`; a bare TLD or one label -> None."""
    labels = [p for p in host.strip().strip(".").lower().split(".") if p]
    if len(labels) < 2:
        return None
    suffix_is_two_labels = len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL
    keep = 3 if suffix_is_two_labels else 2
    if len(labels) < keep:
        return None   # `gov.ph` itself is a suffix, not an organisation
    return ".".join(labels[-keep:])


def parent_domain(host: str) -> str | None:
    """The registrable domain when `host` is a sub-domain of it; None when `host` already is one (or is not a
    domain), so a caller can tell "there is a parent to ask about" from "this is it"."""
    host = host.strip().strip(".").lower()
    registrable = registrable_domain(host)
    return registrable if registrable and registrable != host else None


def organisation_label(registrable: str) -> str:
    """The name part of a registrable domain: `dotr.gov.ph` -> `dotr`, `example.com` -> `example`."""
    return registrable.split(".", 1)[0]
