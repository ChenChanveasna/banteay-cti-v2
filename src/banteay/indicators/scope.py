"""Outbound scope: may this indicator be sent to a third party?

docs/adr/0004 says a non-routable *address* is never sent to VirusTotal,
AbuseIPDB or OTX. Fuzzing showed the rule stopped one step short: the same
disclosure happens when the thing sent is an internal *hostname*
(`dc01.corp.local`) or a URL whose host is either (`http://10.0.0.5/admin`,
`http://169.254.169.254/latest/meta-data/`). Both were `is_enrichable`.

This module is the single predicate for all three. It is pure, like the rest
of layer 0, and returns a human-readable *reason* rather than a bool so the
pipeline can put it straight into the `unsupported` observation's summary.

Deliberately NOT blocked: RFC 2606 example names and the RFC 5737/3849
documentation ranges. They are public and harmless, and the demo corpus is
built from them (ADR 0004's stated exception).
"""

from __future__ import annotations

from .normalise import ip_context, normalise_ip, url_host
from .types import Indicator, IocType

#: Suffixes that only ever mean "inside somebody's network". Multi-label
#: entries (`home.arpa`, `cluster.local`) are matched as suffixes too.
INTERNAL_SUFFIXES: frozenset[str] = frozenset(
    {
        "local", "localhost", "localdomain", "lan", "internal", "intranet",
        "corp", "home", "private", "home.arpa", "in-addr.arpa", "ip6.arpa",
    }
)


def is_internal_hostname(host: str) -> bool:
    """True for a single-label name (`fileserver`) or one under an internal
    suffix. An IP address is not a hostname and is handled by `ip_context`."""
    host = (host or "").strip().rstrip(".").lower()
    if not host:
        return True
    if "." not in host:
        return True
    return any(host == s or host.endswith("." + s) for s in INTERNAL_SUFFIXES)


def _host_block_reason(host: str) -> str | None:
    bare = host.strip("[]")
    if normalise_ip(bare) is not None:
        ctx = ip_context(bare)
        if ctx is not None and not ctx.is_routable and not ctx.is_documentation:
            return f"{bare} is not a routable address ({'; '.join(ctx.notes) or 'non-public'})"
        return None
    if is_internal_hostname(bare):
        return f"{bare} is an internal hostname"
    return None


def outbound_block_reason(indicator: Indicator) -> str | None:
    """None when the indicator may be sent to a third party, else why not."""
    t = indicator.type
    if t in (IocType.IPV4, IocType.IPV6):
        return _host_block_reason(indicator.value)
    if t is IocType.DOMAIN:
        return _host_block_reason(indicator.value)
    if t is IocType.URL:
        host = url_host(indicator.value)
        if host is None:
            return "URL has no host"
        reason = _host_block_reason(host)
        return f"URL host: {reason}" if reason else None
    return None
