"""Canonicalisation: turning many spellings of one thing into one string.

This is the most important file in the codebase and the least glamorous.

Every deduplication decision the platform makes reduces to "do these two
inputs produce the same canonical value". If `HTTP://Evil.COM.` and
`hxxp://evil[.]com/` do not normalise identically, they become two nodes,
two enrichment histories and two verdicts - permanently, because nothing
downstream can tell they were ever the same thing.

Rules followed throughout:
  * Normalisation is *lossless as to identity, lossy as to presentation*.
    The original input is always preserved on `Indicator.raw`.
  * Normalisation never fails loudly. It returns `None` for "not this type"
    so the caller can try the next rule.
  * Case folding is applied only where the protocol says case is
    insignificant: scheme and host, yes; URL path and query, no.
"""

from __future__ import annotations

import ipaddress
import unicodedata
from urllib.parse import urlsplit, urlunsplit

from .patterns import DEFANG_RULES, REFANG_RULES
from .types import IpContext

#: Default ports stripped from a URL's authority, since `http://a.com:80/`
#: and `http://a.com/` are the same resource.
_DEFAULT_PORTS = {"http": "80", "https": "443", "ftp": "21", "ftps": "990"}

#: Schemes where a browser (WHATWG URL standard) treats `\` as `/`. `urlsplit`
#: does not, which made `http://evil.com\@good.com/` parse with host good.com
#: while the browser goes to evil.com.
_BACKSLASH_SCHEMES = frozenset({"http", "https", "ftp", "ftps", "ws", "wss"})


# --------------------------------------------------------------- defanging
def defang(value: str) -> str:
    """Turn a defanged indicator back into its real form.

    Also applies Unicode NFKC normalisation first. That is not cosmetic: it
    folds fullwidth and compatibility characters (`\uff45\uff56\uff49\uff4c\uff0e\uff43\uff4f\uff4d`,
    which renders as a visually identical lookalike) onto their
    ASCII equivalents, so a homograph cannot smuggle a second node past
    deduplication for a host that is visually identical to one already
    tracked.
    """
    text = unicodedata.normalize("NFKC", value or "")
    text = text.strip().strip("\"'`<> ")
    for pattern, replacement in DEFANG_RULES:
        text = pattern.sub(replacement, text)
    return text.strip()


def refang(value: str) -> str:
    """Make an indicator safe to paste into a ticket or chat client.

    The inverse of `defang` for presentation only - never store the result.
    """
    text = value or ""
    for pattern, replacement in REFANG_RULES:
        text = pattern.sub(replacement, text)
    return text


# ----------------------------------------------------------------- addresses
def normalise_ip(value: str) -> tuple[str, str] | None:
    """`('ipv4'|'ipv6', canonical)` for a single address, else None.

    Delegates to the stdlib rather than a regex, which means `01.2.3.4`
    (rejected: leading zeros are ambiguous octal) and `::ffff:192.0.2.1`
    (accepted and canonicalised) both behave the way the RFCs say rather
    than the way a pattern happened to be written.
    """
    text = (value or "").strip().strip("[]")
    if not text:
        return None
    if "%" in text and ":" in text:
        # `fe80::1%eth0`: the zone id names a local interface, is not part of the
        # address, and is case-sensitive - so `%eth0` and `%ETH0` were two nodes
        # for one address, and it leaked an interface name into a lookup_key.
        text = text.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    return ("ipv4", str(addr)) if addr.version == 4 else ("ipv6", str(addr))


def normalise_cidr(value: str) -> str | None:
    """Canonical network form, e.g. `10.0.0.5/24` -> `10.0.0.0/24`."""
    text = (value or "").strip()
    if "/" not in text:
        return None
    try:
        # strict=False: an analyst pasting a host address with a prefix means
        # the network it sits in, and rejecting that is pedantry.
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return None


def ip_context(value: str) -> IpContext | None:
    """Structural facts about an address. None if it is not an address.

    No threat judgement is made here - see `IpContext` for why that split
    matters.
    """
    parsed = normalise_ip(value)
    if parsed is None:
        return None
    addr = ipaddress.ip_address(parsed[1])
    notes: list[str] = []

    documentation = _is_documentation(addr)
    if addr.is_private and not documentation:
        notes.append("RFC 1918 / RFC 4193 private address - not routable on the internet")
    if addr.is_loopback:
        notes.append("loopback address")
    if addr.is_multicast:
        notes.append("multicast address")
    if documentation:
        notes.append("RFC 5737 / RFC 3849 documentation range - reserved for examples")
    if addr.is_link_local:
        notes.append("link-local address")
    shared = _is_shared_address_space(addr)
    if shared:
        notes.append("RFC 6598 carrier-grade NAT shared address space - not routable")
    # Backstop: anything the stdlib says is not globally reachable must never be
    # called routable, even if none of the specific flags above caught it.
    # (100.64.0.0/10 leaked exactly this way: not private, not reserved, and
    # not global.)
    unclassified = (
        not documentation
        and not addr.is_global
        and not (addr.is_private or addr.is_loopback or addr.is_multicast
                 or addr.is_reserved or addr.is_link_local or shared)
    )
    if unclassified:
        notes.append("not a globally reachable address")

    return IpContext(
        version=addr.version,
        # A documentation address is technically "private" to the stdlib but
        # is safe to display and is what the demo corpus is built from, so it
        # is reported separately rather than folded into is_private.
        is_private=bool(addr.is_private) and not documentation,
        is_loopback=bool(addr.is_loopback),
        is_multicast=bool(addr.is_multicast),
        is_reserved=bool(addr.is_reserved) or bool(addr.is_link_local) or shared or unclassified,
        is_documentation=documentation,
        notes=tuple(notes),
    )


_DOC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),  # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.ip_network("2001:db8::/32"),  # RFC 3849
)


_SHARED_V4 = ipaddress.ip_network("100.64.0.0/10")  # RFC 6598


def _is_shared_address_space(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return addr.version == 4 and addr in _SHARED_V4


def _is_documentation(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(addr in net for net in _DOC_NETS if net.version == addr.version)


# ------------------------------------------------------------------- domains
def normalise_domain(value: str) -> tuple[str, str] | None:
    """`(canonical_punycode, human_display)` for a hostname, else None.

    Two values are returned because they genuinely differ for international
    domains: `münchen.de` is stored as `xn--mnchen-3ya.de` (what DNS resolves
    and what deduplicates correctly) but shown as `münchen.de` (what an
    analyst recognises). Storing only the Unicode form makes two spellings of
    one host into two nodes; showing only punycode makes the UI unreadable.
    """
    text = (value or "").strip().strip(".").lower()
    if not text or " " in text or "/" in text or "@" in text:
        return None
    if "." not in text or text.startswith("-") or text.endswith("-"):
        return None
    if len(text) > 253:
        return None
    # An IP is not a domain, even though it matches the shape.
    if normalise_ip(text) is not None:
        return None

    labels = text.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return None

    tld = labels[-1]
    # A numeric TLD is an IP fragment or a version string, never a host.
    if tld.isdigit() or len(tld) < 2:
        return None

    try:
        # Per-label IDNA so one bad label fails cleanly instead of raising
        # from deep inside the codec on the whole string.
        ascii_labels = [
            label if label.isascii() else label.encode("idna").decode("ascii")
            for label in labels
        ]
    except (UnicodeError, UnicodeDecodeError):
        return None

    canonical = ".".join(ascii_labels)
    if not all(_is_valid_label(label) for label in ascii_labels):
        return None
    return canonical, text


def _is_valid_label(label: str) -> bool:
    return (
        0 < len(label) <= 63
        and not label.startswith("-")
        and not label.endswith("-")
        and all(c.isalnum() or c == "-" for c in label)
    )


# ---------------------------------------------------------------------- URLs
def normalise_url(value: str) -> str | None:
    """Canonical URL, or None if it cannot be parsed as one.

    Normalises what the RFCs say is insignificant and nothing else:
      * scheme and host lowercased, host IDNA-encoded, trailing dot removed
      * default port for the scheme removed
      * empty path becomes `/`
      * fragment dropped (never sent to a server, so it cannot identify a
        different resource)
    Path, query and credentials are left byte-for-byte alone - `/Login` and
    `/login` really can be two different pages, and folding them would merge
    two genuinely distinct indicators.
    """
    text = (value or "").strip()
    if "://" not in text:
        return None
    if text.split("://", 1)[0].lower() in _BACKSLASH_SCHEMES:
        text = text.replace("\\", "/")
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc:
        return None

    userinfo, _, hostport = parts.netloc.rpartition("@")
    host, _, port = hostport.partition(":") if not hostport.startswith("[") else _split_v6(hostport)

    host = host.strip().rstrip(".").lower()
    if not host:
        return None
    if normalise_ip(host) is None:
        domain = normalise_domain(host)
        host = domain[0] if domain else host

    scheme = parts.scheme.lower()
    if port:
        # `:0080` is port 80, and `:99999` / `:abc` are not URLs at all.
        if not (port.isascii() and port.isdigit()) or int(port) > 65535:
            return None
        port = str(int(port))
        if port == _DEFAULT_PORTS.get(scheme):
            port = ""

    authority = host if not port else f"{host}:{port}"
    if userinfo:
        authority = f"{userinfo}@{authority}"

    path = parts.path or "/"
    return urlunsplit((scheme, authority, path, parts.query, ""))


def _split_v6(hostport: str) -> tuple[str, str, str]:
    """`[::1]:8080` -> ('[::1]', ':', '8080'). IPv6 literals keep brackets."""
    closing = hostport.find("]")
    if closing == -1:
        return hostport, "", ""
    host = hostport[: closing + 1]
    rest = hostport[closing + 1 :]
    return host, ":", rest.lstrip(":")


def url_host(url: str) -> str | None:
    """The bare host of a URL - the seam that creates `url -> hosted-on`
    edges in the graph."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    host = parts.hostname
    return host.rstrip(".").lower() if host else None


# ------------------------------------------------------------------- hashes
def normalise_hash(value: str) -> str:
    """Hex digests are case-insensitive; lowercase is the convention every
    source and every CTI standard uses."""
    return (value or "").strip().lower()
