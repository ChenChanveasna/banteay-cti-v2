"""Extraction: pulling indicators out of unstructured report text.

Detection (`detect.py`) answers "what is this one string?". Extraction
answers "what indicators are hiding in these four paragraphs of prose?" -
a different problem with a different failure mode. Detection's risk is
misclassifying; extraction's risk is *volume*: a single careless pattern
turns every version number and every UUID in a blog post into a permanent
node in the graph.

Two defences against that, both structural:

1. **Destructive ordered passes.** Each pass removes what it consumed from
   the working text before the next one runs. URLs go first and are then
   deleted, so `http://evil.com/x` contributes one url + one domain rather
   than a url, a domain, and a stray path fragment. Emails go before
   domains for the same reason.

2. **Vocabulary filters.** A stoplist of ubiquitous hosts, and the file
   extension list, remove the two largest classes of false positive.

Returns `Indicator` objects, not raw strings, so that everything downstream
- the repository, the graph, the enrichment fan-out - handles extracted and
typed-in indicators through exactly one code path.
"""

from __future__ import annotations

import re

from . import patterns as P
from .normalise import (
    defang,
    ip_context,
    normalise_cidr,
    normalise_domain,
    normalise_hash,
    normalise_ip,
    normalise_url,
    url_host,
)
from .tlds import EXTRACTABLE_TLDS
from .types import Indicator, IocType

#: Extraction never emits these: they are real types, but pulling them out
#: of prose produces noise rather than intelligence. A registry key or file
#: path mentioned in a sentence is almost always an example, and a keyword
#: is by definition not an indicator.
_NEVER_EXTRACTED = frozenset({IocType.KEYWORD, IocType.REGISTRY_KEY, IocType.FILE_PATH})


def extract_iocs(text: str, *, stoplist: frozenset[str] | None = None,
                 own_hosts: frozenset[str] = frozenset()) -> list[Indicator]:
    """Every indicator in `text`, de-duplicated, in a stable order.

    Stable order matters more than it looks: it is what makes ingestion
    idempotent and its tests reproducible. Two runs over the same report
    must produce the same list in the same sequence.

    `own_hosts` is the publisher's own site (a feed's `talosintelligence.com`): unlike the stoplist,
    which drops only the bare host and keeps a URL on it (`github.com/evil/kit` is intelligence), an
    own host loses its URLs and addresses too - they are the publisher's navigation, not indicators.
    """
    if not text:
        return []

    stop = (P.DOMAIN_STOPLIST if stoplist is None else stoplist) | own_hosts
    body = defang(text)
    found: list[Indicator] = []
    seen: set[str] = set()

    def add(indicator: Indicator | None) -> None:
        if indicator is None or indicator.type in _NEVER_EXTRACTED:
            return
        if indicator.lookup_key in seen:
            return
        seen.add(indicator.lookup_key)
        found.append(indicator)

    # --- pass 1: URLs, plus the host each one implies -------------------
    for match in P.EX_URL.findall(body):
        # Prose punctuation clings to the end of a URL: "see http://x.com/a."
        candidate = _trim_url(match)
        normalised = normalise_url(candidate)
        if normalised is None or (own_hosts and _is_stoplisted(url_host(normalised) or "", own_hosts)):
            continue
        add(Indicator(raw=candidate, type=IocType.URL, value=normalised))
        add(_host_indicator(normalised, stop))
    body = P.EX_URL.sub(" ", body)

    # --- pass 2: catalogue identifiers ----------------------------------
    for cve in P.EX_CVE.findall(body):
        add(Indicator(raw=cve, type=IocType.CVE, value=cve.upper()))
    for technique in P.EX_TECHNIQUE.findall(body):
        add(Indicator(raw=technique, type=IocType.ATTACK_TECHNIQUE, value=technique.upper()))

    # --- pass 3: hashes, by length --------------------------------------
    for digest in P.EX_HASH.findall(body):
        ioc_type = _HASH_BY_LENGTH.get(len(digest))
        if ioc_type is not None:
            add(Indicator(raw=digest, type=ioc_type, value=normalise_hash(digest)))

    # --- pass 4: email addresses, then remove them ----------------------
    # Removal is what stops `attacker@evil.com` also yielding the bare
    # domain `evil.com` from the next pass - the address is the indicator.
    for email in P.EX_EMAIL.findall(body):
        local, _, domain = email.rpartition("@")
        parsed = normalise_domain(domain)
        if parsed is None or (own_hosts and _is_stoplisted(parsed[0], own_hosts)):
            continue
        add(
            Indicator(
                raw=email,
                type=IocType.EMAIL,
                value=f"{local}@{parsed[0]}",
                display=f"{local}@{parsed[1]}",
            )
        )
    body = P.EX_EMAIL.sub(" ", body)

    # --- pass 4b: CIDR blocks, then remove them ---------------------------
    # Before IPv4: `198.51.100.0/24` used to be extracted as the bare address
    # 198.51.100.0, losing the prefix. Private/loopback networks are dropped for
    # the same reason private addresses are (`_ip_indicator`).
    for raw_cidr in P.EX_CIDR.findall(body):
        network = normalise_cidr(raw_cidr)
        if network is None:
            continue
        ctx = ip_context(network.split("/", 1)[0])
        if ctx is None or (not ctx.is_routable and not ctx.is_documentation):
            continue
        add(Indicator(raw=raw_cidr, type=IocType.CIDR, value=network))
    body = P.EX_CIDR.sub(" ", body)
    # --- pass 5: IPv4 ----------------------------------------------------
    for raw_ip in P.EX_IPV4.findall(body):
        add(_ip_indicator(raw_ip))
    # --- pass 5b: IPv6 ---------------------------------------------------
    # Never extracted before, so a public IPv6 address in a report was silently
    # lost. Candidates are validated by `ipaddress`, which is what rejects
    # times (`12:30:45`) and MAC addresses.
    for raw_ip6 in P.EX_IPV6.findall(body):
        if raw_ip6.count(":") >= 2:
            add(_ip_indicator(raw_ip6))

    # --- pass 6 and 7 guard: no name is longer than 253 characters -------
    # A longer unbroken run is not a hostname or a filename, and scanning it is
    # what made the domain pass quadratic (ReDoS: 40 KB of `a.a.a.` took 11 s,
    # 120 KB of `1.2.3.` never finished) and the filename pass slow.
    body = P.LONG_HOST_RUN.sub(" ", body)
    # --- pass 6: filenames, then remove them ----------------------------
    # Before domains, and with its own pattern: a filename may contain
    # underscores (`Invoice_March.docx`) which are not legal in a hostname,
    # so reusing the domain pattern here silently skipped every underscored
    # filename in a report - found by test_filenames_in_prose_are_not_domains.
    # One scan, not findall + sub: this pass is the heaviest regex here, and on
    # hostile input scanning twice doubled the cost.
    pieces: list[str] = []
    last = 0
    for match in P.EX_FILENAME.finditer(body):
        candidate = match.group(0)
        extension = candidate.rsplit(".", 1)[-1].lower()
        if P.extension_preference(extension) == "file":
            add(Indicator(raw=candidate, type=IocType.FILE_NAME, value=candidate.lower(),
                          confidence=70 if extension in P.TLD_AND_EXTENSION else 95))
        # `evil.com` - the domain pass owns this one; leave it in place.
        pieces.append(body[last:match.start()])
        pieces.append(_keep_if_domain_like(match))
        last = match.end()
    pieces.append(body[last:])
    body = "".join(pieces)

    # --- pass 7: bare domains -------------------------------------------
    for raw_domain in P.EX_DOMAIN.findall(body):
        add(_domain_or_filename(raw_domain, stop))

    return found


_CLOSERS = {")": "(", "]": "[", "}": "{"}


def _trim_url(candidate: str) -> str:
    """Remove what prose wraps around a URL: trailing `.,;:!?`, quotes, and any
    closing bracket that has no opener inside the URL. `.../Foo_(bar)` keeps its
    parentheses; `(see http://x.com/a)` loses the one that is not part of it.

    Counts are taken once and decremented, so it is linear: re-counting per
    removed character made 40,000 trailing `)` cost 0.46 s and grow with n^2."""
    counts = {ch: candidate.count(ch) for ch in "()[]{}"}
    end = len(candidate)
    while end:
        last = candidate[end - 1]
        if last in ".,;:!?\"'":
            end -= 1
        elif last in _CLOSERS and counts[last] > counts[_CLOSERS[last]]:
            counts[last] -= 1
            end -= 1
        else:
            break
    return candidate[:end]


def _keep_if_domain_like(match: re.Match[str]) -> str:
    """Blank out a filename match, but leave `evil.com`-shaped text in place
    so the domain pass can still see it."""
    text = match.group(0)
    extension = text.rsplit(".", 1)[-1].lower()
    return " " if P.extension_preference(extension) == "file" else text


_HASH_BY_LENGTH = {
    32: IocType.MD5,
    40: IocType.SHA1,
    64: IocType.SHA256,
    128: IocType.SHA512,
}


def _host_indicator(url: str, stop: frozenset[str]) -> Indicator | None:
    """The domain or IP a URL points at, as its own indicator."""
    host = url_host(url)
    if not host:
        return None
    parsed_ip = normalise_ip(host)
    if parsed_ip is not None:
        return _ip_indicator(parsed_ip[1])
    parsed = normalise_domain(host)
    if parsed is None or _is_stoplisted(parsed[0], stop) or _is_stoplisted(parsed[1], stop) or _is_noise_name(parsed[0]):
        return None
    return Indicator(raw=host, type=IocType.DOMAIN, value=parsed[0], display=parsed[1])


def _is_noise_name(host: str) -> bool:
    """A bare hosting platform (`workers.dev`, but not `evil.workers.dev`), or an antivirus detection
    name that happens to end in a real TLD (`w32.228c316455-95.sbx.tg`)."""
    return (host in P.PLATFORM_DOMAINS or host in P.DETECTION_NAME_EXACT
            or host.startswith(P.DETECTION_NAME_PREFIXES) or host.endswith(P.DETECTION_NAME_SUFFIXES))


def _is_stoplisted(host: str, stop: frozenset[str]) -> bool:
    """True for a stoplisted host *or any subdomain of one*.

    `www.cisa.gov` must be dropped by a `cisa.gov` entry - otherwise the
    stoplist needs an entry per subdomain and will always be incomplete.
    Found by test_stoplisted_hosts_are_dropped: every advisory links to
    `www.cisa.gov`, and those links are not intelligence.
    """
    if host in stop:
        return True
    labels = host.split(".")
    # Check each parent suffix: a.b.example.com -> b.example.com, example.com
    return any(".".join(labels[i:]) in stop for i in range(1, len(labels) - 1))


def _ip_indicator(value: str) -> Indicator | None:
    """An address, but only if it could plausibly be evidence.

    Private, loopback and multicast addresses are dropped: a report saying
    "the implant beaconed to 192.168.1.50" is describing someone else's
    network, and storing it creates a node that can never be enriched and
    will collide with every other environment's internal addressing.

    Documentation ranges (RFC 5737/3849) are the deliberate exception -
    they are what the demo corpus is built from and they are safe by
    definition.
    """
    from .normalise import ip_context

    parsed = normalise_ip(value)
    if parsed is None:
        return None
    family, canonical = parsed
    ctx = ip_context(canonical)
    if ctx is None:
        return None
    if not ctx.is_routable and not ctx.is_documentation:
        return None
    return Indicator(
        raw=value,
        type=IocType.IPV4 if family == "ipv4" else IocType.IPV6,
        value=canonical,
        notes=ctx.notes,
    )


def _domain_or_filename(candidate: str, stop: frozenset[str]) -> Indicator | None:
    """Disambiguate `word.ext` in prose.

    The same overlap `detect.py` handles, but the stakes are different here:
    in free text, `report.pdf` and `setup.exe` appear constantly and are
    never hostnames, so extraction leans harder towards "filename" than
    single-input detection does.
    """
    parsed = normalise_domain(candidate)
    if parsed is None:
        return None
    canonical, display = parsed
    if _is_stoplisted(canonical, stop) or _is_stoplisted(display, stop) or _is_noise_name(canonical):
        return None

    extension = canonical.rsplit(".", 1)[-1]
    if P.extension_preference(extension) == "file":
        return Indicator(
            raw=candidate,
            type=IocType.FILE_NAME,
            value=canonical,
            confidence=70 if extension in P.TLD_AND_EXTENSION else 95,
        )
    if extension not in EXTRACTABLE_TLDS:
        # `os.path.join`, `requests.get`, `self.assertTrue`: word.word in prose is
        # everywhere in technical writing, and none of those are hosts.
        return None
    return Indicator(
        raw=candidate,
        type=IocType.DOMAIN,
        value=canonical,
        display=display,
        confidence=90 if extension in P.TLD_AND_EXTENSION else 100,
    )
