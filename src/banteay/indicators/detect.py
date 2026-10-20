"""Classification: deciding what a single pasted string actually is.

The order of the checks is the whole algorithm
----------------------------------------------
Indicator shapes overlap. `8.8.8.8` matches a domain pattern. `invoice.zip`
matches a domain pattern *and* .zip is a real TLD. `T1059` looks like a word.
A 32-hex-character string looks like a filename with no extension.

So detection is not "which pattern matches" - several do - it is "which
pattern matches *first*", and the ordering below is load-bearing. It is
expressed as an explicit list rather than a chain of `if` statements so that:

  * the order is visible in one screen instead of spread over 90 lines,
  * a test can assert the order itself (`test_detection_order_is_stable`),
    which turns "someone reordered two checks during a refactor" from a
    silent data-corruption bug into a failing test,
  * each rule stays small enough to read whole.

Rule of thumb for inserting a new rule: the more *structurally constrained*
a shape is, the earlier it goes. A CVE ID can only ever be a CVE ID. A
domain is the loosest shape of all, so it goes last before the keyword
fallback.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace

from . import patterns as P
from .normalise import (
    defang,
    normalise_cidr,
    normalise_domain,
    normalise_hash,
    normalise_ip,
    normalise_url,
)
from .types import Indicator, IocType

#: A rule takes the defanged input and returns an Indicator, or None to fall
#: through to the next rule. It must never raise.
RuleFn = Callable[[str], Indicator | None]


@dataclass(frozen=True, slots=True)
class Rule:
    name: str
    fn: RuleFn


def _ind(
    ioc_type: IocType,
    value: str,
    *,
    display: str = "",
    confidence: int = 100,
    notes: tuple[str, ...] = (),
) -> Indicator:
    """Partially-built indicator. `raw` and `was_defanged` are filled in by
    `detect()`, which is the only function that has seen the original input."""
    return Indicator(
        raw="",
        type=ioc_type,
        value=value,
        display=display or value,
        confidence=confidence,
        notes=notes,
    )


# ----------------------------------------------------------------- rules
def _rule_hash(text: str) -> Indicator | None:
    """Hex digests are unambiguous and cheap to test, so they go first.

    Also accepts the ways tools label them: `md5:<hex>`, `SHA256=<hex>`,
    `0x<hex>` and `AA:BB:...` byte-wise fingerprints. The digest *length*, not
    the label, decides the type - a mislabelled `md5:` on 64 hex digits is still
    a SHA-256."""
    text = P.HASH_PREFIX.sub("", text, count=1)
    if text[:2].lower() == "0x":
        text = text[2:]
    if ":" in text and P.COLON_HEX.match(text):
        text = text.replace(":", "")
    for pattern, ioc_type in (
        (P.RE_MD5, IocType.MD5),
        (P.RE_SHA1, IocType.SHA1),
        (P.RE_SHA256, IocType.SHA256),
        (P.RE_SHA512, IocType.SHA512),
    ):
        if pattern.match(text):
            return _ind(ioc_type, normalise_hash(text))
    return None


def _rule_catalogue_id(text: str) -> Indicator | None:
    """CVE / ATT&CK identifiers. Fixed grammar, zero ambiguity."""
    for pattern, ioc_type in (
        (P.RE_CVE, IocType.CVE),
        (P.RE_TECHNIQUE, IocType.ATTACK_TECHNIQUE),
        (P.RE_TACTIC, IocType.ATTACK_TACTIC),
        (P.RE_GROUP, IocType.ATTACK_GROUP),
        (P.RE_SOFTWARE, IocType.ATTACK_SOFTWARE),
    ):
        if pattern.match(text):
            return _ind(ioc_type, text.upper())
    return None


def _rule_ip(text: str) -> Indicator | None:
    parsed = normalise_ip(text)
    if parsed is None and text.endswith(".") and text.rstrip("."):
        parsed = normalise_ip(text.rstrip("."))  # "seen 1.2.3.4." - a sentence's full stop
    if parsed is None:
        return None
    family, value = parsed
    from .normalise import ip_context  # local import keeps the module graph acyclic

    ctx = ip_context(value)
    return _ind(
        IocType.IPV4 if family == "ipv4" else IocType.IPV6,
        value,
        notes=ctx.notes if ctx else (),
    )


def _rule_host_port(text: str) -> Indicator | None:
    """`1.2.3.4:443`, `[2001:db8::1]:443`, `www.example.com:8080`.

    Firewall and netstat exports - the stated bulk-triage input - are
    overwhelmingly `host:port`, and all of them used to become keywords. The
    port is dropped (identity is the host) and the confidence lowered so the UI
    can say so.
    """
    match = P.RE_HOST_PORT.match(text)
    if match is None:
        return None
    port = int(match.group("port"))
    if not 1 <= port <= 65535:
        return None
    host = match.group("host").strip("[]")
    for rule in (_rule_ip, _rule_file_name, _rule_domain):
        found = rule(host)
        if found is not None:
            return _ind(
                found.type, found.value, display=found.display,
                confidence=min(found.confidence, 90),
                notes=(*found.notes, f"port {port} dropped; the host is the indicator"),
            )
    return None


def _rule_cidr(text: str) -> Indicator | None:
    if "/" not in text:
        return None
    network = normalise_cidr(text)
    return _ind(IocType.CIDR, network) if network else None


def _rule_url(text: str) -> Indicator | None:
    """A URL with an explicit scheme."""
    if not P.RE_URL.match(text):
        return None
    normalised = normalise_url(text)
    return _ind(IocType.URL, normalised) if normalised else None


def _rule_schemeless_url(text: str) -> Indicator | None:
    """`evil.com/payload.exe` - a host with a path but no scheme.

    Treated as a URL with `http://` inferred, at reduced confidence and with
    a note saying so. Guessing silently would be wrong: the analyst may have
    meant an https resource, and the two are different indicators.
    """
    if "/" not in text or text.startswith("/") or " " in text:
        return None
    head = text.split("/", 1)[0]
    if normalise_domain(head) is None and normalise_ip(head) is None:
        return None
    normalised = normalise_url("http://" + text)
    if normalised is None:
        return None
    return _ind(
        IocType.URL,
        normalised,
        confidence=85,
        notes=("scheme was not supplied; http:// assumed",),
    )


def _rule_email(text: str) -> Indicator | None:
    if not P.RE_EMAIL.match(text):
        return None
    local, _, domain = text.rpartition("@")
    parsed = normalise_domain(domain)
    if parsed is None:
        return None
    # Local part is case-sensitive per RFC 5321 and some mail systems honour
    # that; the domain never is. Lowercasing the whole address is the common
    # shortcut and it is wrong, so it is not done here.
    return _ind(IocType.EMAIL, f"{local}@{parsed[0]}", display=f"{local}@{parsed[1]}")


def _rule_asn(text: str) -> Indicator | None:
    match = P.RE_ASN.match(text)
    if not match:
        return None
    # `AS00015169`, `as15169` and `AS15169` are one autonomous system. AS0 is
    # reserved (RFC 7607) and ASNs are 32-bit, so anything outside 1..4294967295
    # is not an ASN (it used to be accepted and then overflowed the column).
    number = int(match.group(1))
    if not 1 <= number <= 4_294_967_295:
        return None
    return _ind(IocType.ASN, f"AS{number}")


def _rule_btc(text: str) -> Indicator | None:
    return _ind(IocType.BTC_ADDRESS, text) if P.RE_BTC.match(text) else None


def _rule_registry_key(text: str) -> Indicator | None:
    return _ind(IocType.REGISTRY_KEY, text) if P.RE_REGISTRY.match(text) else None


def _rule_file_path(text: str) -> Indicator | None:
    return _ind(IocType.FILE_PATH, text) if P.RE_FILEPATH.match(text) else None


def _rule_file_name(text: str) -> Indicator | None:
    """`something.ext` where ext is a known file extension.

    Must run *before* the domain rule: `.zip`, `.mov`, `.app`, `.dev` and
    `.sh` are all real delegated TLDs, so `invoice.zip` is a valid hostname
    as far as DNS is concerned. In a CTI corpus it is overwhelmingly a
    filename, so that is the default - but when the extension is also a live
    TLD the classification is honest about being a judgement call.
    """
    if " " in text or "/" in text or "\\" in text or "." not in text:
        return None
    extension = text.rsplit(".", 1)[-1].lower()
    preference = P.extension_preference(extension)
    if preference is None:
        return None
    if preference == "domain":
        # Ambiguous, and the hostname reading wins for this extension
        # (`evil.com`). Fall through so the domain rule below handles it;
        # that rule attaches the "could also be a filename" note.
        return None
    if extension in P.TLD_AND_EXTENSION:
        return _ind(
            IocType.FILE_NAME,
            text.lower(),
            confidence=70,
            notes=(f".{extension} is also a valid top-level domain; read as a filename",),
        )
    return _ind(IocType.FILE_NAME, text.lower(), confidence=95)


def _rule_domain(text: str) -> Indicator | None:
    parsed = normalise_domain(text)
    if parsed is None:
        return None
    canonical, display = parsed
    notes: tuple[str, ...] = ()
    confidence = 100
    if canonical != display:
        notes += ("internationalised domain; stored in IDNA/punycode form",)
    extension = canonical.rsplit(".", 1)[-1]
    if extension in P.TLD_AND_EXTENSION:
        # Reached here only because extension_preference() chose "domain".
        # Say so rather than presenting a judgement call as a certainty.
        notes += (f".{extension} is also a file extension; read as a hostname",)
        confidence = 90
    return _ind(IocType.DOMAIN, canonical, display=display, confidence=confidence, notes=notes)


#: The ordered chain. Read top to bottom: the first rule that returns wins.
RULES: tuple[Rule, ...] = (
    Rule("hash", _rule_hash),
    Rule("catalogue_id", _rule_catalogue_id),
    Rule("ip", _rule_ip),
    Rule("host_port", _rule_host_port),
    Rule("cidr", _rule_cidr),
    Rule("url", _rule_url),
    Rule("schemeless_url", _rule_schemeless_url),
    Rule("email", _rule_email),
    Rule("asn", _rule_asn),
    Rule("btc", _rule_btc),
    Rule("registry_key", _rule_registry_key),
    Rule("file_path", _rule_file_path),
    Rule("file_name", _rule_file_name),
    Rule("domain", _rule_domain),
)

#: Public, asserted by the test suite. Changing this list changes how every
#: ambiguous input in the product is classified.
DETECTION_ORDER: tuple[str, ...] = tuple(rule.name for rule in RULES)


def detect(query: str) -> Indicator:
    """Classify one search-box input.

    Always returns an Indicator - free text that matches no rule becomes a
    `keyword`, which is how actor and malware-family names ("LockBit",
    "Scattered Spider") enter the system.
    """
    raw = query or ""
    text = defang(raw)
    was_defanged = text != raw.strip().strip("\"'`<> ")

    if not text:
        return Indicator(
            raw=raw, type=IocType.KEYWORD, value="", display="", was_defanged=False
        )

    for rule in RULES:
        result = rule.fn(text)
        if result is not None:
            # Rules build a partial indicator; only detect() knows the
            # original input, so it completes the object here.
            return Indicator(
                raw=raw,
                type=result.type,
                value=result.value,
                display=result.display,
                confidence=result.confidence,
                notes=result.notes,
                was_defanged=was_defanged,
            )

    return Indicator(
        raw=raw,
        type=IocType.KEYWORD,
        value=" ".join(text.lower().split()),
        display=text,
        was_defanged=was_defanged,
    )


def domain_reading(indicator: Indicator) -> Indicator | None:
    """The hostname reading of a file name whose extension is also a TLD (`paste.sh`), or None.

    `detect()` reads these as file names on purpose, but extraction types them from context:
    `https://paste.sh/x` stores `domain:paste.sh`, which the bare value then never reaches. A caller
    that knows the domain is stored can ask for it. One way only: a file name is never sent to a
    source, so swapping it for a stored domain cannot send anything new.
    """
    if indicator.type is not IocType.FILE_NAME or indicator.value.rsplit(".", 1)[-1] not in P.TLD_AND_EXTENSION:
        return None
    result = _rule_domain(indicator.value)
    if result is None:
        return None
    return replace(result, raw=indicator.raw, was_defanged=indicator.was_defanged)
