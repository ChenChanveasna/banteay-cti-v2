"""Value types for layer 0.

Why an enum instead of bare strings
-----------------------------------
In the previous build every indicator type was a plain string passed through
six layers (`"ipv4"`, `"sha256"`, `"attack_technique"`). A typo anywhere -
`"ipv_4"`, `"sha_256"` - produced no error at all: it silently became a new
node type, a new `lookup_key` prefix, and a row nothing would ever find
again. Nothing crashed, so nothing got noticed.

`IocType` makes that class of bug a `AttributeError` at import time instead.
It is a `str` subclass, so `IocType.IPV4 == "ipv4"` is still True and every
existing SQL comparison, JSON payload and API response keeps working
unchanged - the safety is free.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import StrEnum


class Kind(StrEnum):
    """Which half of the graph an indicator belongs to.

    An *observable* is a technical artefact seen in the world (an IP, a hash).
    An *entity* is a named concept in a catalogue (a CVE, an ATT&CK technique,
    a threat actor). A *keyword* is free text that is neither - a search term.
    """

    OBSERVABLE = "observable"
    ENTITY = "entity"
    KEYWORD = "keyword"


class IocType(StrEnum):
    """Every indicator type the platform can canonicalise.

    Order of declaration is documentation only - the *detection* order lives
    in `detect.py`'s RULES list, which is what the tests assert against.
    """

    # --- hashes (observable) ---
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    SHA512 = "sha512"
    # --- network (observable) ---
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    CIDR = "cidr"
    DOMAIN = "domain"
    URL = "url"
    ASN = "asn"
    EMAIL = "email"
    # --- host artefacts (observable) ---
    FILE_NAME = "file_name"
    FILE_PATH = "file_path"
    REGISTRY_KEY = "registry_key"
    MUTEX = "mutex"
    # --- financial (observable) ---
    BTC_ADDRESS = "btc_address"
    # --- catalogue identifiers (entity) ---
    CVE = "cve"
    ATTACK_TECHNIQUE = "attack_technique"
    ATTACK_TACTIC = "attack_tactic"
    ATTACK_GROUP = "attack_group"
    ATTACK_SOFTWARE = "attack_software"
    # --- fallback ---
    KEYWORD = "keyword"


class EntityType(StrEnum):
    """Every kind of entity node: things with a name or catalogue id rather than a
    technical value. `entities.ent_type` used to be free text, so `threat-actor`,
    `Threat-Actor`, `actor` and `THREAT_ACTOR` became four node types for one actor
    (measured) - the same class of bug `IocType` and `RelType` closed.

    The values are the node types (`nodes.node_type`), snake_case like `IocType`.
    """

    # --- catalogue entities: identified by an id that layer 0 recognises
    CVE = "cve"
    ATTACK_TECHNIQUE = "attack_technique"
    ATTACK_TACTIC = "attack_tactic"
    ATTACK_GROUP = "attack_group"
    ATTACK_SOFTWARE = "attack_software"
    # --- named entities: identified by a normalised name
    THREAT_ACTOR = "threat_actor"
    MALWARE_FAMILY = "malware_family"
    #: A crew named by a leak-site tracker (`Thegentlemen`, `lockbit5`). Its own type, never an ATT&CK
    #: group or a malware family by name: tracker `Chaos` is not ATT&CK S0220 `Chaos` (ADR 0037).
    RANSOMWARE_GROUP = "ransomware_group"


#: Entities whose identity IS a layer-0 indicator (`detect("CVE-2021-44228")`), so
#: their `lookup_key` must equal `Indicator.lookup_key` exactly.
CATALOGUE_ENTITY_TYPES: frozenset[EntityType] = frozenset({
    EntityType.CVE, EntityType.ATTACK_TECHNIQUE, EntityType.ATTACK_TACTIC,
    EntityType.ATTACK_GROUP, EntityType.ATTACK_SOFTWARE,
})


class RelType(StrEnum):
    """Every kind of edge in the graph.

    `relationships.rel_type` used to be free text, so `resolves-to` and
    `Resolves-To` (or `resolved_to`) silently became different edges - the same
    class of bug `IocType` closed for node types. Direction is always
    source --rel--> target, read left to right as a sentence.
    """

    RELATED_TO = "related-to"              # generic; the fallback, never preferred
    RESOLVES_TO = "resolves-to"            # domain -> ip
    USES_NAMESERVER = "uses-nameserver"    # domain -> domain (its NS)
    SUBDOMAIN_OF = "subdomain-of"          # domain -> domain (its parent; e.g. from certificate names)
    REGISTERED_BY = "registered-by"        # domain -> entity (registrar / registrant)
    HOSTED_ON = "hosted-on"                # url -> domain | ip
    PART_OF = "part-of"                    # ip -> cidr | asn
    COMMUNICATES_WITH = "communicates-with"  # file -> domain | ip | url
    DROPS = "drops"                        # file -> file
    DOWNLOADS_FROM = "downloads-from"      # file -> url (the file was downloaded from that URL)
    CONTAINS = "contains"                  # file -> file | indicator
    MENTIONS = "mentions"                  # report -> anything
    USES = "uses"                          # actor | malware | file -> technique | tool | malware
    TARGETS = "targets"                    # actor | malware -> entity
    ATTRIBUTED_TO = "attributed-to"        # indicator | malware -> actor
    EXPLOITS = "exploits"                  # malware | actor -> cve
    HAS_VULNERABILITY = "has-vulnerability"  # ip -> cve (software a scanner saw on it; inferred, not tested)
    INDICATES = "indicates"                # indicator -> malware | actor
    VARIANT_OF = "variant-of"              # malware -> malware
    SUBTECHNIQUE_OF = "subtechnique-of"    # attack technique T1059.001 -> T1059
    ALIAS_OF = "alias-of"                  # a source's actor / malware name -> the ATT&CK group / software it names


def normalise_rel_type(value: str | RelType) -> RelType:
    """`'Resolves_To'`, `' resolves-to '` and `RelType.RESOLVES_TO` are one edge
    type. Raises ValueError for anything not in the vocabulary, on purpose: an
    unknown type is a typo or a missing decision, and neither should be stored."""
    text = str(value.value if isinstance(value, RelType) else value).strip().lower().replace("_", "-")
    try:
        return RelType(text)
    except ValueError:
        raise ValueError(
            f"unknown relationship type {value!r}; expected one of "
            f"{sorted(r.value for r in RelType)}"
        ) from None


#: Types that are hashes of file content. Used by the repository to decide
#: whether two indicators can describe the same underlying sample.
HASH_TYPES: frozenset[IocType] = frozenset(
    {IocType.MD5, IocType.SHA1, IocType.SHA256, IocType.SHA512}
)

#: Types that can be sent to an internet reputation service. Deliberately
#: explicit: a `file_path` or `registry_key` must never leave the building,
#: and forgetting that is an information-disclosure bug, not a typo.
ENRICHABLE_TYPES: frozenset[IocType] = frozenset(
    {
        IocType.MD5,
        IocType.SHA1,
        IocType.SHA256,
        IocType.SHA512,
        IocType.IPV4,
        IocType.IPV6,
        IocType.DOMAIN,
        IocType.URL,
    }
)

#: Which `Kind` each type belongs to. A single source of truth, so nothing
#: downstream has to re-derive it with an if-chain.
KIND_OF: dict[IocType, Kind] = {
    IocType.CVE: Kind.ENTITY,
    IocType.ATTACK_TECHNIQUE: Kind.ENTITY,
    IocType.ATTACK_TACTIC: Kind.ENTITY,
    IocType.ATTACK_GROUP: Kind.ENTITY,
    IocType.ATTACK_SOFTWARE: Kind.ENTITY,
    IocType.KEYWORD: Kind.KEYWORD,
}


def kind_of(ioc_type: IocType) -> Kind:
    """The graph half an indicator type belongs to. Observables are the
    default because they are the large majority."""
    return KIND_OF.get(ioc_type, Kind.OBSERVABLE)


#: `nodes.lookup_key` is a btree UNIQUE column, and PostgreSQL refuses to index
#: a row larger than ~2700 bytes (measured: a 3000-character URL raised
#: `ProgramLimitExceeded`; 2600 was fine). Phishing and data URLs really are
#: that long, so a key past this many bytes is shortened deterministically.
MAX_KEY_BYTES = 2000
_KEY_HEAD_BYTES = 1000


def make_lookup_key(type_name: str, value: str) -> str:
    """The one place a `lookup_key` is built. Short values are `'<type>:<value>'`
    exactly as before. A value too long to index keeps a readable prefix and
    gains a SHA-256 of the *whole* value, so two long URLs that share a prefix
    still get different keys and the same URL always gets the same one."""
    key = f"{type_name}:{value}"
    encoded = key.encode("utf-8")
    if len(encoded) <= MAX_KEY_BYTES:
        return key
    head = encoded[:_KEY_HEAD_BYTES].decode("utf-8", "ignore")
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return f"{head}~sha256:{digest}"


@dataclass(frozen=True, slots=True)
class Indicator:
    """One classified, canonicalised indicator.

    Frozen on purpose. This object is the identity of a thing in the graph;
    code that could mutate `value` after classification could desynchronise
    it from the `lookup_key` already written to the database.
    """

    raw: str
    """Exactly what the user or the feed supplied, untouched."""

    type: IocType
    value: str
    """The canonical form. This, and only this, is what is stored and
    compared. Two inputs that mean the same thing must produce byte-identical
    values here - that is the whole contract of layer 0."""

    display: str = ""
    """How to show it to a human. Usually `value`; differs for IDN domains,
    where `value` is punycode and `display` is the readable Unicode form."""

    confidence: int = 100
    """0-100. Below 100 means the classification is a judgement call and the
    reason is in `notes` (e.g. `report.zip` could be a filename or a host in
    the .zip TLD)."""

    notes: tuple[str, ...] = ()
    """Human-readable caveats. Surfaced in the UI, never parsed."""

    was_defanged: bool = False
    """True when the input arrived in defanged form (`hxxp`, `1[.]2[.]3[.]4`)."""

    @property
    def kind(self) -> Kind:
        return kind_of(self.type)

    @property
    def lookup_key(self) -> str:
        """The system-wide deduplication key: `'<type>:<canonical value>'`.

        This string is a UNIQUE column in the database. Every write path
        derives it from here and nowhere else - see
        docs/adr/0001-single-write-path.md.
        """
        return make_lookup_key(self.type.value, self.value)

    @property
    def is_enrichable(self) -> bool:
        """The *type* can go to a reputation service. Whether this particular
        value may is `is_sendable` - a private address is an enrichable type."""
        return self.type in ENRICHABLE_TYPES

    @property
    def outbound_block_reason(self) -> str | None:
        """Why this value must not leave the building, or None if it may.
        Covers private addresses, internal hostnames, and URLs pointing at
        either (docs/adr/0004)."""
        from .scope import outbound_block_reason

        return outbound_block_reason(self)

    @property
    def is_sendable(self) -> bool:
        return self.is_enrichable and self.outbound_block_reason is None

    def __str__(self) -> str:  # pragma: no cover - debugging convenience
        return f"{self.type.value}:{self.value}"


@dataclass(frozen=True, slots=True)
class IpContext:
    """What kind of address this is, independent of any threat judgement.

    Separated from reputation on purpose: "this is an RFC 1918 address" is a
    fact derivable offline and always true, while "this is malicious" is an
    opinion from a source that can be wrong or absent.
    """

    version: int
    is_private: bool = False
    is_loopback: bool = False
    is_multicast: bool = False
    is_reserved: bool = False
    is_documentation: bool = False
    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_routable(self) -> bool:
        """False when the address can never appear on the public internet.

        The one predicate that decides whether an address may be sent to a
        third-party reputation API. Getting this wrong leaks internal network
        layout to VirusTotal - see docs/adr/0004-never-leak-internal-ips.md.
        """
        return not (
            self.is_private or self.is_loopback or self.is_multicast or self.is_reserved
        )
