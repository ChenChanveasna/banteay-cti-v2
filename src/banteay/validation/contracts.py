"""Contracts - what data is allowed to look like, enforced at the boundary.

Where this sits
---------------
Every byte entering the system crosses one of two boundaries:

    external API / feed  --[ contract ]-->  pipeline  --[ repository ]-->  database

The contract is checked at the first arrow. Nothing reaches the repository
without passing it. That is a deliberate choice about *where* to fail: a
source that starts returning `"score": "high"` instead of `"score": 85`
should fail loudly at ingestion, naming the source and the field, rather
than writing a string into a SMALLINT column and surfacing three layers
away as a psycopg2 error with no context.

Why pydantic rather than hand-written checks
--------------------------------------------
Coercion and validation in one declaration, and the error message names the
exact field path. A hand-rolled `if not isinstance(...)` chain drifts out of
date the moment a field is added.

What this does NOT do
---------------------
It does not judge whether the data is *true* - a source can be confidently
wrong and still produce a valid payload. Truthfulness is the aggregation
layer's problem. This layer only guarantees shape, range and type, so that
everything above can stop writing defensive `isinstance` checks.
"""

from __future__ import annotations

import datetime as dt
import re
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from ..db.jsonsafe import clean_text, json_safe
from ..indicators import IocType, RelType, detect


def _capped(limit: int) -> BeforeValidator:
    """Keep the first `limit` items of a list instead of rejecting the answer.

    A busy IP can have thousands of co-hosted domains. Raising `ContractError`
    for that threw away the *whole* observation - verdict included - to avoid
    storing more than we want. Truncating keeps the verdict and the first
    `limit` items; the count above the cap is not a fact worth a failed lookup.
    """

    def cap(value: Any) -> Any:
        return value[:limit] if isinstance(value, list) else value

    return BeforeValidator(cap)

ObservationStatus = Literal[
    "ok", "not_found", "no_key", "unsupported", "rate_limited", "error"
]
Verdict = Literal["unknown", "benign", "suspicious", "malicious"]
#: Traffic Light Protocol 2.0, least to most restricted (the order of the `tlp_t` enum in 001_core.sql).
Tlp = Literal["clear", "green", "amber", "amber+strict", "red"]
TLP_ORDER: tuple[str, ...] = ("clear", "green", "amber", "amber+strict", "red")


def _host_list(limit: int) -> tuple[BeforeValidator, BeforeValidator]:
    """Cap a list of DNS names AND lowercase them (DNS is case-insensitive; a
    trailing dot is the root, not part of the name)."""

    def lowered(value: Any) -> Any:
        if not isinstance(value, list):
            return value
        return [v.strip().rstrip(".").lower() if isinstance(v, str) else v for v in value]

    return lowered_before(lowered), _capped(limit)


def lowered_before(fn: Any) -> BeforeValidator:
    return BeforeValidator(fn)


class ContractError(ValueError):
    """Raised when a source payload does not satisfy its contract.

    Carries the source slug so a failure in a 12-source fan-out names the
    culprit without anyone having to correlate timestamps in a log.
    """

    def __init__(self, source: str, detail: str) -> None:
        super().__init__(f"{source}: {detail}")
        self.source = source
        self.detail = detail


class StrictModel(BaseModel):
    """Base for every contract.

    `extra="forbid"` is the important setting. An unexpected key usually
    means the source changed its response shape, or an adapter is writing a
    field nobody will ever read. Both are worth a loud failure in tests -
    and both were silent in the previous build.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, frozen=True)


# ----------------------------------------------------- what a source returns

class EntityKind(StrEnum):
    """Named things a source talks about that are NOT indicators: they have no
    canonical string form, so layer 0 cannot type them (`detect("APT-Q-27")` is a
    keyword). The pipeline resolves each to an entity node."""

    THREAT_ACTOR = "threat_actor"        # == EntityType.THREAT_ACTOR
    MALWARE_FAMILY = "malware_family"    # == EntityType.MALWARE_FAMILY


#: Placeholder "names" real feeds emit (OTX lists a malware family with an empty
#: display name). Never worth a graph node.
_PLACEHOLDER_NAMES = frozenset({"", "-", "n/a", "na", "none", "null", "unknown", "undefined", "other"})


class EntityMention(StrictModel):
    """A named actor or malware family a source attributes to the looked-up
    indicator: `indicator --attributed-to--> actor`, `indicator --indicates--> family`.

    Like `Relation`, it carries the source's own words. Naming is messy
    (`Trojan:Win32/GhostRAT`, `Gh0stRAT`, `gh0st`), so resolving a mention to an
    entity node - and merging aliases - is the pipeline's job, not the adapter's.
    """

    kind: EntityKind
    name: str = Field(min_length=1, max_length=200)
    rel_type: RelType
    confidence: int = Field(default=60, ge=0, le=100)
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name", mode="before")
    @classmethod
    def _clean_name(cls, value: Any) -> Any:
        return clean_text(value).strip() if isinstance(value, str) else value

    @field_validator("attributes", mode="before")
    @classmethod
    def _json_safe_attributes(cls, value: Any) -> Any:
        return json_safe(value) if isinstance(value, dict) else value

    @model_validator(mode="after")
    def _real_name(self) -> EntityMention:
        if self.name.lower() in _PLACEHOLDER_NAMES:
            raise ValueError(f"{self.name!r} is a placeholder, not an entity name")
        if self.rel_type not in (RelType.ATTRIBUTED_TO, RelType.INDICATES, RelType.RELATED_TO):
            raise ValueError(f"{self.rel_type.value!r} is not a way an indicator relates to a named entity")
        return self




class Relation(StrictModel):
    """One edge a source asserts, in the source's own words, before identity is
    applied.

    The adapter never touches the database (ADR 0002) and never decides identity
    (ADR 0001): it hands over the *raw* target value and the pipeline runs
    `detect()` on it. The contract still checks that `detect()` accepts it - a
    relation whose target would become a free-text keyword node is an adapter bug.

    `direction` is relative to the indicator that was looked up:
      "out": subject --rel_type--> target       (domain resolves-to ip)
      "in":  target  --rel_type--> subject      (file communicates-with domain)
    """

    rel_type: RelType
    target_value: str = Field(min_length=1, max_length=4096)
    #: What the adapter believes the target is. Optional; when given it must agree
    #: with what layer 0 says, which catches a mis-mapped field early.
    target_type: IocType | None = None
    direction: Literal["out", "in"] = "out"
    confidence: int = Field(default=60, ge=0, le=100)
    #: Facts the relation payload already carries about the *target* (a file's
    #: size, type and detection ratio), validated against the target's facts
    #: contract so the pipeline can merge them without another request.
    target_facts: dict[str, Any] = Field(default_factory=dict)
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("target_value", mode="before")
    @classmethod
    def _clean_target(cls, value: Any) -> Any:
        return clean_text(value) if isinstance(value, str) else value

    @field_validator("attributes", "target_facts", mode="before")
    @classmethod
    def _json_safe_dicts(cls, value: Any) -> Any:
        return json_safe(value) if isinstance(value, dict) else value

    @model_validator(mode="after")
    def _target_is_a_real_indicator(self) -> Relation:
        detected = detect(self.target_value)
        if detected.type is IocType.KEYWORD:
            raise ValueError(f"relation target {self.target_value!r} is not an indicator")
        if self.target_type is not None and self.target_type is not detected.type:
            raise ValueError(
                f"relation target {self.target_value!r} declared {self.target_type.value} "
                f"but layer 0 says {detected.type.value}"
            )
        if self.target_facts:
            contract = FACTS_CONTRACT_FOR.get(detected.type)
            if contract is None:
                raise ValueError(f"{detected.type.value} has no fact table for target_facts")
            normalised = contract.model_validate(self.target_facts).model_dump(exclude_unset=True)
            object.__setattr__(self, "target_facts", normalised)
        return self



class Observation(StrictModel):
    """One source's answer about one indicator.

    The single type every reputation adapter returns. An adapter that cannot
    produce this has not finished normalising its source.
    """

    source: str = Field(min_length=1, max_length=64)
    status: ObservationStatus
    verdict: Verdict = "unknown"
    score: int | None = Field(default=None, ge=0, le=100)
    summary: str = Field(default="", max_length=2000)

    #: How freely this answer may be shared. It marks the indicator too, and only ever raises it
    #: (ADR 0031), so STIX export and Telegram alerts never send out what a source restricted.
    tlp: Tlp = "clear"

    #: The normalised subset this platform understands and stores in a fact
    #: table. Keys are validated against the relevant *Facts contract below.
    facts: dict[str, Any] = Field(default_factory=dict)

    #: Everything else worth keeping but not modelled. Bounded, so a source
    #: returning a 40 MB document cannot blow up a row.
    evidence: dict[str, Any] = Field(default_factory=dict)

    #: The complete original response. Stored verbatim (FIX 3) so a parser
    #: bug found next month is reproducible against the real payload.
    raw: dict[str, Any] | None = None

    #: Edges the *one call already paid for* asserts (tier 1). Capped, not fatal.
    relations: Annotated[list[Relation], _capped(100)] = Field(default_factory=list, max_length=100)

    #: Named actors / malware families the source attributes to the indicator.
    entities: Annotated[list[EntityMention], _capped(50)] = Field(default_factory=list, max_length=50)

    evidence_url: str | None = None
    is_live: bool = False
    latency_ms: int | None = Field(default=None, ge=0)
    http_status: int | None = Field(default=None, ge=100, le=599)

    @field_validator("summary", mode="before")
    @classmethod
    def _clean_summary(cls, value: Any) -> Any:
        return clean_text(value) if isinstance(value, str) else value

    @field_validator("facts", "evidence", "raw", mode="before")
    @classmethod
    def _json_safe(cls, value: Any) -> Any:
        """Repair untrusted data at the boundary: NUL bytes, NaN, lone
        surrogates, datetimes and sets would otherwise crash the database
        write (see banteay.db.jsonsafe). Non-dict input passes through so the
        normal type error still fires."""
        return json_safe(value) if isinstance(value, dict) else value

    @model_validator(mode="after")
    def _consistency(self) -> Observation:
        """Rules that span fields - the ones that catch real adapter bugs."""
        non_answer = self.status in ("error", "no_key", "unsupported", "rate_limited")
        if non_answer and (self.relations or self.entities):
            raise ValueError(f"status={self.status!r} cannot carry relations or entities")
        if non_answer and (self.verdict != "unknown" or self.score is not None):
            raise ValueError(
                f"status={self.status!r} cannot carry a verdict or score: "
                f"a source that did not answer has no opinion, and treating "
                f"one as 'benign' is how an unchecked indicator gets cleared"
            )
        if self.status == "not_found" and self.verdict == "malicious":
            raise ValueError("status='not_found' cannot be a malicious verdict")
        if self.status == "ok" and not self.summary:
            raise ValueError("status='ok' requires a human-readable summary")
        # A live answer that reports zero latency never actually made a
        # request; that combination hid a real bug in the previous build,
        # where the error path always reported live=False, latency=0 whether
        # or not a request had been attempted.
        if self.is_live and self.latency_ms is None:
            raise ValueError("is_live=True requires a measured latency_ms")
        return self


# ------------------------------------------------------ typed fact payloads
class IpFactsContract(StrictModel):
    asn: int | None = Field(default=None, ge=0, le=4_294_967_295)
    as_owner: str | None = Field(default=None, max_length=256)
    network: str | None = None
    country: str | None = Field(default=None, min_length=2, max_length=2)
    continent: str | None = Field(default=None, min_length=2, max_length=2)
    isp: str | None = Field(default=None, max_length=256)
    usage_type: str | None = Field(default=None, max_length=64)
    rir: str | None = Field(default=None, max_length=32)
    hostnames: Annotated[list[str], *_host_list(64)] = Field(default_factory=list, max_length=64)
    is_tor_exit: bool | None = None
    is_vpn: bool | None = None
    is_hosting: bool | None = None
    abuse_reports: int | None = Field(default=None, ge=0)

    @field_validator("country", "continent")
    @classmethod
    def _uppercase_iso(cls, value: str | None) -> str | None:
        """ISO 3166 codes are uppercase. Sources disagree ('us' vs 'US'), and
        two spellings of one country make every country filter wrong."""
        return value.upper() if value else value

    @field_validator("network")
    @classmethod
    def _valid_cidr(cls, value: str | None) -> str | None:
        if value is None:
            return None
        import ipaddress

        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError as exc:
            raise ValueError(f"{value!r} is not a valid network") from exc


class DomainFactsContract(StrictModel):
    registrar: str | None = Field(default=None, max_length=256)
    registered_at: dt.datetime | None = None
    expires_at: dt.datetime | None = None
    registrant_org: str | None = Field(default=None, max_length=256)
    nameservers: Annotated[list[str], *_host_list(32)] = Field(default_factory=list, max_length=32)
    mx_records: Annotated[list[str], *_host_list(32)] = Field(default_factory=list, max_length=32)
    resolved_ips: Annotated[list[str], *_host_list(64)] = Field(default_factory=list, max_length=64)
    categories: Annotated[list[str], _capped(32)] = Field(default_factory=list, max_length=32)
    popularity_rank: int | None = Field(default=None, ge=0)
    cert_subject: str | None = Field(default=None, max_length=512)
    cert_issuer: str | None = Field(default=None, max_length=512)
    cert_valid_from: dt.datetime | None = None

    @model_validator(mode="after")
    def _dates_are_ordered(self) -> DomainFactsContract:
        if self.registered_at and self.expires_at and self.expires_at < self.registered_at:
            raise ValueError("expires_at precedes registered_at")
        if self.registered_at and self.registered_at > dt.datetime.now(dt.UTC):
            raise ValueError("registered_at is in the future")
        return self


class FileFactsContract(StrictModel):
    md5: str | None = Field(default=None, pattern=r"^[a-f0-9]{32}$")
    sha1: str | None = Field(default=None, pattern=r"^[a-f0-9]{40}$")
    sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    ssdeep: str | None = Field(default=None, max_length=256)
    size_bytes: int | None = Field(default=None, ge=0)
    file_type: str | None = Field(default=None, max_length=128)
    magic: str | None = Field(default=None, max_length=512)
    names: Annotated[list[str], _capped(64)] = Field(default_factory=list, max_length=64)
    threat_label: str | None = Field(default=None, max_length=256)
    malware_families: Annotated[list[str], _capped(32)] = Field(default_factory=list, max_length=32)
    signer: str | None = Field(default=None, max_length=256)
    is_signed: bool | None = None
    yara_rules: Annotated[list[str], _capped(64)] = Field(default_factory=list, max_length=64)
    detection_ratio: str | None = Field(default=None, pattern=r"^\d{1,4}/\d{1,4}$")
    first_submitted: dt.datetime | None = None

    # mode="before" is load-bearing, not stylistic. A default ("after")
    # validator runs *after* the `pattern` constraint, so an uppercase digest
    # - which real sources do return - would be rejected as malformed rather
    # than normalised. Caught by test_hashes_are_lowercased_and_length_checked.
    @field_validator("md5", "sha1", "sha256", mode="before")
    @classmethod
    def _lowercase(cls, value: Any) -> Any:
        return value.lower() if isinstance(value, str) else value


class CveFactsContract(StrictModel):
    """Typed facts about a CVE, merged across NVD (CVSS, CWE, dates), CISA KEV (exploitation) and
    FIRST EPSS (likelihood of exploitation)."""

    description: str | None = Field(default=None, max_length=8000)
    published_at: dt.datetime | None = None
    modified_at: dt.datetime | None = None
    vuln_status: str | None = Field(default=None, max_length=64)
    cvss_v31_score: float | None = Field(default=None, ge=0, le=10)
    cvss_v31_vector: str | None = Field(default=None, max_length=200, pattern=r"^CVSS:3\.[01]/.+")
    cvss_v31_severity: Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None
    cvss_v2_score: float | None = Field(default=None, ge=0, le=10)
    cwe_ids: Annotated[list[str], _capped(32)] = Field(default_factory=list, max_length=32)
    reference_count: int | None = Field(default=None, ge=0, le=100_000)
    #: Only ever True. An NVD answer that names no KEV entry does not prove the CVE is not in KEV.
    in_kev: Literal[True] | None = None
    kev_date_added: dt.date | None = None
    kev_due_date: dt.date | None = None
    kev_ransomware_use: Literal["Known", "Unknown"] | None = None
    kev_required_action: str | None = Field(default=None, max_length=4000)
    vendor: str | None = Field(default=None, max_length=200)
    product: str | None = Field(default=None, max_length=200)
    #: FIRST EPSS: probability of exploitation in the next 30 days, its percentile among all CVEs, and
    #: the day FIRST scored it. A prediction, shown beside KEV and CVSS, never folded into them.
    epss_score: float | None = Field(default=None, ge=0, le=1)
    epss_percentile: float | None = Field(default=None, ge=0, le=1)
    epss_date: dt.date | None = None

    @field_validator("epss_date")
    @classmethod
    def _epss_not_in_the_future(cls, value: dt.date | None) -> dt.date | None:
        # FIRST publishes today's scores in UTC; two days of slack covers any time zone, nothing more.
        if value is not None and value > dt.datetime.now(dt.UTC).date() + dt.timedelta(days=2):
            raise ValueError("epss_date is in the future")
        return value

    @field_validator("cwe_ids", mode="before")
    @classmethod
    def _cwe_shape(cls, value: Any) -> Any:
        """`CWE-79` only. NVD also emits `NVD-CWE-Other` / `NVD-CWE-noinfo`, which say nothing."""
        if not isinstance(value, list):
            return value
        return sorted({v.strip().upper() for v in value if isinstance(v, str) and re.fullmatch(r"\s*CWE-\d{1,5}\s*", v, re.I)})

    @field_validator("description", "kev_required_action", "vendor", "product", "vuln_status", mode="before")
    @classmethod
    def _clean(cls, value: Any) -> Any:
        return clean_text(value).strip() or None if isinstance(value, str) else value

    @model_validator(mode="after")
    def _kev_dates_are_ordered(self) -> CveFactsContract:
        if self.kev_date_added and self.kev_due_date and self.kev_due_date < self.kev_date_added:
            raise ValueError("kev_due_date precedes kev_date_added")
        if self.published_at and self.modified_at and self.modified_at < self.published_at:
            raise ValueError("modified_at precedes published_at")
        return self


#: Which contract validates the `facts` dict for which indicator type.
FACTS_CONTRACT_FOR: dict[IocType, type[StrictModel]] = {
    IocType.IPV4: IpFactsContract,
    IocType.IPV6: IpFactsContract,
    IocType.DOMAIN: DomainFactsContract,
    IocType.MD5: FileFactsContract,
    IocType.SHA1: FileFactsContract,
    IocType.SHA256: FileFactsContract,
    IocType.SHA512: FileFactsContract,
    IocType.CVE: CveFactsContract,
}


class RelationPage(StrictModel):
    """One page of one relationship group (tier 2): `communicating_files`,
    `resolutions`, ... Fetched when an analyst expands a group, 10 at a time.

    `total` and `next_cursor` are what let the UI say "10 of 66" and "load more".
    Same rule as `Observation`: a page that did not answer cannot carry edges.
    """

    source: str = Field(min_length=1, max_length=64)
    group: str = Field(min_length=1, max_length=64)
    status: ObservationStatus
    summary: str = Field(default="", max_length=2000)
    total: int | None = Field(default=None, ge=0)
    next_cursor: str | None = Field(default=None, max_length=4096)
    relations: Annotated[list[Relation], _capped(100)] = Field(default_factory=list, max_length=100)
    is_live: bool = False
    latency_ms: int | None = Field(default=None, ge=0)
    http_status: int | None = Field(default=None, ge=100, le=599)

    @model_validator(mode="after")
    def _consistency(self) -> RelationPage:
        if self.status in ("error", "no_key", "unsupported", "rate_limited") and self.relations:
            raise ValueError(f"status={self.status!r} cannot carry relations")
        if self.is_live and self.latency_ms is None:
            raise ValueError("is_live=True requires a measured latency_ms")
        return self


# ------------------------------------------------- what a feed item must be
class FeedItem(StrictModel):
    """One unit of intelligence from a bulk feed, before normalisation."""

    source: str = Field(min_length=1, max_length=64)
    kind: Literal["report", "indicator", "vulnerability"]
    title: str = Field(default="", max_length=500)
    url: str = Field(default="", max_length=2000)
    published_at: dt.datetime | None = None
    summary: str = Field(default="", max_length=4000)
    # Full article text, for indicator extraction: IOC appendices sit at the END of a post (Talos
    # posts reach 27,000 chars, Microsoft 41,000). The repository stores only the first 8000.
    body: str = Field(default="", max_length=100_000)
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("url")
    @classmethod
    def _absolute_http_url(cls, v: str) -> str:
        # The UI renders this as a link: `javascript:` / `data:` would run in the analyst's browser,
        # and a relative path points at our own site.
        if v and not v.lower().startswith(("https://", "http://")):
            raise ValueError(f"url must be absolute http(s), got {v[:40]!r}")
        return v

    @field_validator("published_at")
    @classmethod
    def _plausible_date(cls, v: dt.datetime | None) -> dt.datetime | None:
        # Two days of slack absorbs timezone confusion in feeds; beyond that the date is wrong and
        # would sort above every real item. The date is dropped, not the item (ADR 0007: repair).
        if v is not None and v.tzinfo is None:
            v = v.replace(tzinfo=dt.UTC)       # a naive date cannot be compared with now
        if v and v > dt.datetime.now(dt.UTC) + dt.timedelta(days=2):
            return None
        return v

    @model_validator(mode="after")
    def _kind_requirements(self) -> FeedItem:
        if self.kind == "indicator" and not self.payload.get("value"):
            raise ValueError("an indicator item must carry payload['value']")
        if self.kind == "vulnerability":
            cve_id = self.payload.get("cve_id")
            if not cve_id or detect(str(cve_id)).type is not IocType.CVE:
                raise ValueError("a vulnerability item must carry payload['cve_id'] that layer 0 accepts as a CVE")
            facts = self.payload.get("facts") or {}
            if not isinstance(facts, dict):
                raise ValueError("payload['facts'] must be an object")
            object.__setattr__(self, "payload", {**self.payload, "cve_id": detect(str(cve_id)).value,
                                                 "facts": CveFactsContract.model_validate(facts).model_dump(exclude_unset=True)})
        if self.kind == "report" and not self.url:
            raise ValueError("a report item must carry a url - it is the dedup key")
        return self


class FeedBatch(StrictModel):
    """What one HTTP request to a feed produced: the items, and how the request went.

    The feed counterpart of `Observation`: an adapter returns one (or, for a paged source, one
    per page) and never raises. A batch that did not answer carries no items - "the feed was
    unreachable" must never be stored as "the feed had nothing new".
    """

    source: str = Field(min_length=1, max_length=64)
    status: ObservationStatus
    summary: str = Field(default="", max_length=2000)
    items: Annotated[list[FeedItem], _capped(5000)] = Field(default_factory=list, max_length=5000)
    #: Items the source says exist in total (NVD `totalResults`), when it says.
    total: int | None = Field(default=None, ge=0)
    next_cursor: str | None = Field(default=None, max_length=1000)
    url: str = Field(default="", max_length=2000)
    #: The response body, capped, for `fetch_archive` (schema fix 3): a parser bug found next month
    #: is reproducible against what the feed actually sent.
    body: str | None = None
    body_truncated: bool = False
    body_bytes: int | None = Field(default=None, ge=0)
    content_type: str = Field(default="", max_length=200)
    is_live: bool = False
    latency_ms: int | None = Field(default=None, ge=0)
    http_status: int | None = Field(default=None, ge=100, le=599)

    @field_validator("body", mode="before")
    @classmethod
    def _clean_body(cls, value: Any) -> Any:
        return clean_text(value) if isinstance(value, str) else value

    @model_validator(mode="after")
    def _consistency(self) -> FeedBatch:
        if self.status in ("error", "no_key", "unsupported", "rate_limited") and self.items:
            raise ValueError(f"status={self.status!r} cannot carry items")
        if self.is_live and self.latency_ms is None:
            raise ValueError("is_live=True requires a measured latency_ms")
        return self


# --------------------------------------------------------------- validation
def validate_observation(source: str, payload: dict[str, Any], ioc_type: IocType) -> Observation:
    """Validate one source answer, including its type-specific facts.

    Raises ContractError - never pydantic's own exception - so callers
    handle one error type and always get the source name in the message.
    """
    try:
        observation = Observation.model_validate({**payload, "source": source})
    except Exception as exc:
        raise ContractError(source, f"invalid observation: {exc}") from exc

    contract = FACTS_CONTRACT_FOR.get(ioc_type)
    if contract is not None and observation.facts:
        try:
            validated = contract.model_validate(observation.facts)
        except Exception as exc:
            raise ContractError(source, f"invalid {ioc_type.value} facts: {exc}") from exc
        # Hand back the contract's *normalised* facts, not the caller's original
        # dict. Validating and then returning the input threw away every
        # normalisation the contract exists to do: country "hk" stayed "hk",
        # a network stayed non-canonical, an uppercase sha256 stayed uppercase.
        observation = observation.model_copy(
            update={"facts": validated.model_dump(exclude_unset=True)}
        )
    elif observation.facts and contract is None:
        raise ContractError(
            source, f"returned facts for {ioc_type.value}, which has no fact table"
        )
    return observation


def validate_feed_item(source: str, payload: dict[str, Any]) -> FeedItem:
    try:
        return FeedItem.model_validate({**payload, "source": source})
    except Exception as exc:
        raise ContractError(source, f"invalid feed item: {exc}") from exc
