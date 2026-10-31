"""SQLAlchemy models - a typed mirror of db/migrations/*.sql.

The SQL is canonical. These classes never create a table; `metadata.create_all`
is deliberately not used anywhere, so there is exactly one definition of the
schema and it is the one that gets reviewed.

Keeping them in sync is checked by a test (`test_models_match_schema`), not
by discipline.
"""

from __future__ import annotations

import datetime as dt
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    ARRAY,
    BigInteger,
    Boolean,
    CheckConstraint,
    Computed,
    Date,
    DateTime,
    Double,
    ForeignKey,
    Integer,
    Numeric,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import CIDR, INET, JSONB, TSVECTOR
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

TS = DateTime(timezone=True)


class Base(DeclarativeBase):
    pass


# ------------------------------------------------------------------ sources
class Source(Base):
    __tablename__ = "sources"

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True)
    slug: Mapped[str] = mapped_column(Text, unique=True)
    name: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(Text)
    homepage: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    requires_api_key: Mapped[bool] = mapped_column(Boolean, default=False)
    api_key_env: Mapped[str | None] = mapped_column(Text)
    reliability_grade: Mapped[str] = mapped_column(String(1), default="C")
    weight: Mapped[float] = mapped_column(Numeric(4, 2), default=1.0)
    rate_limit_per_min: Mapped[int] = mapped_column(Integer, default=60)
    rate_limit_per_day: Mapped[int | None] = mapped_column(Integer)
    cache_ttl_seconds: Mapped[int] = mapped_column(Integer, default=21600)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    created_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())


# -------------------------------------------------------------------- graph
class Node(Base):
    """Supertype for every vertex. See 001_core.sql for why the split exists."""

    __tablename__ = "nodes"
    __table_args__ = (
        CheckConstraint("node_type ~ '^[a-z][a-z0-9]*(_[a-z0-9]+)*$'", name="node_type_shape"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    kind: Mapped[str] = mapped_column(Text)
    node_type: Mapped[str] = mapped_column(Text)
    lookup_key: Mapped[str] = mapped_column(Text, unique=True)
    stix_id: Mapped[str | None] = mapped_column(Text, unique=True)
    display_name: Mapped[str] = mapped_column(Text)
    search_text: Mapped[str] = mapped_column(Text, default="")

    # PostgreSQL generates this. Computed() is what tells SQLAlchemy to leave
    # it out of every INSERT/UPDATE. Drop the declaration and every write
    # fails with "cannot insert into generated column" - so it stays, and a
    # test asserts it.
    search_vector: Mapped[str | None] = mapped_column(
        TSVECTOR,
        Computed(
            "to_tsvector('english', coalesce(display_name,'') || ' ' "
            "|| coalesce(search_text,''))",
            persisted=True,
        ),
    )
    created_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    updated_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())

    observable: Mapped[Observable | None] = relationship(
        back_populates="node", uselist=False, cascade="all, delete-orphan"
    )
    entity: Mapped[Entity | None] = relationship(
        back_populates="node", uselist=False, cascade="all, delete-orphan"
    )


class Observable(Base):
    __tablename__ = "observables"

    node_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True
    )
    obs_type: Mapped[str] = mapped_column(Text)
    value: Mapped[str] = mapped_column(Text)
    value_raw: Mapped[str] = mapped_column(Text, default="")
    verdict: Mapped[str] = mapped_column(Text, default="unknown")
    threat_score: Mapped[int] = mapped_column(SmallInteger, default=0)
    confidence: Mapped[int] = mapped_column(SmallInteger, default=0)
    assessed_at: Mapped[dt.datetime | None] = mapped_column(TS)
    provenance: Mapped[str] = mapped_column(Text, default="user-submitted")
    tlp: Mapped[str] = mapped_column(Text, default="clear")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    last_seen: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)

    node: Mapped[Node] = relationship(back_populates="observable")


class Entity(Base):
    __tablename__ = "entities"
    __table_args__ = (
        CheckConstraint("ent_type ~ '^[a-z][a-z0-9]*(_[a-z0-9]+)*$'", name="ent_type_shape"),
    )

    node_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True
    )
    ent_type: Mapped[str] = mapped_column(Text)
    name: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text, default="")
    aliases: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    external_id: Mapped[str | None] = mapped_column(Text)
    external_url: Mapped[str | None] = mapped_column(Text)
    country: Mapped[str | None] = mapped_column(Text)
    motivation: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[int] = mapped_column(SmallInteger, default=50)
    confidence: Mapped[int] = mapped_column(SmallInteger, default=60)
    provenance: Mapped[str] = mapped_column(Text, default="public-advisory")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    last_seen: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)

    node: Mapped[Node] = relationship(back_populates="entity")


class Relationship(Base):
    __tablename__ = "relationships"
    __table_args__ = (
        UniqueConstraint("source_node_id", "target_node_id", "rel_type",
                         name="uq_relationship"),
        CheckConstraint("source_node_id <> target_node_id", name="no_self_edge"),
        CheckConstraint("rel_type ~ '^[a-z][a-z0-9]*(-[a-z0-9]+)*$'", name="rel_type_shape"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    source_node_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("nodes.id", ondelete="CASCADE")
    )
    target_node_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("nodes.id", ondelete="CASCADE")
    )
    rel_type: Mapped[str] = mapped_column(Text)
    confidence: Mapped[int] = mapped_column(SmallInteger, default=60)
    description: Mapped[str] = mapped_column(Text, default="")
    source_id: Mapped[int | None] = mapped_column(SmallInteger, ForeignKey("sources.id"))
    is_inferred: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    last_seen: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class RelationshipSource(Base):
    """Every source that has asserted an edge (relationships.source_id is only
    the first one). Migration 002."""

    __tablename__ = "relationship_sources"

    relationship_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("relationships.id", ondelete="CASCADE"), primary_key=True
    )
    source_id: Mapped[int] = mapped_column(
        SmallInteger, ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True
    )
    first_seen: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    last_seen: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())


# --------------------------------------------------------------------- jobs
class Job(Base):
    __tablename__ = "jobs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    kind: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, default="queued")
    trigger: Mapped[str] = mapped_column(Text, default="manual")
    query: Mapped[str | None] = mapped_column(Text)
    source_id: Mapped[int | None] = mapped_column(SmallInteger, ForeignKey("sources.id"))
    parameters: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)

    items_fetched: Mapped[int] = mapped_column(Integer, default=0)
    nodes_created: Mapped[int] = mapped_column(Integer, default=0)
    nodes_updated: Mapped[int] = mapped_column(Integer, default=0)
    relationships_created: Mapped[int] = mapped_column(Integer, default=0)
    reports_created: Mapped[int] = mapped_column(Integer, default=0)
    errors_count: Mapped[int] = mapped_column(Integer, default=0)

    events: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)
    started_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    finished_at: Mapped[dt.datetime | None] = mapped_column(TS)
    duration_ms: Mapped[int | None] = mapped_column(Integer)

    targets: Mapped[list[JobTarget]] = relationship(
        back_populates="job", cascade="all, delete-orphan"
    )


class JobTarget(Base):
    __tablename__ = "job_targets"
    __table_args__ = (UniqueConstraint("job_id", "position", name="uq_job_target"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    job_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("jobs.id", ondelete="CASCADE"))
    position: Mapped[int] = mapped_column(Integer, default=0)
    raw_input: Mapped[str] = mapped_column(Text)
    node_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("nodes.id"))
    ioc_type: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, default="pending")
    note: Mapped[str] = mapped_column(Text, default="")

    job: Mapped[Job] = relationship(back_populates="targets")


class RelationExpansion(Base):
    """Where one on-demand relationship group stands (migration 005). Written by
    `repository.expansions` only."""

    __tablename__ = "relation_expansions"

    node_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True)
    source_id: Mapped[int] = mapped_column(SmallInteger, ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True)
    group_name: Mapped[str] = mapped_column(Text, primary_key=True)
    total: Mapped[int | None] = mapped_column(Integer)
    fetched: Mapped[int] = mapped_column(Integer, default=0)
    pages: Mapped[int] = mapped_column(Integer, default=0)
    next_cursor: Mapped[str | None] = mapped_column(Text)
    last_status: Mapped[str] = mapped_column(Text)
    last_summary: Mapped[str] = mapped_column(Text, default="")
    last_attempt_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    last_success_at: Mapped[dt.datetime | None] = mapped_column(TS)


# ---------------------------------------------------------- observations
class SourceObservation(Base):
    """One source's answer about one node, at one point in time.

    APPEND-ONLY. Never update `verdict`, `score`, `evidence` or `raw` on an
    existing row - insert a new one and clear `is_current` on the old.
    `repository.record_observation()` is the only code that should write here.
    """

    __tablename__ = "source_observations"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    node_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("nodes.id", ondelete="CASCADE")
    )
    source_id: Mapped[int] = mapped_column(
        SmallInteger, ForeignKey("sources.id", ondelete="CASCADE")
    )
    job_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("jobs.id"))

    status: Mapped[str] = mapped_column(Text)
    verdict: Mapped[str] = mapped_column(Text, default="unknown")
    score: Mapped[int | None] = mapped_column(SmallInteger)
    summary: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    raw: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    evidence_url: Mapped[str | None] = mapped_column(Text)
    content_hash: Mapped[str | None] = mapped_column(Text)
    is_live: Mapped[bool] = mapped_column(Boolean, default=False)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    http_status: Mapped[int | None] = mapped_column(SmallInteger)
    fetched_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    checked_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    expires_at: Mapped[dt.datetime] = mapped_column(TS)
    is_current: Mapped[bool] = mapped_column(Boolean, default=True)


# ------------------------------------------------------------- fact tables
class IpFacts(Base):
    __tablename__ = "ip_facts"

    node_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True
    )
    asn: Mapped[int | None] = mapped_column(BigInteger)
    as_owner: Mapped[str | None] = mapped_column(Text)
    network: Mapped[str | None] = mapped_column(CIDR)
    country: Mapped[str | None] = mapped_column(String(2))
    continent: Mapped[str | None] = mapped_column(String(2))
    isp: Mapped[str | None] = mapped_column(Text)
    usage_type: Mapped[str | None] = mapped_column(Text)
    rir: Mapped[str | None] = mapped_column(Text)
    hostnames: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    is_tor_exit: Mapped[bool | None] = mapped_column(Boolean)
    is_vpn: Mapped[bool | None] = mapped_column(Boolean)
    is_hosting: Mapped[bool | None] = mapped_column(Boolean)
    abuse_reports: Mapped[int | None] = mapped_column(Integer)
    field_sources: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    updated_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())


class CveFacts(Base):
    """Typed, merged facts about a CVE (migrations 004, 011): NVD's CVSS/CWE/dates, CISA KEV's
    exploitation facts and FIRST's EPSS score, each field attributed to the source that supplied it."""

    __tablename__ = "cve_facts"

    node_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True)
    description: Mapped[str | None] = mapped_column(Text)
    published_at: Mapped[dt.datetime | None] = mapped_column(TS)
    modified_at: Mapped[dt.datetime | None] = mapped_column(TS)
    vuln_status: Mapped[str | None] = mapped_column(Text)
    cvss_v31_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    cvss_v31_vector: Mapped[str | None] = mapped_column(Text)
    cvss_v31_severity: Mapped[str | None] = mapped_column(Text)
    cvss_v2_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    cwe_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    reference_count: Mapped[int | None] = mapped_column(Integer)
    in_kev: Mapped[bool | None] = mapped_column(Boolean)
    kev_date_added: Mapped[dt.date | None] = mapped_column(Date)
    kev_due_date: Mapped[dt.date | None] = mapped_column(Date)
    kev_ransomware_use: Mapped[str | None] = mapped_column(Text)
    kev_required_action: Mapped[str | None] = mapped_column(Text)
    vendor: Mapped[str | None] = mapped_column(Text)
    product: Mapped[str | None] = mapped_column(Text)
    epss_score: Mapped[float | None] = mapped_column(Double)
    epss_percentile: Mapped[float | None] = mapped_column(Double)
    epss_date: Mapped[dt.date | None] = mapped_column(Date)
    field_sources: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    updated_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())


class DomainFacts(Base):
    __tablename__ = "domain_facts"

    node_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True
    )
    registrar: Mapped[str | None] = mapped_column(Text)
    registered_at: Mapped[dt.datetime | None] = mapped_column(TS)
    expires_at: Mapped[dt.datetime | None] = mapped_column(TS)
    registrant_org: Mapped[str | None] = mapped_column(Text)
    nameservers: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    mx_records: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    resolved_ips: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    categories: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    popularity_rank: Mapped[int | None] = mapped_column(Integer)
    cert_subject: Mapped[str | None] = mapped_column(Text)
    cert_issuer: Mapped[str | None] = mapped_column(Text)
    cert_valid_from: Mapped[dt.datetime | None] = mapped_column(TS)
    field_sources: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    updated_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())


class FileFacts(Base):
    __tablename__ = "file_facts"

    node_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True
    )
    md5: Mapped[str | None] = mapped_column(Text)
    sha1: Mapped[str | None] = mapped_column(Text)
    sha256: Mapped[str | None] = mapped_column(Text)
    ssdeep: Mapped[str | None] = mapped_column(Text)
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    file_type: Mapped[str | None] = mapped_column(Text)
    magic: Mapped[str | None] = mapped_column(Text)
    names: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    threat_label: Mapped[str | None] = mapped_column(Text)
    malware_families: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    signer: Mapped[str | None] = mapped_column(Text)
    is_signed: Mapped[bool | None] = mapped_column(Boolean)
    yara_rules: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    detection_ratio: Mapped[str | None] = mapped_column(Text)
    first_submitted: Mapped[dt.datetime | None] = mapped_column(TS)
    field_sources: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    updated_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())


#: Which fact table serves which indicator type. Used by the repository so
#: the mapping lives in one place instead of an if-chain per call site.
FACTS_TABLE_FOR: dict[str, type[Base]] = {
    "ipv4": IpFacts,
    "ipv6": IpFacts,
    "domain": DomainFacts,
    "md5": FileFacts,
    "sha1": FileFacts,
    "sha256": FileFacts,
    "sha512": FileFacts,
    "cve": CveFacts,
}


# ------------------------------------------------------------------ archive
class FetchArchive(Base):
    __tablename__ = "fetch_archive"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    source_id: Mapped[int | None] = mapped_column(SmallInteger, ForeignKey("sources.id"))
    job_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("jobs.id", ondelete="CASCADE"))
    url: Mapped[str] = mapped_column(Text)
    http_status: Mapped[int | None] = mapped_column(SmallInteger)
    content_type: Mapped[str] = mapped_column(Text, default="")
    content_hash: Mapped[str] = mapped_column(Text)
    byte_size: Mapped[int] = mapped_column(Integer, default=0)
    body: Mapped[str] = mapped_column(Text, default="")
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    fetched_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())


# ------------------------------------------------------------------ reports
class IntelReport(Base):
    __tablename__ = "intel_reports"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    source_id: Mapped[int | None] = mapped_column(SmallInteger, ForeignKey("sources.id"))
    job_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("jobs.id"))
    url: Mapped[str] = mapped_column(Text, unique=True)
    title: Mapped[str] = mapped_column(Text)
    publisher: Mapped[str] = mapped_column(Text, default="")
    published_at: Mapped[dt.datetime | None] = mapped_column(TS)
    summary: Mapped[str] = mapped_column(Text, default="")
    excerpt: Mapped[str] = mapped_column(Text, default="")
    language: Mapped[str] = mapped_column(Text, default="en")
    tlp: Mapped[str] = mapped_column(Text, default="clear")
    content_hash: Mapped[str | None] = mapped_column(Text)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=True)
    ingested_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    # Generated by PostgreSQL (migration 016); Computed() keeps it out of every INSERT/UPDATE.
    search_vector: Mapped[str | None] = mapped_column(
        TSVECTOR,
        Computed(
            "setweight(to_tsvector('simple', title), 'A') || setweight(to_tsvector('simple', summary), 'B') "
            "|| setweight(to_tsvector('simple', excerpt), 'C')",
            persisted=True,
        ),
    )


class ReportNode(Base):
    __tablename__ = "report_nodes"

    report_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("intel_reports.id", ondelete="CASCADE"), primary_key=True
    )
    node_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True
    )
    context: Mapped[str] = mapped_column(Text, default="")
    confidence: Mapped[int] = mapped_column(SmallInteger, default=60)
    role: Mapped[str] = mapped_column(Text, default="mention")   # mention | victim | group (migrations 008, 015)


class NodeSighting(Base):
    __tablename__ = "node_sightings"

    node_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True
    )
    source_id: Mapped[int] = mapped_column(
        SmallInteger, ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True
    )
    count: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    last_seen: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    reference_url: Mapped[str | None] = mapped_column(Text)


class SourceQuotaUsage(Base):
    __tablename__ = "source_quota_usage"

    source_id: Mapped[int] = mapped_column(
        SmallInteger, ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True
    )
    window_kind: Mapped[str] = mapped_column(Text, primary_key=True)
    window_start: Mapped[dt.datetime] = mapped_column(TS, primary_key=True)
    request_count: Mapped[int] = mapped_column(Integer, default=0)


# ------------------------------------------------------------- accounts
class User(Base):
    """An API account (migration 006). No self-registration: an admin creates it. Written by
    `repository.users` only."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    username: Mapped[str] = mapped_column(Text)
    display_name: Mapped[str] = mapped_column(Text, default="")
    email: Mapped[str | None] = mapped_column(Text)
    role: Mapped[str] = mapped_column(Text)
    password_hash: Mapped[str] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=True)
    token_version: Mapped[int] = mapped_column(Integer, default=0)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[dt.datetime | None] = mapped_column(TS)
    created_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    updated_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    last_login_at: Mapped[dt.datetime | None] = mapped_column(TS)
    password_changed_at: Mapped[dt.datetime | None] = mapped_column(TS)


class AuditLog(Base):
    """Append-only: who did what through the API (migration 006)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    user_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="SET NULL"))
    username: Mapped[str] = mapped_column(Text, default="")
    action: Mapped[str] = mapped_column(Text)
    target: Mapped[str] = mapped_column(Text, default="")
    outcome: Mapped[str] = mapped_column(Text, default="ok")
    client_ip: Mapped[str | None] = mapped_column(INET)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class SearchHistory(Base):
    """One /lookup call by one user (migration 007), for the History screen."""

    __tablename__ = "search_history"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    user_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="CASCADE"))
    query: Mapped[str] = mapped_column(Text)
    lookup_key: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text)
    verdict: Mapped[str | None] = mapped_column(Text)
    at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())


class ScheduledSearch(Base):
    """A saved query run again every `every_seconds` (migration 009, ADR 0022). Its runs are jobs of
    kind 'scheduled' with parameters.schedule_id = id."""

    __tablename__ = "scheduled_searches"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    name: Mapped[str] = mapped_column(Text)
    query: Mapped[str] = mapped_column(Text)
    every_seconds: Mapped[int] = mapped_column(Integer)
    refresh: Mapped[bool] = mapped_column(Boolean, default=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    updated_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    next_run_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    notify: Mapped[bool] = mapped_column(Boolean, default=False)   # Telegram alerts (migration 012)


class ScheduledRunHit(Base):
    """One thing a scheduled run returned: a node or an intel report (migration 009)."""

    __tablename__ = "scheduled_run_hits"

    job_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("jobs.id", ondelete="CASCADE"), primary_key=True)
    kind: Mapped[str] = mapped_column(Text, primary_key=True)
    ref_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    label: Mapped[str] = mapped_column(Text)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    is_new: Mapped[bool] = mapped_column(Boolean, default=False)


class AnalystVerdict(Base):
    """An analyst's verdict on a node, append-only; the newest row is current, NULL verdict =
    withdrawn (migration 010, ADR 0025)."""

    __tablename__ = "analyst_verdicts"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    node_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("nodes.id", ondelete="CASCADE"))
    verdict: Mapped[str | None] = mapped_column(Text)
    reason: Mapped[str] = mapped_column(Text)
    user_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="SET NULL"))
    username: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())


class AnalystNote(Base):
    """A free-text note on a node for colleagues (migration 010)."""

    __tablename__ = "analyst_notes"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    node_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("nodes.id", ondelete="CASCADE"))
    body: Mapped[str] = mapped_column(Text)
    user_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="SET NULL"))
    username: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())


class NodeTag(Base):
    """A team label on a node (migration 010)."""

    __tablename__ = "node_tags"

    node_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True)
    tag: Mapped[str] = mapped_column(Text, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="SET NULL"))
    username: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())


class AlertChat(Base):
    """A Telegram group the alert bot is in, found from its updates (migration 012, ADR 0028).
    state: active (the team chat, at most one) | candidate (waits for an admin) | left."""

    __tablename__ = "alert_chats"

    chat_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    title: Mapped[str] = mapped_column(Text, default="")
    chat_type: Mapped[str] = mapped_column(Text)
    state: Mapped[str] = mapped_column(Text)
    first_seen: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    last_seen: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())


class DarkwebSearch(Base):
    """One query Tor answered (migration 017, ADR 0045)."""

    __tablename__ = "darkweb_searches"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    query_text: Mapped[str] = mapped_column(Text)
    query_key: Mapped[str] = mapped_column(Text)
    query_type: Mapped[str] = mapped_column(Text)
    node_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("nodes.id", ondelete="SET NULL"))
    searched_by: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="SET NULL"))
    started_at: Mapped[dt.datetime] = mapped_column(TS, server_default=func.now())
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(Text)
    engines_asked: Mapped[int] = mapped_column(SmallInteger)
    engines_ok: Mapped[int] = mapped_column(SmallInteger)
    hit_count: Mapped[int] = mapped_column(Integer, default=0)
    hits_withheld: Mapped[int] = mapped_column(Integer, default=0)
    engine_report: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)


class DarkwebHit(Base):
    """A link a dark-web engine returned for a search: an unverified mention (migration 017)."""

    __tablename__ = "darkweb_hits"
    __table_args__ = (UniqueConstraint("search_id", "url_key"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    search_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("darkweb_searches.id", ondelete="CASCADE"))
    url: Mapped[str] = mapped_column(Text)
    url_key: Mapped[str] = mapped_column(Text)
    host: Mapped[str] = mapped_column(Text)
    is_onion: Mapped[bool] = mapped_column(Boolean)
    title: Mapped[str] = mapped_column(Text)
    engines: Mapped[list[str]] = mapped_column(ARRAY(Text))
    position: Mapped[int] = mapped_column(SmallInteger)
    snippet: Mapped[str] = mapped_column(Text, default="")   # migration 018 (ADR 0049)
