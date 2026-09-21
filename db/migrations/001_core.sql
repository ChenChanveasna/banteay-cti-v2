-- ===========================================================================
-- 001_core.sql - the whole schema.
--
-- Read docs/02-schema.md alongside this file: it explains the three
-- structural decisions that differ from the previous build, and why each one
-- exists. In short:
--
--   1. source_observations is APPEND-ONLY. The previous schema had
--      UNIQUE(node_id, source_id), so every refresh overwrote the last
--      answer and the history was destroyed. "VirusTotal said 3/72 last
--      month and 48/72 today" is among the most valuable things a CTI tool
--      can show, and it was unrepresentable.
--
--   2. Typed fact tables (ip_facts, domain_facts, file_facts) hold the
--      normalised, queryable fields every source reports about a thing.
--      Previously these lived inside one `evidence` JSONB blob, which meant
--      they could not be indexed, queried or joined - "show me every
--      malicious IP in AS9009" was not a question the database could answer.
--
--   3. Every fetch keeps its RAW payload. A parser bug is otherwise
--      unreproducible: the source has moved on, and all that is left is a
--      row saying "0 items".
--
-- Conventions
--   * snake_case everywhere; table names plural; FK columns <table>_id.
--   * TIMESTAMPTZ only. A naive timestamp in a CTI system is a bug waiting
--     for a daylight-saving boundary.
--   * Every enum is a real PostgreSQL type, not a CHECK on TEXT - a typo
--     then fails at write time instead of creating a silent third category.
--   * Comments on tables/columns are set with COMMENT ON, so they are
--     visible in psql (\d+), in any ERD tool, and in the IDE - not only to
--     someone reading this file.
-- ===========================================================================

CREATE EXTENSION IF NOT EXISTS pg_trgm;    -- fuzzy name matching
CREATE EXTENSION IF NOT EXISTS vector;     -- semantic search (layer 5)

-- --------------------------------------------------------------- enums ----
CREATE TYPE verdict_t AS ENUM ('unknown', 'benign', 'suspicious', 'malicious');

CREATE TYPE tlp_t AS ENUM ('clear', 'green', 'amber', 'amber+strict', 'red');

CREATE TYPE provenance_t AS ENUM (
    'user-submitted',    -- an analyst typed it in
    'open-feed',         -- a public feed (URLhaus, Feodo, ...)
    'public-advisory',   -- a government/vendor advisory (CISA, NVD)
    'vendor-report',     -- a commercial reputation API (VirusTotal, ...)
    'derived',           -- inferred by this platform from something else
    'synthetic-demo'     -- seeded demo data; never a real-world indicator
);

CREATE TYPE job_status_t AS ENUM (
    'queued', 'running', 'completed', 'completed_with_errors', 'failed', 'cancelled'
);

CREATE TYPE observation_status_t AS ENUM (
    'ok',            -- the source answered
    'not_found',     -- the source answered: it has never seen this
    'no_key',        -- not configured; NEVER cached, see docs/adr/0005
    'unsupported',   -- out of scope for this source (e.g. RFC 1918 address)
    'rate_limited',  -- quota exhausted
    'error'          -- the request failed
);

-- ------------------------------------------------------------- sources ----
CREATE TABLE sources (
    id                 SMALLSERIAL PRIMARY KEY,
    slug               TEXT NOT NULL UNIQUE,
    name               TEXT NOT NULL,
    category           TEXT NOT NULL,     -- reputation | feed | rss | darkweb
    homepage           TEXT NOT NULL DEFAULT '',
    description        TEXT NOT NULL DEFAULT '',

    is_enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    requires_api_key   BOOLEAN NOT NULL DEFAULT FALSE,
    api_key_env        TEXT,

    -- Admiralty-code style reliability, A (best) to F. Feeds the weighted
    -- aggregation in layer 4: two grade-A sources agreeing is a different
    -- claim from five grade-D sources agreeing.
    reliability_grade  CHAR(1) NOT NULL DEFAULT 'C'
                       CHECK (reliability_grade BETWEEN 'A' AND 'F'),
    weight             NUMERIC(4,2) NOT NULL DEFAULT 1.0 CHECK (weight >= 0),

    -- Quota, enforced by layer 4 rather than merely displayed. The previous
    -- build had this column and nothing ever read it.
    rate_limit_per_min INTEGER NOT NULL DEFAULT 60 CHECK (rate_limit_per_min >= 0),
    rate_limit_per_day INTEGER CHECK (rate_limit_per_day IS NULL OR rate_limit_per_day > 0),
    cache_ttl_seconds  INTEGER NOT NULL DEFAULT 21600 CHECK (cache_ttl_seconds >= 0),

    config             JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMENT ON TABLE sources IS
    'Catalogue of every external data source. One row per source; the adapter '
    'class is selected by slug, its endpoint may be overridden via config.';
COMMENT ON COLUMN sources.config IS
    'Per-source settings, including an endpoint URL override so a rotted '
    'endpoint is an admin edit rather than a code change and redeploy.';

-- =========================================================================
-- THE GRAPH
-- `nodes` is a supertype: every vertex has a row here, plus exactly one row
-- in `observables` or `entities`. That split keeps one uniform id space for
-- relationships and search while still letting the two halves have genuinely
-- different columns.
-- =========================================================================
CREATE TABLE nodes (
    id            BIGSERIAL PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN ('observable', 'entity')),
    node_type     TEXT NOT NULL,

    -- THE deduplication key: '<ioc_type>:<canonical value>', produced by
    -- banteay.indicators.Indicator.lookup_key and by nothing else.
    lookup_key    TEXT NOT NULL UNIQUE,

    stix_id       TEXT UNIQUE,
    display_name  TEXT NOT NULL,
    search_text   TEXT NOT NULL DEFAULT '',

    -- Generated by PostgreSQL. Never written from Python; the ORM must
    -- declare it Computed() or writes will fail.
    search_vector TSVECTOR GENERATED ALWAYS AS (
        to_tsvector('english', coalesce(display_name, '') || ' ' || coalesce(search_text, ''))
    ) STORED,

    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMENT ON COLUMN nodes.lookup_key IS
    'Canonical identity. UNIQUE - this constraint is what makes ingestion '
    'idempotent. Derived only from banteay.indicators.';

CREATE INDEX idx_nodes_fts      ON nodes USING GIN (search_vector);
CREATE INDEX idx_nodes_trgm     ON nodes USING GIN (display_name gin_trgm_ops);
CREATE INDEX idx_nodes_type     ON nodes (node_type);
CREATE INDEX idx_nodes_created  ON nodes (created_at DESC);

CREATE TABLE observables (
    node_id       BIGINT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    obs_type      TEXT NOT NULL,
    value         TEXT NOT NULL,
    value_raw     TEXT NOT NULL DEFAULT '',

    -- Current aggregate assessment. A *snapshot*: the evidence it was
    -- derived from lives in source_observations and is never overwritten.
    verdict       verdict_t NOT NULL DEFAULT 'unknown',
    threat_score  SMALLINT NOT NULL DEFAULT 0 CHECK (threat_score BETWEEN 0 AND 100),
    confidence    SMALLINT NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 100),
    assessed_at   TIMESTAMPTZ,

    provenance    provenance_t NOT NULL DEFAULT 'user-submitted',
    tlp           tlp_t NOT NULL DEFAULT 'clear',
    is_synthetic  BOOLEAN NOT NULL DEFAULT FALSE,

    -- The indicator's own history, as reported by sources - NOT when we
    -- happened to poll. Defaulted on insert and, for first_seen, never
    -- updated again.
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    attributes    JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX idx_obs_type     ON observables (obs_type);
CREATE INDEX idx_obs_value    ON observables USING GIN (value gin_trgm_ops);
CREATE INDEX idx_obs_score    ON observables (threat_score DESC);
CREATE INDEX idx_obs_verdict  ON observables (verdict) WHERE verdict <> 'unknown';
CREATE INDEX idx_obs_lastseen ON observables (last_seen DESC);

CREATE TABLE entities (
    node_id        BIGINT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    ent_type       TEXT NOT NULL,
    name           TEXT NOT NULL,
    description    TEXT NOT NULL DEFAULT '',
    aliases        TEXT[] NOT NULL DEFAULT '{}',
    external_id    TEXT,
    external_url   TEXT,
    country        TEXT,
    motivation     TEXT,
    severity       SMALLINT NOT NULL DEFAULT 50 CHECK (severity BETWEEN 0 AND 100),
    confidence     SMALLINT NOT NULL DEFAULT 60 CHECK (confidence BETWEEN 0 AND 100),
    provenance     provenance_t NOT NULL DEFAULT 'public-advisory',
    is_synthetic   BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen      TIMESTAMPTZ NOT NULL DEFAULT now(),
    attributes     JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX idx_ent_type      ON entities (ent_type);
CREATE INDEX idx_ent_extid     ON entities (external_id) WHERE external_id IS NOT NULL;
CREATE INDEX idx_ent_aliases   ON entities USING GIN (aliases);
CREATE INDEX idx_ent_name_trgm ON entities USING GIN (name gin_trgm_ops);

CREATE TABLE relationships (
    id             BIGSERIAL PRIMARY KEY,
    source_node_id BIGINT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    target_node_id BIGINT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    rel_type       TEXT NOT NULL,
    confidence     SMALLINT NOT NULL DEFAULT 60 CHECK (confidence BETWEEN 0 AND 100),
    description    TEXT NOT NULL DEFAULT '',
    source_id      SMALLINT REFERENCES sources(id) ON DELETE SET NULL,
    is_inferred    BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen      TIMESTAMPTZ NOT NULL DEFAULT now(),
    attributes     JSONB NOT NULL DEFAULT '{}'::jsonb,

    CONSTRAINT uq_relationship UNIQUE (source_node_id, target_node_id, rel_type),
    CONSTRAINT no_self_edge CHECK (source_node_id <> target_node_id)
);
CREATE INDEX idx_rel_src  ON relationships (source_node_id);
CREATE INDEX idx_rel_tgt  ON relationships (target_node_id);
CREATE INDEX idx_rel_type ON relationships (rel_type);

-- =========================================================================
-- JOBS - one model for every kind of work
--
-- The previous build had four separate run-tracking shapes (searches,
-- batch_jobs, scheduled_runs, ingestion_runs) that all modelled the same
-- thing: "someone asked for an analysis, N sources ran, here is what came
-- back". That is why every feature touching results had to be implemented
-- three or four times. One table, discriminated by `kind`.
-- =========================================================================
CREATE TABLE jobs (
    id             BIGSERIAL PRIMARY KEY,
    kind           TEXT NOT NULL CHECK (kind IN ('lookup', 'batch', 'feed', 'scheduled')),
    status         job_status_t NOT NULL DEFAULT 'queued',
    trigger        TEXT NOT NULL DEFAULT 'manual',   -- manual | api | scheduler | search

    query          TEXT,
    source_id      SMALLINT REFERENCES sources(id) ON DELETE SET NULL,
    parameters     JSONB NOT NULL DEFAULT '{}'::jsonb,

    -- Counters, maintained by the pipeline as it goes.
    items_fetched          INTEGER NOT NULL DEFAULT 0,
    nodes_created          INTEGER NOT NULL DEFAULT 0,
    nodes_updated          INTEGER NOT NULL DEFAULT 0,
    relationships_created  INTEGER NOT NULL DEFAULT 0,
    reports_created        INTEGER NOT NULL DEFAULT 0,
    errors_count           INTEGER NOT NULL DEFAULT 0,

    -- Structured, not a text blob: the previous build's 8 kB joined string
    -- could only be grepped, never filtered or aggregated.
    events         JSONB NOT NULL DEFAULT '[]'::jsonb,

    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at    TIMESTAMPTZ,
    duration_ms    INTEGER
);
COMMENT ON COLUMN jobs.events IS
    'Array of {level, at, source, message, detail} objects. Queryable with '
    'jsonb operators, unlike a joined log string.';

CREATE INDEX idx_jobs_status  ON jobs (status) WHERE status IN ('queued', 'running');
CREATE INDEX idx_jobs_started ON jobs (started_at DESC);
CREATE INDEX idx_jobs_source  ON jobs (source_id, started_at DESC);
CREATE INDEX idx_jobs_query   ON jobs (kind, query, started_at DESC);

CREATE TABLE job_targets (
    id          BIGSERIAL PRIMARY KEY,
    job_id      BIGINT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    position    INTEGER NOT NULL DEFAULT 0,
    raw_input   TEXT NOT NULL,
    node_id     BIGINT REFERENCES nodes(id) ON DELETE SET NULL,
    ioc_type    TEXT,
    status      TEXT NOT NULL DEFAULT 'pending',
    note        TEXT NOT NULL DEFAULT '',

    CONSTRAINT uq_job_target UNIQUE (job_id, position)
);
COMMENT ON TABLE job_targets IS
    'One row per indicator a job was asked about. A batch of 50 has 50 rows; '
    'a single lookup has one. Same shape either way.';
CREATE INDEX idx_job_targets_node ON job_targets (node_id);

-- =========================================================================
-- FIX 1 - APPEND-ONLY SOURCE OBSERVATIONS
-- =========================================================================
CREATE TABLE source_observations (
    id            BIGSERIAL PRIMARY KEY,
    node_id       BIGINT   NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    source_id     SMALLINT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    job_id        BIGINT REFERENCES jobs(id) ON DELETE SET NULL,

    status        observation_status_t NOT NULL,
    verdict       verdict_t NOT NULL DEFAULT 'unknown',
    score         SMALLINT CHECK (score IS NULL OR score BETWEEN 0 AND 100),
    summary       TEXT NOT NULL DEFAULT '',

    -- `evidence` is the normalised subset this platform understands.
    -- `raw` is the source's complete response, exactly as received.
    -- Keeping both is FIX 3: when a parser turns out to be wrong, the
    -- original payload is still here to re-parse, months later.
    evidence      JSONB NOT NULL DEFAULT '{}'::jsonb,
    raw           JSONB,
    evidence_url  TEXT,

    -- Hash of the meaningful part of `raw`. When a refresh produces an
    -- identical answer there is no new information, so no new row is
    -- written - the existing one's checked_at is bumped instead. Without
    -- this, a 6-hourly refresh of a stable indicator writes 1,460 identical
    -- rows a year.
    content_hash  TEXT,

    is_live       BOOLEAN NOT NULL DEFAULT FALSE,
    latency_ms    INTEGER,
    http_status   SMALLINT,

    fetched_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    checked_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,

    -- Exactly one row per (node, source) may be current. Enforced by a
    -- PARTIAL unique index below, which keeps the cache lookup as cheap as
    -- the old UNIQUE(node_id, source_id) was while allowing unlimited
    -- history behind it.
    is_current    BOOLEAN NOT NULL DEFAULT TRUE
);
COMMENT ON TABLE source_observations IS
    'Append-only. One row per (node, source, distinct answer). Never UPDATE '
    'a row''s findings - supersede it by inserting a new current row.';

CREATE UNIQUE INDEX uq_observation_current
    ON source_observations (node_id, source_id) WHERE is_current;
CREATE INDEX idx_observation_history
    ON source_observations (node_id, source_id, fetched_at DESC);
CREATE INDEX idx_observation_expiry
    ON source_observations (expires_at) WHERE is_current;
CREATE INDEX idx_observation_job
    ON source_observations (job_id);

-- =========================================================================
-- FIX 2 - TYPED FACT TABLES
--
-- The structural, queryable facts a source reports about a thing, merged
-- across every source that reported them. `field_sources` records which
-- source supplied each field, so a disagreement is attributable rather than
-- last-writer-wins-and-forget.
-- =========================================================================
CREATE TABLE ip_facts (
    node_id       BIGINT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    asn           INTEGER,
    as_owner      TEXT,
    network       CIDR,
    country       CHAR(2),
    continent     CHAR(2),
    isp           TEXT,
    usage_type    TEXT,
    rir           TEXT,
    hostnames     TEXT[] NOT NULL DEFAULT '{}',
    is_tor_exit   BOOLEAN,
    is_vpn        BOOLEAN,
    is_hosting    BOOLEAN,
    abuse_reports INTEGER,
    field_sources JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_ip_facts_asn     ON ip_facts (asn)     WHERE asn IS NOT NULL;
CREATE INDEX idx_ip_facts_country ON ip_facts (country) WHERE country IS NOT NULL;
CREATE INDEX idx_ip_facts_network ON ip_facts USING GIST (network inet_ops);

CREATE TABLE domain_facts (
    node_id        BIGINT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    registrar      TEXT,
    registered_at  TIMESTAMPTZ,
    expires_at     TIMESTAMPTZ,
    registrant_org TEXT,
    nameservers    TEXT[] NOT NULL DEFAULT '{}',
    mx_records     TEXT[] NOT NULL DEFAULT '{}',
    resolved_ips   TEXT[] NOT NULL DEFAULT '{}',
    categories     TEXT[] NOT NULL DEFAULT '{}',
    popularity_rank INTEGER,
    cert_subject   TEXT,
    cert_issuer    TEXT,
    cert_valid_from TIMESTAMPTZ,
    field_sources  JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Newly-registered domains are one of the strongest single signals in CTI.
CREATE INDEX idx_domain_facts_registered ON domain_facts (registered_at DESC NULLS LAST);
CREATE INDEX idx_domain_facts_registrar  ON domain_facts (registrar) WHERE registrar IS NOT NULL;

CREATE TABLE file_facts (
    node_id         BIGINT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    md5             TEXT,
    sha1            TEXT,
    sha256          TEXT,
    ssdeep          TEXT,
    size_bytes      BIGINT,
    file_type       TEXT,
    magic           TEXT,
    names           TEXT[] NOT NULL DEFAULT '{}',
    threat_label    TEXT,
    malware_families TEXT[] NOT NULL DEFAULT '{}',
    signer          TEXT,
    is_signed       BOOLEAN,
    yara_rules      TEXT[] NOT NULL DEFAULT '{}',
    detection_ratio TEXT,
    first_submitted TIMESTAMPTZ,
    field_sources   JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- A file is one thing with several hashes. These indexes are what let a
-- lookup by any one of them find the same record.
CREATE INDEX idx_file_facts_md5    ON file_facts (md5)    WHERE md5 IS NOT NULL;
CREATE INDEX idx_file_facts_sha1   ON file_facts (sha1)   WHERE sha1 IS NOT NULL;
CREATE INDEX idx_file_facts_sha256 ON file_facts (sha256) WHERE sha256 IS NOT NULL;
CREATE INDEX idx_file_facts_family ON file_facts USING GIN (malware_families);

-- =========================================================================
-- FIX 3 - RAW FETCH ARCHIVE (for feed/page fetches, which are not per-node)
-- =========================================================================
CREATE TABLE fetch_archive (
    id            BIGSERIAL PRIMARY KEY,
    source_id     SMALLINT REFERENCES sources(id) ON DELETE SET NULL,
    job_id        BIGINT REFERENCES jobs(id) ON DELETE CASCADE,
    url           TEXT NOT NULL,
    http_status   SMALLINT,
    content_type  TEXT NOT NULL DEFAULT '',
    content_hash  TEXT NOT NULL,
    byte_size     INTEGER NOT NULL DEFAULT 0,
    -- Bounded on purpose. The goal is "enough to re-run the parser against",
    -- not a web archive; the pipeline truncates and records that it did.
    body          TEXT NOT NULL DEFAULT '',
    truncated     BOOLEAN NOT NULL DEFAULT FALSE,
    fetched_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMENT ON TABLE fetch_archive IS
    'The raw bytes behind a feed/page fetch, so a parser bug is reproducible '
    'offline. Pruned by retention policy, not kept forever.';
CREATE INDEX idx_fetch_source ON fetch_archive (source_id, fetched_at DESC);
CREATE INDEX idx_fetch_hash   ON fetch_archive (content_hash);

-- =========================================================================
-- REPORTS AND SIGHTINGS
-- =========================================================================
CREATE TABLE intel_reports (
    id           BIGSERIAL PRIMARY KEY,
    source_id    SMALLINT REFERENCES sources(id) ON DELETE SET NULL,
    job_id       BIGINT REFERENCES jobs(id) ON DELETE SET NULL,
    url          TEXT NOT NULL UNIQUE,
    title        TEXT NOT NULL,
    publisher    TEXT NOT NULL DEFAULT '',
    published_at TIMESTAMPTZ,
    summary      TEXT NOT NULL DEFAULT '',
    excerpt      TEXT NOT NULL DEFAULT '' CHECK (length(excerpt) <= 8000),
    language     TEXT NOT NULL DEFAULT 'en',
    tlp          tlp_t NOT NULL DEFAULT 'clear',
    content_hash TEXT,

    -- Whether the stored text came from the real page or is an unconfirmed
    -- search-engine listing snippet. A consumer must be able to tell.
    is_verified  BOOLEAN NOT NULL DEFAULT TRUE,
    ingested_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    attributes   JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX idx_report_published ON intel_reports (published_at DESC NULLS LAST);
CREATE INDEX idx_report_fts ON intel_reports
    USING GIN (to_tsvector('english', title || ' ' || summary));

CREATE TABLE report_nodes (
    report_id  BIGINT NOT NULL REFERENCES intel_reports(id) ON DELETE CASCADE,
    node_id    BIGINT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    context    TEXT NOT NULL DEFAULT '',
    confidence SMALLINT NOT NULL DEFAULT 60 CHECK (confidence BETWEEN 0 AND 100),
    PRIMARY KEY (report_id, node_id)
);
CREATE INDEX idx_report_nodes_node ON report_nodes (node_id);

CREATE TABLE node_sightings (
    node_id       BIGINT   NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    source_id     SMALLINT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    count         INTEGER NOT NULL DEFAULT 1 CHECK (count > 0),
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    reference_url TEXT,
    PRIMARY KEY (node_id, source_id)
);

-- =========================================================================
-- QUOTA - enforced, not decorative
-- =========================================================================
CREATE TABLE source_quota_usage (
    source_id  SMALLINT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    window_start TIMESTAMPTZ NOT NULL,
    window_kind  TEXT NOT NULL CHECK (window_kind IN ('minute', 'day')),
    request_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (source_id, window_kind, window_start)
);
COMMENT ON TABLE source_quota_usage IS
    'VirusTotal''s free tier is 4 requests/minute and 500/day. A 50-row '
    'batch silently exhausts it; the pipeline checks this table first.';
