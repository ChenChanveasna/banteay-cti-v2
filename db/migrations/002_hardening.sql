-- 002 - fixes found by fuzzing on 2026-09-20 (see CLAUDE.md "Known defects").

-- #10  ASNs are 32-bit *unsigned* (up to 4294967295; 4200000000+ is the
--      private-use range). INTEGER tops out at 2147483647, so a valid ASN
--      raised "integer out of range". BIGINT holds the whole range; the CHECK
--      keeps it honest.
ALTER TABLE ip_facts ALTER COLUMN asn TYPE BIGINT;
ALTER TABLE ip_facts
    ADD CONSTRAINT ip_facts_asn_range CHECK (asn IS NULL OR asn BETWEEN 0 AND 4294967295);

-- #17  An edge asserted by two sources used to record only the first one:
--      uq_relationship has no source_id and the conflict update never touched
--      relationships.source_id. relationships.source_id stays as "first source
--      to assert it"; this table holds EVERY source that has asserted it.
CREATE TABLE relationship_sources (
    relationship_id BIGINT   NOT NULL REFERENCES relationships(id) ON DELETE CASCADE,
    source_id       SMALLINT NOT NULL REFERENCES sources(id)       ON DELETE CASCADE,
    first_seen      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (relationship_id, source_id)
);
CREATE INDEX idx_relsrc_source ON relationship_sources (source_id);

-- Backfill: every existing edge already names one source.
INSERT INTO relationship_sources (relationship_id, source_id, first_seen, last_seen)
SELECT id, source_id, first_seen, last_seen FROM relationships WHERE source_id IS NOT NULL;

-- rel_type was free TEXT, so 'resolves-to' and 'Resolves-To' were two edges. The
-- vocabulary lives in banteay.indicators.types.RelType; the database only
-- guarantees the *shape* (lowercase kebab-case), the application the membership.
ALTER TABLE relationships
    ADD CONSTRAINT rel_type_shape CHECK (rel_type ~ '^[a-z][a-z0-9]*(-[a-z0-9]+)*$');
