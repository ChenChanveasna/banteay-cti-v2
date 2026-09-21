-- 004 - typed facts for CVEs (feed adapters: CISA KEV, NVD).
--
-- Same reasoning as ip_facts / domain_facts / file_facts (docs/02-schema.md fix 2): keeping a CVE's
-- CVSS score, its KEV due date or its CWEs inside one JSON blob makes "every KEV entry due this
-- month" and "CVSS >= 9 and known-ransomware" unanswerable. One row per CVE node, merged across
-- sources (KEV supplies the kev_* columns, NVD the CVSS/CWE/dates), each field attributed.
CREATE TABLE cve_facts (
    node_id             BIGINT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    description         TEXT,
    published_at        TIMESTAMPTZ,
    modified_at         TIMESTAMPTZ,
    vuln_status         TEXT,
    cvss_v31_score      NUMERIC(3,1) CHECK (cvss_v31_score BETWEEN 0 AND 10),
    cvss_v31_vector     TEXT,
    cvss_v31_severity   TEXT CHECK (cvss_v31_severity IN ('NONE','LOW','MEDIUM','HIGH','CRITICAL')),
    cvss_v2_score       NUMERIC(3,1) CHECK (cvss_v2_score BETWEEN 0 AND 10),
    cwe_ids             TEXT[] NOT NULL DEFAULT '{}',
    reference_count     INTEGER CHECK (reference_count >= 0),
    -- Only ever TRUE: an NVD answer that mentions no KEV entry does not prove the CVE is not in KEV.
    in_kev              BOOLEAN,
    kev_date_added      DATE,
    kev_due_date        DATE,
    kev_ransomware_use  TEXT CHECK (kev_ransomware_use IN ('Known','Unknown')),
    kev_required_action TEXT,
    vendor              TEXT,
    product             TEXT,
    field_sources       JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_cve_kev_due   ON cve_facts (kev_due_date) WHERE in_kev;
CREATE INDEX idx_cve_cvss      ON cve_facts (cvss_v31_score DESC NULLS LAST);
CREATE INDEX idx_cve_ransom    ON cve_facts (node_id) WHERE kev_ransomware_use = 'Known';
CREATE INDEX idx_cve_vendor    ON cve_facts (vendor, product) WHERE vendor IS NOT NULL;
