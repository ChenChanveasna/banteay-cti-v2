-- 011 - FIRST EPSS on cve_facts (ADR 0026): the probability that a CVE is exploited in the next 30
-- days, its percentile among all CVEs, and the day FIRST scored it.
--
-- Beside CVSS (how bad) and KEV (already exploited), never folded into either: a KEV entry can have
-- a low EPSS, and showing both is the point. Re-scored daily, so the row holds the latest score only;
-- field_sources says when it was written.
--
-- DOUBLE PRECISION, not NUMERIC: the merge compares the stored value with the incoming float, and a
-- NUMERIC comes back as a Decimal that never equals the float, so every daily run would "change" it.
ALTER TABLE cve_facts
    ADD COLUMN epss_score      DOUBLE PRECISION CHECK (epss_score BETWEEN 0 AND 1),
    ADD COLUMN epss_percentile DOUBLE PRECISION CHECK (epss_percentile BETWEEN 0 AND 1),
    ADD COLUMN epss_date       DATE;
CREATE INDEX idx_cve_epss ON cve_facts (epss_score DESC NULLS LAST);
