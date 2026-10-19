-- 016 - full-text search over a report's whole stored text, for the AI summary's passages (ADR 0044).
--
-- The index from 001 covers title + summary only, and the summary is a <= 500-char lead: the body of a
-- Talos or CISA post (up to 8000 chars in `excerpt`) was not searchable. Searching it without an index
-- took ~230 ms over 638 reports with text [measured 2026-10-18] and grows with every feed run.
-- Generated, like nodes.search_vector: PostgreSQL keeps it current on every write, so no code has to.
-- Weights: a word in the title counts more than one in the lead, which counts more than one in the body.
--
-- The 'simple' configuration (lowercase, no stemming, no stopwords), not 'english': what is searched
-- for is names. Measured over 1,087 ATT&CK / actor / ransomware names: same recall as a word-boundary
-- match (253 of 254 hits), but 'english' also matched 232 reports a name does not appear in
-- ("Responder" -> respond, "Domains" -> domain; "down_new" lost the stopword "down" and became "new").
ALTER TABLE intel_reports ADD COLUMN search_vector TSVECTOR GENERATED ALWAYS AS (
    setweight(to_tsvector('simple', title), 'A')
    || setweight(to_tsvector('simple', summary), 'B')
    || setweight(to_tsvector('simple', excerpt), 'C')
) STORED;
CREATE INDEX idx_report_search_vector ON intel_reports USING GIN (search_vector);

COMMENT ON COLUMN intel_reports.search_vector IS
    'Generated: title (A) + summary (B) + excerpt (C), simple config (names: no stemming). '
    'Read by the AI summary''s passage search (ADR 0044).';
