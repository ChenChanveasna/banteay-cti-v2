-- 018 - dark-web result descriptions (ADR 0049).
--
-- Each engine shows a description under a result: the page's text around the query. Without it a result is a
-- title and an .onion address, and nobody can tell whether the page mentions what was searched (measured
-- 2026-10-25: for facaai3.com Ahmia listed 40 pages, none of which mention it). The description is what the
-- match (exact / partial / none) is decided on, and what the analyst reads. Untrusted text: the content filter
-- reads it like the title, and it is shown as plain text. Hits stored before this migration have none ('').
ALTER TABLE darkweb_hits
    ADD COLUMN snippet TEXT NOT NULL DEFAULT '' CHECK (length(snippet) <= 600);

COMMENT ON COLUMN darkweb_hits.snippet IS
    'The engine''s description of the page (ADR 0049). Untrusted; content-filtered; shown as plain text.';
