-- 017 - dark-web search through Tor (ADR 0045).
--
-- A dark-web hit is a MENTION - a title and an .onion link an engine returned for a query. It is not
-- an observation of an indicator, so it does not go in source_observations: that table feeds the facts,
-- the graph, the verdict, the STIX export and the AI summary, and an unverified link must reach none
-- of them. Two small tables instead:
--
--   darkweb_searches  one row per query that Tor really answered (who asked, when, which engines
--                     answered, how many hits the content filter withheld);
--   darkweb_hits      the links one search found; a link several engines returned is one row.
--
-- A search in which no engine answered (Tor down, the proxy unreachable) describes OUR setup, not the
-- query, so it is never stored (ADR 0003): "nothing found" and "could not look" stay different things.
--
-- The `darkweb` source row itself (Admin -> Sources) is the admin's master switch, off until switched on.
-- Written only by repository/darkweb.py (ADR 0001).
CREATE TABLE darkweb_searches (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    query_text     TEXT NOT NULL CHECK (length(query_text) BETWEEN 1 AND 200),
    -- 'domain:facaai3.com' for an observable, 'keyword:shinyhunters' for a name: the freshness lookup
    query_key      TEXT NOT NULL CHECK (length(query_key) <= 300),
    query_type     TEXT NOT NULL,
    -- the observable this was asked about, when it is already in the graph (NULL for a keyword)
    node_id        BIGINT REFERENCES nodes(id) ON DELETE SET NULL,
    searched_by    BIGINT REFERENCES users(id) ON DELETE SET NULL,
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    duration_ms    INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    status         TEXT NOT NULL CHECK (status IN ('ok', 'partial')),   -- partial: some engines did not answer
    engines_asked  SMALLINT NOT NULL CHECK (engines_asked > 0),
    engines_ok     SMALLINT NOT NULL CHECK (engines_ok > 0 AND engines_ok <= engines_asked),
    hit_count      INTEGER NOT NULL DEFAULT 0 CHECK (hit_count >= 0),
    hits_withheld  INTEGER NOT NULL DEFAULT 0 CHECK (hits_withheld >= 0),
    engine_report  JSONB NOT NULL DEFAULT '[]'::jsonb
);
CREATE INDEX idx_darkweb_searches_key  ON darkweb_searches (query_key, started_at DESC);
CREATE INDEX idx_darkweb_searches_node ON darkweb_searches (node_id) WHERE node_id IS NOT NULL;

CREATE TABLE darkweb_hits (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    search_id   BIGINT NOT NULL REFERENCES darkweb_searches(id) ON DELETE CASCADE,
    url         TEXT NOT NULL CHECK (length(url) BETWEEN 1 AND 2048),
    url_key     TEXT NOT NULL,                     -- sha256 of the canonical url: the dedupe key
    host        TEXT NOT NULL,
    is_onion    BOOLEAN NOT NULL,
    title       TEXT NOT NULL CHECK (length(title) <= 500),
    engines     TEXT[] NOT NULL CHECK (cardinality(engines) > 0),
    position    SMALLINT NOT NULL,                 -- 0 = first
    UNIQUE (search_id, url_key)
);
CREATE INDEX idx_darkweb_hits_search ON darkweb_hits (search_id, position);

COMMENT ON TABLE darkweb_searches IS 'One row per query Tor answered (ADR 0045). Never stored when no engine answered. Written only by repository.darkweb.';
COMMENT ON TABLE darkweb_hits IS 'Links a dark-web engine returned: unverified mentions, never observations (ADR 0045).';
