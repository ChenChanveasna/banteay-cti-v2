-- 005 - where each on-demand relationship group stands, per indicator and source.
--
-- `expand()` fetches one page of a group (VirusTotal "communicating files", OTX "passive DNS") when an
-- analyst asks. The page says "66 in total" and hands back a cursor for the next page - and until now
-- both were thrown away after the request, so a later view could not show "10 of 66 - load more",
-- and "load more" had nothing to continue from. One row per (node, source, group):
--   total / fetched / pages   what the source says exists, and how much of it we have stored
--   next_cursor               where "load more" continues (NULL: nothing more)
--   last_status / last_summary the last attempt, success or not (a failed "load more" keeps the cursor)
-- A `no_key` attempt is never stored (it describes our configuration, not the data - ADR 0003).
CREATE TABLE relation_expansions (
    node_id          BIGINT   NOT NULL REFERENCES nodes(id)   ON DELETE CASCADE,
    source_id        SMALLINT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    group_name       TEXT     NOT NULL CHECK (group_name ~ '^[a-z][a-z0-9_]{0,63}$'),
    total            INTEGER  CHECK (total IS NULL OR total >= 0),
    fetched          INTEGER  NOT NULL DEFAULT 0 CHECK (fetched >= 0),
    pages            INTEGER  NOT NULL DEFAULT 0 CHECK (pages >= 0),
    next_cursor      TEXT     CHECK (next_cursor IS NULL OR length(next_cursor) BETWEEN 1 AND 4096),
    last_status      observation_status_t NOT NULL CHECK (last_status <> 'no_key'),
    last_summary     TEXT     NOT NULL DEFAULT '',
    last_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_success_at  TIMESTAMPTZ,
    PRIMARY KEY (node_id, source_id, group_name)
);
COMMENT ON TABLE relation_expansions IS
    'Per (node, source, relationship group): total, fetched so far, and the cursor "load more" '
    'continues from. Written only by repository.expansions.';
