-- 007 - every search a user made, for the History screen (ADR 0017).
--
-- A lookup served from the database leaves no other trace (no job, no audit entry: reads are not
-- audited), so "my recent searches" needs its own record. One row per /lookup call, written by the
-- API; deleted with the account.
CREATE TABLE search_history (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    query       TEXT NOT NULL CHECK (length(query) <= 4096),
    lookup_key  TEXT,
    status      TEXT NOT NULL,
    verdict     TEXT,
    at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_search_history_user ON search_history (user_id, at DESC);
COMMENT ON TABLE search_history IS 'One row per /lookup call, per user. Written only by repository.users.';
