-- 010 - what the team's own analysts say about an indicator (ADR 0025): a verdict with a reason,
-- free-text notes, and tags. Written only by repository.annotations; every write is also audited.
--
-- A source's answer is never edited by any of this. When VirusTotal wrongly flags our own domain,
-- its answer stays exactly as it was (append-only, ADR 0005) and the analyst's verdict sits beside
-- it, shown first, with who decided and why.
--
-- analyst_verdicts is append-only too: changing your mind adds a row, so the history of who said
-- what and when is kept. The CURRENT verdict is the newest row for the node; a row whose verdict is
-- NULL withdraws it (back to "no analyst verdict"). One verdict per indicator for the whole team,
-- not one per analyst: the question it answers is "has someone here already decided this?".
CREATE TABLE analyst_verdicts (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    node_id     BIGINT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    verdict     TEXT CHECK (verdict IN ('malicious', 'suspicious', 'benign')),   -- NULL = withdrawn
    reason      TEXT NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 2000),
    user_id     BIGINT REFERENCES users(id) ON DELETE SET NULL,
    username    TEXT NOT NULL DEFAULT '',          -- kept when the account is later deleted
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_analyst_verdicts_node ON analyst_verdicts (node_id, created_at DESC, id DESC);
COMMENT ON TABLE analyst_verdicts IS
    'Append-only analyst verdicts; the newest row per node is current, NULL verdict = withdrawn (ADR 0025).';

CREATE TABLE analyst_notes (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    node_id     BIGINT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    body        TEXT NOT NULL CHECK (length(btrim(body)) BETWEEN 1 AND 5000),
    user_id     BIGINT REFERENCES users(id) ON DELETE SET NULL,
    username    TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_analyst_notes_node ON analyst_notes (node_id, created_at DESC);
COMMENT ON TABLE analyst_notes IS
    'Free-text notes for colleagues. Untrusted text: never sent to a third party (ADR 0025).';

-- A tag is a short lowercase label (`phishing-campaign-sept`, `fp:own-infra`) shared by the team.
CREATE TABLE node_tags (
    node_id     BIGINT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    tag         TEXT NOT NULL CHECK (tag ~ '^[a-z0-9][a-z0-9:._-]{0,49}$'),
    user_id     BIGINT REFERENCES users(id) ON DELETE SET NULL,
    username    TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (node_id, tag)
);
CREATE INDEX idx_node_tags_tag ON node_tags (tag);
COMMENT ON TABLE node_tags IS 'Team labels on indicators and entities (ADR 0025).';
