-- 009 - scheduled searches (ADR 0022): a saved query run again on an interval, each run diffed
-- against the one before so the analyst sees what is NEW.
--
-- A run is an ordinary `jobs` row (kind = 'scheduled', allowed since 001; parameters.schedule_id
-- says whose run it is), so it has events, a status and a duration like every other job. What a run
-- found is `scheduled_run_hits`: one row per thing it returned. A hit is an indicator/entity node or
-- an intel report, so `ref_id` points into one of two tables and has no foreign key; `label` and
-- `detail` keep what was true at run time, which is what a diff compares.
CREATE TABLE scheduled_searches (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name           TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    query          TEXT NOT NULL CHECK (length(query) BETWEEN 1 AND 4096),
    every_seconds  INTEGER NOT NULL CHECK (every_seconds BETWEEN 3600 AND 2592000),   -- 1 hour .. 30 days
    refresh        BOOLEAN NOT NULL DEFAULT true,     -- re-ask the sources each run (spends quota)
    is_active      BOOLEAN NOT NULL DEFAULT true,
    created_by     BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    next_run_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_scheduled_searches_due ON scheduled_searches (next_run_at) WHERE is_active;
COMMENT ON TABLE scheduled_searches IS
    'A saved query re-run every every_seconds by the scheduler in banteay serve (ADR 0022). Runs are jobs of kind scheduled.';

CREATE TABLE scheduled_run_hits (
    job_id   BIGINT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    kind     TEXT NOT NULL CHECK (kind IN ('node', 'report')),
    ref_id   BIGINT NOT NULL,              -- nodes.id or intel_reports.id, by kind
    label    TEXT NOT NULL,
    detail   JSONB NOT NULL DEFAULT '{}'::jsonb,   -- type, verdict, score, lookup_key, url... at run time
    is_new   BOOLEAN NOT NULL DEFAULT false,       -- not in the previous completed run (never on a first run)
    PRIMARY KEY (job_id, kind, ref_id)
);
COMMENT ON TABLE scheduled_run_hits IS
    'What one scheduled run returned. Diffed against the previous completed run of the same schedule.';

CREATE INDEX idx_jobs_scheduled ON jobs (((parameters ->> 'schedule_id')::bigint), started_at DESC)
    WHERE kind = 'scheduled';
