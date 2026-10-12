-- 014 - retro-hunt (ADR 0033): an analyst pastes a log, the indicators in it are matched against
-- the database, and the hunt is kept as a job of its own kind. Nothing is sent to any source.
--
-- One job per hunt (kind 'hunt'); one job_targets row per indicator from the log that the database
-- already knows (status 'match', node_id set, note = the lines it was on). Indicators the database
-- does not know are not stored: they are returned to the analyst, who may send them to a batch.
ALTER TABLE jobs DROP CONSTRAINT jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check
    CHECK (kind IN ('lookup', 'batch', 'feed', 'scheduled', 'hunt'));
