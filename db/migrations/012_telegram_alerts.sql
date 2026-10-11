-- 012 - Telegram alerts from scheduled searches (ADR 0028).
--
-- `notify`: a scheduled search whose runs may send a message to the team's Telegram chat. Only an
-- admin may switch it on (sending data to a third party is an admin decision; enforced by the API).
--
-- `alert_chats`: the Telegram groups the bot has been added to. Nobody types a chat id: the bot reads
-- its updates (getUpdates) and records each group it joins or leaves. The FIRST group becomes the team
-- chat (`active`); any later group is only a `candidate` until an admin chooses it, so somebody who adds
-- the bot to their own group cannot quietly redirect the alerts. A group the bot left is kept (`left`),
-- so the history of where alerts went stays readable.
ALTER TABLE scheduled_searches ADD COLUMN notify BOOLEAN NOT NULL DEFAULT false;
COMMENT ON COLUMN scheduled_searches.notify IS
    'Send a Telegram alert when a run finds something that matters (ADR 0028). Admins only.';

CREATE TABLE alert_chats (
    chat_id     BIGINT PRIMARY KEY,                -- Telegram chat id (groups are negative)
    title       TEXT NOT NULL DEFAULT '' CHECK (length(title) <= 256),
    chat_type   TEXT NOT NULL CHECK (chat_type IN ('group', 'supergroup')),
    state       TEXT NOT NULL CHECK (state IN ('active', 'candidate', 'left')),
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- one team chat at most
CREATE UNIQUE INDEX uq_alert_chats_one_active ON alert_chats ((true)) WHERE state = 'active';
COMMENT ON TABLE alert_chats IS
    'Telegram groups the alert bot is in, discovered from its updates (ADR 0028). At most one is active.';
