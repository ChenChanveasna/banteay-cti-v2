-- 006 - who may use the API, and a record of what they did with it (Step 5, ADR 0017).
--
-- Banteay is an internal tool: there is no public sign-up. An admin creates each account (or the
-- first admin is created from the CLI: `banteay user create`), the new user must change the
-- password given to them before doing anything else, and an admin can disable an account.
--
-- users
--   role                  one of three fixed roles; what each may do is in banteay.api.security
--                         (a table of role -> permission grants was v1's design and nobody ever
--                         edited it: three roles in code are easier to review and to test)
--   password_hash         bcrypt of a SHA-256 pre-hash (bcrypt alone silently ignores bytes 73+)
--   token_version         part of every access token; bumping it revokes every token issued so far
--                         (password change, disabling the account, a role change)
--   failed_logins / locked_until   brute-force lockout, per account
--
-- audit_log is append-only: who did what, from which address, and what happened. It records
-- actions that spend quota or change state (a lookup that queried sources, an expansion, a batch,
-- a feed run, account changes, logins), not every read.
CREATE TABLE users (
    id                    BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username              TEXT NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9._-]{2,31}$'),
    display_name          TEXT NOT NULL DEFAULT '' CHECK (length(display_name) <= 100),
    email                 TEXT CHECK (email IS NULL OR (length(email) <= 254 AND email ~ '^[^@[:space:]]+@[^@[:space:]]+$')),
    role                  TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    password_hash         TEXT NOT NULL CHECK (password_hash ~ '^\$2[aby]\$[0-9]{2}\$'),  -- bcrypt, never clear text
    is_active             BOOLEAN NOT NULL DEFAULT true,
    must_change_password  BOOLEAN NOT NULL DEFAULT true,
    token_version         INTEGER NOT NULL DEFAULT 0 CHECK (token_version >= 0),
    failed_logins         INTEGER NOT NULL DEFAULT 0 CHECK (failed_logins >= 0),
    locked_until          TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at         TIMESTAMPTZ,
    password_changed_at   TIMESTAMPTZ
);
CREATE UNIQUE INDEX uq_users_username ON users (username);
CREATE UNIQUE INDEX uq_users_email ON users (lower(email)) WHERE email IS NOT NULL;
COMMENT ON TABLE users IS
    'API accounts. Created by an admin (no self-registration). Written only by repository.users.';

CREATE TABLE audit_log (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_id     BIGINT REFERENCES users(id) ON DELETE SET NULL,
    username    TEXT NOT NULL DEFAULT '',          -- kept when the account is later deleted
    action      TEXT NOT NULL CHECK (action ~ '^[a-z][a-z0-9_.]{1,63}$'),
    target      TEXT NOT NULL DEFAULT '' CHECK (length(target) <= 512),
    outcome     TEXT NOT NULL DEFAULT 'ok' CHECK (outcome IN ('ok', 'denied', 'failed')),
    client_ip   INET,
    detail      JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX idx_audit_at ON audit_log (at DESC);
CREATE INDEX idx_audit_user ON audit_log (user_id, at DESC);
COMMENT ON TABLE audit_log IS
    'Append-only record of state-changing and quota-spending API actions. Written only by repository.users.';
