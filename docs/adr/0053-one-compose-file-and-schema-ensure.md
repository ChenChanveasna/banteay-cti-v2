# ADR 0053 — One compose file runs everything; the api checks the schema on every start

Status: accepted (2026-11-08) · no migration

## Context

The stack was meant to run on an EC2 host. Two things stood in the way: `api` and `ui` sat behind the compose
profile `app`, so a plain `docker compose up` started only the database and Tor (the Makefile was needed to pass
`--profile app`); and the container start only ran `migrate`, which cannot say "this database is not the one this
code expects". It stopped on an edited migration, but a table dropped by hand, a database built by hand, or a
database from newer code went unnoticed or failed in an obscure way. The image had in fact gone stale this way: an
old `api` image restarted in a loop because its bundled `018` differed from the one recorded in the database.

## Decision

1. **`docker compose up -d --build` starts db, tor, api and ui.** The `app` profile is gone. The Makefile stays as
   a convenience for the development loop (`make db-up`, `make serve`, `make ui`), but nothing on a server needs
   it; `docker-compose.yml` says how to create the first admin (`docker compose exec api banteay user create`).
2. **The api entrypoint runs `python -m banteay.db.migrate --ensure`** (`migrate.ensure_schema`), under a
   PostgreSQL advisory lock so two containers starting together take turns:
   * empty database: every migration is applied;
   * matching database: only pending migrations are applied (none, usually). **No existing table is touched or
     dropped, and no row is read or written.**
   * differing database: it is a mismatch when (a) `schema_migrations` records a migration the code lacks or one
     whose file has since been edited, (b) the migrations cannot be applied (tables exist with no record), or
     (c) after migrating, a table or column that `models.py` mirrors is missing. Extra tables are not a mismatch.
3. **What a mismatch does is `BANTEAY_DB_ON_MISMATCH`**, default **`fail`**: the container stops with every reason
   in its log and touches nothing. `reset` drops the `public` schema and rebuilds it from the migrations, then
   re-checks (a second mismatch after a rebuild still stops it). Dropping is therefore an explicit switch, not the
   default: on a server holding real data a wrongly edited migration or a bad deploy would otherwise erase
   everything at the next restart, irreversibly. `reset` is for demos and throw-away servers.
4. **No host port for `ui` or `api`** (amended the same day): the server is reached through a Cloudflare tunnel
   running in the compose network, which targets `http://ui:80` by Docker DNS (`ui` serves the frontend and
   forwards `/api` to `api:8000`, one origin, so no CORS setting is needed). Cloudflare terminates TLS and no
   security-group port is opened. `BANTEAY_UI_PORT` / `BANTEAY_UI_BIND` are gone; only the database is published
   (127.0.0.1). To view the UI from the host, add a `ports:` line to `ui`. `POSTGRES_PASSWORD` (default the
   development one) is read when the volume is first created and also written into the api's connection string, so
   it must be URL-safe.
   The tunnel is the `tunnel` service in the same file (profile `tunnel`, token from `.env` as `CLOUDFLARE_TUNNEL_TOKEN`,
   switched on with `COMPOSE_PROFILES=tunnel`); it is not on the external `proxy` network a separate tunnel file would use.
   All four services share one explicitly declared bridge network, `banteay-net` (not compose's unnamed default),
   so the tunnel container can join it, from this file or another project as an external network, and use the
   service names as DNS: `http://ui:80`, `http://api:8000`.
   Known gap: the API's audit log records the `ui` container's address, not the visitor's (`CF-Connecting-IP`
   is not trusted; ADR 0048, ADR 0017).

## Consequences

* Measured 2026-11-08 in a separate compose project: a fresh `up` built all 18 migrations and served; a restart said
  "nothing to apply" and kept a row in an extra table; with `alert_chats` dropped and mode `fail` the api looped on
  "table alert_chats is missing" with the data untouched; with `reset` it rebuilt and came healthy, and the extra
  table was gone. `tests/integrity/test_ensure_schema.py` covers the same cases against scratch databases.
* In `fail` mode a mismatch makes the api restart in a loop (`restart: unless-stopped`) printing the reason; fix the
  cause, or set `reset`. Nothing is served meanwhile.
* The structure check compares table and column *names*, not types or constraints; the checksums cover the SQL.
* Not built: a backup before `reset` (take a `pg_dump` first if the data matters), TLS (the Cloudflare tunnel terminates it), a managed database password, or a migration lock for `make migrate` run by hand.

## Addendum (2026-11-13) — ATT&CK is loaded on the first start

The api entrypoint runs `banteay attack seed --if-empty` after the schema check, so a fresh install has the shipped
MITRE ATT&CK extract (`data/attack`, ADR 0015) without a manual `banteay attack seed`. A database that already has
ATT&CK is left alone (no reload, no write). `BANTEAY_ATTACK_SEED=off` skips it; a seed failure is logged and does not
stop the api, because it is reference data and the command can be rerun. Measured in a scratch database: first run
1,713 objects and 17,139 uses written, second run "already loaded; nothing to do". The demo instance is unaffected
(`seed showcase` treats ATT&CK as reference data, not real data).
