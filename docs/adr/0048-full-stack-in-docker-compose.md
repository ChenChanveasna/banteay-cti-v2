# ADR 0048 — The whole stack in Docker Compose, one container per part

Status: accepted (2026-10-24) · no migration · branch `feature/docker-compose-stack`

## Context

Until now only PostgreSQL (and, optionally, Tor: ADR 0045) ran in Docker. The backend and frontend ran as
local processes with autoreload, which is the edit-save-test loop this project is built around. Running it
anywhere else, or giving it to someone without Python and Node, meant installing both and four commands.

## Decision

1. **Four services, each in its own container, no combined image**: `db` (PostgreSQL + pgvector), `tor`
   (`dperson/torproxy`), `api` (the backend) and `ui` (the frontend). `api` and `ui` are under the compose
   profile `app`, so `make db-up` and `make tor-up` start exactly what they started before and the local-process
   workflow is unchanged. `make up` (= `docker compose --profile app up -d --build`) starts all four.
2. **`api`** (`docker/api/Dockerfile`, `python:3.13-alpine`, see the addendum of 2026-11-15): editable install under `/app`, because the code finds
   `db/migrations`, `data/` and `.env` relative to its source tree (`config.REPO_ROOT`); a copy into
   site-packages would break all three. It runs as a non-root user. The entrypoint applies pending migrations
   and then runs `banteay serve --host 0.0.0.0`; a migration that fails stops the container, so a broken schema is
   never served. It starts only after `db` reports healthy.
3. **`ui`** (`docker/ui/Dockerfile`): built with Node (`npm ci`, `npm run build`: type-check then Vite), served by
   nginx. nginx also forwards `/api/` to `http://api:8000`, so the browser sees one origin (no CORS) and `api` is
   not published at all; its docs are at `/api/docs` through the proxy. Proxy timeouts are 120 s (a first lookup
   waits up to 45 s, a dark-web search up to about a minute); the body limit is 3 MB (a retro-hunt log is up to
   2 MB). Hashed assets are cached for a year, `index.html` never. Every other path falls back to `index.html`
   (client-side routes). nginx sends `X-Content-Type-Options`, `X-Frame-Options: DENY` and
   `Referrer-Policy: no-referrer`, repeated in each location that sets its own `add_header`, because an
   `add_header` inside a location replaces the server-level ones (found when the first build sent none of them).
4. **Configuration**: `.env` is passed to `api` as `env_file` (optional), never copied into an image
   (`.dockerignore`). The database and Tor addresses are set in `docker-compose.yml` and override `.env`, so one
   `.env` serves both workflows (`127.0.0.1:5433` for local processes, `db:5432` and `tor:9050` in containers).
5. **Ports**: `ui` on `127.0.0.1:8080` (`BANTEAY_UI_PORT`), not 8000 or 5173, so both workflows can run at once.
   Everything is bound to `127.0.0.1`. The database keeps its published port, and both workflows share its volume.
6. **Make targets**: `up`, `down` (keeps the data), `logs`, `admin` (creates an account inside `api`).

## Consequences

* Measured 2026-10-24 on a clean build: both images built; all four containers healthy; `/` and a client-side
  route answer 200; `/api/v1/health` through nginx reports the database ok; `/api/v1/darkweb/status` without a
  login is 401 (the proxy reaches the API and authentication still applies); the `api` container reaches the `tor`
  container (`is_tor` true) and runs as a non-root user.
* **The audit log records the `ui` container's address**, not the browser's. The API deliberately does not trust
  `X-Forwarded-For` (ADR 0017: nothing sat in front of it, and a caller could otherwise write any address into
  the log), and this ADR does not change that. Fixing it means trusting exactly the nginx container and nothing
  else, which is its own decision.
* `BANTEAY_SECRET_KEY` unset still means a random key per start, so each `api` restart signs everyone out;
  set it in `.env`.
* Not built: hot reload in containers (the local-process workflow is that), TLS (nginx listens on plain HTTP on
  localhost), a production database password, pinned image digests, or a separate scheduler container (the feed
  scheduler runs inside `api`, as it does locally; several servers are safe because a tick holds a lock).

## Addendum (2026-11-15): Alpine base images

* **`api` moves from `python:3.12-slim` (Debian) to `python:3.13-alpine`**; `ui` already built with `node:24-alpine` and served with nginx on Alpine, so
  the `ui` change is only the nginx tag, `1.29-alpine` (a branch that is no longer updated) to **`1.30-alpine`** (nginx's stable series; the floating
  `nginx:alpine` is the 1.31 mainline). Node stays on 24, the long-term-support line; 25 is a short-lived "current" release. The database image is unchanged.
* **Why it is safe:** every backend dependency (psycopg2-binary, bcrypt, pydantic-core, simplejson, stix2...) installs from a ready-made musl wheel, so there is
  no compiler or build stage. The entrypoint is POSIX `sh` (busybox). The non-root user is made with `adduser -S -H -D` instead of `useradd`.
* **Measured 2026-11-15:** `api` 303 MB -> 190 MB; `ui` unchanged at about 97 MB. The full test suite was run **on Alpine** (Python 3.13, musl) against the test database.
  A copy of the new `api` booted next to the live one (scheduler off): migrations a no-op, `/api/v1/health` reports the database ok, `/api/docs` 200, a lookup without a
  token 401; inside it bcrypt, the database driver, outbound DNS and TLS (GitHub, Google News), the internal `searxng` name, the open-web search and both
  exports all worked.
* **Cost:** musl is not glibc. A future dependency that ships only glibc (manylinux) wheels would need a build stage with a compiler, or a return to a Debian base.
  Rolling back is one tag: the previous images were kept as `banteay-api:pre-alpine` and `banteay-ui:pre-alpine`.
