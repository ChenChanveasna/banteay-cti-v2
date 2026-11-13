# RUN.md

How to install and run Banteay CTI locally. There are two ways, and they share one database:

* **Everything in containers** (database, Tor, backend, frontend, each its own container): see
  [Everything in Docker](#everything-in-docker) below. Needs only Docker.
* **The development loop**: PostgreSQL (and, optionally, Tor) in containers, the backend and the frontend as local
  processes with autoreload. The rest of this file.

| Part | Runs as | Where | Address |
|---|---|---|---|
| PostgreSQL 18 + pgvector | Docker container | `docker-compose.yml` (repo root) | `127.0.0.1:5433` |
| Tor proxy (optional, dark-web search) | Docker container | `docker-compose.yml` | `127.0.0.1:9055` (SOCKS5) |
| Backend (FastAPI) | local process in `.venv` | `src/banteay/` | `http://127.0.0.1:8000` (docs at `/api/docs`) |
| Frontend (React + Vite) | local process (Node) | `frontend/` | `http://localhost:5173` |

The UI dev server proxies `/api` to the backend, so start the backend first.

## Everything in Docker

Four separate containers, one per part (ADR 0048). Needs Docker with the Compose plugin and nothing else: no
Python, no Node.

| Container | What | Address |
|---|---|---|
| `db` | PostgreSQL 18 + pgvector | `127.0.0.1:5433` |
| `tor` | Tor SOCKS proxy (built from Alpine `tor`, ADR 0050) | `127.0.0.1:9055` |
| `api` | the backend (applies migrations, then serves) | not published; reached by `ui` as `http://api:8000` |
| `ui` | the frontend, built and served by nginx, which forwards `/api` to `api` | `http://ui:80` inside the compose network only (no host port) |

```bash
cp .env.example .env      # optional: API keys, BANTEAY_SECRET_KEY (never copied into an image); see docs/04-environment.md
docker compose up -d --build                          # builds the api and ui images, starts all four
docker compose exec api banteay user create alice --role admin   # first admin account, asks for a password
```

`make up` / `make admin ADMIN_NAME=alice` do the same; the Makefile is only a shortcut, and a server needs just
`docker compose`.

Nothing is published on the host except the database. Every service is on one explicit bridge network, `banteay-net` (declared in `docker-compose.yml`). The `tunnel` service
(`cloudflared`; set `CLOUDFLARE_TUNNEL_TOKEN` and `COMPOSE_PROFILES=tunnel` in `.env`) joins that network, and the
tunnel's public hostname in the Cloudflare dashboard points at `http://ui:80` (a tunnel in another compose project
works too, with `networks: {banteay: {external: true, name: banteay-net}}`); the API docs are then at `/api/docs` on your tunnel hostname. To look at it
from the machine itself, add `ports: ["127.0.0.1:8080:80"]` to the `ui` service.

```bash
docker compose logs -f api ui            # follow api and ui   (make logs)
docker compose stop                      # stop all four, keeping the database   (make down)
docker compose up -d --build api         # rebuild one service after changing its code
```

* **The database is checked on every start of `api`** (ADR 0053): an empty one is built from `db/migrations`, a
  matching one only gets pending migrations (existing tables and rows are never touched), and one that differs
  (a table dropped, tables with no migration record, an edited or unknown migration) stops the container and
  lists why. `BANTEAY_DB_ON_MISMATCH=reset` in `.env` drops everything and rebuilds instead (destroys all data;
  for demos). Default is `fail`.
* **On a server (EC2)**: in `.env` set `POSTGRES_PASSWORD` (before the first start; letters, digits, `- _ .`),
  `BANTEAY_SECRET_KEY`, your API keys, and `BANTEAY_PUBLIC_URL` (your tunnel hostname, for Telegram links). No
  security-group port is needed: `ui` and `api` publish nothing, a Cloudflare tunnel in the compose network reaches
  `http://ui:80` by its Docker DNS name and Cloudflare terminates TLS. Point the tunnel at `ui`, not `api:8000`:
  `ui` is what serves the frontend and forwards `/api` to `api:8000`; `api` alone has no UI.
* **MITRE ATT&CK data loads itself**: the first start of `api` loads the shipped extract (`data/attack`, ~20 s) so name search,
  the ATT&CK matrix and the graph work on a fresh install; later starts see it and skip. `BANTEAY_ATTACK_SEED=off` in `.env`
  turns it off; `banteay attack seed` / `banteay attack status` do it or check it by hand.
* **Demo data**: `docker compose exec api banteay seed demo` (`make seed`) writes a small synthetic corpus so a new or
  reset database has something to search: try `Krybit ransomware` and `Microsoft outage` (ADR 0054). Everything is
  labelled `[DEMO]`, nothing is sent anywhere, real data is never changed, and a second run does nothing.
* **Demo instance** (ADR 0055): a large invented corpus for showing the product, on its **own database** so it never sits
  beside real intelligence. Nothing on its screens says "demo"; the rows stay flagged `is_synthetic` underneath.
  ```bash
  make demo-up                     # creates banteay_demo, starts api-demo + ui-demo (http://127.0.0.1:8081)
  make demo-seed                   # ~10 groups, 125 reports, 48 IPs, 36 domains, 44 files, ATT&CK, ... (refuses a database with real data)
  make demo-admin DEMO_USER=guest  # a login (asks for a password); `--role admin` via `docker compose --profile demo exec api-demo banteay user create`
  make demo-down                   # stop it; the data stays (drop it: docker compose exec db dropdb -U banteay banteay_demo)
  ```
  Try: `Velmora`, `Halcyon Cloud outage`, an IP such as the ones under Observables, the Graph and the ATT&CK matrix. It has no API
  keys and no scheduler, so it sends nothing and collects nothing. To open it through your Cloudflare tunnel, give the
  `tunnel` service `networks: [banteay, demo]` and point a second public hostname at `http://ui-demo:80` (this is not done for you:
  it restarts the tunnel). Say it is sample data when you show it.
* The database is the same volume as in the development loop, so accounts and data carry over between the two.
* The `api` container takes its database and Tor addresses from `docker-compose.yml` (`db:5432`, `tor:9050`),
  whatever `.env` says; API keys and secrets still come from `.env`.
* The two ways can run at the same time: the containers publish only the database, the local processes use 8000 and 5173.
* Set `BANTEAY_SECRET_KEY` in `.env`, or every restart of `api` logs everyone out.
* The `api` container runs the feed scheduler (feeds and scheduled searches), so starting it can spend source
  quota and send Telegram alerts at once if a scheduled search is due. For a demo or a UI check set
  `BANTEAY_SCHEDULER=off` in `.env` (the container's `--no-scheduler`), then `make up`; `on` is the default, and
  any other value stops the container with an error.
* Behind nginx, the audit log records the `ui` container's address instead of the browser's: the API does not
  trust `X-Forwarded-For` (ADR 0017), and was not changed to.

## Prerequisites

- Python 3.11+ with `venv`
- Docker with the Compose plugin
- Node.js + npm (frontend only)
- `make`

All commands below run from the repo root: `/home/boota/Desktop/banteay-cti-v2`.

## 1. Configure

```bash
cp .env.example .env
```

Every API key in `.env` is optional. The defaults already point at the Docker database
(`127.0.0.1:5433`). Set `BANTEAY_SECRET_KEY` (32+ characters) or every server restart logs
everyone out.

## 2. Install the virtual environment

Creates `.venv/` at the repo root and installs the project editable, with dev tools.

```bash
make setup
```

Same thing by hand:

```bash
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ".[dev]"
```

## 3. Start the database container

Runs the `db` service (image `pgvector/pgvector:pg18-trixie`, data in the Docker volume
`banteay-v2-pgdata`) and waits until it accepts connections.

```bash
make db-up        # docker compose up -d db
make migrate      # applies db/migrations/*.sql
```

Stop it, keeping the data: `make db-down`.
Destroy the data and rebuild from migrations: `make db-reset`.

## 3b. Optional: the Tor proxy (dark-web search)

Only needed for the dark-web search (ADR 0045). The `tor` service is built here from Alpine's `tor` package
(`docker/tor`, ADR 0050; the first `make tor-up` builds it) and publishes its SOCKS port on `127.0.0.1:9055` only.
It has no control port. If it ever stops connecting after a Tor network upgrade, rebuild it:
`docker compose build --pull tor && make tor-up`.

```bash
make tor-up       # docker compose up -d tor
make tor-check    # fetches check.torproject.org through the proxy; exit 1 if it is not Tor
make tor-down     # stop it
```

`TOR_SOCKS_URL` in `.env` says where the proxy is (default `socks5h://127.0.0.1:9055`). Use `socks5h` (the
`h` lets Tor resolve names; `.onion` needs it). To use a Tor you already run, set
`socks5h://127.0.0.1:9050`; for a Tor on another machine reached over Tailscale,
`socks5h://100.x.y.z:9050`. Never expose Tor's SOCKS port to the internet: it has no authentication.

Then an admin switches the feature on in **Administration → Sources → Dark-web search (Tor)**. After that
each person chooses for their own searches with the **Tor** switch beside the search bar.

## 4. Create the first admin

```bash
.venv/bin/banteay user create <username> --role admin
```

It prompts for a password. Other roles: `analyst` (default), `viewer`.

## 5. Run the backend

```bash
make serve        # .venv/bin/python -m banteay.cli serve --reload
```

- API: http://127.0.0.1:8000
- Interactive docs: http://127.0.0.1:8000/api/docs
- Code: `src/banteay/api/` (routes in `api/routes/`)
- Options: `--host`, `--port`, `--no-scheduler` (skip the scheduled feed collection)

## 6. Run the frontend

In a second terminal. The first run installs `frontend/node_modules`.

```bash
make ui           # cd frontend && npm install && npm run dev
```

- UI: http://localhost:5173
- Code: `frontend/src/` (screens in `frontend/src/pages/`)
- Backend elsewhere: `BANTEAY_API=http://host:port make ui`
- Type-check and production build into `frontend/dist`: `make ui-build`

## Everything from scratch

```bash
cp .env.example .env
make setup && make db-up && make migrate
.venv/bin/banteay user create admin --role admin
make serve        # terminal 1
make ui           # terminal 2
```

Or start and stop the whole stack with one command (database, migrations, backend, UI in the
background; logs and PID files in `local/run/`):

```bash
scripts/banteay.sh                 # start if stopped, stop if running
scripts/banteay.sh start --tor     # also the Tor proxy; --no-scheduler skips feeds and scheduled searches
scripts/banteay.sh status          # what is running
scripts/banteay.sh logs            # follow the backend and UI logs
```

## Checks

```bash
make test         # fast tests, no database
make test-all     # starts the DB, migrates, runs everything except network tests
make lint         # ruff + mypy
make check        # data-integrity checks against the live database
```
