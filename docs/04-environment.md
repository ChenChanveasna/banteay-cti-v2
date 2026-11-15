# Environment (`.env`)

Copy `.env.example` to `.env` next to `docker-compose.yml`. Docker Compose reads it for the `${...}` values in the
compose file, and the `api` container also receives it, so one file configures both. It is never copied into an
image and never committed. Every setting is optional: with none of them the platform still works, offline
(ADR 0003).

## The least an EC2 server needs

```bash
POSTGRES_PASSWORD=choose-a-long-url-safe-password   # BEFORE the first start (see below)
BANTEAY_SECRET_KEY=                                  # python3 -c "import secrets; print(secrets.token_urlsafe(48))"
BANTEAY_PUBLIC_URL=https://cti.example.com           # your Cloudflare tunnel hostname
CLOUDFLARE_TUNNEL_TOKEN=                             # Cloudflare Zero Trust -> Networks -> Tunnels -> your tunnel
COMPOSE_PROFILES=tunnel                              # switches the `tunnel` service on
```

Then add whichever source keys you have (next section), and start it:

```bash
docker compose up -d --build
docker compose exec api banteay user create alice --role admin     # first admin, asks for a password
```

The `ui` and `api` containers publish no host port. The `tunnel` service (`cloudflared`, in the same compose network
`banteay-net`) sends the tunnel's traffic to `http://ui:80`; in the Cloudflare dashboard set the tunnel's public hostname
service to `http://ui:80`; `ui` serves the frontend and forwards `/api` to `api:8000`. Only the database
(`127.0.0.1:5433`) and Tor (`127.0.0.1:9055`) are published, both on loopback.

## Source keys (all optional)

A missing key makes that source report `no_key`: it is skipped, not scored and not cached. Nothing else breaks.

| Variable | Source | Notes |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | VirusTotal | reputation for every indicator type |
| `ABUSEIPDB_API_KEY` | AbuseIPDB | IP reputation |
| `OTX_API_KEY` | AlienVault OTX | pulses and related indicators |
| `ABUSECH_API_KEY` | ThreatFox, URLhaus, MalwareBazaar | **one** free Auth-Key from auth.abuse.ch serves all three; without it none of them runs (ADR 0042) |
| `NVD_API_KEY` | NVD (CVEs) | works without one; a key lifts the limit from 5 to 50 requests per 30 s |
| `URLSCAN_API_KEY` | urlscan.io search | works without one; a key only raises the limits (ADR 0043) |
| `DEEPSEEK_API_KEY` | the AI summary and dark-web reading | only TLP:CLEAR/GREEN data is sent, never internal addresses or analyst notes (ADR 0036, 0051) |

Needing no key at all: EPSS, CISA KEV, crt.sh, RDAP, Shodan InternetDB, MITRE ATT&CK, Google News, and the dark-web
search (which needs Tor, not a key).

## Server and database

| Variable | Default | What it does |
|---|---|---|
| `POSTGRES_PASSWORD` | `banteay-dev` | the database password. **Read only when the database volume is first created**; changing it later does not change the stored password (run `ALTER USER banteay PASSWORD '...'` in the container, then update `.env`). It is also written into the api's connection string, so use letters, digits and `- _ .` only |
| `BANTEAY_SECRET_KEY` | random per start | signs login tokens, at least 32 characters. **Blank logs everyone out on every restart.** Keep it stable |
| `BANTEAY_PUBLIC_URL` | blank | the address people open Banteay at; used for the "Open this run" link in Telegram alerts |
| `BANTEAY_ATTACK_SEED` | `on` | the api container runs `banteay attack seed --if-empty` on start: the shipped MITRE ATT&CK extract (`data/attack`, ADR 0015) is loaded on a fresh install and never reloaded once present (~20 s the first time). `off` skips it; a failure is logged and does not stop the api |
| `BANTEAY_DB_ON_MISMATCH` | `fail` | what the api does when the database does not match this code (ADR 0053). `fail`: stop, list the reasons, change nothing. `reset`: **drop everything and rebuild** (destroys all data; for demos and throw-away servers only). A missing database is always built and a matching one is never touched |
| `BANTEAY_GEOLOCATE_RESOLVED` | `5` | after an interactive domain lookup, how many of the addresses it resolves to (with no country yet) are looked up for their country, so the graph shows flags without a search per IP (ADR 0057). One OTX request each, AbuseIPDB if OTX has none; within those sources' quotas. `0` turns it off |
| `GITHUB_TOKEN` | empty | optional. A GitHub token with no scopes: turns on code search in the open-web search (ADR 0058); repositories and issues work without it |
| `BRAVE_API_KEY` | empty | optional. Brave Search API key. The open-web search finds public Telegram posts, telegra.ph, X and Facebook with a `site:` search: through the stack's own SearXNG by default (free; Docker only), through Brave instead when this key is set (ADR 0058) |
| `BANTEAY_SEARXNG_URL` | empty (`http://searxng:8080` in Docker) | the SearXNG the open-web search asks. The compose file sets it; leave empty for a local `make serve` (those four places then show "not set up") |
| `BANTEAY_TELEGRAM_CHANNELS` | empty | optional. Extra, unrelated to `TELEGRAM_BOT_TOKEN`: other people's public Telegram channels to read directly, comma separated, on top of the search (ADR 0058) |
| `HUDSONROCK_API_KEY` | empty | optional. Hudson Rock Cavalier key; the infostealer-count lookup for a domain is tried without one (ADR 0058) |
| `BANTEAY_SHOW_SYNTHETIC_MARKERS` | `on` | `off`: the screens do not draw the synthetic markers (DEMO chip, dashed graph border); the stored `is_synthetic` flag, the API's case files and the exports are unchanged (ADR 0055). Set by the compose `demo` profile only; leave it on for any database that holds real intelligence |
| `BANTEAY_SCHEDULER` | `on` | `off` serves without the feed and scheduled-search scheduler (which spends source quota and can send alerts). Anything else stops the container |
| `CLOUDFLARE_TUNNEL_TOKEN` | blank | the tunnel's token; passed to `cloudflared` as `TUNNEL_TOKEN`. Keep it only in `.env` |
| `COMPOSE_PROFILES` | blank | `tunnel` starts the `tunnel` service with the rest. Leave blank for local runs |
| `BANTEAY_TOR_PORT` | `9055` | host port of the Tor proxy, if 9055 is taken |

## Alerts and dark-web search

| Variable | Default | What it does |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | blank | from @BotFather (`/newbot`); blank means no alerts. Add the bot to the team group; then in @BotFather `/setjoingroups` → Disable so nobody else can add it (ADR 0028) |
| `TOR_SOCKS_URL` | blank | the Tor SOCKS proxy for dark-web search; must be `socks5h://`. **Ignored in containers**: compose sets `socks5h://tor:9050` |
| `BANTEAY_TOR_TIMEOUT` | `40` | seconds to wait per engine (hidden services are slow) |
| `BANTEAY_DARKWEB_CACHE_SECONDS` | `86400` | how long stored hits count as fresh |
| `BANTEAY_DARKWEB_COOLDOWN_SECONDS` | `120` | least time between two Tor searches for the same query |

The dark-web feature is also switched on by an admin in Administration → Sources (off by default), and by each user's
own Tor toggle (ADR 0045).

## Only for the local development loop

These matter when you run `make serve` / `make ui` / `make test-all` yourself; the containers ignore or override them.

| Variable | What it does |
|---|---|
| `BANTEAY_DSN` | application database for local processes (`127.0.0.1:5433`). **Overridden in the api container** by compose |
| `BANTEAY_TEST_DSN` | a **separate** database the `-m db` tests drop and rebuild on every run. Never point it at `BANTEAY_DSN` |
| `BANTEAY_CORS_ORIGINS` | the UI's origin(s) for the Vite dev server (`http://localhost:5173`). Not needed behind `ui`, which is one origin |

## Tuning (rarely needed)

`BANTEAY_ACCESS_TOKEN_MINUTES` (login lifetime, 480), `BANTEAY_LOGIN_MAX_FAILURES` / `BANTEAY_LOGIN_LOCK_SECONDS`
(lock-out), `BANTEAY_HTTP_TIMEOUT` and `BANTEAY_LOOKUP_TIMEOUT` (seconds per source request / per whole lookup),
`BANTEAY_TTL_SECONDS` (default cache lifetime of a source answer), `BANTEAY_REFRESH_COOLDOWN_SECONDS` (least time
between two forced refreshes), `BANTEAY_BATCH_MAX_TARGETS`, `BANTEAY_MAX_RAW_BYTES` (largest raw payload stored),
`BANTEAY_SQL_ECHO` (log every SQL statement), `BANTEAY_ATTACK_FILE` (use another ATT&CK bundle). Their defaults are in
`src/banteay/config.py`.

## Changing `.env` later

`docker compose up -d` recreates only the containers whose settings changed. Keys and `BANTEAY_*` values reach the api
on its next start (`docker compose up -d api`). `POSTGRES_PASSWORD` is the exception described above.
