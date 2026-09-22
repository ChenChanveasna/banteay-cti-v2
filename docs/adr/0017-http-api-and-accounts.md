# ADR 0017 — The HTTP API, accounts, and why not Supabase

**Status:** accepted · **Date:** 2026-09-22 (migration 006)

Step 5 puts an HTTP API over the pipeline so a UI can use it. This ADR records the shape of that
API, how people log in, and the alternatives that were turned down.

## The API is a thin layer

`banteay.api` (FastAPI, `banteay serve`, docs at `/api/docs`) makes no decisions about
intelligence. A route checks who is calling, calls one pipeline function (`lookup`, `graph_for`,
`expand`, `create_batch`, `run_feed`, …) and turns the result into JSON. If a rule about lookups,
quota or the graph seems to be missing from the API, it belongs in the layer below.

| Area | Routes (all under `/api/v1`) | Permission |
|---|---|---|
| Health | `GET /health` | none |
| Auth | `POST /auth/login`, `GET /auth/me`, `POST /auth/password` | a token (login: none) |
| Lookup | `GET /lookup?q=&refresh=` | `intel:read`; querying sources needs `lookup:fetch` |
| Graph | `GET /graph?q=&depth=…`, `POST /expand` | `intel:read`; expand needs `graph:expand` |
| Sources | `GET /sources`, `GET /attack/status`, `GET /feeds` | `intel:read` |
| Browse | `GET /reports`, `GET /reports/{id}`, `GET /cves`, `GET /observables`, `GET /entities` | `intel:read` |
| Landing | `GET /dashboard` (counts + newest items + my searches), `GET /history` (my searches), `GET /attack/matrix` | `intel:read` |
| Batches | `GET/POST /batches`, `GET /batches/{id}[?format=csv]`, `POST …/resume`, `POST …/cancel` | read: `intel:read`; write: `batch:write` |
| Admin | `/admin/users` (list, create, update, reset password, delete), `GET /admin/audit`, `POST /feeds/{slug}/run` | `user:admin`, `audit:read`, `feed:run` |

**Status codes.** An HTTP error means the *request* could not be handled: 401 not logged in,
403 not allowed, 404 no such batch or account, 409 conflict, 422 malformed input. What a request
*found* is a `status` field in a 200 body (`served`, `fetched`, `keyword`, `not_found`,
`unsupported`, `ambiguous`), because "not in the ATT&CK data" is an answer, not a failure. The one
exception is a Refresh refused by the cooldown: **429 with `Retry-After`**, and the body still
carries the existing case file so the page can keep showing it. Every error has one shape:
`{"error": {"code": "<stable, for programs>", "message": "<for people>", …}}`. A crash returns
`internal_error` and never a traceback or a database message.

**Opening a node.** `q` may be a node's `lookup_key` from the graph (`domain:facaai3.com`,
`attack_group:G0016`): the `<type>:` prefix is dropped. Indicators, CVEs and ATT&CK objects open a
case file with `/lookup`; a named entity from a source (threat actor, malware family) has no case
file, so the UI opens it with `/graph` (it is the root) plus `/entities`. A lookup whose sources all
declined before sending (a private address) is `unsupported`, not `fetched` (it used to say
"Queried 0 sources"; batches already corrected this, now `lookup()` does it once for both). A NUL
byte in the URL or in any JSON text field is refused with 422 (PostgreSQL cannot store one; found
by the hostile-input tests).

**Threads (ADR 0002).** FastAPI runs a plain `def` route on a worker thread and may run its
dependencies on other threads. So no Session is created in a dependency: each route opens its own
(`ctx.session_scope()`), and the auth dependency opens a short one and returns plain data
(`CurrentUser`). A batch runs on its own daemon thread with its own session; if the server stops,
the batch is resumed with `POST /batches/{id}/resume` (ADR 0014), nothing is lost.

**Testability.** Everything a route needs from outside (session scope, adapters, feed adapters,
key lookup, clock, batch runner) is an `ApiContext` field. The API tests run the real app and real
routes against the test database and the recorded responses, with a synchronous batch runner.

**Browse lists** (`repository/browse.py`) answer "what is in here?" rather than "tell me about
this indicator", so feed data (205 reports, 1716 KEV CVEs in the dev database on 2026-09-22) can be
seen without knowing what to search for. All four page the same way (`limit` ≤ 200, `offset`,
`total`), pick their sort from a fixed list by name, and never call a source. Names match at the
**start of a word** (`apt2` finds APT28; `conti` does not match "elenaconti", the v1 substring
bug); report text uses the full-text index; indicator values use a substring match with `%`/`_`
escaped. A list containing ATT&CK rows carries MITRE's attribution. Filters are enums in the
OpenAPI schema, so `/api/docs` shows dropdowns.

**History, dashboard, ATT&CK matrix.** A lookup served from the database leaves no job and no
audit entry, so every `/lookup` call is also written to `search_history` (migration 007: user,
query, lookup_key, status, verdict); `/history` returns only the caller's own. `/dashboard` is one
call for the landing page: counts in a single query, plus the five newest reports, malicious
indicators and KEV additions, and the caller's last five searches. `/attack/matrix` returns the 15
tactics in matrix order with their techniques; `seen` counts OUR indicators and source-named
actors/malware linked to a technique (the heatmap: e.g. a sample's sandbox techniques), `used_by`
counts ATT&CK's own groups/software (reference data). The column order is a constant in
`repository/browse.py`: the extract lists tactics by id, and where v19's Stealth and Defense
Impairment sit is [assumed].

## Accounts: an internal tool, so no sign-up

Banteay is described as an internal tool, and v1 had no registration page either. So:

* **No public sign-up.** An admin creates each account (`POST /admin/users`) with a temporary
  password that is shown once. The owner must change it before doing anything else
  (`403 password_change_required` on every other route until then). The **first** admin is made at
  the terminal: `banteay user create <name> --role admin`.
* **Three fixed roles, in code** (`api/security.py`): `viewer` reads what is stored and never spends
  quota (a lookup of something new is refused with `fetch_not_allowed`, checked by asking
  `planned_requests()` first); `analyst` also queries sources, refreshes, expands and runs batches;
  `admin` also manages accounts, runs feeds and reads the audit log. v1 kept roles and grants in
  tables that nobody ever edited; three roles in code are easier to review and to test.
* **Passwords:** bcrypt (cost 12) over a SHA-256 pre-hash, because bcrypt alone silently ignores
  everything after byte 72. At least 10 characters with a letter and a digit, not containing the
  username. The database CHECK accepts only a bcrypt string, so a clear-text password cannot be
  stored by mistake.
* **Tokens:** HS256 JWTs signed with `BANTEAY_SECRET_KEY` (8 h, no refresh token). Each carries the
  account's `token_version`, and every request re-reads the account. A new password, a role change
  or disabling the account bumps the version, so old tokens stop working **on the next request**,
  not when they expire.
* **Brute force:** 5 wrong passwords in a row lock the account for 15 minutes (settings). Every
  failed login gets the same answer whatever the reason (unknown user, wrong password, locked,
  disabled), and an unknown username still costs one bcrypt check, so neither the message nor the
  timing tells an attacker which accounts exist. The audit log records the real reason.
* **Never without an admin:** demoting, disabling or deleting the last active admin is refused, an
  admin cannot disable, demote or delete their own account, and the integrity check
  `accounts_have_an_active_admin` fires if it happens anyway.
* **Audit log** (`audit_log`, append-only): logins, refusals, lookups that queried sources,
  expansions, batches, feed runs and account changes, with the connecting address. Reads served from
  the database are not logged. `X-Forwarded-For` is **not** trusted (v1 lesson): nothing sits in
  front of the server, and trusting it would let a caller write any address into the log.
  `banteay serve` runs uvicorn with `proxy_headers=False`.

## Why not Supabase (considered 2026-09-22)

Supabase Auth was proposed for the login page. It is a good product; it does not fit this project.

| For Supabase | Against, for Banteay |
|---|---|
| Sign-up, email confirmation, password reset, social login and MFA ready-made | We need none of the sign-up flows: accounts are made by an admin. |
| Less auth code to write | The auth code is ~630 lines including docstrings (`api/security.py`, `api/deps.py`, `api/routes/auth.py`, `repository/users.py`), modelled on v1 and covered by the API tests. |
| Hosted, no server to run | **A second database.** Our data is in local PostgreSQL; users would live in Supabase's. Roles and the audit log must join with our jobs, so they would have to be kept in sync across two systems. |
| | **Needs the internet to log in.** ADR 0003: the demo must work offline. A lost connection on presentation day would mean nobody can log in. |
| | The free tier **pauses a project after a week without activity** [doc: Supabase's pricing terms, not re-verified]; the first demo after a quiet week could find it paused. |
| | Self-hosting Supabase instead means running its whole stack (auth, REST, realtime, storage, gateway…) [doc, not measured here]; this machine has 2.9 GB of RAM. |
| | Invariant 13 still applies: roles must be enforced by our API, so Supabase would verify the password and we would still write the permission layer. |

**Decision:** our own accounts, in our own database. If the project ever needs single sign-on,
the place to add it is `authenticated()` in `api/deps.py`: accept a token from an identity provider
(OIDC) and map it to a `CurrentUser`; nothing else changes.

## Not done yet

* No rate limit per client beyond the login lockout and the per-indicator Refresh cooldown.
* A batch thread lives in the server process; several server workers each run their own (safe:
  targets are claimed with `SKIP LOCKED`, ADR 0014), but a stopped server needs a manual resume.
* Password reset by email (there is no mail server; an admin resets it).
* The ATT&CK attribution (NOTICE.md) is returned by `GET /attack/status`; the UI must show it in the
  footer of every screen that shows ATT&CK data.
