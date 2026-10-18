# ADR 0021 — The web UI: stack, where it lives, and what it may decide

Status: accepted (2026-09-25) · every API route has a screen (scheduled searches have no API yet)

## Context

Step 5's API is done (ADR 0017). v1 had a React UI with 13 screens; v2 needs one over the new API.
The v2 API decides everything that matters (DB first, the Refresh cooldown, roles, which sources
are asked, the verdict), so the UI's job is to show those answers honestly.

## Decision

1. **Same stack as v1**: React 18 + TypeScript + Vite + MUI 6, react-router 7 (6 has an open-redirect
   advisory, GHSA-wrjc-x8rr-h8h6; `npm audit` was clean after the upgrade). The theme is v1's
   (`theme.ts`, copied), so the two builds look alike. It lives in `frontend/`, with
   `make ui` (dev server on :5173) and `make ui-build` (type-check + `frontend/dist`).
2. **One origin.** The Vite dev server forwards `/api` to `banteay serve` on :8000, so the browser
   only ever talks to :5173 and CORS is not involved. Serving `frontend/dist` from the API
   process for a demo is left for later.
3. **The UI decides nothing about intelligence.** No verdict, score, cooldown or permission is
   computed in the browser. `can(permission)` only hides controls: the server refuses the request
   anyway (invariant 13). The Refresh countdown starts from the server's `retry_after_seconds`, and a
   refused Refresh (429) still shows the case file carried in the error body.
4. **Token in `sessionStorage`**, not `localStorage` (v1): it is gone when the tab closes, so a
   shared lab machine does not stay logged in. The token is still readable by script on the page,
   so the other rule matters more: **no HTML from the API is ever rendered** (no
   `dangerouslySetInnerHTML`), and a link is only rendered if it is `http(s)` (`safeUrl`). A feed item
   or a source could hand us `javascript:`. A 401 forgets the token and returns to the login page.
5. **The forced password change replaces the whole app** while `must_change_password` is set (every
   URL, including a reload), as in v1. The server refuses every other route for that account too.
6. **What the lookup page must never hide**: "Last analysis date" is `last_analysed_at` (when *we*
   pulled the data, from `checked_at`), with a warning when `stale`; a source that did not answer is
   listed with its status, never shown as clean; disagreement and "known benign infrastructure" are
   shown as labels, not averaged away; a private address shows why it was never sent. ATT&CK text is
   shown as plain words (its markdown links and `(Citation: …)` stripped). The MITRE ATT&CK
   attribution is in the footer of every page, because any page can show ATT&CK data through search.
7. **Screens (v1's rail, minus what v2 has no API for):** Dashboard, Lookup (case file +
   assessment + Refresh), Graph explorer (v1's d3-force canvas, copied; tier-2 "Fetch" buttons call
   `POST /expand`, one request each), Indicators, Threats, Intel reports (+ one report), Vulnerabilities
   (KEV/NVD), ATT&CK matrix (heat = our data, `used_by` only in the tooltip), Bulk lookup (polls every
   3 s, resume/cancel, CSV), Search history, Administration (users, sources, feeds, audit log).
   Scheduled searches (v1's "Schedule Run") were added the same day: list, one schedule's runs, one
   run with its new items and assessment (ADR 0022).
8. **Nodes are drawn and named like VirusTotal Graph** (docs.virustotal.com/docs/graph-nodes, read
   2026-09-25): an IP address is its country's flag (from `ip_facts.country`; a black rectangle when
   no source gave a country), a file is a page with its type badge (EXE, DLL, RAR… from VT's
   `type_description` in `file_facts.file_type`) labelled by its first file name, else its hash; types
   are called *IP address*, *file*, *domain*, *URL* (`vt.tsx`). Borders and icons keep our verdict
   colour; an unjudged file or IP stays neutral grey (VT: black until something detects it). The graph
   API gives each node `country`, `file_type`, `file_name` (None when unknown, never guessed). Flags are
   the `flag-icons` SVGs (MIT), bundled at build time, so the offline demo keeps them. **Not copied:**
   VT draws a domain as its favicon; fetching one contacts the (possibly malicious) domain from the
   analyst's browser, so domains keep a drawn icon.
9. **List filters live in the URL** (`useFilters`), so the dashboard can link to a filtered view
   (`/observables?verdict=malicious`, `/cves?kev=true&ransomware=true`).

## How it was checked

All 16 page views were loaded read-only against the dev database (no errors). Every write action
was driven on a `pg_dump` copy with keys blanked: create account (temporary password shown once,
duplicate refused), that account's forced first-login change (weak password refused), role change,
disable (the disabled user's open session drops to the login page), reset, delete (own account's
Delete is disabled), switching VirusTotal off and on, running the RansomLook feed, a 5-line batch
(served / served / private address unsupported / duplicate / invalid), and graph expansion with no
key (both groups explain that nothing was sent). This found two bugs, both fixed: a 204 reply
(DELETE) broke the client because FastAPI labels the empty body as JSON; the Sources tab crashed on
sources with no quota window (ATT&CK) or a per-minute window only (NVD).

Slice 1 (below) was checked the same way first.

No UI test framework yet (kept simple, on purpose). Slice 1 was driven in headless Chromium
(Playwright, outside the repo) against `banteay serve` on a **copy** of the dev database with API
keys blanked, so nothing was spent or changed: wrong password, analyst lookups (domain, IP, ATT&CK
group, free text, private address, CVE), following an edge to the IP, reload keeps the session,
sign out, a viewer refused a new indicator and shown no Refresh button, the cooldown countdown, and
a forced Refresh answered 429 with `Retry-After` and the case file.

## Consequences

* Long neighbourhoods are cut to 25 edges with "Show all" (APT28 has 100 `uses` edges).
* Not built yet: choosing sources for one search (`?sources=`, ADR 0020) in the UI; graph filters (`rel`, `type`, `source`, `min_confidence` exist in the API).
  (Both built in ADR 0040.)
* No automated UI tests: checks were run by hand with a headless browser, as above.
