# Banteay CTI: API endpoint map

Where each HTTP endpoint lives in the backend, who may call it, and which lower layer does the work. It was generated from the running API (`GET /api/openapi.json` shows the same routes) on branch `feature/open-web-mentions`, 2026-11-17: 68 routes in 12 route files, plus `/health` and the Swagger pages. Line numbers are left out because they drift; search for the function name in the file.

**How to read it**

- Every path starts with `/api/v1` (set by `PREFIX` in `src/banteay/api/app.py`). The browser reaches it through nginx, which forwards `/api/` to `api:8000`.
- **Handler** is the function that receives the request, in `src/banteay/api/routes/`. A handler checks who is calling, turns the request into a call, and turns the result into JSON. It decides nothing about threat intelligence.
- **Needs** is the permission the route requires, checked by `require("...")` in `src/banteay/api/deps.py`. `login` means any signed-in user; `none` means no token. A refused call returns HTTP 403 and is audited as `access.denied`.
- **Works in** is where the rule actually lives: `pipeline/` (what to ask and in what order), `repository/` (the only layer that writes to the database), `sources/` (the adapters that call outside services), all under `src/banteay/`.
- Roles: viewer = `intel:read`; analyst adds `lookup:fetch`, `graph:expand`, `batch:write`, `schedule:write`, `annotation:write`; admin adds `feed:run`, `source:admin`, `user:admin`, `audit:read`, `alert:admin`.

## 1. Files that every route shares

| File | What it holds |
|---|---|
| `src/banteay/api/app.py` | `create_app()`: builds the FastAPI app, sets CORS, the NUL-byte guard and the error handlers, defines `GET /api/v1/health`, and includes the 12 routers in this order: auth, intel, browse, batches, schedules, analyst, admin, alerts, export, darkweb, news, mentions |
| `src/banteay/api/deps.py` | `ApiContext` (sessions, clock, source adapters, searchers), `ApiError` (the one error shape), `authenticated`, `require(permission)`, `audit()`, `SafeStr` |
| `src/banteay/api/security.py` | `TokenSigner` and `CurrentUser`: signing and reading the access token, and `user.can(permission)` |
| `src/banteay/api/routes/*.py` | The route files listed below |

## 2. Endpoints with no token

| Method and path | Handler | Notes |
|---|---|---|
| `GET /api/v1/health` | `src/banteay/api/app.py` → `health` | `SELECT 1` against the database; 503 and `degraded` if unreachable |
| `GET /api/docs` | FastAPI (`docs_url` in `app.py`) | Swagger UI. Public unless blocked at the proxy |
| `GET /api/openapi.json` | FastAPI (`openapi_url` in `app.py`) | The machine-readable list of every route |
| `POST /api/v1/auth/login` | `src/banteay/api/routes/auth.py` → `login` | The only other route that needs no token |

## 3. Sign-in and password

File: `src/banteay/api/routes/auth.py`

| Method and path | Handler | Needs | What it does | Works in |
|---|---|---|---|---|
| `POST /api/v1/auth/login` | `login` | none | Exchange a username and password for an access token | `repository/users.py` → `record_login_failure`, `record_login_success`, `user_by_username` |
| `GET /api/v1/auth/me` | `me` | login | The account this token belongs to | the handler itself (reads `api/deps.py` → `authenticated`) |
| `POST /api/v1/auth/password` | `change_password` | login | Change your own password (returns a new token; old ones stop working) | `repository/users.py` → `set_password` |

## 4. Indicator lookup, analysis, graph, sources, history

File: `src/banteay/api/routes/intel.py`

| Method and path | Handler | Needs | What it does | Works in |
|---|---|---|---|---|
| `GET /api/v1/lookup` | `lookup_route` | `intel:read` | Everything known about an indicator or name; queries the sources if new | `pipeline/lookup.py` → `planned_requests`, `lookup`, `resolve_query`; `pipeline/geolocate.py` → `geolocate_resolved`; `repository/users.py` → `record_search` |
| `GET /api/v1/analysis` | `analysis_route` | `intel:read` | A written threat assessment of what is stored (database only, no model) | `pipeline/analysis.py` → `assessment_for` |
| `POST /api/v1/analysis/llm` | `llm_analysis_route` | `lookup:fetch` | An LLM-written assessment of what is stored, checked against the case file | `pipeline/analysis.py` → `assessment_for`; `pipeline/llm.py` → `summarise`; `pipeline/passages.py` → `passages_for` |
| `GET /api/v1/graph` | `graph_route` | `intel:read` | The relationship graph around an indicator or name (database only) | `pipeline/graph.py` → `graph_for` |
| `POST /api/v1/expand` | `expand_route` | `graph:expand` | Fetch one page of a relationship group (spends one request) | `pipeline/lookup.py` → `expand` |
| `GET /api/v1/sources` | `sources_route` | `intel:read` | The sources, their reliability grade, key state and request budget | `pipeline/lookup.py` → `ensure_sources`; `pipeline/quota.py` → `usage` |
| `GET /api/v1/sources/health` | `source_health_route` | `intel:read` | Is each source answering? Failures, timeouts and speed from the job log | `pipeline/health.py` → `source_health` |
| `PATCH /api/v1/sources/{slug}` | `patch_source_route` | `source:admin` | Switch a source on or off for every request (admin) | `pipeline/lookup.py` → `ensure_sources` |
| `GET /api/v1/attack/status` | `attack_route` | `intel:read` | Which ATT&CK version is loaded | `pipeline/attack.py` → `attack_status` |
| `GET /api/v1/history` | `history_route` | `intel:read` | Your own recent searches, newest first | `repository/users.py` → `search_history` |

## 5. Browse stored data (reports, CVEs, indicators, entities, dashboard, ATT&CK)

File: `src/banteay/api/routes/browse.py`

| Method and path | Handler | Needs | What it does | Works in |
|---|---|---|---|---|
| `GET /api/v1/reports` | `reports_route` | `intel:read` | Feed reports (RSS posts, advisories), newest first | `repository/browse.py` → `list_reports` |
| `GET /api/v1/reports/{report_id}` | `report_route` | `intel:read` | One report and every indicator it mentions | `repository/browse.py` → `report_detail` |
| `GET /api/v1/cves` | `cves_route` | `intel:read` | Vulnerabilities from CISA KEV, NVD and EPSS, with patch-priority filters | `repository/browse.py` → `list_cves` |
| `GET /api/v1/observables` | `observables_route` | `intel:read` | Indicators in the database (IPs, domains, URLs, hashes...) | `repository/browse.py` → `list_observables` |
| `GET /api/v1/entities` | `entities_route` | `intel:read` | Named things: threat actors, malware, ATT&CK groups/software/techniques, CVEs | `repository/browse.py` → `list_entities` |
| `GET /api/v1/dashboard` | `dashboard_route` | `intel:read` | Headline numbers and what is new, for the landing page | `repository/browse.py` → `dashboard_counts`, `list_cves`, `list_observables`, `list_reports` |
| `GET /api/v1/attack/matrix` | `matrix_route` | `intel:read` | The ATT&CK matrix: tactics, their techniques, and what we have seen | `repository/browse.py` → `attack_matrix` |

## 6. Bulk lookup (batches)

File: `src/banteay/api/routes/batches.py`

| Method and path | Handler | Needs | What it does | Works in |
|---|---|---|---|---|
| `GET /api/v1/batches` | `list_route` | `intel:read` | Recent batches with their progress | `pipeline/batch.py` → `list_batches` |
| `POST /api/v1/batches` | `create_route` | `batch:write` | Store a batch and start looking it up in the background | `pipeline/batch.py` → `create_batch`, `parse_batch_input` |
| `GET /api/v1/batches/{job_id}` | `report_route` | `intel:read` | Every line of a batch, where it stands and its verdict (JSON or CSV) | `pipeline/batch.py` → `batch_report` |
| `POST /api/v1/batches/{job_id}/resume` | `resume_route` | `batch:write` | Continue a paused, stopped or interrupted batch | `pipeline/batch.py` → `run_batch (started by ctx.start_batch)` |
| `POST /api/v1/batches/{job_id}/cancel` | `cancel_route` | `batch:write` | Stop a batch; lines already looked up are kept | `pipeline/batch.py` → `cancel_batch` |

## 7. Scheduled searches

File: `src/banteay/api/routes/schedules.py`

| Method and path | Handler | Needs | What it does | Works in |
|---|---|---|---|---|
| `GET /api/v1/schedules` | `list_route` | `intel:read` | Every scheduled search with its last run | `repository/schedules.py` → `list_schedules` |
| `POST /api/v1/schedules` | `create_route` | `schedule:write` | Save a query to run on an interval | `repository/schedules.py` → `create_schedule` |
| `GET /api/v1/schedules/runs/{job_id}` | `run_route` | `intel:read` | One run: what it found, what is new, the assessment | `repository/schedules.py` → `get_schedule`, `run_hits` |
| `GET /api/v1/schedules/{schedule_id}` | `get_route` | `intel:read` | One scheduled search and its runs, newest first | `repository/schedules.py` → `schedule_runs` |
| `PATCH /api/v1/schedules/{schedule_id}` | `patch_route` | `schedule:write` | Rename, retime, pause or resume a scheduled search | `repository/schedules.py` → `update_schedule` |
| `DELETE /api/v1/schedules/{schedule_id}` | `delete_route` | `schedule:write` | Delete a scheduled search and its runs | `repository/schedules.py` → `delete_schedule` |
| `POST /api/v1/schedules/{schedule_id}/run` | `run_now_route` | `schedule:write` | Run a scheduled search now (may ask the sources) | `pipeline/scheduled.py` → `run_schedule` |

## 8. Analyst decisions: verdicts, notes, tags

File: `src/banteay/api/routes/analyst.py`

| Method and path | Handler | Needs | What it does | Works in |
|---|---|---|---|---|
| `POST /api/v1/nodes/{node_id}/verdict` | `verdict_route` | `annotation:write` | Give an indicator the team's verdict (or withdraw it) | `repository/annotations.py` → `annotations_for`, `current_verdict`, `set_verdict` |
| `POST /api/v1/nodes/{node_id}/notes` | `note_route` | `annotation:write` | Add a note for colleagues | `repository/annotations.py` → `add_note`, `annotations_for` |
| `DELETE /api/v1/notes/{note_id}` | `delete_note_route` | `annotation:write` | Delete a note (its author or an admin) | `repository/annotations.py` → `delete_note`, `get_note` |
| `PUT /api/v1/nodes/{node_id}/tags/{tag}` | `add_tag_route` | `annotation:write` | Tag a node (adding it twice is harmless) | `repository/annotations.py` → `add_tag`, `annotations_for` |
| `DELETE /api/v1/nodes/{node_id}/tags/{tag}` | `remove_tag_route` | `annotation:write` | Remove a tag from a node | `repository/annotations.py` → `annotations_for`, `remove_tag` |
| `GET /api/v1/tags` | `tags_route` | `intel:read` | Every tag in use, with how many nodes carry it | `repository/annotations.py` → `all_tags` |
| `GET /api/v1/analyst/decisions` | `decisions_route` | `intel:read` | Every indicator the team has decided, newest first | `repository/annotations.py` → `list_decisions` |
| `GET /api/v1/analyst/activity` | `activity_route` | `intel:read` | Every verdict change and note, newest first | `repository/annotations.py` → `list_activity` |

## 9. Administration: users, audit log, feeds

File: `src/banteay/api/routes/admin.py`

| Method and path | Handler | Needs | What it does | Works in |
|---|---|---|---|---|
| `GET /api/v1/admin/users` | `users_route` | `user:admin` | Every account | `repository/users.py` → `list_users` |
| `POST /api/v1/admin/users` | `create_user_route` | `user:admin` | Create an account (the owner must change the password) | `repository/users.py` → `create_user` |
| `PATCH /api/v1/admin/users/{user_id}` | `update_user_route` | `user:admin` | Change an account's role, name or email, or disable it | `repository/users.py` → `update_user` |
| `POST /api/v1/admin/users/{user_id}/reset-password` | `reset_password_route` | `user:admin` | Give an account a new temporary password (its sessions end) | `repository/users.py` → `set_password` |
| `DELETE /api/v1/admin/users/{user_id}` | `delete_user_route` | `user:admin` | Delete an account (its audit entries stay) | `repository/users.py` → `delete_user` |
| `GET /api/v1/admin/audit` | `audit_route` | `audit:read` | The audit log, newest first | `repository/users.py` → `audit_entries` |
| `GET /api/v1/feeds` | `feeds_route` | `intel:read` | The bulk feeds, and when each last ran and is next collected | `pipeline/schedule.py` → `feed_schedule` |
| `PATCH /api/v1/feeds/{slug}` | `patch_feed_route` | `feed:run` | Switch a feed's scheduled collection on or off (admin) | `pipeline/feeds.py` → `ensure_source` |
| `POST /api/v1/feeds/{slug}/run` | `run_feed_route` | `feed:run` | Collect a feed now (admin; spends that feed's requests) | `pipeline/feeds.py` → `run_feed` |

## 10. Telegram alerts (admin)

File: `src/banteay/api/routes/alerts.py`

| Method and path | Handler | Needs | What it does | Works in |
|---|---|---|---|---|
| `GET /api/v1/admin/alerts` | `status_route` | `alert:admin` | Telegram alerts: configured or not, the team chat, other groups the bot is in | `pipeline/alerts.py` → `alerts_status` |
| `POST /api/v1/admin/alerts/discover` | `discover_route` | `alert:admin` | Read the bot's updates now and record the groups it joined or left | `pipeline/alerts.py` → `alerts_status`, `discover_chats` |
| `POST /api/v1/admin/alerts/chats/{chat_id}/use` | `use_route` | `alert:admin` | Make this group the team chat (the current one becomes a candidate) | `pipeline/alerts.py` → `alerts_status`; `repository/alert_chats.py` → `use_chat` |
| `POST /api/v1/admin/alerts/test` | `test_route` | `alert:admin` | Send a short test message to the team chat | `pipeline/alerts.py` → `send_test` |

## 11. Downloads: STIX and Markdown

File: `src/banteay/api/routes/export.py`

| Method and path | Handler | Needs | What it does | Works in |
|---|---|---|---|---|
| `GET /api/v1/export/stix` | `stix_route` | `intel:read` | Download an indicator's case file as a STIX 2.1 bundle (database only) | `pipeline/stix.py` → `export_stix`; `pipeline/lookup.py` → `resolve_query` |
| `GET /api/v1/export/markdown` | `markdown_route` | `intel:read` | Download an indicator's case file as a Markdown report (database only) | `pipeline/markdown.py` → `export_markdown`; `pipeline/lookup.py` → `resolve_query` |
| `POST /api/v1/export/search/{fmt}` | `search_export_route` | `intel:read` | Download a free-text search (summary and numbered references) as Markdown or STIX | `pipeline/search_export.py` → `render` |

## 12. Dark-web search and AI reading

File: `src/banteay/api/routes/darkweb.py`

| Method and path | Handler | Needs | What it does | Works in |
|---|---|---|---|---|
| `GET /api/v1/darkweb/status` | `status_route` | `intel:read` | Is the dark-web search switched on, and is Tor reachable? | `pipeline/darkweb.py` → `is_enabled`; `sources/darkweb.py` → `tor_status` |
| `GET /api/v1/darkweb/engines` | `engines_route` | `intel:read` | Each dark-web engine over recent searches: answers, failures, links, ads, speed | `pipeline/darkweb.py` → `engine_health` |
| `GET /api/v1/darkweb` | `stored_route` | `intel:read` | The stored dark-web links for a query (database only: nothing is sent to Tor) | `pipeline/darkweb.py` → `stored_view` |
| `POST /api/v1/darkweb/search` | `search_route` | `lookup:fetch` | Serve the stored search if it is fresh; otherwise ask Tor (analysts and admins) | `pipeline/darkweb.py` → `search_darkweb` |
| `POST /api/v1/darkweb/summary` | `summary_route` | `lookup:fetch` | An LLM's reading of what the search found: which results are about it, and what they claim | `pipeline/darkweb_llm.py` → `darkweb_llm` |

## 13. News search and related items

File: `src/banteay/api/routes/news.py`

| Method and path | Handler | Needs | What it does | Works in |
|---|---|---|---|---|
| `GET /api/v1/news` | `held_route` | `intel:read` | Headlines held in memory for a query (nothing is sent) | `pipeline/news.py` → `gate, cached` |
| `POST /api/v1/news/search` | `search_route` | `lookup:fetch` | Headlines that mention the query: held answer if fresh, else ask the news search | `pipeline/news.py` → `gate, ask`; `sources/news.py` |
| `GET /api/v1/related` | `related_route` | `intel:read` | Stored reports and dark-web links about the parent organisation of a sub-domain | `pipeline/related.py` → `related_for` |

## 14. Open-web mentions and SearXNG

File: `src/banteay/api/routes/mentions.py`

| Method and path | Handler | Needs | What it does | Works in |
|---|---|---|---|---|
| `GET /api/v1/mentions` | `held_route` | `intel:read` | Open-web mentions held in memory for a query (nothing is sent) | `pipeline/mentions.py` → `gate, cached` |
| `POST /api/v1/mentions/search` | `search_route` | `lookup:fetch` | Mentions on GitHub, Telegram, X, Facebook and more: held answer if fresh, else ask | `pipeline/mentions.py` → `gate, ask, searxng_state`; `sources/mentions.py` → `search` |
| `GET /api/v1/mentions/searxng` | `searxng_route` | `intel:read` | What sits under SearXNG: the places it is asked about, the engines it asks, switches | `pipeline/mentions.py` → `searxng_state`; `sources/mentions.py` → `searxng_engines` |
| `PATCH /api/v1/mentions/searxng/places/{place}` | `place_route` | `source:admin` | Switch one place under SearXNG on or off (admin) | `sources/mentions.py` → `WEB_GROUPS`; `pipeline/mentions.py` → `clear_cache` |
