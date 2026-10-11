# ADR 0028 — Telegram alerts from scheduled searches

Status: accepted (2026-10-11) · migration 012

## Context

Scheduled searches (ADR 0022) find what is new, but only someone who opens the UI sees it. Roadmap
item 5 chose Telegram as the channel. Telegram is a third party, so ADR 0004 (nothing internal
leaves) applies to messages as much as to the reputation sources.

Decisions confirmed by the user on 2026-10-11: only admins switch alerts on; one team chat; values
sent defanged; scheduled searches only (no source-health alerts yet). Also asked for: **the bot finds
the group by itself**, with no chat id typed into `.env`.

Facts about the Bot API were first taken from its public documentation, then **measured on
2026-10-11** with the real bot: `getMe` answered; after the bot was added to a group, `getUpdates`
returned one `my_chat_member` and one `message` update, both parsed as the group being joined; the
test message and a real run alert were delivered (`sendMessage` → `message_id`). Every key the parser
reads exists in the real updates; `tests/pipeline/telegram_fake.py` matches them (its extra `text`
key is unused). Not yet observed live: 429, 403, the supergroup upgrade (still [doc]).
**Gotcha:** with "Allow Groups" disabled in @BotFather (`can_join_groups: false` in `getMe`) the bot
cannot be added to any group. Enable, add the bot, then disable.

## Decision

1. **Configuration.** `TELEGRAM_BOT_TOKEN` in `.env`, read only through `secret()`; blank = alerts
   off, everything else works (zero-key mode) and every alert is recorded as `skipped: Telegram is
   not configured`. `BANTEAY_PUBLIC_URL` (optional, http(s) only) adds an "Open this run" link to
   `/schedules/runs/{job_id}`. A token that does not look like `123456789:ABC…` sends no request, so
   a stray `/` or `?` in it cannot change which endpoint is called.
2. **The team chat is discovered, not configured** (`alert_chats`, migration 012). The scheduler
   thread in `banteay serve` calls `getUpdates` every tick (60 s; Telegram keeps updates for 24 hours
   only) and records each group the bot joins (`my_chat_member`) or speaks in (`message`, e.g.
   `/start@bot`), leaves, or that is upgraded to a supergroup (new id, state carried over).
   Updates are confirmed with `offset`, kept in memory (Telegram forgets confirmed updates; a
   restart re-reads only unconfirmed ones; recording twice is harmless).
3. **The first group wins; any later group is a `candidate`.** A unique partial index allows one
   `active` chat. Anyone who knows the bot's username could add it to their own group; if that
   group became the team chat automatically, alerts would go to a stranger. An admin promotes a
   candidate (`banteay alert use <id>`, `POST /admin/alerts/chats/{id}/use`, audited). When the team
   chat is left, a remaining candidate is not promoted either. Setup advice: after adding the bot,
   disable "Allow Groups" in @BotFather (`/setjoingroups`).
4. **Per schedule, a `notify` switch**, default off. Setting it (on create or PATCH) needs
   `alert:admin` (admins only), checked before the transaction so the refusal's audit entry
   (`schedule.notify`, denied) survives. Analysts create and change schedules as before.
5. **When a message is sent** (`alerts/rules.py`, pure): the watched indicator's verdict got worse
   (to suspicious or malicious; never a move to unknown); a new malicious or suspicious indicator; a
   new report. Never on a first run (the baseline), never for "nothing changed", never for "no
   longer returned" alone. A failed run sends "failed, see Banteay" (no error text: it can carry
   internal details) at most once per schedule per 24 h. Only runs from the scheduler alert: "Run
   now" is done by someone already looking at the result.
6. **What a message contains** (`alerts/messages.py`, pure): schedule name, the watched query, why
   it was sent, the run's summary, up to 5 findings, "…and N more", the count of withheld items, the
   link. Every data value is cut (200 chars), stripped of newlines, defanged (`hxxp://`, `[.]`,
   `[at]`) and HTML-escaped, in that order. Telegram HTML, link previews off, under 4,096 chars.
7. **What never leaves:** a value whose `outbound_block_reason` is set (private address, internal
   hostname, URL on either) and anything TLP:AMBER, AMBER+STRICT or RED (observables and reports)
   is counted as "N items not shown", never listed. The watched query itself is replaced by
   "(internal value withheld)" when it is not sendable. Synthetic data keeps a `[DEMO]` label.
8. **Sent after the run is committed**, outside the graph write lock, and in its own transaction:
   a slow or broken Telegram cannot undo or hold up a run (a crash in the alert code is logged and
   rolled back; the run stays). The result is on the run's job, `parameters.alert = {status:
   sent|failed|skipped, reason, at, chat_id, message_id}`, plus a job event.
9. **Telegram failures:** one retry on `429` when `retry_after` ≤ 30 s; `403` marks the chat `left`;
   `400` with `migrate_to_chat_id` moves the chat and resends once; timeouts, non-JSON and other
   errors become `failed` with a reason. Nothing in `alerts/` raises.
10. **The token is in the URL path**, so it is kept out of everything else: a filter on the `httpx`
    logger blanks it in request log lines, and every error text is scrubbed (`scrub()`) before it
    reaches a job, an event, a response or a log.
11. **Layout:** `alerts/` is at the level of `sources/` (no database): `rules.py` (when),
    `messages.py` (what), `telegram.py` (how). `repository/alert_chats.py` is the only writer of
    `alert_chats`. `pipeline/alerts.py` joins them. CLI `banteay alert status|discover|use|test|notify`;
    API `GET /admin/alerts`, `POST /admin/alerts/discover`, `/chats/{id}/use`, `/test` (admin).

## Consequences

* A schedule with `notify` on and no token, or no team chat, still runs; its job says why no
  message went.
* Discovery costs one short request per minute while a token is set. A wrong token logs one
  warning per distinct problem, not one per minute.
* UI (2026-10-11): an "alerts" chip on schedules (everyone sees it), an Alerts switch on the
  schedule page and a "Send Telegram alerts" box on the new-schedule form (admins only), the alert
  result on each run (`GET /schedules/runs/{id}` and the runs list return `alert` without the chat
  id), and an Admin → Alerts tab (token configured or not, team chat, other groups with "Use as team
  chat", Check for groups, Send test message). Checked in a real browser as admin and as analyst.
* Not built: source-health alerts, a chat per schedule, a recorded 429/403/upgrade response.
* Tested (70): 27 rule/message unit tests incl. property tests (any input → valid HTML under 4,096;
  random runs → the rules), 22 transport tests (429/403/400/401/timeouts/garbage, malformed token
  sends nothing, token absent from results and logs), 17 database tests (discovery, hijack
  protection, leave/re-join/upgrade, defanging, internal and TLP withholding, failure once a day,
  the tick, a crash never undoes a run, token not stored), 4 API tests (RBAC and audit, admin
  routes). Mutation check: disabling each of the log filter, defanging, escaping, the candidate rule,
  the sendability filter, the TLP filter, the first-run rule and the admin check fails a test.

## Addendum (2026-10-11): latency and fuzzing

**Test-message latency [measured against the real API, ~215 ms round trip to api.telegram.org].**
Each new HTTPS connection costs ~0.6 s (TCP + TLS + request); a reused one ~0.19 s. Telegram also
delays every other `getUpdates` by ~3 s when calls come seconds apart (3,186 ms vs 183 ms,
alternating; 5 s apart, every call ~0.65 s); `getMe` is never delayed. The Test button did
getUpdates + getMe + sendMessage on three connections: 2,324 ms, up to ~5.3 s with the penalty. Now
it discovers only when no team chat is known (the scheduler polls every minute anyway), remembers
the bot's name per process, and uses one connection: **822 ms** (1,164 ms on the first click after a
restart). What remains is one HTTPS round trip; Telegram closes idle connections within ~5 s, so a
kept-open client would not help clicks spaced apart.

**Fuzzing (hypothesis; tests/fuzz/test_alert_fuzz.py, tests/pipeline/test_telegram_alerts_fuzz.py,
hostile-input cases in tests/api/test_api_alerts.py).** Defects found and fixed:

| # | Where | Defect | Example |
|---|---|---|---|
| F1 | `messages.show` | control/format characters kept: a right-to-left override or zero-width space could make a value read as something else | `\x1b`, `\u202e` |
| F2 | `messages._fit` | length counted in Python characters, Telegram counts UTF-16 units: an emoji-heavy alert was 7,090 units and would be refused | 200 × 😈 |
| F3 | `rules.decide` | a non-string verdict raised `TypeError` | `verdict_before=[None]` |
| F4 | `telegram.chat_events` | ids beyond BIGINT passed on: the database write failed on every retry (a poison update blocks discovery for ever) | `update_id = 2**63` |
| F5 | `config._public_url` | control characters accepted in the link base | `HTTP://\x1b` |
| F6 | `pipeline/alerts.build_findings` | a report title that is itself an internal value was listed (reports were filtered by TLP only) | title `10.0.0.5` |
| F7 | `telegram.chat_events` | a NUL byte in a group title cannot be stored: another poison update | title `\x00` |
| F8 | `messages.show` | only http(s) was defanged; `tg://` (Telegram's own links, no dot needed) and `ftp://` stayed live | `tg://resolve?domain=x` |

Also: each update is now recorded on its own savepoint, so one that cannot be stored is skipped
and logged and the offset still moves past it. Held under fuzzing: any chat id in the URL and any
`notify` value is a 4xx, never a 500. Deep run: 20,000 examples per pure property, 600 per database
property, 12/12 pass (3 min 39 s). Two failures on the way were faults in the tests themselves (a
regex that matched the defanged `[://]`, and a NUL label written straight into a table that real
labels, read from PostgreSQL, can never contain).
