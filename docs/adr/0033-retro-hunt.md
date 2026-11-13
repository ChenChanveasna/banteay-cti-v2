# ADR 0033 — Retro-hunt: match a pasted log against the database

Status: **removed 2026-11-13 (ADR 0056)** — kept as the record of what was built and why · was: accepted (2026-10-12) · migration 014 · roadmap Tier 2

## Context

A lookup answers "is this indicator bad?". A SOC is also asked the opposite question, usually when a
new report arrives: **"did any of our machines already talk to this?"** The answer is in old
firewall, proxy and DNS logs, written before anyone knew the indicator was bad. Checking them by
hand, one lookup at a time, does not scale; bulk lookup (ADR 0014) needs a clean list of indicators,
not a raw log, and it spends quota on every new value.

MISP calls the result a *sighting*. The roadmap lists it as "log retro-hunt".

Measured on this machine (2026-10-12): `extract_iocs` already reads log lines correctly: `ip:port`
gives the IP, `CONNECT host:443` gives the host, a URL gives both the URL and its host, and private
addresses (`10.0.5.22`) are not returned. 20,000 ordinary log lines (1.3 MB) took 2.85 s to extract
line by line.

## Decision

1. **Database only.** Every indicator extracted from the log is matched against `nodes.lookup_key`
   in one query. Nothing from the log is sent to any source: no quota, an instant answer, and an
   internal log never leaves the building (ADR 0004). No source adapter is involved at all.
2. **Line by line**, so each match knows the lines it was on (line numbers kept up to 20, the full
   count always) and one example line (300 characters). A line longer than 8,192 characters is cut,
   not dropped (bounds the regex cost per line). The whole log is capped at 2 MB (~5 s of extraction).
3. **Which verdict counts.** A match is *flagged* when the team's analyst verdict (ADR 0025) is
   malicious or suspicious, or, with no analyst verdict, when the stored aggregate is. So a false
   positive marked `benign` stops being a hit, and an analyst can flag an indicator no source ever
   scored. Both verdicts are returned. A node that was never assessed is `unknown` with no score,
   never clean.
4. **Unknown is not clean.** An indicator the database does not know is listed as unknown, never as
   a match. The UI offers to send those to a batch (which is the only step that spends quota, and
   the analyst chooses it). Internal names (`dc01.corp.local`) are still matched, since an analyst
   may have flagged one, but when unknown they are only counted: they could never be looked up.
5. **One job per hunt** (`jobs.kind = 'hunt'`, migration 014 widens the CHECK). The full result is
   stored in `jobs.parameters['result']`, with the verdicts **as they were at hunt time**, so a past
   hunt reads the same later. Each matched indicator gets a `job_targets` row (status `match`,
   `node_id` set). Up to 1,000 matches (flagged first) and 500 unknown values are kept. The log
   itself is not stored, only the example line per match.
6. **"Seen in our logs".** The case file gets `hunts`: the latest 5 hunts that matched the indicator
   (from those `job_targets` rows). The lookup page shows them as chips linking to the hunt.
   `node_sightings` was not used: its key is `(node, source)`, and a hunt is not a source; adding a
   fake source row would show up in the source list, quota and health panels.
7. **Who.** Running a hunt needs `batch:write` (analysts and admins: it is triage work and writes a
   job); reading hunts needs `intel:read`. Every hunt is audited (`hunt.run`).
8. **Synchronous.** No background thread: matching is one query, so `POST /hunts` returns the result.

## Interfaces

* `pipeline.hunt(session, text, label=)` → result dict; `hunt_report(session, id)`, `list_hunts()`.
* API: `POST /api/v1/hunts` `{text, label}`, `GET /api/v1/hunts`, `GET /api/v1/hunts/{id}`.
* CLI: `banteay hunt run fw.log`, `banteay hunt show 12`, `banteay hunt list`, `--json`.
* UI: **Retro-hunt (logs)** page (paste or open a file; the file is read in the browser and sent
  through the same route and limits), hunt view, and the "Seen in our logs" chips on the lookup page.

## Consequences

* A hunt finds only what the database already knows. Its value grows with the feeds, lookups and
  analyst verdicts already stored; a hunt run tomorrow over the same log can find more.
* Timestamps in the log are not parsed (every log format differs). The hunt records when it ran,
  not when the log line was written; the example line carries the original timestamp for a person
  to read.
* Not done: matching a URL's host when only the host is known (the extractor already returns the
  host as its own indicator, so it matches anyway); a CIDR or ASN match ("anything in AS140227");
  scheduled hunts over a log directory.
