# ADR 0056 — Retro-hunt is removed

Status: accepted (2026-11-13) · no migration · supersedes ADR 0033

## Context

The log retro-hunt (ADR 0033: paste a firewall, proxy or DNS log, match its indicators against the database) is not
used. It still cost something to carry: a route family, a pipeline module, a CLI command, a page, a navigation entry, a
`hunts` field in every case file, and tests for each.

## Decision

1. **Removed**: `api/routes/hunts.py`, `pipeline/hunt.py`, `banteay hunt`, the UI page `Hunts.tsx` with its `/hunt` routes and
   navigation entry, the "Seen in our logs" chip on the Lookup page, and `CaseFile.hunts` (the `hunts` key of the case-file
   JSON is gone), with the tests that covered them. `hunt` is no longer a valid job kind in `repository/jobs.py`.
2. **Migration 014 stays.** Applied migrations are verified on every start of `api` (ADR 0053): editing or deleting one stops the
   container. 014 only widened `jobs_kind_check` to allow kind `hunt`; with no code writing that kind the constraint is
   harmless, and `job_targets.status = 'match'` likewise stays valid. A later migration may tighten both.
3. **No data was touched.** The live database held no hunt job (kinds: feed 70, lookup 5, measured 2026-11-13). A database that
   does hold old hunts keeps those job rows; nothing reads them.
4. ADR 0033 is kept and marked removed: it records what was built and why.

## Consequences

* The case-file API loses one key, `hunts`; the only consumer was the Lookup page, updated in the same change.
* `client_max_body_size 3m` in the UI's nginx stays (it was sized for a 2 MB log); only its comment changed.
* Bringing the feature back means restoring it from git history (ADR 0033 describes it) and, if the constraint was tightened, a new migration.
