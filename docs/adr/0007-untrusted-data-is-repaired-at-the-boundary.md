# ADR 0007 — Untrusted source data is repaired, not rejected

**Status:** accepted · **Date:** 2026-09-20

## Context

Source responses are untrusted input. Fuzzing found four ways a well-formed API
answer crashed a database write, none caught by the contracts: a NUL byte in any
string (`ValueError` for text, `unsupported Unicode escape sequence` for jsonb —
VirusTotal file names and exif fields can carry one), `NaN`/`Infinity`, a lone
UTF-16 surrogate, and a non-JSON type such as `datetime`. A fifth,
`validate_observation`, validated the facts and then returned the caller's
*original* dict, discarding every normalisation the contract performs.

## Decision

1. `banteay.db.jsonsafe.json_safe()` / `clean_text()` **repair** rather than
   reject: strip NUL, replace unencodable characters, `NaN`→null, datetimes→ISO,
   sets→sorted lists. One bad character in one file name must not cost the analyst
   the verdict that came with it.
2. The contract applies it to `summary`, `facts`, `evidence`, `raw`. The
   repository applies it again in `record_observation`, `start_job`,
   `add_job_target`, `log_event` and the graph upserts, because the repository is
   the only writer and a direct caller must be safe too.
3. `validate_observation` returns the contract's **normalised** facts
   (`model_dump(exclude_unset=True)`), so what is stored is what was validated.
4. Fact lists over their cap are **truncated** (`_capped`), not rejected: a busy
   IP with 500 co-hosted domains keeps its verdict and its first 64 hostnames.

## Consequences

Data can be silently altered (a NUL removed). That is deliberate and is limited to
characters PostgreSQL cannot store. `raw` keeps everything else byte-for-byte.
The helper lives in layer 1 so both `repository` and `validation` may import it
without breaking the layering rule.
