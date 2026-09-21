# ADR 0004 — Non-routable addresses are never sent to a third party

**Status:** accepted · **Date:** 2026-09-19

## Context

The canonical bulk-triage input is a firewall or log export, which is mostly
RFC 1918 space. The previous build sent every address in such an upload to
VirusTotal, AbuseIPDB, OTX and GreyNoise — one call per address.

Three separate problems: internal network layout was transmitted to four
third parties; two of them reject such addresses with HTTP 400, so the calls
burned rate-limited quota to learn nothing; and the empty result rendered as
a green "benign" verdict, which reads as *checked and cleared* rather than
*never applicable*.

## Decision

`IpContext.is_routable` is computed once in layer 0 and is the single
predicate governing this. A non-routable address short-circuits every
network source to `status="unsupported"` with an explicit summary, and is
excluded from scoring exactly like `no_key`.

RFC 5737 / RFC 3849 documentation ranges are the deliberate exception: they
are what the demo corpus is built from and are public examples by
definition.

## Consequences

Enforced in three places on purpose — extraction drops private addresses
from report text, the pipeline short-circuits them, and the
`no_private_addresses_sent_to_sources` integrity check audits the result.
This is a disclosure control, so one layer of defence is not enough.

## Addendum — 2026-09-20: the rule was one step too narrow

Fuzzing found that the guard covered IP *indicators* only, and even there
`100.64.0.0/10` (RFC 6598 carrier-grade NAT) was reported routable. Three ways
to leak remained:

* an internal **hostname** (`dc01.corp.local`, `*.lan`, `*.internal`,
  `*.home.arpa`, `*.svc.cluster.local`, or a single-label name) is a
  `domain`, and `domain` is an enrichable type;
* a **URL** whose host is a private address or internal hostname
  (`http://10.0.0.5/admin`, `http://169.254.169.254/latest/meta-data/`);
* the `no_private_addresses_sent_to_sources` audit only knew four IPv4 ranges,
  so it could not have noticed any of the above.

**Decision.** `banteay.indicators.scope.outbound_block_reason(indicator)` is now
the single predicate. It returns a human-readable reason (or None), which the
pipeline puts straight into the `unsupported` observation's summary.
`Indicator.is_sendable` is `is_enrichable and no block reason`. `ip_context()`
also gained a backstop: anything the stdlib says is not globally reachable can
never be `is_routable`, whatever specific flags fired. The SQL audit was widened
to match and must be kept in step with `scope.py`.

RFC 2606 example names and the documentation ranges remain allowed (unchanged).
