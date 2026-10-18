# ADR 0016 — Reading the graph, and remembering what was expanded

**Status:** accepted · **Date:** 2026-09-21 (migration 005)

The relationship graph is the product's central view. This ADR covers the two halves the explorer
needs below the API: **reading** a bounded picture around a node (database only, free), and
**remembering** where each on-demand relationship group stands (fetching spends quota).

## Reading: `repository.neighbourhood` and `pipeline.graph_for`

`graph_for(session, query, depth=…, …)` resolves the query as `lookup()` does (indicator, revoked
ATT&CK id → current, a name → the one entity it names exactly, else `ambiguous` with matches) and
returns the sub-graph around it. It never calls a source.

Rules — each fixes a problem found in the previous build's explorer or in the real ATT&CK graph:

| Rule | Why |
|---|---|
| `per_node` cap (default 25), edges ranked confidence → last seen → id | One hub decided the whole picture: T1059 is used by hundreds of groups and tools |
| Filters (edge type, node type, source, min confidence, inferred) apply **during** the walk | Filtering after the limit returned fewer nodes than asked and left nodes floating, disconnected |
| Nodes admitted in frontier order then edge rank; `max_nodes` (default 150) | Deterministic: the same data always gives the same picture |
| The edge that first reached each node ("tree edge") always returned; `max_edges` never cuts below the tree | Every node keeps a path to the root |
| Every node carries `degree` and `hidden` | "+480 more" instead of silently dropping |
| `truncated` names the limit that cut (`max_nodes`, `per_node`, `max_edges`) | The previous build said "truncated" when the result was exactly full |
| Direction kept; every asserting source listed | ADR 0009 |
| Bad requests raise `GraphQueryError` with the reason (depth 0–3, limits, unknown type/source) | The API maps it to 422 |

Co-hosted domains are not stored (O(n²)); they are `rel_types=["resolves-to"], depth=2`.

**Measured** on the dev database (ATT&CK 19.2 seeded): APT29 depth 1 / 2 / 3 median 5 / 20 / 36 ms;
T1059 depth 3 23 ms; `facaai3.com` ~5 ms.

**Verified** by a reference implementation: a plain Python breadth-first walk of the same rules.
Over 250 random graphs × random queries (node types, edge types, confidences, inferred flags, 1–3
asserting sources, every filter and limit), the SQL result equals the oracle exactly — node order,
hops, edge order, hidden counts, truncation flags. Without limits it equals plain shortest-path BFS,
and deeper never removes nodes. Seven deliberate bugs (ranking reversed, node filter dropped, tree
edges not first, off-by-one on `max_nodes`, inferred filter ignored, source filter ignored, wrong
per-node flag) were each caught.

## Remembering: `relation_expansions` (migration 005)

`expand()` used to throw away "66 in total" and the next-page cursor after each request. Now one row
per (node, source, group) keeps total, fetched, pages, next cursor, last status and last success.

* `expand(…, more=True)` continues from the stored cursor — clients never handle cursors — and sends
  nothing when there is nothing left or nothing was fetched yet.
* A failed "load more" keeps the cursor and counts; a retry continues.
* Two analysts pressing "load more" on the same cursor count the page once (the update applies only
  while the stored cursor still matches); edges are idempotent anyway.
* `no_key` is never stored (config, not data; ADR 0003) — enforced by a CHECK as well.
* Adapters declare their groups per indicator type (`relation_groups`); a group they do not serve is
  refused before anything is sent or stored (tested with `../../etc/passwd`, NUL, 1000 characters);
  a value never sent to third parties (ADR 0004) has no groups and cannot be expanded.
* `expansions_for()` merges the groups with their state: the explorer's expand menu.

Verified against a reference model of the state machine over random attempt sequences (statuses,
current / stale cursors); four deliberate bugs caught.

## Known limits

* Among edges of equal confidence the tie-break is recency then id: deterministic, not relevance.
  All ATT&CK `uses` edges are 90, so which 25 of APT29's ~110 appear first is not a judgement.
  Since ADR 0038 the places are dealt out in turns per group (relation, direction, node type), so
  one group can no longer take all of them; within a group the tie-break is unchanged.
* The walk is undirected; there is no "outgoing only" filter yet.
* Refresh still does not re-run expanded groups (ADR 0012 limit); the stored state now makes it possible.
  (Done in ADR 0039: a Refresh re-fetches the first page of every expanded group.)
