# ADR 0038 — Graph explorer: relationships drawn in groups

Status: accepted (2026-10-17) — built: grouped radial canvas (UI), per-group places and counts in
`repository.neighbourhood`

## Context

The graph explorer drew v1's force-directed canvas: every neighbour of the root was pushed around it
by the same forces, so the ten files that talk to `facaai3.com`, its three name servers, its address
and the actor and malware OTX links it to ended up mixed in one ring, each with its own line to the
root. Nothing on the screen said which nodes were "communicating files" and which were "name
servers"; the relation name only appeared on an edge when zoomed in. Two hops from APT28 (150 nodes,
940 edges) was a hairball.

Reading the data behind it showed a second problem, below the UI. `neighbourhood` keeps a node's
`per_node` (25) strongest edges, ranked confidence → last seen → id. Every ATT&CK edge has confidence
90, so the tie-break decided: APT28 has 29 software and 93 techniques, and the 25 places all went to
software — **not one technique was drawn** (ADR 0016 listed the tie-break as a known limit). In the
same way the 25 places of `chipmongbank.com` all went to its 39 crt.sh subdomains, hiding its
addresses, name servers, the file that contacts it and the malware families it is linked to.

## Decision

1. **Groups, from the parent's side.** Each node's children (the API's tree edges) are put into a
   group by relation, direction and what is at the other end, named as an analyst says it:
   *Contacted domains / IPs / URLs* (where a file connects to when run — where its C2 shows up),
   *Dropped files*, *Contains*, *Communicating files* (files that connect to this host: if they are
   malicious, it is likely their C2), *Resolves to*, *Resolving domains*, *Subdomains*, *Name
   servers*, *Hosted URLs*, *Vulnerabilities*, *Attribution* (indicates + attributed-to), *Techniques*,
   *Software*, *Used by groups*, *Claimed victims* (a leak site's claim, not a confirmed breach)…
   One table in `frontend/src/graphGroups.ts` (`RULES`) holds every rule with a colour and a one-line
   explanation; a relation with no rule keeps its own name. Hosts a file contacted are called
   *contacted*, not *C2*: the data says the file connected there, not what the host is for; the
   explanation says that this is where a C2 server appears, and the verdict colour says which hosts
   are known bad.
2. **A hub per group.** A node with two or more groups gets one hub per group: a small circle with
   the number of members, on a spoke that carries the group's name (and "+N" when more are stored
   than drawn). A node whose children form one group needs no hub; the group's name is shown under
   its own name ("Claimed victims · 25" under Safepay).
3. **A radial tree that floats.** `radialLayout` gives every node a home: the root in the middle,
   its hubs on a ring, each group's members fanned out on the next ring inside the slice of the
   circle the group was given; deeper hops repeat the pattern further out. Slices are in proportion
   to what hangs below (the angle each node needs: one 36-unit slot at its ring), with a gap after
   each group; when the circle is too small the rings move out. A d3-force simulation (v1's floating
   feel, kept on purpose) pulls each node towards its home, holds it to its parent at the layout's
   distance and keeps it off its neighbours: a new graph blooms out of the root and lands on the
   layout. The analyst can rearrange at will: a dragged node takes its home along, and so does what
   hangs from it, so it stays where it is dropped and its group follows in formation (springs take
   the new lengths, so the parent is not tugged back); the arrangement survives folding, hiding and
   fetching more, "Put every node back" returns to the layout, Pause/Resume stops or restarts the
   movement. (A first take pulled every node back to the layout on release, so nothing could be
   rearranged.) The layout cools slowly (`alphaDecay` 0.016): at
   d3's usual 0.028 the soft pull faded before nodes arrived, they stopped ~15 % short and groups
   overlapped. It stops by itself after ~5 s, so an idle page costs nothing. Leaf names point
   outwards (read left to right on both sides); the root's name goes below, above, right or left —
   the first spot no spoke crosses. Fit to view measures the names, so none is cut by the canvas edge.
4. **Edges outside the tree** (APT28 at two hops: ~790 of 940) are faint curves through the
   middle, switched off by default above 24, and a hovered node always shows its own.
5. **Analyst controls.** Click a hub: the side panel lists its members (verdict, name; click one to
   select it) with the group's explanation and how many are not drawn. Double-click a hub: fold or
   unfold it. The Groups panel hides or shows a group everywhere. A selected node lists its edges per
   group, drawn or not ("Techniques 93"), which says what centring on it would show. Dragging a node
   moves what hangs from it.
6. **The API deals `per_node` out in turns** (`repository.neighbourhood`): the strongest edge of
   every group, then the second of every group, and so on — strongest first within a group and
   between groups in one turn. Groups here are (relation, direction, node type at the other end), so
   they are at least as fine as the UI's. APT28 at one hop is now 13 software + 12 techniques;
   `chipmongbank.com` keeps 8 subdomains and shows its 2 addresses, 6 name servers, 1 file and 8 of
   its 18 malware / actor links.
7. **The nodes the walk went through carry `groups`** (hop < depth: the only ones with children in
   the picture): their edges counted by (relation, direction, node type), unfiltered like `degree`.
   The UI turns them into "+81" on a spoke and the per-group list of a selected node. Counting them
   for every drawn node tripled a one-hop ATT&CK picture (its 25 neighbours have thousands of edges).

## How it was checked

* **Reference walk** (`tests/integrity/test_neighbourhood.py`): the oracle deals the places in turns
  too and computes `groups`; the SQL must equal it exactly on 250 random graphs × random queries,
  plus 80 hub-shaped graphs (one node, many edges in few groups) added because in the random graphs
  most groups hold one edge: with the turns removed from the SQL, the random-graph test still passed
  and only the new hub test and the named test failed. Named test: 30 strong edges to files and 4
  weak ones to CVEs, `per_node` 10 → 4 CVEs drawn, turn by turn.
* `test_the_real_attack_graph_stays_bounded_and_fast` asserted sum(degree) > 10 × edges, a stand-in
  for "the picture is a small part of what exists". Fair turns admit lower-degree nodes (software
  and groups beside techniques), so the ratio fell to 8×; the assertion now states the intent
  directly: drawn edges are under a fifth of the edges touching the drawn nodes (994 of ~7,100).
* **Measured** on the dev database, HEAD and this change interleaved, median of 31 runs each:
  `facaai3.com` depth 1 9.7 → 13.3 ms, depth 2 13.7 → 19.7 ms; `chipmongbank.com` depth 1 11.8 →
  15.6 ms; APT29 depth 1 11.9 → 14.1 ms, depth 2 32.0 → 39.6 ms, depth 3 86.2 → 123.7 ms; T1059
  depth 3 60.4 → 128.2 ms. The 3-hop cost is the second ranking sort over ~9,000 candidate edges of a
  124-node frontier. Tried and dropped, as no faster within noise (42–47 ms for all four forms, same
  rows): filtering rows past turn `per_node` before the second sort, byte-order (`COLLATE "C"`) group
  keys; integer group keys saved ~8 ms of 44 but needed lookup arrays in the SQL.
* **UI**, in headless Chromium against the real page with the API answered from `/graph` responses
  dumped from the dev database (a scratch harness outside the repo; no account created, nothing
  sent to a source): `facaai3.com` 1 and 2 hops, `chipmongbank.com`, `66.240.205.34`, APT28 1 and 2
  hops, T1059, Safepay. Driven: select a hub (member list shown), fold it, hide a group, hover;
  frames at 250 ms / 900 ms / 6.5 s show the bloom and the landing; a dragged hub pulls its members
  and floats home after release. `npm run build` and `tsc` clean; no new dependency.

## Consequences

* The movement runs in the browser only; the server's cost is the query change above.
* A first version of this change dropped the simulation (fixed positions with a glide): the
  grouping was clean but the picture no longer floated; the simulation was put back on top of
  the layout.
* Groups whose names do not fit their spoke at the current zoom are shortened ("Communicating…");
  hovering the hub, the side panel and the Groups panel give the full name.
* Not built: VirusTotal's file relations `contacted_domains`, `contacted_ips`, `dropped_files` are
  not fetched yet, so *Contacted…* groups appear only for edges learnt from the host side
  (`communicating_files`) and *Dropped files* only once a source provides `drops` edges (both
  fetched since ADR 0041). Graph
  filters (relation, type, source, confidence) are still API-only. (Type, source and confidence
  filters: ADR 0040.)
