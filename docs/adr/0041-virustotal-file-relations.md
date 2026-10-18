# ADR 0041 — VirusTotal file relations: contacted hosts and dropped files

Status: accepted (2026-10-18) · no migration · ADR 0010 (VirusTotal adapter), ADR 0016 (expansion), ADR 0038 (groups)

## Context

ADR 0038 draws the graph in relationship groups, including "Contacted domains / IPs / URLs" (C2
candidates) and "Dropped files". No source wrote those edges: for a file, VirusTotal's adapter served
only `mitre` (ATT&CK techniques from the sandboxes). A file's most useful pivots, *where it calls home*
and *what it writes to disk*, were missing, and the domain side ("communicating files") had no
counterpart from the file side.

VirusTotal's documentation marks `contacted_domains`, `contacted_ips`, `contacted_urls` and
`dropped_files` as available to everyone [doc]. Measured on the free key, 2026-10-18, for the Silver
Fox sample `00ef65d6…` that talks to `facaai3.com` (one request each, `limit=10`):

| Group [measured] | Answer |
|---|---|
| `contacted_domains` | 200, 7 domains, no cursor: `facaai3.com` (14 engines) and six Windows/CDN names (`time.windows.com`, `www.msftncsi.com`, `www.bing.com`, Akamai, Fastly…), all 0 engines |
| `contacted_ips` | 200, 10 of 20 with a cursor: `154.23.182.117` (9 engines) among CDN and Microsoft addresses |
| `contacted_urls` | 200, `count: 0`, empty |
| `dropped_files` | 200, 6 files: one at 41/68 engines, two never analysed (the object is its id alone) |

Each related object comes **whole** (a domain ~16 KB, an IP ~24 KB, a file ~25 KB; 461 KB for one page
of IPs), mostly per-engine results and RDAP/WHOIS/certificate blobs.

## Decision

1. **Four more groups for MD5/SHA-1/SHA-256 files** (`FILE_GROUPS`), each one request per page through
   the existing `fetch_relations` (`limit` ≤ 40, `cursor` for "load more"): expanded from the graph page
   or `banteay expand <hash> virustotal <group>`, never on a lookup (quota, ADR 0016). A Refresh
   re-fetches the first page of any that were expanded (ADR 0039).
2. **Edges:** `file --communicates-with--> domain | ip | url` (confidence 70: a sandbox saw the
   connection) and `file --drops--> file` (75, like communicating files). Each edge carries the
   target's own `vt_last_analysis_stats`; a dropped file also brings its typed file facts
   (`file_facts`, the same as communicating files), merged into `file_facts` with VirusTotal's
   attribution. Listed targets keep verdict `unknown`: listed is not analysed.
3. **Sandbox noise is kept, not filtered.** The Windows/CDN contacts are real contacts. Hiding them by
   name would need a list we would have to maintain, and a C2 on a CDN would vanish with them. The
   target's detection stats on every edge (and the graph's colouring by verdict) tell `facaai3.com`
   (14) from `time.windows.com` (0).
4. **A URL is read from `attributes.url`** (the object id is a hash). A target that layer 0 does not
   accept as an indicator is skipped, so one odd name in a sandbox list cannot fail the whole page.
5. **Fixtures:** the four recorded pages, with the heavy keys dropped by a recorder trimmer
   (`_trim_related_objects`: `last_analysis_results`, `rdap`, `whois`, `last_https_certificate`,
   `pe_info`; 461 KB → 11 KB), noted in `_meta.trimmed`. The real `contacted_urls` page is empty, so a
   `constructed` page (VirusTotal's URL-object shape, an RFC 2606 name, plus two odd items) tests the
   URL path; it is labelled as such.

## Consequences

* The file side meets the domain side: the domain's "communicating files" page and the file's
  "contacted domains" page assert the same `file --communicates-with--> domain` edge, stored once with
  VirusTotal's attribution (ADR 0009).
* An expanded file now shows its likely C2 and its payloads in the graph groups ADR 0038 drew empty.
* Free-tier cost is unchanged per click (one request); four more groups mean more to click.
* Not built: `execution_parents` ("dropped by"), `bundled_files` ("contains"), also marked available to
  everyone [doc]; warninglist markers on graph nodes, which would label the Windows/CDN noise.
