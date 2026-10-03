# ADR 0024 — Warninglists: known infrastructure, scanners and hosting context

Status: accepted (2026-10-03) · no migration

## Context

GreyNoise was dropped (2026-09-20), so the only "this is ordinary infrastructure" signals were
AbuseIPDB's whitelist, VirusTotal popularity ranks and OTX's validation list, and only when a key
is configured and the source answered. Two things were lost: a benign signal in zero-key mode, and
GreyNoise's "internet-wide mass scanner" label.

MISP publishes ~225 warninglists (CC0): CDN ranges, cloud ranges, top-site lists, scanner ranges,
false-positive hashes. Many are **not** lists of benign things. Cloud hosting, VPN, Tor, dynamic
DNS and URL shorteners are where attackers live; Google's domain list contains GCP VM reverse
names (`1.2.3.4.bc.googleusercontent.com`); the Microsoft list says ".azureedge.net" (meaning "and
every name under it"), and customers choose those names. Treating "is on a warninglist" as "is
benign" would clear attacker infrastructure.

## Decision

1. **Shipped, not fetched** (like ATT&CK, ADR 0015). `scripts/build_warninglists.py` builds
   `data/warninglists/warninglists.json.gz` (163 lists, 236,282 entries, 1.8 MB) from a clone of
   the MISP repository, deterministically (same commit → same bytes), and records the commit. No
   database table: matching is in memory (`pipeline/warninglists.py`, ~2 s to load once per
   process, then under 1 ms per lookup). Nothing is ever sent anywhere.
2. **Every list has a kind, chosen by us, and the kind decides what a match means:**
   * `benign` (37 lists): CDN edges, vendor service addresses, top-10k sites (Tranco), vendor
     domains, CRL/OCSP, sinkholes, security-vendor blogs, false-positive and empty-file hashes.
   * `scanner` (95 lists): every MISP `*-scanning` list plus Shadowserver, Onyphe, Driftnet…
     This replaces the GreyNoise scanner label.
   * `context` (31 lists): cloud hosting, open DNS resolvers, dynamic DNS, URL shorteners, parking,
     IPFS gateways, link-in-bio, LOTS ("trusted sites attackers abuse"), the EICAR test file.
   `benign` and `scanner` matches are the **counterweight** (the aggregate's `benign_context`);
   `context` matches are shown and never counted.
3. **A benign list matches the exact name only.** MISP's leading dot is ignored, and the build
   drops any benign entry *inside* a shared platform (`PLATFORM_DOMAINS` plus googleusercontent,
   sharepoint, onmicrosoft, duckdns…); the platform's own apex stays. A **context** list matches
   the name and every name under it: `evil.duckdns.org` *is* on a dynamic-DNS provider, and
   saying so clears nothing. Trade-off: some real Microsoft/Google subdomains get no counterweight
   (lower recall); no attacker-chosen name ever gets one.
4. **Open DNS resolvers are context, not benign.** `public-dns-v4` is 61,000 resolvers from
   public-dns.info, many of them home routers. `8.8.8.8` still reads benign from the sources.
5. **A URL is matched through its host and never cleared by it** (`via_host`), consistent with
   ADR 0023: a phishing form on `docs.google.com` is still phishing.
6. **Evidence, not a vote** (aggregate rule 7): a counterweight match sets `benign_context` and
   adds a rationale line; verdict, score and confidence never move. It works with no source at all.
7. The case file carries `warninglists` (list, title, kind, note, matched entry, via_host); the
   assessment adds one fact per match citing `warninglist:<name>` (accepted by the validator),
   and a judgment when a flagged address is a known scanner. CLI: `listed` lines; UI: chips with
   the note as a tooltip.

Left out on purpose: Tor exits and VPN ranges (a snapshot goes stale within hours; AbuseIPDB
reports Tor live), Hetzner (167,000 ranges, more than every other list together), the 1M-entry
top lists and `windows-binary-hashes` (55 MB), `cisco_top*` (Umbrella ranks by DNS volume, which
puts busy malware domains in the top lists), regex/substring lists.

## Consequences

* Zero-key mode now says "Censys scanner" or "Cloudflare edge" with no key and no request.
* The data ages: cloud and scanner ranges change. Rebuild with the script (the commit is in the
  file); a stale range list can miss, it cannot clear a name that was never listed.
* Not used yet: feed extraction could drop `security-provider-blogpost` names and empty-file hashes
  as noise; batch rows do not show listings.
