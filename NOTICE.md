# Notices and attributions

Banteay CTI is released under the MIT Licence (see `LICENSE`). This file records the third-party
data and software it redistributes or depends on, and the attributions those sources require.

---

## 1. Redistributed data

### MITRE ATT&CK®

This project ships an extract of the MITRE ATT&CK Enterprise v19.2 STIX 2.1 bundle
(`data/attack/enterprise-attack-19.2.min.json.gz`, built by `scripts/build_attack.py` from
`enterprise-attack-19.2.json`, SHA-256 `dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4`,
from <https://github.com/mitre-attack/attack-stix-data>). It contains tactic, technique, group and
software identifiers, names, aliases, descriptions, platform lists, `uses` relationships and the
revocation map. Descriptions are reproduced verbatim.

> **© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of
> The MITRE Corporation.**

ATT&CK® is a registered trademark of The MITRE Corporation. Use here is nominative — to identify the
framework whose data is displayed — and does not imply endorsement or affiliation. MITRE's terms grant
a non-exclusive, royalty-free licence for research, development and commercial use, conditional on
reproducing this designation. Terms of use:
<https://attack.mitre.org/resources/legal-and-branding/terms-of-use/>

The attribution is printed wherever ATT&CK data is shown (`banteay attack …`, and any lookup or
search result that contains an ATT&CK object).

### MISP warninglists

`data/warninglists/warninglists.json.gz` (built by `scripts/build_warninglists.py`) is an extract of
163 lists from <https://github.com/MISP/misp-warninglists>; the commit it was built from is recorded
inside the file. MISP warninglists are released under CC0 1.0 Universal (public domain dedication),
so no attribution is required; it is given here as a courtesy. The original list authors and sources
are named in each list's title and description.

### RDAP bootstrap and Public Suffix List

`data/rdap/rdap.json.gz` (built by `scripts/build_rdap.py`) holds IANA's RDAP bootstrap registries
(<https://data.iana.org/rdap/>, public registry data; the publication date is recorded inside the file)
and the rules of the ICANN section of the Public Suffix List (<https://publicsuffix.org>) for top-level
domains that have an RDAP server. The Public Suffix List is subject to the Mozilla Public License 2.0
(<https://mozilla.org/MPL/2.0/>); the extracted rules are unmodified apart from IDN labels being
written in their ASCII (punycode) form, and the original is available at the address above.

### Dark-web search (OpenTor)

The engine list, the result-page parsing and the content blacklist in `src/banteay/sources/darkweb.py` are
adapted from OpenTor, <https://github.com/vichhka-git/OpenTor>, MIT Licence, © 2026 OpenTor Contributors.
OpenTor states that it includes code adapted from SICRY (<https://github.com/JacobJandon/Sicry>) and
OnionClaw (<https://github.com/JacobJandon/OnionClaw>), both by JacobJandon, and that its engine catalogue
originates from Robin (<https://github.com/apurvsinghgautam/robin>, @apurvsinghgautam); all MIT Licence.
OpenTor's page fetching, crawler, cache and command line are not included.

> MIT License — Copyright (c) 2026 OpenTor Contributors
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
> associated documentation files (the "Software"), to deal in the Software without restriction, including
> without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the
> following conditions: The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
> KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
> PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR
> ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

### Test fixtures

`tests/fixtures/golden/` holds responses recorded from VirusTotal, AbuseIPDB, AlienVault OTX, NIST
NVD, CISA (KEV catalogue, advisories feed), ransomware.live, RansomLook, Shodan InternetDB, crt.sh, abuse.ch
(ThreatFox, URLhaus, MalwareBazaar), urlscan.io and RDAP registries (Verisign, PIR, CentralNic, Nominet, ARIN, RIPE NCC, registro.br), used only to test the
parsers offline. API keys are scrubbed. NVD and CISA content is a U.S. government work in the public
domain; the other providers' content is used for testing under their terms and is not redistributed
as a data product.

---

## 2. Data retrieved at runtime (not redistributed)

VirusTotal, AbuseIPDB, AlienVault OTX, abuse.ch (ThreatFox, URLhaus, MalwareBazaar), urlscan.io (search only), Shodan
InternetDB, RDAP registries, crt.sh, NIST NVD, CISA KEV and advisories, ransomware.live and RansomLook are queried at runtime with the
operator's own keys where required. abuse.ch's terms allow authenticated use for not-for-profit purposes (§3.1);
commercial use needs a paid subscription (§4). CVE® is a registered
trademark of The MITRE Corporation, used nominatively.

---

## 3. Third-party software

| Package | Licence |
|---|---|
| SQLAlchemy | MIT |
| pydantic | MIT |
| httpx (with socksio, for the Tor proxy) | BSD-3-Clause |
| Beautiful Soup 4 (dark-web result pages) | MIT |
| defusedxml | PSF-2.0 |
| stix2, stix2-patterns (OASIS Open, STIX 2.1 export) | BSD-3-Clause |
| antlr4-python3-runtime (used by stix2-patterns) | BSD-3-Clause |
| simplejson, pytz (used by stix2) | MIT |
| requests (used by stix2; not called by Banteay) | Apache-2.0 |
| pytest, pytest-cov | MIT |
| hypothesis | MPL-2.0 (development only, not shipped) |
| ruff | MIT (development only) |
| mypy | MIT (development only) |
| **psycopg2-binary** | **LGPL-3.0-or-later** (see note) |
| PostgreSQL, pgvector (`pgvector/pgvector` Docker image) | PostgreSQL Licence |
| Tor, curl (Alpine Linux packages in the locally built `docker/tor` image, run unmodified, not redistributed) | BSD-3-Clause, curl (MIT-style) |

> **psycopg2 note.** psycopg2 is used unmodified, as a library, through its public API. The LGPL
> permits this without imposing its terms on the calling application, so Banteay CTI's own MIT
> licence is unaffected.

---

## 4. Name and trademarks

"Banteay" (បន្ទាយ) is a Khmer noun meaning *fortress*. Product and company names referenced in this
project — including VirusTotal, AbuseIPDB, AlienVault OTX, abuse.ch, ThreatFox, URLhaus, MalwareBazaar, GreyNoise,
OpenCTI and MISP — are the
trademarks of their respective owners and are used nominatively. No affiliation or endorsement is
implied.

---

## 5. Academic use

Coursework produced for the Department of Information Technology, American University of Phnom Penh.
Redistribution of the code is governed by the MIT Licence. Redistribution of the bundled ATT&CK extract
remains subject to MITRE's terms of use, reproduced in section 1.
