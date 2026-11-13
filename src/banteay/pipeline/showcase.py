"""A large synthetic corpus for a separate demo database (ADR 0055).

`banteay seed demo` (demo.py) is small, labelled in plain sight, and safe on any database. This is the other
thing: enough invented data that every page looks lived-in, with nothing on screen saying "demo".

What keeps that honest:

  * **Invented names only.** Ten ransomware groups, three actors, six malware families, five publishers and the
    victims are made up; no real company, group, publisher or incident is named. The infrastructure uses
    documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, RFC 5737) and subdomains of
    example.com / .net / .org (RFC 2606), which can never belong to anyone. Techniques are the real MITRE ATT&CK
    reference data, loaded by `seed_showcase`, because a technique id is a public taxonomy, not a claim.
  * **The rows stay flagged.** Observables and entities carry `is_synthetic` and `provenance = 'synthetic-demo'`,
    reports carry `attributes.synthetic`. `BANTEAY_SHOW_SYNTHETIC_MARKERS=off` only stops the screens drawing
    the marker; the flag, the API and the exports keep it.
  * **It refuses to mix.** `seed_showcase` raises `ShowcaseRefused` when the database holds anything that is not
    synthetic or ATT&CK reference data. Invented rows beside real ones cannot be told apart by a reader.
  * **Deterministic and idempotent.** A fixed seed gives the same names, hashes and dates (relative to `now`) on
    every run; a second run changes nothing but timestamps. Nothing is sent to any service.

Verdicts are not typed in: each indicator gets observations from three invented reputation sources and the stored
verdict is `aggregate()` of them, exactly as a real lookup stores it (pipeline/lookup.py).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import random
from dataclasses import dataclass, field

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..db.models import Source
from ..indicators import EntityType, RelType, detect
from ..repository import (
    link_report_node,
    merge_facts,
    record_observation,
    upsert_entity,
    upsert_observable,
    upsert_relationship,
    upsert_report,
    upsert_source,
)
from ..repository.graph import node_id_for
from .aggregate import Aggregate, Opinion, aggregate

UTC = dt.UTC
SEED = 20261113
PROVENANCE = "synthetic-demo"
SYNTH = {"synthetic": True}

# slug -> (name, category, grade, weight). Invented. Reputation sources answer for indicators, the rest publish.
SOURCES: dict[str, tuple[str, str, str, float]] = {
    "northlight-intel": ("Northlight Intelligence", "reputation", "A", 1.5),
    "ledgerwatch": ("Ledgerwatch Reputation", "reputation", "B", 1.2),
    "tidewater-abuse": ("Tidewater Abuse Index", "reputation", "C", 0.8),
    "northlight-labs": ("Northlight Threat Labs", "rss", "A", 1.5),
    "ledgerwatch-blog": ("Ledgerwatch Security Blog", "rss", "B", 1.2),
    "harbourline-news": ("Harbourline Cyber News", "rss", "C", 0.8),
    "ransom-ledger": ("Ransom Ledger", "rss", "C", 0.8),
    "leakwatch": ("LeakWatch Index", "rss", "C", 0.8),
}
_SITE = {"northlight-labs": "northlightlabs.example.org", "ledgerwatch-blog": "blog.ledgerwatch.example.net",
         "harbourline-news": "harbourline.example.com", "ransom-ledger": "ransomledger.example.net",
         "leakwatch": "leakwatch.example.org"}

# name, aliases, malware family, ATT&CK ids, what it goes after
GROUPS: tuple[tuple[str, tuple[str, ...], str, tuple[str, ...], str], ...] = (
    ("Velmora", ("Velmora Locker",), "Gravelpit loader", ("T1566.001", "T1059.001", "T1486", "T1490"), "regional hospitals"),
    ("Quorrin", (), "Tindermoth RAT", ("T1190", "T1078", "T1021.001", "T1486"), "manufacturers"),
    ("Ashvane", ("Ashvane Team",), "Plumbline stealer", ("T1566.001", "T1003.001", "T1567.002", "T1486"), "law firms"),
    ("Tessarune", (), "Gravelpit loader", ("T1190", "T1105", "T1562.001", "T1486"), "local governments"),
    ("Brimholt", ("Brimholt Crew",), "Cinderwick wiper", ("T1078", "T1021.001", "T1490", "T1486"), "logistics firms"),
    ("Okaleth", (), "Hollowvane backdoor", ("T1566.001", "T1027", "T1071.001", "T1486"), "schools and colleges"),
    ("Dravenmoor", ("Dravenmoor Syndicate",), "Brasswing dropper", ("T1190", "T1048", "T1486"), "energy cooperatives"),
    ("Silverquill", (), "Plumbline stealer", ("T1078", "T1003.001", "T1048", "T1486"), "credit unions"),
    ("Marrowgate", (), "Tindermoth RAT", ("T1566.001", "T1059.001", "T1105", "T1486"), "dental and medical groups"),
    ("Pellucid", ("Pellucid Collective",), "Hollowvane backdoor", ("T1190", "T1027", "T1567.002", "T1486"), "software vendors"),
)
ACTORS = (("Ivory Lantern", ("Tindermoth RAT", "Hollowvane backdoor")), ("Quiet Meridian", ("Plumbline stealer",)),
          ("Saffron Tide", ("Cinderwick wiper", "Brasswing dropper")))
MALWARE = {
    "Gravelpit loader": "A first-stage loader delivered by phishing attachments; it fetches the next stage over HTTPS.",
    "Tindermoth RAT": "A remote-access trojan that gives operators a shell, file transfer and screen capture.",
    "Plumbline stealer": "An information stealer that collects browser credentials and staged documents.",
    "Cinderwick wiper": "A destructive tool that overwrites files and the boot record after data has been copied out.",
    "Hollowvane backdoor": "A modular backdoor that keeps a long-lived encrypted channel to its operators.",
    "Brasswing dropper": "A dropper that unpacks and runs the final payload in memory.",
}
_STEMS = ("Larkspur", "Ironbridge", "Meridian Bay", "Copperfield", "Halden", "Tamarisk", "Westmere", "Oakhurst",
          "Brightwater", "Stonegate", "Fernhill", "Kingsmere", "Pennant", "Silverline", "Redcliffe", "Ashgrove",
          "Northvale", "Eastholm", "Greywood", "Highmoor", "Lakeshore", "Marlow", "Newhaven", "Pinecrest", "Queensway",
          "Rosemont", "Southgate", "Thornbury", "Underhill", "Wexcombe", "Yarrow", "Alderley", "Beacon Hill", "Cranmere")
_SECTOR_NAMES = {
    "regional hospitals": ("Regional Hospital Trust", "Community Health Network", "Medical Centre"),
    "manufacturers": ("Manufacturing Ltd", "Precision Components", "Industrial Group"),
    "law firms": ("Law LLP", "& Partners Solicitors", "Legal Group"),
    "local governments": ("City Council", "County Administration", "Borough Council"),
    "logistics firms": ("Freight Partners", "Logistics", "Shipping Group"),
    "schools and colleges": ("School District", "College", "Academy Trust"),
    "energy cooperatives": ("Energy Cooperative", "Power & Light", "Utilities Board"),
    "credit unions": ("Credit Union", "Savings Co-operative", "Building Society"),
    "dental and medical groups": ("Dental Group", "Family Clinics", "Orthopaedic Partners"),
    "software vendors": ("Software", "Systems", "Digital Solutions"),
}
_WORDS = ("cdn", "sync", "update", "cloud", "static", "api", "edge", "mail", "login", "portal", "secure", "assets",
          "files", "relay", "node", "cache", "gate", "metrics", "status", "backup", "docs", "media", "vpn", "auth")
_COUNTRIES = (("NL", "EU"), ("DE", "EU"), ("US", "NA"), ("RU", "EU"), ("SG", "AS"), ("HK", "AS"), ("BR", "SA"),
              ("ZA", "AF"), ("RO", "EU"), ("UA", "EU"), ("VN", "AS"), ("TR", "AS"), ("FR", "EU"), ("CA", "NA"))
_HOSTERS = (("Brightpath Hosting", 64496), ("Redwater Networks", 64497), ("Kestrel Cloud", 64498),
            ("Tallow Bay Data", 64499), ("Orchard Transit", 64500), ("Lowmoor Servers", 64501))
_FILE_KINDS = (("Win32 EXE", "exe"), ("Win32 DLL", "dll"), ("PowerShell", "ps1"), ("ELF", "bin"))
_REGISTRARS = ("Quillnet Registrar", "Harrow Domains", "Pinewood Names")


class ShowcaseRefused(RuntimeError):
    """The database holds real intelligence; the showcase would mix invented rows into it."""


@dataclass(slots=True)
class ShowcaseResult:
    counts: dict[str, int] = field(default_factory=dict)
    attack_loaded: bool = False


def refuse_if_real_data(session: Session) -> None:
    """Raise `ShowcaseRefused` unless everything in the database is synthetic or ATT&CK reference data."""
    real = {
        "reports": "SELECT count(*) FROM intel_reports WHERE NOT coalesce((attributes->>'synthetic')::boolean, false)",
        "indicators": "SELECT count(*) FROM observables WHERE NOT is_synthetic",
        "named entities": "SELECT count(*) FROM entities WHERE NOT is_synthetic AND ent_type NOT LIKE 'attack\\_%'",
        "source answers": "SELECT count(*) FROM source_observations so JOIN sources s ON s.id = so.source_id "
                          "WHERE s.slug <> ALL(:slugs)",
    }
    found = {name: n for name, sql in real.items()
             if (n := session.execute(text(sql), {"slugs": list(SOURCES)}).scalar() or 0)}
    if found:
        raise ShowcaseRefused(
            "this database already holds real data (" + ", ".join(f"{n} {k}" for k, n in found.items()) + "). "
            "The showcase writes invented rows that look real; put them in a separate database "
            "(docker compose --profile demo, see RUN.md), never beside real intelligence.")


def _sha256(label: str) -> str:
    return hashlib.sha256(f"showcase:{label}".encode()).hexdigest()


class _Builder:
    def __init__(self, session: Session, now: dt.datetime) -> None:
        self.s, self.now = session, now
        self.rng = random.Random(SEED)
        self.sources: dict[str, Source] = {}
        self.counts: dict[str, int] = {k: 0 for k in ("reports", "groups", "malware", "actors", "ips", "domains",
                                                      "urls", "files", "edges")}
        self.ips: list[tuple[str, int]] = []         # (value, node id)
        self.domains: list[tuple[str, int]] = []
        self.files: list[tuple[str, int]] = []
        self.by_family: dict[str, list[tuple[str, int]]] = {m: [] for m in MALWARE}
        self.malware_ids: dict[str, int] = {}
        self.victim_pool = self._victims()

    # ------------------------------------------------------------------ helpers
    def ago(self, days: float) -> dt.datetime:
        return self.now - dt.timedelta(days=days)

    def edge(self, a: int, b: int, rel: RelType, src: str, conf: int = 70, text_: str = "", inferred: bool = False) -> None:
        upsert_relationship(
            self.s, source_node_id=a, target_node_id=b, rel_type=rel, source_id=self.sources[src].id,
            confidence=conf, description=text_, is_inferred=inferred, attributes=SYNTH)
        self.counts["edges"] += 1

    def _victims(self) -> dict[str, list[str]]:
        pool: dict[str, list[str]] = {}
        stems = list(_STEMS)
        self.rng.shuffle(stems)
        i = 0
        for sector, suffixes in _SECTOR_NAMES.items():
            names = []
            for k in range(12):
                stem = stems[i % len(stems)]
                i += 1
                suf = suffixes[k % len(suffixes)]
                names.append(f"{stem} {suf}")
            pool[sector] = names
        return pool

    # ------------------------------------------------------------------ sources
    def write_sources(self) -> None:
        for slug, (name, category, grade, weight) in SOURCES.items():
            self.sources[slug] = upsert_source(
                self.s, slug=slug, name=name, category=category, reliability_grade=grade, weight=weight,
                is_enabled=True, description="", homepage=f"https://{_SITE[slug]}/" if slug in _SITE else "")

    # ------------------------------------------------------------------ indicators
    def observe(self, node_id: int, ioc_type: str, verdicts: list[tuple[str, str, int, str]]) -> Aggregate:
        """Record each source's answer; returns what `aggregate()` makes of them (the caller stores it, as a lookup does)."""
        opinions = []
        for slug, verdict, score, summary in verdicts:
            src = self.sources[slug]
            row = record_observation(self.s, node_id=node_id, source=src, status="ok", verdict=verdict, score=score,
                                     summary=summary, evidence={"synthetic": True}, ttl_seconds=60 * 60 * 24 * 365)
            assert row is not None
            opinions.append(Opinion(slug, src.name, src.reliability_grade, float(src.weight), "ok", verdict, score,
                                    summary, checked_at=row.checked_at))
        return aggregate(opinions, now=self.now, ioc_type=ioc_type)

    def write_indicator(self, value: str, *, family: str, days_old: float, spread: float,
                        verdicts: list[tuple[str, str, int, str]]) -> int:
        ind = detect(value)
        first, last = self.ago(days_old), self.ago(max(0.2, days_old - spread))
        node_id, _ = upsert_observable(self.s, ind, provenance=PROVENANCE, is_synthetic=True, first_seen=first,
                                       last_seen=last, attributes=SYNTH)
        agg = self.observe(node_id, ind.type.value, verdicts)
        if agg.score is not None:
            upsert_observable(self.s, ind, verdict=agg.verdict, threat_score=agg.score, confidence=agg.confidence,
                              assessed_at=self.now)
        self.by_family[family].append((value, node_id))
        return node_id

    def _verdicts(self, what: str, family: str, hot: float) -> list[tuple[str, str, int, str]]:
        rng = self.rng
        base = int(rng.uniform(70, 98) if hot > 0.2 else rng.uniform(40, 68))
        out = [("northlight-intel", "malicious" if base >= 70 else "suspicious", base,
                f"Seen as {what} for the {family}; {rng.randint(3, 40)} sightings in the last 30 days.")]
        if rng.random() < 0.8:
            s2 = max(5, min(100, base + rng.randint(-12, 8)))
            out.append(("ledgerwatch", "malicious" if s2 >= 70 else "suspicious", s2, f"Flagged by {rng.randint(4, 11)} of 14 feeds."))
        if rng.random() < 0.35:   # a dissenting source on some, so the page has a disagreement to show
            out.append(("tidewater-abuse", rng.choice(["suspicious", "benign", "malicious"]), rng.choice([20, 45, 90]),
                        f"{rng.randint(0, 6)} abuse reports."))
        return out

    def write_infrastructure(self) -> None:
        rng = self.rng
        nets = ("192.0.2.", "198.51.100.", "203.0.113.")
        hosts = [f"{n}{h}" for n in nets for h in range(2, 250)]
        rng.shuffle(hosts)
        families = list(MALWARE)
        src = self.sources["ledgerwatch"]
        for k in range(48):
            fam = families[k % len(families)]
            value = hosts[k]
            nid = self.write_indicator(value, family=fam, days_old=rng.uniform(3, 70), spread=rng.uniform(1, 25),
                                       verdicts=self._verdicts("command-and-control", fam, 0.9))
            cc, cont = rng.choice(_COUNTRIES)
            owner, asn = rng.choice(_HOSTERS)
            merge_facts(self.s, node_id=nid, ioc_type="ipv4", source=src, facts={
                "country": cc, "continent": cont, "asn": asn, "as_owner": owner, "isp": owner, "is_hosting": True,
                "usage_type": "Data Center/Web Hosting/Transit", "abuse_reports": rng.randint(0, 60),
                "network": ".".join(value.split(".")[:3]) + ".0/24"})
            self.ips.append((value, nid))
            self.counts["ips"] += 1
        # domains: resolve to the IPs
        tlds = ("example.com", "example.net", "example.org")
        seen: set[str] = set()
        for k in range(36):
            while True:
                dom = f"{rng.choice(_WORDS)}.{rng.choice(_WORDS)}-{rng.choice(_WORDS)}.{rng.choice(tlds)}"
                if dom not in seen:
                    seen.add(dom)
                    break
            fam = families[k % len(families)]
            nid = self.write_indicator(dom, family=fam, days_old=rng.uniform(4, 72), spread=rng.uniform(1, 30),
                                       verdicts=self._verdicts("a command-and-control domain", fam, 0.9))
            reg = rng.choice(_REGISTRARS)
            ip_a, ip_b = rng.sample(self.ips, 2)
            merge_facts(self.s, node_id=nid, ioc_type="domain", source=src, facts={
                "registrar": reg, "registered_at": self.ago(rng.uniform(5, 120)), "nameservers": [f"ns1.{reg.split()[0].lower()}-dns.example.net",
                                                                                                   f"ns2.{reg.split()[0].lower()}-dns.example.net"],
                "resolved_ips": [ip_a[0], ip_b[0]], "categories": ["malware", "command-and-control"]})
            self.edge(nid, ip_a[1], RelType.RESOLVES_TO, "ledgerwatch", 80)
            self.edge(nid, ip_b[1], RelType.RESOLVES_TO, "ledgerwatch", 60)
            self.domains.append((dom, nid))
            self.counts["domains"] += 1
            if k % 3 == 0:   # a URL on it
                url = f"https://{dom}/{rng.choice(['gate.php', 'update.bin', 'api/v2/poll', 'static/js/app.js'])}"
                uid = self.write_indicator(url, family=fam, days_old=rng.uniform(3, 40), spread=rng.uniform(1, 10),
                                           verdicts=self._verdicts("a payload delivery URL", fam, 0.9))
                self.edge(uid, nid, RelType.HOSTED_ON, "northlight-intel", 85)
                self.counts["urls"] += 1
        # files
        for k in range(44):
            fam = families[k % len(families)]
            h = _sha256(f"file{k}")
            file_type, ext = rng.choice(_FILE_KINDS)
            nid = self.write_indicator(h, family=fam, days_old=rng.uniform(5, 80), spread=rng.uniform(1, 30),
                                       verdicts=self._verdicts("a sample", fam, 0.95))
            merge_facts(self.s, node_id=nid, ioc_type="sha256", source=self.sources["northlight-intel"], facts={
                "sha256": h, "md5": hashlib.md5(h.encode(), usedforsecurity=False).hexdigest(), "file_type": file_type,
                "names": [rng.choice(["invoice", "update", "setup", "report", "scan", "svchost", "helper"]) + f"_{rng.randint(10, 99)}.{ext}"],
                "size_bytes": rng.randint(40_000, 4_800_000), "malware_families": [fam],
                "threat_label": f"trojan.{fam.split()[0].lower()}/{fam.split()[1]}", "detection_ratio": f"{rng.randint(28, 63)}/72",
                "first_submitted": self.ago(rng.uniform(5, 80))})
            self.files.append((h, nid))
            self.counts["files"] += 1
            for tgt in rng.sample(self.by_family[fam][:], min(2, len(self.by_family[fam]) - 1)) if len(self.by_family[fam]) > 1 else []:
                if tgt[1] != nid:
                    self.edge(nid, tgt[1], RelType.COMMUNICATES_WITH, "northlight-intel", 75)
        for (_, a), (_, b) in zip(self.files[::4], self.files[1::4], strict=False):
            self.edge(a, b, RelType.DROPS, "northlight-intel", 70)

    # ------------------------------------------------------------------ entities and edges
    def write_entities(self) -> None:
        for fam, desc in MALWARE.items():
            nid, _ = upsert_entity(self.s, ent_type=EntityType.MALWARE_FAMILY, name=fam, description=desc,
                                   provenance=PROVENANCE, is_synthetic=True, severity=70, confidence=70,
                                   first_seen=self.ago(75), last_seen=self.ago(1), attributes=SYNTH)
            self.malware_ids[fam] = nid
            self.counts["malware"] += 1
            for _, ind_id in self.by_family[fam]:
                self.edge(ind_id, nid, RelType.INDICATES, "northlight-intel", 70)
        for actor, fams in ACTORS:
            aid, _ = upsert_entity(
                self.s, ent_type=EntityType.THREAT_ACTOR, name=actor, provenance=PROVENANCE, is_synthetic=True,
                description=f"{actor} is a tracked intrusion set that uses {', '.join(fams)} against organisations "
                            "in several sectors.", severity=75, confidence=55, first_seen=self.ago(80), last_seen=self.ago(2),
                attributes=SYNTH)
            self.counts["actors"] += 1
            for fam in fams:
                self.edge(self.malware_ids[fam], aid, RelType.ATTRIBUTED_TO, "northlight-labs", 55)

    def link_attack(self) -> None:
        techniques = {t for _, _, _, tids, _ in GROUPS for t in tids}
        ids = {t: node_id_for(self.s, detect(t)) for t in techniques}
        for fam, nid in self.malware_ids.items():
            for t in {t for _, _, f, tids, _ in GROUPS if f == fam for t in tids if t != "T1486"}:
                if ids.get(t):
                    self.edge(nid, ids[t], RelType.USES, "northlight-labs", 70)

    # ------------------------------------------------------------------ reports
    def report(self, slug: str, key: str, title: str, summary: str, excerpt: str, days: float) -> int:
        rid, _, _ = upsert_report(
            self.s, url=f"https://{_SITE[slug]}/{key}", title=title, source_id=self.sources[slug].id,
            publisher=SOURCES[slug][0], published_at=self.ago(days), summary=summary, excerpt=excerpt,
            tlp="clear", is_verified=SOURCES[slug][2] in ("A", "B"), attributes=SYNTH)
        self.counts["reports"] += 1
        return rid

    def write_groups_and_postings(self) -> None:
        rng = self.rng
        for gi, (name, aliases, fam, tids, sector) in enumerate(GROUPS):
            n_post = rng.randint(7, 13)
            days = sorted(rng.uniform(0.3, 74) for _ in range(n_post))
            gid, _ = upsert_entity(
                self.s, ent_type=EntityType.RANSOMWARE_GROUP, name=name, aliases=list(aliases),
                description=f"{name} is a ransomware group that mostly targets {sector}. It steals data, encrypts "
                            f"systems with the {fam} as its way in, and lists victims on a leak site when they do not pay.",
                provenance=PROVENANCE, is_synthetic=True, severity=rng.randint(55, 90), confidence=rng.randint(55, 80),
                first_seen=self.ago(days[-1]), last_seen=self.ago(days[0]), attributes=SYNTH)
            self.counts["groups"] += 1
            self.edge(gid, self.malware_ids[fam], RelType.USES, "northlight-labs", 75)
            victims = rng.sample(self.victim_pool[sector], min(n_post, len(self.victim_pool[sector])))
            trackers = ("ransom-ledger", "leakwatch") if gi % 3 == 0 else (("ransom-ledger",) if gi % 2 else ("leakwatch",))
            for pi, (d, victim) in enumerate(zip(days, victims, strict=False)):
                tracker = trackers[pi % len(trackers)]
                rid = self.report(
                    tracker, f"posts/{name.lower()}-{pi + 1}", f"{name} has published a new victim: {victim}",
                    f"{name}, a ransomware group, lists {victim} on its leak site and sets a deadline for payment.",
                    f"Leak-site listing by the {name} ransomware group. Victim: {victim}. Sector: {sector}. The post claims data was "
                    "copied before encryption and shows a sample of file names.", d)
                link_report_node(self.s, report_id=rid, node_id=gid, role="group", confidence=60,
                                 context="ransomware group that posted this leak-site listing")
            # two write-ups per group, by the blogs, that name indicators
            for ai, blog in enumerate(("northlight-labs", "ledgerwatch-blog")):
                inds = rng.sample(self.by_family[fam], min(5, len(self.by_family[fam])))
                names = ", ".join(v for v, _ in inds[:3])
                rid = self.report(
                    blog, f"analysis/{name.lower()}-{ai + 1}",
                    f"{name} ransomware: " + ("how the intrusions unfold" if ai == 0 else f"infrastructure behind the {fam}"),
                    f"Analysis of {name} intrusions against {sector}, the {fam} and the servers it talks to.",
                    f"{name} gets in by " + rng.choice(["phishing attachments", "an exposed remote-access service", "stolen credentials"])
                    + f", runs the {fam}, moves across the network and copies data out before encrypting. "
                      f"Indicators seen in these intrusions include {names}. Techniques observed: {', '.join(tids)}. "
                      "Defenders should keep offline backups, limit remote access and watch for large outbound transfers.",
                    rng.uniform(1, 60))
                link_report_node(self.s, report_id=rid, node_id=gid, role="group", confidence=60, context="group analysed")
                for _, nid in inds:
                    link_report_node(self.s, report_id=rid, node_id=nid, confidence=70, context="indicator named in the write-up")

    def write_outage_story(self) -> None:
        rng = self.rng
        phish = [self.write_indicator(d, family="Brasswing dropper", days_old=rng.uniform(2, 6), spread=1,
                                      verdicts=[("northlight-intel", "malicious", 88, "Credential-phishing page posing as a service-restored notice."),
                                                ("ledgerwatch", "malicious", 82, "Flagged by 9 of 14 feeds.")])
                 for d in ("halcyon-restore.example.org", "status-halcyoncloud.example.net")]
        items = (
            ("harbourline-news", "news/halcyon-outage", "Halcyon Cloud outage knocks out email and file storage for hours",
             "A Halcyon Cloud outage left customers without email, calendars and file storage for much of a working day."),
            ("ledgerwatch-blog", "blog/halcyon-outage-admins", "Halcyon Cloud outage: what administrators should check",
             "Guidance for administrators during the Halcyon Cloud disruption: service health first, no password resets."),
            ("northlight-labs", "labs/halcyon-outage-phishing", "Phishing lures follow the Halcyon Cloud outage",
             "Attackers sent fake service-restored messages within hours of the Halcyon Cloud outage."),
            ("harbourline-news", "news/halcyon-postmortem", "Halcyon Cloud publishes its post-incident review of the outage",
             "The provider says a faulty configuration change caused the outage and describes new safeguards."),
            ("ledgerwatch-blog", "blog/halcyon-outage-resilience", "Lessons from the Halcyon Cloud outage for resilience planning",
             "What the outage shows about single-provider dependence and how to test a fallback."),
        )
        for i, (slug, key, title, summary) in enumerate(items):
            rid = self.report(slug, key, title, summary,
                              summary + " Customers reported failed sign-ins and delayed mail. The provider's status page "
                              "was updated as engineers restored service region by region.", 5 - i * 0.7)
            if "phishing" in key:
                for nid in phish:
                    link_report_node(self.s, report_id=rid, node_id=nid, confidence=80, context="phishing infrastructure")


def seed_showcase(session: Session, *, now: dt.datetime | None = None, with_attack: bool = True) -> ShowcaseResult:
    """Write the corpus. Raises `ShowcaseRefused` on a database holding real data. Idempotent."""
    refuse_if_real_data(session)
    now = now or dt.datetime.now(UTC)
    result = ShowcaseResult()
    if with_attack:
        from ..config import settings
        from .attack import load_attack_file, seed_attack
        seed_attack(session, load_attack_file(settings.attack_file))
        result.attack_loaded = True
    b = _Builder(session, now)
    b.write_sources()
    b.write_infrastructure()
    b.write_entities()
    if with_attack:
        b.link_attack()
    b.write_groups_and_postings()
    b.write_outage_story()
    result.counts = b.counts
    return result
