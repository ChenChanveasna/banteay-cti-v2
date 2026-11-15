"""Read-only lists for the browse screens: reports, CVEs, observables, entities (Step 5, ADR 0017).

Everything else in the product answers "tell me about THIS indicator". These answer "what is in
here?" - the newest ransomware posts, the KEV entries due this month, every malicious IP, every
threat actor - so feed data can be seen without already knowing what to search for.

Shared rules:
  * Paged: `limit` (1-200) and `offset`; every result carries `total` so the UI can say "1-50 of 1716".
  * A sort order is picked from a fixed table by name, never built from the request.
  * Free-text filters are bound parameters. Names match at the START of a word (`\\m`), not anywhere:
    "conti" must not match "elenaconti" (the previous build's substring bug). Report text uses the
    full-text index; indicator values use a plain substring match (an IP prefix is what people type).
  * Database only: nothing here calls a source or writes a row.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

MAX_LIMIT = 200
MAX_TERM = 200


class BrowseError(ValueError):
    """A filter or sort the caller asked for does not exist."""


@dataclass(slots=True)
class Page:
    items: list[dict[str, Any]]
    total: int
    limit: int
    offset: int
    extra: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        from ..db.jsonsafe import json_safe

        return json_safe({"items": self.items, "total": self.total, "limit": self.limit,
                          "offset": self.offset, **self.extra})


def _paging(limit: int, offset: int) -> tuple[int, int]:
    return max(1, min(int(limit), MAX_LIMIT)), max(0, int(offset))


#: A term safe to hand to `to_tsquery` as a prefix (no operators, no spaces).
_ONE_WORD = re.compile(r"[A-Za-z0-9]{2,64}")


def _term(q: str | None) -> str | None:
    q = re.sub(r"\s+", " ", (q or "").replace("\x00", "")).strip()[:MAX_TERM]
    return q or None


def _word_start(q: str) -> str:
    """A PostgreSQL regex matching `q` at the start of a word, case-insensitively (use with ~*)."""
    return r"\m" + re.escape(q)


def _sorted(choice: str, table: dict[str, str]) -> str:
    try:
        return table[choice]
    except KeyError:
        raise BrowseError(f"sort must be one of: {', '.join(table)}") from None


def _run(session: Session, select_sql: str, where: list[str], order: str, params: dict[str, Any],
         limit: int, offset: int) -> tuple[list[dict[str, Any]], int]:
    """The page, and the total: `count(*) OVER ()` in the select list gives it with the rows. A page
    past the end has no rows to carry it, so then it is counted from the FROM clause alone."""
    filters = ("WHERE " + " AND ".join(where)) if where else ""
    rows = [dict(r) for r in session.execute(
        text(f"{select_sql} {filters} ORDER BY {order} LIMIT :limit OFFSET :offset"),
        {**params, "limit": limit, "offset": offset}).mappings()]
    if not rows:
        # the last FROM that starts a line: a subquery's FROM sits inside a line (LATERAL, ARRAY(...))
        from_clause = select_sql[[m.start() for m in re.finditer(r"(?m)^\s*FROM ", select_sql)][-1]:]
        return [], int(session.execute(text(f"SELECT count(*) {from_clause} {filters}"), params).scalar() or 0)
    total = int(rows[0]["_total"])
    for r in rows:
        del r["_total"]
    return rows, total


# ------------------------------------------------------------------ reports
_REPORT_SORT = {"newest": "r.published_at DESC NULLS LAST, r.id DESC",
                "oldest": "r.published_at ASC NULLS LAST, r.id ASC",
                "ingested": "r.ingested_at DESC, r.id DESC"}


def list_reports(session: Session, *, q: str | None = None, source: str | None = None,
                 since: dt.datetime | None = None, until: dt.datetime | None = None,
                 has_indicators: bool | None = None, sort: str = "newest", node_id: int | None = None,
                 contains: str | None = None, org_word: str | None = None, incident: str | None = None,
                 limit: int = 50, offset: int = 0) -> Page:
    """Feed reports (RSS posts, advisories), newest first. `q` searches title and summary by words.
    `contains` matches the exact text anywhere in the title or summary (a domain: `dotr.gov.ph`, which full-text
    search splits and which must also find `hris.dotr.gov.ph`). With `org_word` and `incident` (a regex), a text that
    names the organisation as a whole word AND uses incident wording matches too: stories say "DOTr", not the domain.

    A single plain word also matches as a word PREFIX: ransomware trackers name groups `Lockbit5`,
    which full-text search treats as a different word from `lockbit`, so "LockBit" found nothing."""
    limit, offset = _paging(limit, offset)
    where: list[str] = []
    params: dict[str, Any] = {}
    if (term := _term(q)) is not None:
        # the exact expression of idx_report_fts, so the index is used
        query = ("to_tsquery('english', :q || ':*')" if _ONE_WORD.fullmatch(term)
                 else "websearch_to_tsquery('english', :q)")
        where.append(f"to_tsvector('english', r.title || ' ' || r.summary) @@ {query}")
        params["q"] = term
    if (needle := _term(contains)) is not None:
        clause = "r.title ILIKE :contains OR r.summary ILIKE :contains"
        if org_word and incident:
            clause += " OR ((r.title || ' ' || r.summary) ~* :org_re AND (r.title || ' ' || r.summary) ~* :incident_re)"
            params["org_re"], params["incident_re"] = r"\m" + re.escape(org_word) + r"\M", incident
        where.append(f"({clause})")
        params["contains"] = "%" + needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    if source:
        where.append("s.slug = :source")
        params["source"] = source
    if since is not None:
        where.append("r.published_at >= :since")
        params["since"] = since
    if until is not None:
        where.append("r.published_at < :until")
        params["until"] = until
    if node_id is not None:   # the reports linked to one node, whatever the role (a group's postings)
        where.append("EXISTS (SELECT 1 FROM report_nodes rn WHERE rn.report_id = r.id AND rn.node_id = :node_id)")
        params["node_id"] = node_id
    if has_indicators is not None:
        where.append(("" if has_indicators else "NOT ") +
                     "EXISTS (SELECT 1 FROM report_nodes rn WHERE rn.report_id = r.id AND rn.role = 'mention')")
    items, total = _run(session, """
        SELECT r.id, r.title, r.url, r.publisher, r.published_at, r.ingested_at, r.tlp::text AS tlp,
               left(r.summary, 400) AS summary, s.slug AS source, s.name AS source_name,
               (SELECT count(*) FROM report_nodes rn WHERE rn.report_id = r.id AND rn.role = 'mention') AS indicator_count,
               (SELECT count(*) FROM report_nodes rn WHERE rn.report_id = r.id AND rn.role = 'victim') AS victim_count,
               count(*) OVER () AS _total
        FROM intel_reports r JOIN sources s ON s.id = r.source_id""",
        where, _sorted(sort, _REPORT_SORT), params, limit, offset)
    return Page(items, total, limit, offset)


def report_detail(session: Session, report_id: int) -> dict[str, Any] | None:
    """One report with everything it names: each indicator/entity with its current verdict, and its
    `role` (`mention`, or `victim` for a ransomware leak-site listing)."""
    row = session.execute(text("""
        SELECT r.id, r.title, r.url, r.publisher, r.published_at, r.ingested_at, r.tlp::text AS tlp,
               r.summary, r.excerpt, r.language, r.is_verified, r.attributes,
               s.slug AS source, s.name AS source_name, s.reliability_grade AS source_grade
        FROM intel_reports r JOIN sources s ON s.id = r.source_id WHERE r.id = :id"""),
        {"id": report_id}).mappings().first()
    if row is None:
        return None
    mentions = [dict(m) for m in session.execute(text("""
        SELECT n.id AS node_id, n.lookup_key, n.node_type AS type, n.display_name,
               o.verdict::text AS verdict, o.threat_score, rn.context, rn.confidence, rn.role
        FROM report_nodes rn JOIN nodes n ON n.id = rn.node_id
        LEFT JOIN observables o ON o.node_id = n.id
        WHERE rn.report_id = :id ORDER BY rn.confidence DESC, n.id LIMIT 500"""), {"id": report_id}).mappings()]
    return {**dict(row), "mentions": mentions}


# --------------------------------------------------------------------- CVEs
_CVE_SORT = {"due": "c.kev_due_date ASC NULLS LAST, e.external_id",
             "added": "c.kev_date_added DESC NULLS LAST, e.external_id DESC",
             "cvss": "c.cvss_v31_score DESC NULLS LAST, e.external_id DESC",
             "epss": "c.epss_score DESC NULLS LAST, e.external_id DESC",
             "newest": "c.published_at DESC NULLS LAST, e.external_id DESC"}


def list_cves(session: Session, *, q: str | None = None, kev: bool | None = None,
              ransomware: bool | None = None, min_cvss: float | None = None,
              due_before: dt.date | None = None, added_since: dt.date | None = None,
              min_epss: float | None = None,
              sort: str = "added", limit: int = 50, offset: int = 0) -> Page:
    """Vulnerabilities (CISA KEV + NVD). `q` matches the CVE id, vendor or product at the start of a
    word, or the description by words. `kev=False` lists CVEs NOT known to be in KEV (in_kev is
    only ever asserted true, never false - see migration 004)."""
    limit, offset = _paging(limit, offset)
    where: list[str] = []
    params: dict[str, Any] = {}
    if (term := _term(q)) is not None:
        where.append("""(e.external_id ~* :word OR n.display_name ~* :word OR c.vendor ~* :word OR c.product ~* :word
                         OR to_tsvector('english', coalesce(c.description, '')) @@ websearch_to_tsquery('english', :q))""")
        params.update(word=_word_start(term), q=term)
    if kev is not None:
        where.append("c.in_kev IS TRUE" if kev else "c.in_kev IS NOT TRUE")
    if ransomware is not None:
        where.append("c.kev_ransomware_use = 'Known'" if ransomware else "c.kev_ransomware_use IS DISTINCT FROM 'Known'")
    if min_cvss is not None:
        where.append("c.cvss_v31_score >= :min_cvss")
        params["min_cvss"] = min_cvss
    if min_epss is not None:
        where.append("c.epss_score >= :min_epss")
        params["min_epss"] = min_epss
    if due_before is not None:
        where.append("c.kev_due_date < :due_before")
        params["due_before"] = due_before
    if added_since is not None:
        where.append("c.kev_date_added >= :added_since")
        params["added_since"] = added_since
    items, total = _run(session, """
        SELECT n.id AS node_id, e.external_id AS cve_id, n.display_name AS name,
               left(c.description, 300) AS description,
               c.vendor, c.product, c.cvss_v31_score AS cvss, c.cvss_v31_severity AS severity,
               c.in_kev IS TRUE AS in_kev, c.kev_date_added, c.kev_due_date,
               c.kev_ransomware_use = 'Known' AS ransomware_use, c.published_at, c.vuln_status,
               c.epss_score AS epss, c.epss_percentile, c.epss_date,
               count(*) OVER () AS _total
        FROM cve_facts c JOIN nodes n ON n.id = c.node_id JOIN entities e ON e.node_id = n.id""",
        where, _sorted(sort, _CVE_SORT), params, limit, offset)
    return Page(items, total, limit, offset)


# -------------------------------------------------------------- observables
_OBS_SORT = {"last_seen": "o.last_seen DESC, n.id DESC",
             "score": "o.threat_score DESC NULLS LAST, o.last_seen DESC",
             "first_seen": "o.first_seen DESC, n.id DESC",
             "value": "o.value ASC"}


def list_observables(session: Session, *, q: str | None = None, obs_type: str | None = None,
                     verdict: str | None = None, min_score: int | None = None,
                     include_synthetic: bool = True, sort: str = "last_seen",
                     analyst_verdict: str | None = None, tag: str | None = None,
                     limit: int = 50, offset: int = 0) -> Page:
    """Indicators in the database (IPs, domains, URLs, hashes...). `q` is a substring of the value.
    `analyst_verdict`: the team's current verdict (`none` = no analyst verdict); `tag`: carries this tag."""
    limit, offset = _paging(limit, offset)
    where: list[str] = []
    params: dict[str, Any] = {}
    if (term := _term(q)) is not None:
        where.append("o.value ILIKE :like ESCAPE '\\'")
        # a typed % or _ is literal, not a LIKE wildcard
        params["like"] = "%" + term.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_") + "%"
    if obs_type:
        where.append("o.obs_type = :obs_type")
        params["obs_type"] = obs_type
    if verdict:
        where.append("o.verdict = CAST(:verdict AS verdict_t)")
        params["verdict"] = verdict
    if min_score is not None:
        where.append("o.threat_score >= :min_score")
        params["min_score"] = min_score
    if not include_synthetic:
        where.append("NOT o.is_synthetic")
    if analyst_verdict == "none":
        where.append("av.verdict IS NULL")
    elif analyst_verdict:
        where.append("av.verdict = :analyst_verdict")
        params["analyst_verdict"] = analyst_verdict
    if tag:
        where.append("EXISTS (SELECT 1 FROM node_tags t WHERE t.node_id = n.id AND t.tag = :tag)")
        params["tag"] = tag
    items, total = _run(session, """
        SELECT n.id AS node_id, n.lookup_key, o.obs_type AS type, o.value, o.verdict::text AS verdict,
               o.threat_score AS score, o.confidence, o.assessed_at, o.first_seen, o.last_seen,
               o.tlp::text AS tlp, o.is_synthetic, o.provenance::text AS provenance,
               av.verdict AS analyst_verdict,
               ARRAY(SELECT t.tag FROM node_tags t WHERE t.node_id = n.id ORDER BY t.tag) AS tags,
               count(*) OVER () AS _total
        FROM observables o JOIN nodes n ON n.id = o.node_id
        LEFT JOIN LATERAL (SELECT v.verdict FROM analyst_verdicts v WHERE v.node_id = n.id
                           ORDER BY v.created_at DESC, v.id DESC LIMIT 1) av ON true""",
        where, _sorted(sort, _OBS_SORT), params, limit, offset)
    return Page(items, total, limit, offset)


# ----------------------------------------------------------------- entities
_ENT_SORT = {"name": "lower(e.name), n.id",
             "last_seen": "e.last_seen DESC, n.id DESC",
             "external_id": "e.external_id NULLS LAST, lower(e.name)"}


def list_entities(session: Session, *, q: str | None = None, ent_type: str | None = None,
                  sort: str = "name", limit: int = 50, offset: int = 0) -> Page:
    """Named things: threat actors, malware families, ATT&CK groups/software/techniques/tactics, CVEs.
    `q` matches the name, an alias or the catalogue id at the start of a word."""
    limit, offset = _paging(limit, offset)
    where: list[str] = ["""NOT e.attributes @> '{"deprecated": true}'"""]   # retired ATT&CK ids: reachable by lookup only
    params: dict[str, Any] = {}
    if (term := _term(q)) is not None:
        where.append("""(e.name ~* :word OR e.external_id ~* :word
                         OR EXISTS (SELECT 1 FROM unnest(e.aliases) a WHERE a ~* :word))""")
        params["word"] = _word_start(term)
    if ent_type:
        where.append("e.ent_type = :ent_type")
        params["ent_type"] = ent_type
    items, total = _run(session, """
        SELECT n.id AS node_id, n.lookup_key, e.ent_type AS type, e.name, e.external_id, e.external_url,
               e.aliases, left(e.description, 300) AS description, e.country, e.motivation,
               e.first_seen, e.last_seen, e.is_synthetic,
               (SELECT count(*) FROM relationships r WHERE r.source_node_id = n.id)
                 + (SELECT count(*) FROM relationships r WHERE r.target_node_id = n.id) AS edge_count,
               count(*) OVER () AS _total
        FROM entities e JOIN nodes n ON n.id = e.node_id""",
        where, _sorted(sort, _ENT_SORT), params, limit, offset)
    for item in items:
        item["aliases"] = list(item["aliases"] or [])
    return Page(items, total, limit, offset)


# ---------------------------------------------------------------- dashboard
def dashboard_counts(session: Session, *, now: dt.datetime) -> dict[str, Any]:
    """The headline numbers, in one query. `now` decides "this week" and "due in 30 days"."""
    row = session.execute(text("""
        SELECT
          (SELECT count(*) FROM observables)                                        AS indicators,
          (SELECT count(*) FROM observables WHERE verdict = 'malicious')            AS malicious,
          (SELECT count(*) FROM observables WHERE verdict = 'suspicious')           AS suspicious,
          (SELECT count(*) FROM observables WHERE verdict = 'benign')               AS benign,
          (SELECT count(*) FROM entities WHERE ent_type IN ('threat_actor', 'attack_group')
             AND NOT attributes @> '{"deprecated": true}')                         AS actors,
          (SELECT count(*) FROM entities WHERE ent_type IN ('malware_family', 'attack_software')
             AND NOT attributes @> '{"deprecated": true}')                         AS malware,
          (SELECT count(*) FROM entities WHERE ent_type = 'ransomware_group')      AS ransomware_groups,
          (SELECT count(*) FROM cve_facts)                                          AS cves,
          (SELECT count(*) FROM cve_facts WHERE in_kev)                             AS kev,
          (SELECT count(*) FROM cve_facts WHERE kev_ransomware_use = 'Known')       AS kev_ransomware,
          (SELECT count(*) FROM cve_facts WHERE in_kev AND kev_date_added >= CAST(:now AS date) - 30) AS kev_added_30d,
          (SELECT count(*) FROM intel_reports)                                      AS reports,
          (SELECT count(*) FROM intel_reports WHERE published_at >= CAST(:now AS timestamptz) - interval '7 days') AS reports_7d,
          (SELECT count(*) FROM relationships)                                      AS relationships,
          (SELECT count(*) FROM jobs WHERE kind = 'lookup' AND parameters->>'purpose' IS NULL AND started_at >= CAST(:now AS timestamptz) - interval '1 day') AS lookups_24h
        """), {"now": now}).mappings().one()
    return {k: int(v) for k, v in row.items()}


# ------------------------------------------------------------- ATT&CK matrix
#: Enterprise matrix column order. The extract lists tactics by id, not in this order. v19 split
#: Defense Evasion (TA0005, now "Stealth") and added Defense Impairment (TA0112); placing both where
#: Defense Evasion stood is [assumed], not read from MITRE's matrix object. Unknown tactics go last.
TACTIC_ORDER = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
                "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
                "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"]


def attack_matrix(session: Session) -> list[dict[str, Any]]:
    """Tactics in matrix order, each with its techniques. `seen` counts how many of OUR indicators
    and source-named actors/malware are linked to the technique (the heatmap); ATT&CK's own
    group/software links are reference data, counted separately as `used_by`."""
    tactics = [dict(r) for r in session.execute(text("""
        SELECT external_id, name, attributes->>'shortname' AS shortname
        FROM entities WHERE ent_type = 'attack_tactic'""")).mappings()]
    techniques = [dict(r) for r in session.execute(text("""
        WITH links AS (   -- each edge from both ends, so every join below can use an index
            SELECT source_node_id AS node_id, target_node_id AS other_id, rel_type FROM relationships
            UNION ALL
            SELECT target_node_id, source_node_id, rel_type FROM relationships)
        SELECT n.id AS node_id, e.external_id, e.name, e.attributes->'tactics' AS tactics,
               coalesce((e.attributes->>'is_subtechnique')::boolean, false) AS is_subtechnique,
               e.attributes->>'parent' AS parent,
               count(l.other_id) FILTER (WHERE other.ent_type IS NULL OR other.ent_type NOT LIKE 'attack\\_%') AS seen,
               count(l.other_id) FILTER (WHERE other.ent_type IN ('attack_group', 'attack_software')) AS used_by
        FROM entities e JOIN nodes n ON n.id = e.node_id
        LEFT JOIN links l ON l.node_id = n.id AND l.rel_type <> 'subtechnique-of'
        LEFT JOIN entities other ON other.node_id = l.other_id
        WHERE e.ent_type = 'attack_technique' AND NOT e.attributes @> '{"deprecated": true}'
        GROUP BY n.id, e.external_id, e.name, e.attributes
        ORDER BY e.external_id""")).mappings()]
    by_tactic: dict[str, list[dict[str, Any]]] = {t["shortname"]: [] for t in tactics}
    for tech in techniques:
        for shortname in tech.pop("tactics") or []:
            by_tactic.setdefault(shortname, []).append(tech)
    order = {name: i for i, name in enumerate(TACTIC_ORDER)}
    tactics.sort(key=lambda t: (order.get(t["shortname"], len(order)), t["external_id"]))
    return [{**t, "techniques": by_tactic.get(t["shortname"], [])} for t in tactics]
