"""Name search over entities: "APT29", "Cozy Bear", "LockBit", "Mimikatz", "T1059".

An indicator (IP, domain, hash) is found by its canonical `lookup_key`; a name is not an identity,
so it needs a search. Four tiers, strongest first; a result says which tier matched it:

  id       the ATT&CK / CVE id, any case            ("g0016" -> APT29)
  name     the entity's name, case-insensitive       ("apt29")
  alias    one of its aliases, case-insensitive      ("Cozy Bear" -> APT29)
  text     full-text over name, aliases, description (whole words only: "conti" never matches
           "elenaconti", the substring bug the previous build shipped)
  similar  trigram similarity >= 0.4 on the name or an alias - ONLY when no tier above found
           anything. Measured: similarity('APT29', 'APT28') = 0.5, so fuzzy results next to an
           exact hit would put the wrong group beside the right one. 0.4 (not 0.3) because
           'APT29' vs 'APT41' is 0.333 (the previous build's false positive).

Read-only. The caller rejects empty input (the API layer); here an empty or whitespace-only term
simply returns nothing.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

MAX_TERM_CHARS = 200
SIMILARITY_THRESHOLD = 0.4

_EXACT_AND_TEXT = text(
    """
    WITH q AS (SELECT lower(:term) AS term, websearch_to_tsquery('english', :term) AS tsq)
    SELECT n.id AS node_id, n.lookup_key, e.ent_type, e.name, e.external_id, e.aliases, e.external_url,
           left(e.description, 300) AS description,
           CASE WHEN lower(e.external_id) = q.term THEN 1
                WHEN lower(e.name) = q.term THEN 2
                WHEN EXISTS (SELECT 1 FROM unnest(e.aliases) a WHERE lower(a) = q.term) THEN 3
                ELSE 4 END AS tier,
           ts_rank(n.search_vector, q.tsq) AS rank
    FROM entities e JOIN nodes n ON n.id = e.node_id, q
    WHERE lower(e.external_id) = q.term
       OR lower(e.name) = q.term
       OR EXISTS (SELECT 1 FROM unnest(e.aliases) a WHERE lower(a) = q.term)
       OR (numnode(q.tsq) > 0 AND n.search_vector @@ q.tsq)
    ORDER BY tier, rank DESC, n.id
    LIMIT :limit
    """
)
_SIMILAR = text(
    """
    SELECT n.id AS node_id, n.lookup_key, e.ent_type, e.name, e.external_id, e.aliases, e.external_url,
           left(e.description, 300) AS description, 5 AS tier,
           GREATEST(similarity(e.name, :term),
                    COALESCE((SELECT max(similarity(a, :term)) FROM unnest(e.aliases) a), 0)) AS rank
    FROM entities e JOIN nodes n ON n.id = e.node_id
    WHERE similarity(e.name, :term) >= :threshold
       OR EXISTS (SELECT 1 FROM unnest(e.aliases) a WHERE similarity(a, :term) >= :threshold)
    ORDER BY rank DESC, n.id
    LIMIT :limit
    """
)
_TIER = {1: "id", 2: "name", 3: "alias", 4: "text", 5: "similar"}


def search_entities(session: Session, term: str, *, limit: int = 20) -> list[dict[str, Any]]:
    """Entities matching `term`, strongest match first. See the module docstring for the tiers."""
    term = re.sub(r"\s+", " ", (term or "").replace("\x00", "")).strip()[:MAX_TERM_CHARS]
    if not term:
        return []
    limit = max(1, min(int(limit), 100))
    rows = session.execute(_EXACT_AND_TEXT, {"term": term, "limit": limit}).mappings().all()
    if not rows:
        rows = session.execute(_SIMILAR, {"term": term, "limit": limit,
                                          "threshold": SIMILARITY_THRESHOLD}).mappings().all()
    return [{**{k: v for k, v in r.items() if k not in ("tier", "rank")},
             "aliases": list(r["aliases"] or []), "match": _TIER[r["tier"]], "score": round(float(r["rank"] or 0), 4)}
            for r in rows]
