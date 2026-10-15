"""Ransomware groups from leak-site tracker postings (ADR 0037).

A tracker item (`MoneyGram By the gentlemen`) names a victim and the group that posted it. Each posting
upserts the group as a `ransomware_group` entity, links it to the report (role `group`, so it is never
counted as an indicator), and adds `group --targets--> victim` for every victim the title gave as a node
(a domain such as `efada.sa`; a plain company name stays in the report title only).

* **Identity** is `ransomware_group_key`: `the gentlemen` and `Thegentlemen` are one group.
* **The shown name** is picked from every spelling seen, not from whichever tracker arrived first.
* **ATT&CK links come only from `ATTACK_LINKS`**, a hand-checked list; tracker names are never matched
  to ATT&CK by name (`Chaos` the crew is not S0220 `Chaos` the malware).
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from ..db.models import Entity, Node
from ..indicators import EntityType, RelType, detect, entity_lookup_key, ransomware_group_key
from ..repository import link_report_node, upsert_entity, upsert_relationship
from ..repository.graph import node_id_for
from ..sources.rss import tracker_title

#: Tracker group key -> (edge, ATT&CK id). Checked by hand against the ATT&CK names and aliases in the
#: loaded reference data (2026-10-15). Versions are separate groups: lockbit5 is a variant of 3.0.
ATTACK_LINKS: dict[str, tuple[RelType, str]] = {
    "akira": (RelType.ALIAS_OF, "G1024"),          # Akira
    "incransom": (RelType.ALIAS_OF, "G1032"),      # INC Ransom
    "play": (RelType.ALIAS_OF, "G1040"),           # Play
    "shinyhunters": (RelType.ALIAS_OF, "G1057"),   # ShinyHunters
    "qilin": (RelType.ALIAS_OF, "S1242"),          # Qilin (alias Agenda)
    "clop": (RelType.ALIAS_OF, "S0611"),           # Clop
    "lockbit5": (RelType.VARIANT_OF, "S1202"),     # LockBit 3.0
}


def display_name(spellings: Iterable[str]) -> str:
    """The spaced spelling wins (`the gentlemen` over `Thegentlemen`), then one with capitals as the
    tracker wrote it (`N0n` over `n0n`); an all-lowercase winner gets capital initials (`The Gentlemen`)."""
    best = max(spellings, key=lambda s: (s.count(" "), s != s.lower(), s))
    return best if best != best.lower() else " ".join(w[:1].upper() + w[1:] for w in best.split())


def link_posting(session: Session, *, report_id: int, source_id: int, slug: str, title: str,
                 published_at: dt.datetime | None, victims: Iterable[int] = ()) -> int | None:
    """Link one tracker posting to its group. Returns the group's node id, or None when the title is not
    a posting of this feed."""
    parsed = tracker_title(slug, title)
    if parsed is None:
        return None
    group = parsed[0]
    try:
        key = entity_lookup_key(EntityType.RANSOMWARE_GROUP, name=group)
    except ValueError:                         # a name of symbols only: nothing to identify it by
        return None
    known = session.scalar(select(Entity.aliases).join(Node, Node.id == Entity.node_id).where(Node.lookup_key == key))
    node_id, _ = upsert_entity(session, ent_type=EntityType.RANSOMWARE_GROUP, name=display_name({*(known or []), group}),
                               aliases=[group], provenance="open-feed", first_seen=published_at, last_seen=published_at)
    link_report_node(session, report_id=report_id, node_id=node_id, role="group", confidence=50,
                     context="ransomware group that posted this leak-site listing")
    for victim in victims:
        upsert_relationship(session, source_node_id=node_id, target_node_id=victim, rel_type=RelType.TARGETS,
                            source_id=source_id, confidence=50, description="Named as a victim on the group's leak site.")
    if link := ATTACK_LINKS.get(ransomware_group_key(group)):
        rel_type, attack_id = link
        if target := node_id_for(session, detect(attack_id)):   # absent until the ATT&CK seed has run
            upsert_relationship(session, source_node_id=node_id, target_node_id=target, rel_type=rel_type,
                                confidence=90, is_inferred=True, description="Curated map (ADR 0037).")
    return node_id


def backfill(session: Session) -> int:
    """Link every stored tracker posting to its group (reports written before groups existed; a feed run only
    sees the items still in the feed). Idempotent. Returns how many postings were linked."""
    rows = session.execute(text("""
        SELECT r.id, r.title, r.published_at, s.id AS source_id, s.slug,
               ARRAY(SELECT rn.node_id FROM report_nodes rn WHERE rn.report_id = r.id AND rn.role = 'victim') AS victims
        FROM intel_reports r JOIN sources s ON s.id = r.source_id
        WHERE (s.config ->> 'names_victims')::boolean
        ORDER BY r.id""")).all()
    return sum(link_posting(session, report_id=r.id, source_id=r.source_id, slug=r.slug, title=r.title,
                            published_at=r.published_at, victims=r.victims) is not None for r in rows)
