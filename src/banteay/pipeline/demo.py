"""Demo data: two searches that return something on an empty database (ADR 0054).

A new or reset database holds nothing until the feeds have run, and the feeds need the network. For a demo or a
look at the search page that is an empty screen. `seed_demo` writes a small, **synthetic** corpus for two searches:

  * `Krybit ransomware`  a ransomware-group entity and three leak-site style reports that name it;
  * `Microsoft outage`   three reports about a cloud-service outage.

Everything here is labelled so it can never be mistaken for intelligence (ADR 0003):

  * every report carries `[DEMO]` in its title, `attributes.synthetic = true`, a URL on `demo.example.org`
    (RFC 2606, never a real site) and the publisher "Banteay demo data";
  * the group entity has `is_synthetic` and `provenance = 'synthetic-demo'`, so exports and case files say `[DEMO]`;
  * victims are invented names inside report titles, never nodes: no edge needs a source, and no real source
    is credited with an invented claim;
  * the reports belong to the `demo-data` source (grade F, weight 0, switched off, no adapter): the Reports page
    joins on a source, and weight 0 means it can never move a verdict.

**Real data is never touched.** If the database already holds a real (non-synthetic) `Krybit` group, the Krybit part
is skipped and said so. Re-running is idempotent. Nothing is sent to any service. Dark-web links and news are
not seeded: the first are unverified Tor results, the second is held in memory only (ADR 0052).
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.models import Entity, Node
from ..indicators import EntityType, entity_lookup_key
from ..repository import link_report_node, upsert_entity, upsert_report, upsert_source

UTC = dt.UTC
SOURCE_SLUG = "demo-data"
PUBLISHER = "Banteay demo data"
URL_BASE = "https://demo.example.org/"
PROVENANCE = "synthetic-demo"
GROUP_NAME = "Krybit"

_GROUP_DESCRIPTION = (
    "[DEMO] Synthetic example of a ransomware group, written to show the search page. It encrypts files, steals "
    "data first (double extortion) and lists victims on a leak site when they do not pay. Not a statement about "
    "any real group or victim."
)

# (slug, days before now, title, summary, excerpt). Victims are invented; none is a real organisation.
_KRYBIT: tuple[tuple[str, int, str, str, str], ...] = (
    ("krybit-listing-freight", 1, "[DEMO] Krybit ransomware lists Harbour Example Logistics on its leak site",
     "Synthetic leak-site listing: the Krybit ransomware group names an invented freight company as a victim and "
     "sets a payment deadline.",
     "[DEMO] This is a made-up listing used to demonstrate the search page. Harbour Example Logistics is not a real "
     "company. The post says data was copied before the files were encrypted and gives a deadline to pay."),
    ("krybit-listing-dental", 3, "[DEMO] Krybit ransomware lists Example Dental Group on its leak site",
     "Synthetic leak-site listing: the Krybit ransomware group names an invented dental practice as a victim.",
     "[DEMO] A made-up listing. Example Dental Group is not a real practice. The post claims patient records were "
     "taken and shows a sample of file names."),
    ("krybit-analysis", 6, "[DEMO] Krybit ransomware: how the group extorts its victims",
     "Synthetic analysis of a ransomware group's habits: double extortion, a leak site and a negotiation chat.",
     "[DEMO] Written for the demo, not drawn from a real investigation. The Krybit ransomware group in this example "
     "steals data, encrypts systems and threatens to publish the data. Defenders are advised to keep offline "
     "backups, limit remote access and watch for large outbound transfers."),
)

_OUTAGE: tuple[tuple[str, int, str, str, str], ...] = (
    ("outage-mail-chat", 1, "[DEMO] Microsoft outage disrupts email and chat for hours",
     "Synthetic news report: a Microsoft cloud outage leaves email, chat and calendar unavailable for many users.",
     "[DEMO] A made-up report written for the demo; it describes no real incident. Users could not send mail or "
     "join chat, and the provider's status page said engineers were restoring service."),
    ("outage-admin-checklist", 2, "[DEMO] Microsoft outage: what administrators should check",
     "Synthetic guidance for administrators during a cloud service disruption.",
     "[DEMO] Check the provider's service-health page first, tell users it is an outage and not an attack, and do "
     "not reset passwords or disable security tools because of it. Keep a record of the times for the "
     "post-incident review."),
    ("outage-phishing", 4, "[DEMO] After a Microsoft outage, phishing lures follow the disruption",
     "Synthetic threat note: attackers send fake service-restored and password-reset messages after an outage.",
     "[DEMO] Written for the demo. After a large outage, attackers often send messages that claim to restore "
     "access or demand a sign-in. Treat links in such messages as suspect and open the service by typing its address."),
)


@dataclass(slots=True)
class DemoResult:
    reports_created: int = 0
    reports_unchanged: int = 0
    group_created: bool = False
    notes: list[str] = field(default_factory=list)


def _real_group_exists(session: Session) -> bool:
    """A non-synthetic `Krybit` already in the graph (a feed wrote it): the seed must not merge into it."""
    key = entity_lookup_key(EntityType.RANSOMWARE_GROUP, name=GROUP_NAME)
    return session.scalar(
        select(Entity.node_id).join(Node, Node.id == Entity.node_id).where(Node.lookup_key == key, Entity.is_synthetic.is_(False))
    ) is not None


def _write_reports(session: Session, rows: tuple[tuple[str, int, str, str, str], ...], *, topic: str, source_id: int,
                   now: dt.datetime, result: DemoResult) -> list[int]:
    ids: list[int] = []
    for slug, days, title, summary, excerpt in rows:
        report_id, created, changed = upsert_report(
            session, url=f"{URL_BASE}{slug}", title=title, source_id=source_id, publisher=PUBLISHER,
            published_at=now - dt.timedelta(days=days), summary=summary, excerpt=excerpt, tlp="clear",
            is_verified=False, attributes={"synthetic": True, "demo": topic})
        result.reports_created += created
        result.reports_unchanged += not (created or changed)
        ids.append(report_id)
    return ids


def seed_demo(session: Session, *, now: dt.datetime | None = None) -> DemoResult:
    """Write the demo corpus. Idempotent; never modifies a row it did not create."""
    now = now or dt.datetime.now(UTC)
    result = DemoResult()
    source = upsert_source(
        session, slug=SOURCE_SLUG, name="Banteay demo data (synthetic)", category="demo", is_enabled=False,
        reliability_grade="F", weight=0,
        description="Invented reports for demos (banteay seed demo). Not intelligence; weight 0, no adapter.")

    _write_reports(session, _OUTAGE, topic="microsoft-outage", source_id=source.id, now=now, result=result)

    if _real_group_exists(session):
        result.notes.append(f"{GROUP_NAME}: the database already holds the real group; the Krybit demo reports were "
                            "not written (real data is never merged with demo data).")
        return result
    report_ids = _write_reports(session, _KRYBIT, topic="krybit", source_id=source.id, now=now, result=result)
    node_id, result.group_created = upsert_entity(
        session, ent_type=EntityType.RANSOMWARE_GROUP, name=GROUP_NAME, description=_GROUP_DESCRIPTION,
        provenance=PROVENANCE, is_synthetic=True, severity=60, confidence=30,
        first_seen=now - dt.timedelta(days=6), last_seen=now - dt.timedelta(days=1))
    for report_id in report_ids:
        link_report_node(session, report_id=report_id, node_id=node_id, role="group", confidence=30,
                         context="[DEMO] ransomware group named in this synthetic report")
    return result
