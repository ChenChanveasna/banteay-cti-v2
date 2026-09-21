"""Typed fact tables - FIX 2 of the three schema changes.

The problem
-----------
Every reputation source reports structural facts about a thing: an IP's ASN
and country, a domain's registrar and nameservers, a file's size and threat
label. In the previous build all of it went into one `evidence` JSONB blob
per source. Consequences:

  * unqueryable - "every malicious IP in AS9009" was not a question the
    database could answer,
  * unindexable - no way to find recently-registered domains,
  * unmergeable - four sources each knew the country, and the UI showed four
    separate collapsed JSON dumps instead of one answer,
  * unlabelled - the frontend had to maintain a hand-written map of which
    JSON keys were worth displaying.

The design
----------
One row per node in a typed table, merged across every source. Each field
carries its provenance in `field_sources`:

    {"asn": {"source": "virustotal", "at": "2026-09-19T10:00:00Z"},
     "country": {"source": "abuseipdb", "at": "2026-09-19T10:00:01Z"}}

so a disagreement is attributable rather than last-writer-wins-and-forget.

Merge rules, deliberately simple and written down rather than clever:
  * NULL never overwrites a value. A source that does not know a field must
    not erase what another source did know.
  * A scalar is replaced by a *more reliable* source, or by an equally
    reliable one that is newer. Reliability is the source's Admiralty grade.
  * Arrays are unioned and sorted - `hostnames`, `nameservers`,
    `malware_families` are genuinely multi-source.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import inspect, select
from sqlalchemy.orm import Session

from ..db.models import FACTS_TABLE_FOR, Base, Source

UTC = dt.UTC

#: Lower is better. Mirrors the Admiralty reliability scale on `sources`.
_GRADE_RANK = {"A": 0, "B": 1, "C": 2, "D": 3, "E": 4, "F": 5}


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def facts_model_for(ioc_type: str) -> type[Base] | None:
    """The fact table that serves this indicator type, if any.

    `url`, `email`, `asn` and the catalogue types have no fact table: there
    is no meaningful structured payload that several sources would each
    report about them. Returning None is a normal outcome, not an error.
    """
    return FACTS_TABLE_FOR.get(ioc_type)


def merge_facts(
    session: Session,
    *,
    node_id: int,
    ioc_type: str,
    source: Source,
    facts: dict[str, Any],
) -> bool:
    """Fold one source's structured facts into this node's fact row.

    Returns True when anything actually changed. Unknown keys are ignored
    rather than raising - a source adding a field to its API must never
    break ingestion; it simply is not captured until a column exists.
    """
    model = facts_model_for(ioc_type)
    if model is None or not facts:
        return False

    columns = {c.key for c in inspect(model).columns}
    incoming = {
        key: value
        for key, value in facts.items()
        if key in columns
        and key not in ("node_id", "field_sources", "updated_at")
        and value not in (None, "", [], {})
    }
    if not incoming:
        return False

    row = session.get(model, node_id)
    if row is None:
        row = model(node_id=node_id, field_sources={})
        session.add(row)
        session.flush()

    provenance: dict[str, Any] = dict(row.field_sources or {})
    changed = False

    for key, value in incoming.items():
        existing = getattr(row, key, None)

        if isinstance(value, (list, tuple, set)):
            # Union without case-duplicates: `NS1.dnsowl.com` and `ns1.dnsowl.com`
            # are one nameserver. The spelling already stored wins, so a merge
            # never rewrites what is there just to change its case.
            by_folded: dict[str, str] = {}
            for item in [*(existing or []), *sorted(str(v) for v in value)]:
                by_folded.setdefault(item.casefold(), item)
            merged = sorted(by_folded.values())
            if merged != list(existing or []):
                setattr(row, key, merged)
                provenance[key] = _stamp(source)
                changed = True
            continue

        if existing in (None, "") or _wins(source, provenance.get(key)):
            if existing != value:
                setattr(row, key, value)
                changed = True
            # Record provenance even when the value is unchanged: knowing
            # that a second source independently confirmed a field is itself
            # information the aggregation layer uses. But the SAME source repeating the SAME
            # value adds nothing, so its stamp is left alone: otherwise every feed re-run
            # rewrites every row just to move a timestamp.
            previous = provenance.get(key) or {}
            if existing != value or previous.get("source") != source.slug or previous.get("grade") != source.reliability_grade:
                provenance[key] = _stamp(source)

    if changed or provenance != (row.field_sources or {}):
        row.field_sources = provenance
        row.updated_at = _now()
        session.flush()
    return changed


def _stamp(source: Source) -> dict[str, str]:
    return {"source": source.slug, "grade": source.reliability_grade, "at": _now().isoformat()}


def _wins(source: Source, existing_stamp: dict[str, Any] | None) -> bool:
    """May `source` overwrite a field previously set by `existing_stamp`?"""
    if not existing_stamp:
        return True
    incoming_rank = _GRADE_RANK.get(source.reliability_grade, 9)
    existing_rank = _GRADE_RANK.get(str(existing_stamp.get("grade", "F")), 9)
    if incoming_rank != existing_rank:
        return incoming_rank < existing_rank
    # Same reliability: the newer observation wins, since infrastructure
    # facts (an IP's owner, a domain's nameservers) genuinely do change.
    return True


def get_facts(session: Session, *, node_id: int, ioc_type: str) -> dict[str, Any] | None:
    """The merged facts for a node, as a plain dict ready for an API response."""
    model = facts_model_for(ioc_type)
    if model is None:
        return None
    row = session.get(model, node_id)
    if row is None:
        return None
    return {
        column.key: getattr(row, column.key)
        for column in inspect(model).columns
        if column.key != "node_id"
    }


def find_by_asn(session: Session, asn: int) -> list[int]:
    """Every node id in an autonomous system.

    Exists as a concrete demonstration: this query is impossible against a
    schema that keeps ASN inside a per-source JSON blob, and it is the kind
    of pivot that makes the product more than a lookup box.
    """
    from ..db.models import IpFacts

    return [int(r[0]) for r in session.execute(select(IpFacts.node_id).where(IpFacts.asn == asn))]
