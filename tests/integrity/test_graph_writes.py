"""Deduplication, timeline preservation and fact merging - FIX 2 included."""

from __future__ import annotations

import datetime as dt

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from banteay.db.models import DomainFacts, IpFacts, Node, Observable, Source
from banteay.indicators import detect
from banteay.repository import (
    merge_facts,
    upsert_entity,
    upsert_observable,
    upsert_relationship,
)
from banteay.repository.facts import find_by_asn, get_facts

pytestmark = [pytest.mark.db, pytest.mark.integrity]
UTC = dt.UTC


# ------------------------------------------------------------ deduplication
@pytest.mark.parametrize(
    "spellings",
    [
        ["1.2.3.4", "1[.]2[.]3[.]4", " 1.2.3.4 "],
        ["http://evil.com/a", "HTTP://EVIL.COM/a", "hxxp://evil[.]com/a", "http://evil.com:80/a"],
        ["D41D8CD98F00B204E9800998ECF8427E", "d41d8cd98f00b204e9800998ecf8427e"],
        ["Evil.COM", "evil.com.", "evil[.]com"],
    ],
)
def test_equivalent_spellings_produce_one_node(db: Session, spellings: list[str]) -> None:
    """Layer 0's equivalence guarantee, verified end to end against the
    database rather than only in memory."""
    ids = {upsert_observable(db, detect(s))[0] for s in spellings}
    assert len(ids) == 1

    count = db.scalar(select(func.count()).select_from(Node))
    assert count == 1


def test_created_flag_is_accurate(db: Session) -> None:
    """Job counters (`nodes_created` vs `nodes_updated`) are built from this,
    so an inaccurate flag makes every ingest report meaningless."""
    _, first = upsert_observable(db, detect("evil.example"))
    _, second = upsert_observable(db, detect("evil.example"))
    assert first is True
    assert second is False


def test_first_seen_is_never_moved_backwards(db: Session) -> None:
    """The exact bug that wiped first_seen from 868 of 878 rows in the
    previous build: the on-conflict clause was rebuilt from the full values
    dict, so every re-ingest reset it."""
    indicator = detect("203.0.113.9")
    original = dt.datetime(2022, 6, 4, tzinfo=UTC)
    node_id, _ = upsert_observable(db, indicator, first_seen=original, last_seen=original)

    later = dt.datetime.now(UTC)
    upsert_observable(db, indicator, first_seen=later, last_seen=later)

    row = db.get(Observable, node_id)
    assert row is not None
    assert row.first_seen == original, "first_seen must survive a re-ingest"
    assert row.last_seen > original, "last_seen must advance"


def test_attributes_from_two_sources_merge(db: Session) -> None:
    indicator = detect("198.51.100.20")
    node_id, _ = upsert_observable(db, indicator, attributes={"port": 443})
    upsert_observable(db, indicator, attributes={"malware_family": "emotet"})

    row = db.get(Observable, node_id)
    assert row is not None
    assert row.attributes == {"port": 443, "malware_family": "emotet"}


def test_an_entity_and_an_observable_never_collide(db: Session) -> None:
    """`cve:CVE-2021-44228` and `domain:cve-2021-44228` are different keys
    even though the text overlaps."""
    cve_id, _ = upsert_entity(db, ent_type="cve", name="CVE-2021-44228",
                              external_id="CVE-2021-44228")
    domain_id, _ = upsert_observable(db, detect("log4j.example"))
    assert cve_id != domain_id


def test_a_self_edge_is_refused_quietly(db: Session) -> None:
    """Extraction legitimately produces one when a report about evil.com
    also mentions evil.com. That is not worth failing an ingest over."""
    node_id, _ = upsert_observable(db, detect("evil.example"))
    assert upsert_relationship(db, source_node_id=node_id, target_node_id=node_id,
                               rel_type="related-to") is False


def test_relationships_deduplicate_on_the_triple(db: Session) -> None:
    left, _ = upsert_observable(db, detect("evil.example"))
    right, _ = upsert_observable(db, detect("203.0.113.30"))

    assert upsert_relationship(db, source_node_id=left, target_node_id=right,
                               rel_type="resolves-to") is True
    assert upsert_relationship(db, source_node_id=left, target_node_id=right,
                               rel_type="resolves-to") is False
    # A different relationship between the same pair is a different fact.
    assert upsert_relationship(db, source_node_id=left, target_node_id=right,
                               rel_type="communicates-with") is True


# --------------------------------------------------------------- fact merge
def test_facts_from_several_sources_merge_into_one_row(
    db: Session, source: Source, second_source: Source
) -> None:
    """FIX 2: one answer per field, not four collapsed JSON dumps."""
    node_id, _ = upsert_observable(db, detect("203.0.113.44"))

    merge_facts(db, node_id=node_id, ioc_type="ipv4", source=source,
                facts={"asn": 9009, "as_owner": "M247", "country": "US"})
    merge_facts(db, node_id=node_id, ioc_type="ipv4", source=second_source,
                facts={"isp": "M247 Europe SRL", "abuse_reports": 42})

    row = db.get(IpFacts, node_id)
    assert row is not None
    assert (row.asn, row.as_owner, row.country) == (9009, "M247", "US")
    assert (row.isp, row.abuse_reports) == ("M247 Europe SRL", 42)


def test_every_field_records_which_source_supplied_it(
    db: Session, source: Source, second_source: Source
) -> None:
    """Without attribution a disagreement cannot be resolved, or noticed."""
    node_id, _ = upsert_observable(db, detect("203.0.113.44"))
    merge_facts(db, node_id=node_id, ioc_type="ipv4", source=source, facts={"asn": 9009})
    merge_facts(db, node_id=node_id, ioc_type="ipv4", source=second_source,
                facts={"isp": "Example ISP"})

    row = db.get(IpFacts, node_id)
    assert row is not None
    assert row.field_sources["asn"]["source"] == "virustotal"
    assert row.field_sources["isp"]["source"] == "abuseipdb"


def test_a_less_reliable_source_cannot_overwrite_a_better_one(
    db: Session, source: Source, second_source: Source
) -> None:
    """grade A beats grade B. Otherwise whichever source answered last wins,
    which is arrival order, not evidence quality."""
    node_id, _ = upsert_observable(db, detect("203.0.113.44"))
    merge_facts(db, node_id=node_id, ioc_type="ipv4", source=source,
                facts={"as_owner": "M247 Ltd"})
    merge_facts(db, node_id=node_id, ioc_type="ipv4", source=second_source,
                facts={"as_owner": "Some Other Name"})

    row = db.get(IpFacts, node_id)
    assert row is not None
    assert row.as_owner == "M247 Ltd"


def test_a_source_that_does_not_know_a_field_never_erases_it(
    db: Session, source: Source, second_source: Source
) -> None:
    node_id, _ = upsert_observable(db, detect("203.0.113.44"))
    merge_facts(db, node_id=node_id, ioc_type="ipv4", source=source, facts={"asn": 9009})
    merge_facts(db, node_id=node_id, ioc_type="ipv4", source=second_source,
                facts={"asn": None, "country": "RO"})

    row = db.get(IpFacts, node_id)
    assert row is not None
    assert row.asn == 9009
    assert row.country == "RO"


def test_array_facts_are_unioned_not_replaced(db: Session, source: Source,
                                              second_source: Source) -> None:
    node_id, _ = upsert_observable(db, detect("evil.example"))
    merge_facts(db, node_id=node_id, ioc_type="domain", source=source,
                facts={"nameservers": ["ns1.evil.example"]})
    merge_facts(db, node_id=node_id, ioc_type="domain", source=second_source,
                facts={"nameservers": ["ns2.evil.example"]})

    row = db.get(DomainFacts, node_id)
    assert row is not None
    assert row.nameservers == ["ns1.evil.example", "ns2.evil.example"]


def test_unknown_fact_keys_are_ignored_not_fatal(db: Session, source: Source) -> None:
    """A source adding a field to its API must never break ingestion."""
    node_id, _ = upsert_observable(db, detect("203.0.113.44"))
    merge_facts(db, node_id=node_id, ioc_type="ipv4", source=source,
                facts={"asn": 9009, "brand_new_field_vt_just_added": "x"})

    row = db.get(IpFacts, node_id)
    assert row is not None and row.asn == 9009


def test_types_without_a_fact_table_are_a_no_op(db: Session, source: Source) -> None:
    node_id, _ = upsert_observable(db, detect("http://evil.example/a"))
    assert merge_facts(db, node_id=node_id, ioc_type="url", source=source,
                       facts={"anything": 1}) is False
    assert get_facts(db, node_id=node_id, ioc_type="url") is None


# ----------------------------------------------------- the pivot this buys
def test_indicators_can_be_pivoted_by_asn(db: Session, source: Source) -> None:
    """The concrete payoff of FIX 2: a query that is impossible when ASN
    lives inside a per-source JSON blob."""
    for value in ("203.0.113.10", "203.0.113.11"):
        node_id, _ = upsert_observable(db, detect(value))
        merge_facts(db, node_id=node_id, ioc_type="ipv4", source=source, facts={"asn": 9009})

    other, _ = upsert_observable(db, detect("198.51.100.5"))
    merge_facts(db, node_id=other, ioc_type="ipv4", source=source, facts={"asn": 15169})

    assert len(find_by_asn(db, 9009)) == 2
    assert len(find_by_asn(db, 15169)) == 1
