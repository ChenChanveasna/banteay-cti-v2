"""EPSS end to end (ADR 0026): the daily run scores the CVEs already in the graph, a first CVE lookup
fetches its score at once, and neither creates nodes or disturbs what NVD and KEV said."""

from __future__ import annotations

import datetime as dt

import pytest
from pipeline_helpers import FakeNetwork, keys
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.db.models import CveFacts
from banteay.indicators import detect
from banteay.pipeline import default_feed_adapters, ensure_source, lookup, run_feed
from banteay.pipeline.analysis import assess, validate
from banteay.pipeline.feeds import FeedStats, known_cve_ids, write_score
from banteay.pipeline.schedule import feed_schedule
from banteay.repository import merge_facts
from banteay.repository.browse import list_cves
from banteay.repository.graph import node_id_for
from banteay.sources import EpssAdapter, NVDAdapter
from banteay.sources.epss import SPEC as EPSS
from banteay.validation.contracts import FeedItem

pytestmark = [pytest.mark.db, pytest.mark.integrity]
COOLDOWN = 300
LOG4J = "CVE-2021-44228"
KEV4 = {"CVE-2026-53266", "CVE-2025-39964", "CVE-2025-39682", LOG4J}


def at(seconds: float = 0) -> dt.datetime:
    return dt.datetime.now(dt.UTC) + dt.timedelta(seconds=seconds)


def facts(db: Session, cve_id: str = LOG4J) -> CveFacts:
    return db.get(CveFacts, node_id_for(db, detect(cve_id)))


def count(db: Session, table: str) -> int:
    return db.execute(text(f"select count(*) from {table}")).scalar()


def epss_requests(net: FakeNetwork) -> int:
    return net.counts["api.first.org"]


def kev_then_epss(db: Session, net: FakeNetwork):
    run_feed(db, default_feed_adapters(net.client)["cisa-kev"], now=at())
    return run_feed(db, default_feed_adapters(net.client)["epss"], now=at(1))


def cve_lookup(db: Session, net: FakeNetwork, cve_id: str = LOG4J, *, epss: bool = True, **kw):
    return lookup(db, cve_id, adapters=[], key_for=keys(), now=kw.pop("now", None) or at(), cooldown_seconds=COOLDOWN,
                  nvd_adapter=NVDAdapter(net.client), epss_adapter=EpssAdapter(net.client) if epss else None, **kw)


# ======================================================================= the daily run
def test_the_run_scores_the_cves_already_in_the_graph(db: Session):
    net = FakeNetwork()
    r = kev_then_epss(db, net)
    assert (r.status, r.stats.requests, r.stats.vulnerabilities) == ("completed", 1, 4)
    f = facts(db)
    assert (f.epss_score, f.epss_percentile, f.epss_date) == (0.99999, 1.0, dt.date(2026, 10, 8))
    assert f.field_sources["epss_score"]["source"] == "epss"
    assert facts(db, "CVE-2025-39964").epss_score == pytest.approx(0.01276)
    (request,) = [q for q in net.requests if q.url.host == "api.first.org"]
    assert set(request.url.params["cve"].split(",")) == KEV4, "it asks about exactly the CVEs the graph holds"


def test_the_run_creates_no_node_no_sighting_and_leaves_kev_and_severity_alone(db: Session):
    net = FakeNetwork()
    run_feed(db, default_feed_adapters(net.client)["cisa-kev"], now=at())
    before = {t: count(db, t) for t in ("nodes", "entities", "cve_facts", "node_sightings")}
    severity = db.execute(text("select external_id, severity from entities where ent_type = 'cve' order by 1")).all()
    kev_row = (facts(db).in_kev, facts(db).kev_due_date, facts(db).vendor)
    run_feed(db, default_feed_adapters(net.client)["epss"], now=at(1))
    assert {t: count(db, t) for t in before} == before
    assert db.execute(text("select external_id, severity from entities where ent_type = 'cve' order by 1")).all() == severity
    assert (facts(db).in_kev, facts(db).kev_due_date, facts(db).vendor) == kev_row


def test_more_cves_than_one_request_holds_are_all_asked_about(db: Session):
    """Found live: the adapter set no `next_cursor`, `run_feed` stopped after the first batch, and
    only 100 of 1,734 CVEs were scored. With four CVEs (the KEV recording) it could not show."""
    from banteay.indicators import EntityType
    from banteay.repository.graph import upsert_entity

    for n in range(250):
        cve_id = f"CVE-2023-{10000 + n}"
        upsert_entity(db, ent_type=EntityType.CVE, name=cve_id, external_id=cve_id, provenance="public-advisory")
    net = FakeNetwork()
    r = run_feed(db, default_feed_adapters(net.client)["epss"], now=at())
    asked = [c for q in net.requests if q.url.host == "api.first.org" for c in q.url.params["cve"].split(",")]
    assert r.status == "completed" and r.stats.requests == 3 and len(asked) == len(set(asked)) == 250


def test_a_score_for_a_cve_the_graph_does_not_hold_is_not_written(db: Session):
    """EPSS scores ~300,000 CVEs. A scoring source never creates one, or they would all become nodes."""
    source = ensure_source(db, EPSS)
    item = FeedItem(source="epss", kind="vulnerability", title="CVE-2024-3094", url="https://api.first.org/data/v1/epss",
                    payload={"cve_id": "CVE-2024-3094", "facts": {"epss_score": 0.86, "epss_percentile": 0.99,
                                                                    "epss_date": dt.date(2026, 10, 8)}})
    assert write_score(db, source, item, FeedStats()) is None
    assert node_id_for(db, detect("CVE-2024-3094")) is None


def test_with_no_cve_in_the_graph_the_run_sends_nothing(db: Session):
    net = FakeNetwork()
    r = run_feed(db, default_feed_adapters(net.client)["epss"], now=at())
    assert r.status == "completed" and r.stats.requests == 0 and epss_requests(net) == 0


def test_rescoring_the_same_day_changes_nothing(db: Session):
    """The columns are DOUBLE PRECISION so the stored value equals the incoming float: with NUMERIC the
    merge saw Decimal('0.99999') != 0.99999 and "changed" every row on every run."""
    net = FakeNetwork()
    kev_then_epss(db, net)
    stamp = facts(db).updated_at
    node = node_id_for(db, detect(LOG4J))
    same = {"epss_score": 0.99999, "epss_percentile": 1.0, "epss_date": dt.date(2026, 10, 8)}
    db.expire_all()
    assert merge_facts(db, node_id=node, ioc_type="cve", source=ensure_source(db, EPSS), facts=same) is False
    run_feed(db, default_feed_adapters(net.client)["epss"], now=at(90_000))
    assert facts(db).updated_at == stamp


def test_a_newer_score_replaces_the_old_one(db: Session):
    net = FakeNetwork()
    kev_then_epss(db, net)
    node = node_id_for(db, detect(LOG4J))
    newer = {"epss_score": 0.5, "epss_percentile": 0.9, "epss_date": dt.date(2026, 10, 9)}
    assert merge_facts(db, node_id=node, ioc_type="cve", source=ensure_source(db, EPSS), facts=newer) is True
    assert (facts(db).epss_score, facts(db).epss_date) == (0.5, dt.date(2026, 10, 9))


def test_known_cves_are_listed_least_recently_scored_first(db: Session):
    """A run cut short (request cap, quota) is continued by the next run, not restarted."""
    net = FakeNetwork()
    kev_then_epss(db, net)
    node = node_id_for(db, detect("CVE-2025-39682"))
    db.execute(text("update cve_facts set epss_date = '2026-01-01' where node_id = :n"), {"n": node})
    db.execute(text("update cve_facts set epss_date = null where node_id = :n"), {"n": node_id_for(db, detect(LOG4J))})
    ids = known_cve_ids(db)
    assert ids[:2] == [LOG4J, "CVE-2025-39682"] and set(ids) == KEV4


def test_epss_is_scheduled_daily(db: Session):
    entry = next(f for f in feed_schedule(db, default_feed_adapters(FakeNetwork().client), now=at()) if f.slug == "epss")
    assert entry.every_seconds == 86_400 and entry.due


# ======================================================================= on demand, with a CVE lookup
def test_a_first_cve_lookup_fetches_its_epss_score_in_the_same_job(db: Session):
    net = FakeNetwork()
    r = cve_lookup(db, net)
    assert r.status == "fetched" and epss_requests(net) == 1
    assert facts(db).epss_score == 0.99999 and float(facts(db).cvss_v31_score) == 10.0
    assert r.casefile.facts["epss_score"] == 0.99999
    events = db.execute(text("select events from jobs where id = :j"), {"j": r.job_id}).scalar()
    assert any(e["source"] == "epss" and "scored 1 of 1" in e["message"] for e in events)


def test_a_cve_served_from_the_database_sends_no_epss_request(db: Session):
    net = FakeNetwork()
    cve_lookup(db, net)
    assert cve_lookup(db, net, now=at(5)).status == "served" and epss_requests(net) == 1


def test_epss_failing_never_costs_the_nvd_answer(db: Session):
    net = FakeNetwork(fail={"api.first.org": 500})
    r = cve_lookup(db, net)
    assert r.status == "fetched" and float(facts(db).cvss_v31_score) == 10.0 and facts(db).epss_score is None
    events = db.execute(text("select events from jobs where id = :j"), {"j": r.job_id}).scalar()
    assert any(e["source"] == "epss" and e["level"] == "error" for e in events), "the failure is visible on the job"


def test_epss_switched_off_is_not_asked(db: Session):
    ensure_source(db, EPSS).is_enabled = False
    net = FakeNetwork()
    assert cve_lookup(db, net).status == "fetched" and epss_requests(net) == 0
    assert facts(db).epss_score is None


def test_a_caller_that_injects_nvd_alone_never_reaches_the_real_epss(db: Session):
    """Tests (and any caller) that pass their own NVD adapter get no EPSS request unless they pass one too."""
    net = FakeNetwork()
    assert cve_lookup(db, net, epss=False).status == "fetched" and epss_requests(net) == 0


def test_an_unknown_cve_sends_no_epss_request(db: Session):
    net = FakeNetwork()
    assert cve_lookup(db, net, "CVE-2099-99999").status == "not_found" and epss_requests(net) == 0


# ======================================================================= what the analyst sees
def test_the_assessment_states_the_score_and_lets_kev_outrank_a_low_prediction(db: Session):
    net = FakeNetwork()
    kev_then_epss(db, net)
    case = lookup(db, "CVE-2025-39964", adapters=[], key_for=keys(), now=at(2), cooldown_seconds=COOLDOWN,
                  nvd_adapter=NVDAdapter(net.client)).casefile.as_dict()
    low = assess(case)
    assert validate(low, case) == [], "every EPSS finding cites a fact the case file holds"
    text_ = " ".join(f.text for f in low.findings)
    assert "1.3% probability of exploitation" in text_ and "CISA's confirmation outranks it" in text_
    assert "EPSS 1.3%" in low.summary


def test_a_cve_outside_kev_with_a_top_epss_rank_is_called_urgent(db: Session):
    net = FakeNetwork()
    r = cve_lookup(db, net)
    db.execute(text("update cve_facts set in_kev = null, kev_ransomware_use = null where node_id = :n"),
               {"n": node_id_for(db, detect(LOG4J))})
    case = lookup(db, LOG4J, adapters=[], key_for=keys(), now=at(5), cooldown_seconds=COOLDOWN,
                  nvd_adapter=NVDAdapter(net.client)).casefile.as_dict()
    assert validate(assess(case), case) == []
    judgment = next(f for f in assess(case).findings if f.kind == "judgment")
    assert r.status == "fetched" and "top 5% most likely to be exploited" in judgment.text
    assert "fact:epss_percentile" in judgment.evidence


def test_the_cve_list_sorts_and_filters_by_epss(db: Session):
    kev_then_epss(db, FakeNetwork())
    page = list_cves(db, sort="epss")
    assert [c["cve_id"] for c in page.items][:2] == [LOG4J, "CVE-2025-39682"]
    assert page.items[0]["epss"] == 0.99999 and page.items[0]["epss_percentile"] == 1.0
    assert [c["cve_id"] for c in list_cves(db, min_epss=0.02, sort="epss").items] == [LOG4J, "CVE-2025-39682"]
