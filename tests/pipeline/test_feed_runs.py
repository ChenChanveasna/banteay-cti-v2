"""Feed runs end to end: KEV, NVD and RSS through the real pipeline into the real (test) database,
against recorded responses. Also the concurrency case only real connections can show."""

from __future__ import annotations

import dataclasses
import datetime as dt
import threading
import time

import httpx
import pytest
from pipeline_helpers import ALL_KEYS, GOLDEN, FakeNetwork, keys
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from banteay.db.models import CveFacts, Entity
from banteay.indicators import detect
from banteay.pipeline import (
    build_casefile,
    cve_severity,
    default_adapters,
    default_feed_adapters,
    ensure_source,
    lookup,
    run_feed,
)
from banteay.pipeline import feeds as feed_writer
from banteay.repository import (
    link_report_node,
    record_fetch,
    record_sighting,
    source_map,
    upsert_observable,
    upsert_report,
)
from banteay.repository.browse import list_reports
from banteay.repository.graph import node_id_for
from banteay.sources import NVDAdapter, RSSAdapter
from banteay.sources.rss import CISA_ADVISORIES, RANSOMLOOK, RANSOMWARE_LIVE
from banteay.validation.contracts import FeedBatch, FeedItem

pytestmark = [pytest.mark.db, pytest.mark.integrity]
COOLDOWN = 300
LOG4J = "CVE-2021-44228"


def at(seconds: float = 0) -> dt.datetime:
    return dt.datetime.now(dt.UTC) + dt.timedelta(seconds=seconds)


def feeds(net: FakeNetwork):
    return default_feed_adapters(net.client)


def cve(db: Session, cve_id: str = LOG4J) -> CveFacts:
    return db.get(CveFacts, node_id_for(db, detect(cve_id)))


def count(db: Session, table: str) -> int:
    return db.execute(text(f"select count(*) from {table}")).scalar()


def nvd_lookup(db: Session, net: FakeNetwork, cve_id: str = LOG4J, **kw):
    return lookup(db, cve_id, adapters=[], key_for=keys(), now=kw.pop("now", None) or at(), cooldown_seconds=COOLDOWN,
                  nvd_adapter=NVDAdapter(net.client), **kw)


# ======================================================================= CISA KEV
def test_a_kev_run_writes_entities_and_typed_exploitation_facts(db: Session):
    net = FakeNetwork()
    r = run_feed(db, feeds(net)["cisa-kev"], now=at())
    assert (r.status, r.stats.requests, r.stats.items, r.stats.vulnerabilities) == ("completed", 1, 4, 4)
    facts = cve(db)
    assert facts.in_kev is True and facts.kev_ransomware_use == "Known" and facts.vendor == "Apache" and facts.product == "Log4j2"
    assert (facts.kev_date_added, facts.kev_due_date) == (dt.date(2021, 12, 10), dt.date(2021, 12, 24))
    assert facts.field_sources["in_kev"]["source"] == "cisa-kev"
    assert facts.description is None, "KEV does not supply the description"


def test_a_cve_that_only_kev_has_filled_is_still_fetched_from_nvd_for_its_score(db: Session):
    """KEV writes vendor and due dates but no CVSS. Counting that row as "has facts" meant every KEV
    CVE was served from the database and NVD was never asked (1724 of 1726 live CVEs had no score)."""
    net = FakeNetwork()
    run_feed(db, feeds(net)["cisa-kev"], now=at())
    assert cve(db).cvss_v31_score is None
    r = nvd_lookup(db, net)
    assert r.status == "fetched" and float(cve(db).cvss_v31_score) == 10.0 and cve(db).in_kev is True
    again = nvd_lookup(db, net, now=at(5))
    assert again.status == "served", "once NVD has answered, the CVE is served from the database"


def test_a_cve_entity_is_findable_by_its_own_indicator_and_named_after_the_advisory(db: Session):
    run_feed(db, feeds(FakeNetwork())["cisa-kev"], now=at())
    node = node_id_for(db, detect("cve-2021-44228"))
    assert node is not None
    entity = db.get(Entity, node)
    assert entity.name == "Apache Log4j2 Remote Code Execution Vulnerability" and entity.ent_type == "cve"
    assert entity.description.startswith("Apache Log4j2 contains a vulnerability"), "KEV's summary, since nothing better exists yet"
    assert entity.external_url == f"https://nvd.nist.gov/vuln/detail/{LOG4J}" and entity.provenance == "public-advisory"


def test_kev_severity_reflects_exploitation_not_just_the_score(db: Session):
    run_feed(db, feeds(FakeNetwork())["cisa-kev"], now=at())
    sev = {r[0]: r[1] for r in db.execute(text("select external_id, severity from entities where ent_type = 'cve'"))}
    assert sev[LOG4J] == 90, "known ransomware use floors severity at 90"
    assert sev["CVE-2025-39964"] == 80, "any KEV entry is being exploited: floor 80"


def test_the_run_is_recorded_as_a_feed_job_with_the_response_archived(db: Session):
    r = run_feed(db, feeds(FakeNetwork())["cisa-kev"], now=at())
    job = db.execute(text("select kind, status, items_fetched, source_id, parameters from jobs where id = :i"), {"i": r.job_id}).one()
    assert (job.kind, job.status, job.items_fetched) == ("feed", "completed", 4) and job.parameters["requests"] == 1
    assert job.source_id == source_map(db)["cisa-kev"].id
    archived = db.execute(text("select http_status, byte_size, truncated, length(body) > 100 from fetch_archive")).one()
    assert archived[0] == 200 and archived[1] > 1000 and archived[2] is False and archived[3] is True


def test_rerunning_kev_changes_nothing_but_the_sighting_count(db: Session):
    net = FakeNetwork()
    run_feed(db, feeds(net)["cisa-kev"], now=at())
    before = (count(db, "nodes"), count(db, "cve_facts"), count(db, "entities"), count(db, "fetch_archive"))
    stamp = cve(db).updated_at
    run_feed(db, feeds(net)["cisa-kev"], now=at(60))
    assert (count(db, "nodes"), count(db, "cve_facts"), count(db, "entities"), count(db, "fetch_archive")) == before
    assert cve(db).updated_at == stamp, "identical facts must not be rewritten"
    assert db.execute(text("select max(count) from node_sightings")).scalar() == 2


def test_sightings_record_which_source_saw_which_cve(db: Session):
    run_feed(db, feeds(FakeNetwork())["cisa-kev"], now=at())
    assert db.execute(text("select count(*) from node_sightings s join sources x on x.id = s.source_id where x.slug = 'cisa-kev'")).scalar() == 4


# ======================================================================= KEV + NVD merge
def test_nvd_adds_cvss_and_the_full_description_without_disturbing_kev(db: Session):
    net = FakeNetwork()
    run_feed(db, feeds(net)["cisa-kev"], now=at())
    assert nvd_lookup(db, net).status == "fetched", "KEV gives no CVSS, so NVD is still asked"
    net2 = FakeNetwork()
    r = nvd_lookup(db, net2, now=at(COOLDOWN + 10), refresh=True)
    assert r.status == "fetched"
    f = cve(db)
    assert (float(f.cvss_v31_score), f.cvss_v31_severity, f.cwe_ids) == (10.0, "CRITICAL", ["CWE-20", "CWE-400", "CWE-502", "CWE-917"])
    assert f.description.startswith("Apache Log4j2 2.0-beta9 through 2.15.0")
    assert f.kev_ransomware_use == "Known", "only KEV knows this; NVD must not erase it"
    who = {k: v["source"] for k, v in f.field_sources.items()}
    assert who["description"] == "nvd" and who["cvss_v31_score"] == "nvd" and who["kev_ransomware_use"] == "cisa-kev"


def test_the_result_is_the_same_whichever_ran_first(db: Session):
    """KEV then NVD, or NVD then KEV: identical facts, name, description and severity."""
    def snapshot(order):
        net = FakeNetwork()
        for step in order:
            if step == "kev":
                run_feed(db, feeds(net)["cisa-kev"], now=at())
            else:
                nvd_lookup(db, net, now=at(COOLDOWN * 3), refresh=True)
        f, e = cve(db), db.get(Entity, node_id_for(db, detect(LOG4J)))
        return (f.description, float(f.cvss_v31_score), f.in_kev, f.kev_ransomware_use, f.vendor, e.name, e.description, e.severity)

    first = snapshot(["kev", "nvd"])
    db.execute(text("delete from nodes"))
    second = snapshot(["nvd", "kev"])
    assert first == second
    assert first[5] == "Apache Log4j2 Remote Code Execution Vulnerability", "the advisory name survives the NVD entry, which has none of its own"
    assert first[6].startswith("Apache Log4j2 2.0-beta9"), "the entity carries NVD's full description, not KEV's one-liner"
    assert first[7] == 100, "CVSS 10.0 dominates once NVD has spoken"


def test_the_case_file_for_a_cve_shows_kev_and_cvss(db: Session):
    net = FakeNetwork()
    run_feed(db, feeds(net)["cisa-kev"], now=at())
    r = nvd_lookup(db, net, now=at(COOLDOWN + 10), refresh=True)
    facts = r.casefile.facts
    assert facts["in_kev"] is True and facts["cvss_v31_score"] == 10 and r.casefile.indicator["type"] == "cve"


@pytest.mark.parametrize("facts, expected", [
    ({}, 50), (None, 50), ({"cvss_v31_score": 4.3}, 43), ({"cvss_v31_score": 10}, 100), ({"cvss_v2_score": 9.3}, 93),
    ({"cvss_v31_score": 7.5, "cvss_v2_score": 2.0}, 75),                        # v3.1 wins over v2
    ({"cvss_v31_score": 3.0, "in_kev": True}, 80), ({"cvss_v31_score": 9.8, "in_kev": True}, 98),
    ({"in_kev": True, "kev_ransomware_use": "Known"}, 90), ({"cvss_v31_score": 5.0, "kev_ransomware_use": "Known"}, 90),
    ({"cvss_v31_score": 0.0}, 0),
])
def test_cve_severity(facts, expected):
    assert cve_severity(facts) == expected


# ======================================================================= NVD collect
def test_an_nvd_run_pages_lazily_reserves_per_request_and_stops_at_the_limit(db: Session):
    net = FakeNetwork()
    r = run_feed(db, feeds(net)["nvd"], limit=5, now=at())
    assert (r.status, r.stats.requests, r.stats.items) == ("completed", 2, 5)
    assert len({req.url.params.get("startIndex") for req in net.requests}) == 2
    assert count(db, "cve_facts") == 3, "the fake serves the same 3 CVEs on every page; writes are idempotent"
    quota = db.execute(text("select request_count from source_quota_usage where window_kind = 'minute'")).scalar()
    assert quota == 2, "one reservation per request"


def test_an_exhausted_quota_stops_a_feed_run_cleanly_and_says_why(db: Session):
    net = FakeNetwork()
    src = ensure_source(db, feeds(net)["nvd"].spec)
    db.execute(text("update sources set rate_limit_per_min = 1 where slug = 'nvd'"))
    db.expire_all()
    minute = at().replace(second=10, microsecond=0)
    r = run_feed(db, feeds(net)["nvd"], limit=9, now=minute)
    assert r.stats.requests == 1 and r.status == "completed_with_errors" and r.stats.items == 3
    assert "minute quota used up" in r.stats.messages[0] and src is not None
    warning = db.execute(text("select events -> -1 ->> 'level' from jobs where id = :i"), {"i": r.job_id}).scalar()
    assert warning == "warning"


# ======================================================================= failures
def test_a_kev_outage_is_reported_and_destroys_nothing(db: Session):
    run_feed(db, feeds(FakeNetwork())["cisa-kev"], now=at())
    before = (count(db, "nodes"), count(db, "cve_facts"))
    r = run_feed(db, feeds(FakeNetwork(fail={"cisa.gov": 503}))["cisa-kev"], now=at(3600))
    assert (r.status, r.stats.items, r.stats.errors) == ("failed", 0, 1) and "503" in r.stats.messages[0]
    assert (count(db, "nodes"), count(db, "cve_facts")) == before, "an unreachable feed must not delete what is known"
    job = db.execute(text("select status, errors_count from jobs where id = :i"), {"i": r.job_id}).one()
    assert tuple(job) == ("failed", 1), "the job row and the result agree"


def test_hostile_xml_writes_nothing(db: Session):
    bomb = (b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><rss version="2.0"><channel>'
            b'<title>&b;</title><item><title>&b;</title><link>https://a.example/1</link></item></channel></rss>')
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=bomb)))
    r = run_feed(db, RSSAdapter(RANSOMWARE_LIVE, client), now=at())
    assert r.status == "failed" and "refused as unsafe" in r.stats.messages[0]
    assert count(db, "intel_reports") == 0 and count(db, "nodes") == 0


# ======================================================================= RSS
def test_ransomware_live_stores_titles_only_and_never_the_victims_contact_details(db: Session):
    r = run_feed(db, feeds(FakeNetwork())["ransomware-live"], now=at())
    assert (r.status, r.stats.reports_created) == ("completed", 6)
    rows = db.execute(text("select summary, excerpt, publisher, tlp, is_verified from intel_reports")).all()
    assert all(s == "" and e == "" for s, e, *_ in rows)
    everything = " ".join(str(v) for row in db.execute(text("select * from intel_reports")).all() for v in row)
    assert "+39" not in everything and "Piazza" not in everything


def test_ransomlook_keeps_six_distinct_reports_although_the_links_are_group_pages(db: Session):
    run_feed(db, feeds(FakeNetwork())["ransomlook"], now=at())
    assert count(db, "intel_reports") == 6
    assert db.execute(text("select count(distinct url) from intel_reports")).scalar() == 6


def test_an_unchanged_feed_rewrites_nothing_and_is_not_re_extracted(db: Session):
    net = FakeNetwork()
    first = run_feed(db, feeds(net)["ransomware-live"], now=at())
    stamp = db.execute(text("select max(ingested_at) from intel_reports")).scalar()
    again = run_feed(db, feeds(net)["ransomware-live"], now=at(60))
    assert (first.stats.reports_created, again.stats.reports_created, again.stats.reports_unchanged) == (6, 0, 6)
    assert db.execute(text("select max(ingested_at) from intel_reports")).scalar() == stamp and count(db, "intel_reports") == 6


def test_a_changed_item_is_updated_in_place(db: Session):
    body = (GOLDEN / "ransomlook_rss_feed.xml").read_bytes()
    client = lambda data: httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=data)))  # noqa: E731
    run_feed(db, RSSAdapter(RANSOMLOOK, client(body)), now=at())
    edited = body.replace(b"TOWILL", b"TOWILL RENAMED", 1)
    r = run_feed(db, RSSAdapter(RANSOMLOOK, client(edited)), now=at(60))
    assert (r.stats.reports_created, r.stats.reports_changed, r.stats.reports_unchanged) == (0, 1, 5)
    assert count(db, "intel_reports") == 6
    assert db.execute(text("select count(*) from intel_reports where title like '%RENAMED%'")).scalar() == 1


def test_cisa_advisories_link_to_the_cve_entities_they_mention(db: Session):
    """The point of `report_nodes`: 'reports mentioning this CVE' is an exact join."""
    net = FakeNetwork()
    run_feed(db, feeds(net)["cisa-kev"], now=at())
    r = run_feed(db, RSSAdapter(CISA_ADVISORIES, net.client), now=at(60))
    assert r.stats.reports_created == 6 and r.stats.report_links > 0
    case = build_casefile(db, detect("CVE-2025-39964"), now=at(90))
    assert case.report_count >= 1
    (report, *_) = case.reports
    assert report["title"].startswith("CISA Adds Two Known Exploited Vulnerabilities") and report["source"] == "cisa-advisories"
    assert report["url"].startswith("https://www.cisa.gov/") and report["published_at"] is not None


def test_a_cve_mentioned_only_in_a_report_becomes_an_entity_that_nvd_can_later_fill(db: Session):
    net = FakeNetwork()
    run_feed(db, RSSAdapter(CISA_ADVISORIES, net.client), now=at())
    node = node_id_for(db, detect("CVE-2026-31431"))
    assert node is not None and db.get(CveFacts, node) is None, "a mention creates the entity, with no facts yet"
    assert db.execute(text("select provenance from entities where node_id = :n"), {"n": node}).scalar() == "open-feed"


def linked_from_post(db: Session, description: bytes) -> set[str]:
    """Run a one-item test feed whose description is `description`; the lookup keys the report links."""
    body = (b'<rss version="2.0"><channel><title>t</title><item><title>x</title><link>https://a.example/1</link><description>'
            + description + b"</description></item></channel></rss>")
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=body)))
    spec = dataclasses.replace(RANSOMWARE_LIVE, slug="test-feed", config={"url": "https://a.example/feed", "store_text": True})
    run_feed(db, RSSAdapter(spec, client), now=at())
    return {r[0] for r in db.execute(text("select n.lookup_key from report_nodes rn join nodes n on n.id = rn.node_id"))}


def test_report_indicators_never_include_internal_names_and_are_capped_per_type(db: Session):
    keys_ = linked_from_post(db, b"host dc01.corp.local and 10.0.0.5 and evil-example.ru and 8.8.4.4 "
                                 + b"".join(b"d%d.evil-example.ru " % i for i in range(300)))
    assert "domain:evil-example.ru" in keys_ and "ipv4:8.8.4.4" in keys_
    assert not any("corp.local" in k or "10.0.0.5" in k for k in keys_), "internal values are noise, not intelligence"
    assert sum(k.startswith("domain:") for k in keys_) == feed_writer.MAX_INDICATORS_PER_TYPE


def test_hashes_after_many_urls_are_still_linked(db: Session):
    # live, 2026-10-20: a Talos post listed 70 URLs before its 63 SHA-256s, and one cap of 100 for the
    # whole report (extraction returns URLs first) kept the URLs and lost most of the hashes
    urls = b"".join(b"https://evil-example.ru/p%d " % i for i in range(150))
    hashes = b"".join(b"%064x " % i for i in range(1, 61))
    keys_ = linked_from_post(db, urls + hashes)
    assert sum(k.startswith("url:") for k in keys_) == 150 and sum(k.startswith("sha256:") for k in keys_) == 60


def test_a_report_still_has_an_overall_cap(db: Session, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(feed_writer, "MAX_INDICATORS_PER_REPORT", 50)
    keys_ = linked_from_post(db, b"".join(b"%064x " % i for i in range(1, 61)) + b"evil-example.ru")
    assert len(keys_) == 50


# ======================================================================= repository writers
def test_upsert_report_is_idempotent_and_reports_what_changed(db: Session):
    src = ensure_source(db, RANSOMLOOK).id
    a = upsert_report(db, url="https://a.example/1", title="T", source_id=src, summary="s")
    b = upsert_report(db, url="https://a.example/1", title="T", source_id=src, summary="s")
    c = upsert_report(db, url="https://a.example/1", title="T", source_id=src, summary="s2")
    assert (a[1:], b[1:], c[1:]) == ((True, False), (False, False), (False, True)) and a[0] == b[0] == c[0]


def test_upsert_report_enforces_its_contract(db: Session):
    with pytest.raises(ValueError, match="needs a title"):
        upsert_report(db, url="https://a.example/x", title="  ", source_id=None)
    with pytest.raises(ValueError, match="needs a url"):
        upsert_report(db, url="", title="T", source_id=None)
    rid, _, _ = upsert_report(db, url="https://a.example/big", title="T", source_id=None, excerpt="x\x00" * 9000)
    excerpt = db.execute(text("select excerpt from intel_reports where id = :i"), {"i": rid}).scalar()
    assert len(excerpt) <= 8000 and "\x00" not in excerpt


def test_report_links_and_sightings_are_idempotent(db: Session):
    src = ensure_source(db, RANSOMLOOK).id
    rid, _, _ = upsert_report(db, url="https://a.example/1", title="T", source_id=src)
    node = node_id_for(db, detect("8.8.8.8")) or db.execute(text("insert into nodes (kind, node_type, lookup_key, display_name) values ('observable','ipv4','ipv4:8.8.8.8','8.8.8.8') returning id")).scalar()
    assert link_report_node(db, report_id=rid, node_id=node, confidence=40) is True
    assert link_report_node(db, report_id=rid, node_id=node, confidence=80) is False
    assert link_report_node(db, report_id=rid, node_id=node, confidence=10) is False
    assert db.execute(text("select confidence from report_nodes")).scalar() == 80, "confidence only rises"
    for _ in range(3):
        record_sighting(db, node_id=node, source_id=src, reference_url="https://a.example/1")
    assert db.execute(text("select count from node_sightings")).scalar() == 3


def test_the_archive_skips_an_unchanged_body_and_keeps_only_the_newest_three(db: Session):
    src = ensure_source(db, RANSOMLOOK).id
    kw = dict(source_id=src, job_id=None, url="https://a.example/feed", http_status=200, content_type="x", byte_size=1, truncated=False)
    assert record_fetch(db, body="one", **kw) is True and record_fetch(db, body="one", **kw) is False
    for body in ("two", "three", "four", "five"):
        record_fetch(db, body=body, **kw)
    assert [r[0] for r in db.execute(text("select body from fetch_archive order by id"))] == ["three", "four", "five"]
    assert record_fetch(db, body=None, **kw) is False


# ============================================= real connections: two feeds, the same CVEs
def test_kev_and_nvd_writing_the_same_cves_at_once_do_not_collide(engine):
    """Feeds put the merge_facts read-then-insert race in the normal path: cron runs KEV and NVD
    together and both create `cve_facts` rows for the same nodes."""
    maker = sessionmaker(bind=engine, expire_on_commit=False)
    net = FakeNetwork(delay={"cisa.gov": 0.1, "nvd.nist.gov": 0.1})
    errors, barrier = [], threading.Barrier(2)

    def kev():
        with maker() as s:
            barrier.wait()
            try:
                run_feed(s, feeds(net)["cisa-kev"], now=at())
                s.commit()
            except Exception as exc:
                s.rollback()
                errors.append(f"kev: {type(exc).__name__}: {str(exc).splitlines()[0][:120]}")

    def nvd():
        with maker() as s:
            barrier.wait()
            try:
                lookup(s, LOG4J, adapters=[], key_for=keys(), now=at(), cooldown_seconds=COOLDOWN, nvd_adapter=NVDAdapter(net.client))
                s.commit()
            except Exception as exc:
                s.rollback()
                errors.append(f"nvd: {type(exc).__name__}: {str(exc).splitlines()[0][:120]}")

    threads = [threading.Thread(target=kev), threading.Thread(target=nvd)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    try:
        with maker() as s:
            rows = s.execute(text("select count(*), bool_or(in_kev), max(cvss_v31_score) from cve_facts f join nodes n on n.id = f.node_id where n.lookup_key = 'cve:CVE-2021-44228'")).one()
    finally:
        with maker() as s:
            for table in ("jobs", "nodes", "sources"):
                s.execute(text(f"delete from {table}"))
            s.commit()
    assert not errors, errors
    assert rows[0] == 1 and rows[1] is True and float(rows[2]) == 10.0, "one merged row with BOTH sources' facts"


# ============================================= real connections: a feed and a lookup, related indicators
class _RelatedReportFeed:
    """One report naming 154.23.182.117 first and facaai3.com later (within the extraction cap) -
    the reverse of the order a lookup of facaai3.com writes them in."""

    spec = RANSOMWARE_LIVE

    def will_request(self, *, api_key=None):
        return True

    def collect(self, *, limit=None, api_key=None):
        noise = " ".join(f"host{i}.example-feed{i}.com" for i in range(60))
        body = f"C2 at 154.23.182.117 and ns1.dnsowl.com ns2.dnsowl.com ns3.dnsowl.com, {noise}, domain facaai3.com"
        yield FeedBatch(source=self.spec.slug, status="ok", items=[FeedItem(
            source=self.spec.slug, kind="report", title="related", url=f"https://example.org/r/{time.time_ns()}", body=body)])


def test_a_feed_and_a_lookup_writing_related_indicators_do_not_deadlock(engine):
    """Before the feed took the graph write lock (after fetching, before writing), this raised
    DeadlockDetected in the lookup in 15 of 15 attempts (2026-09-21)."""
    maker = sessionmaker(bind=engine, expire_on_commit=False)
    errors: list[str] = []

    def clean():
        with maker() as s:
            for table in ("jobs", "nodes", "intel_reports", "sources"):
                s.execute(text(f"delete from {table}"))
            s.commit()

    try:
        for _ in range(3):
            clean()
            barrier = threading.Barrier(3)

            def feed(barrier=barrier):
                with maker() as s:
                    barrier.wait()
                    try:
                        run_feed(s, _RelatedReportFeed(), key_for=lambda env: "")
                        s.commit()
                    except Exception as exc:
                        s.rollback()
                        errors.append(f"feed {type(exc).__name__}: {str(exc).splitlines()[0][:120]}")

            def look(barrier=barrier):
                net = FakeNetwork(delay={"virustotal.com": 0.01})
                with maker() as s:
                    barrier.wait()
                    try:
                        lookup(s, "facaai3.com", adapters=default_adapters(net.client), key_for=ALL_KEYS, cooldown_seconds=0)
                        s.commit()
                    except Exception as exc:
                        s.rollback()
                        errors.append(f"lookup {type(exc).__name__}: {str(exc).splitlines()[0][:120]}")

            threads = [threading.Thread(target=f) for f in (feed, look, look)]
            [t.start() for t in threads]
            [t.join() for t in threads]
    finally:
        clean()
    assert errors == []


# ============================================= what a feed links (R7, R8, R12; 2026-09-24)
def test_a_leak_site_tracker_links_victims_not_indicators(db: Session):
    """R7: `DOMAIN.COM By clop` names a victim. Linked with role 'victim', no sighting (the source did
    not see an indicator), and not counted as an indicator of the report."""
    from banteay.repository.browse import list_reports, report_detail
    from banteay.repository.reads import reports_for_node

    run_feed(db, feeds(FakeNetwork())["ransomlook"], now=at())      # recorded: `voltgames.io By unsafe`
    roles = dict(db.execute(text("SELECT role, count(*) FROM report_nodes GROUP BY role")).all())
    assert set(roles) == {"victim", "group"} and roles["victim"] > 0   # group: who posted it (ADR 0037)
    assert count(db, "node_sightings") == 0
    page = list_reports(db, source="ransomlook", limit=50).items
    assert all(r["indicator_count"] == 0 for r in page) and sum(r["victim_count"] for r in page) == roles["victim"]
    report = next(r for r in page if r["victim_count"])
    victim = next(m for m in report_detail(db, report["id"])["mentions"] if m["role"] == "victim")
    assert victim["role"] == "victim" and "leak-site" in victim["context"]
    assert reports_for_node(db, victim["node_id"])[0]["role"] == "victim"


def test_a_research_feed_links_its_indicators_but_not_its_own_site_or_detection_names(db: Session):
    """R8/R12 on the recorded Talos feed: hashes are linked; talosintelligence.com, its
    talos_file_reputation URLs and `W32.<hex>-95.SBX.TG` detection names are not."""
    run_feed(db, feeds(FakeNetwork())["cisco-talos"], now=at())
    keys = set(db.execute(text("SELECT n.lookup_key FROM report_nodes rn JOIN nodes n ON n.id = rn.node_id")).scalars())
    assert any(k.startswith("sha256:") for k in keys)
    assert not [k for k in keys if "talosintelligence.com" in k or "cisco.com" in k or "sbx.tg" in k]
    assert set(db.execute(text("SELECT DISTINCT role FROM report_nodes")).scalars()) == {"mention"}
    assert count(db, "node_sightings") > 0


def test_an_existing_source_row_picks_up_new_feed_settings(db: Session):
    """A row registered by an older build has no own_hosts; the code's settings win on the next run."""
    from banteay.pipeline import ensure_source
    from banteay.sources.rss import RSS_FEEDS

    spec = RSS_FEEDS["cisco-talos"]
    row = ensure_source(db, spec)
    row.config = {"url": spec.config["url"], "hand_added": 1}
    db.flush()
    again = ensure_source(db, spec)
    assert again.config["own_hosts"] == ["cisco.com", "talosintelligence.com"] and again.config["hand_added"] == 1


def test_reextracting_a_report_replaces_links_the_old_code_made(db: Session):
    """A fix to extraction must also remove what the old code linked wrongly: a link planted as if
    by an older build disappears on `reextract`, and the real ones stay."""
    net = FakeNetwork()
    run_feed(db, feeds(net)["cisco-talos"], now=at())
    report_id, real = db.execute(text("SELECT report_id, count(*) FROM report_nodes GROUP BY report_id LIMIT 1")).one()
    stale = upsert_observable(db, detect("w32.228c316455-95.sbx.tg"))[0]
    link_report_node(db, report_id=report_id, node_id=stale, context="domain mentioned in the report")
    unchanged = run_feed(db, feeds(net)["cisco-talos"], now=at(10))
    assert unchanged.stats.reports_unchanged == 6 and unchanged.stats.report_links_removed == 0, "no reextract: untouched"
    result = run_feed(db, feeds(net)["cisco-talos"], now=at(20), reextract=True)
    assert result.stats.report_links_removed == 1
    kept = set(db.execute(text("SELECT node_id FROM report_nodes WHERE report_id = :r"), {"r": report_id}).scalars())
    assert stale not in kept and len(kept) == real


def test_a_free_text_lookup_also_finds_the_reports_that_name_it(db: Session):
    """"LockBit" found only ATT&CK software: tracker posts name the group (`Lockbit5`) in report
    titles, which the name search never looked at."""
    run_feed(db, feeds(FakeNetwork())["ransomware-live"], now=at())
    r = lookup(db, "Nightspire", adapters=[], key_for=keys(), now=at())
    assert r.status == "keyword" and r.report_total >= 1
    assert "Nightspire" in r.reports[0]["title"] and "report" in r.message


def test_a_one_word_report_search_matches_a_word_prefix(db: Session):
    """Full-text search treats `Lockbit5` as another word than `lockbit`; one plain word is a prefix."""
    run_feed(db, feeds(FakeNetwork())["ransomware-live"], now=at())
    assert list_reports(db, q="Nightspi").total >= 1
    assert list_reports(db, q="Nightspi -x").total == 0, "several words keep the web-search syntax"
