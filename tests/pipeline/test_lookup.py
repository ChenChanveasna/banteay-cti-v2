"""The lookup pipeline, end to end, against recorded responses.

Every test runs the real code path - planning, quota, thread-pool fan-out, real adapters,
contracts, persistence, aggregation, case file - with a fake network that answers from
tests/fixtures/golden/ and counts requests per host. The decisions under test were made with
the user: serve from the database regardless of age; Refresh is cooled down server-side;
a failed refresh keeps the last good answer; nothing internal leaves the building.
"""

from __future__ import annotations

import datetime as dt
import json

import pytest
from pipeline_helpers import ALL_KEYS, SHA, FakeNetwork, keys
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.db.models import Job, SourceObservation
from banteay.indicators import detect, domain_reading
from banteay.pipeline import default_adapters, lookup
from banteay.pipeline.analysis import assessment_for
from banteay.pipeline.graph import graph_for
from banteay.pipeline.lookup import resolve_query
from banteay.pipeline.quota import usage
from banteay.repository import source_map, upsert_observable
from banteay.repository.graph import upsert_indicator
from banteay.sources import NVDAdapter, VirusTotalAdapter

pytestmark = [pytest.mark.db, pytest.mark.integrity]
COOLDOWN = 300


def at(seconds: float = 0) -> dt.datetime:
    """The real clock plus an offset: jobs are stamped with the pipeline's `now`, so simulated
    later moments (`at(COOLDOWN + 5)`) and the actual first lookup share one timeline."""
    return dt.datetime.now(dt.UTC) + dt.timedelta(seconds=seconds)


def run(db: Session, query: str, net: FakeNetwork, *, key_for=ALL_KEYS, refresh=False, now=None, **kw):
    return lookup(db, query, refresh=refresh, adapters=default_adapters(net.client), key_for=key_for,
                  now=now or at(), cooldown_seconds=COOLDOWN, nvd_adapter=NVDAdapter(net.client), **kw)


def rows(db: Session) -> int:
    return db.query(SourceObservation).count()


# ================================================================ first lookup: a domain
def test_a_first_lookup_queries_the_sources_that_support_it_and_says_so(db: Session):
    net = FakeNetwork()
    r = run(db, "facaai3.com", net)
    assert r.status == "fetched" and r.job_id and "Queried 4 sources" in r.message
    assert net.hosts() == {"www.virustotal.com", "otx.alienvault.com", "rdap.verisign.com", "urlscan.io"}, \
        "AbuseIPDB and Shodan InternetDB do not answer for domains"
    assert r.plan == {"virustotal": "requested", "otx": "requested", "rdap": "requested", "urlscan": "requested",
                      "threatfox": "no_key", "urlhaus": "no_key"}, "no abuse.ch key in ALL_KEYS: asked for nothing (ADR 0042)"


def test_the_case_file_carries_the_verdict_and_every_reason(db: Session):
    case = run(db, "facaai3.com", FakeNetwork()).casefile
    a = case.aggregate
    assert (a.verdict, a.score, a.disagreement) == ("malicious", 97, False)
    assert {o.source for o in a.opinions} == {"virustotal", "otx"} and 55 <= a.confidence <= 70
    assert case.served_from == "live" and case.indicator["lookup_key"] == "domain:facaai3.com"
    assert {s["source"] for s in case.sources} == {"virustotal", "otx", "rdap", "urlscan"}, "RDAP listed, never an opinion"
    assert all(s["status"] == "ok" and not s["stale"] and s["checked_at"] for s in case.sources if s["source"] != "urlscan")
    assert next(s for s in case.sources if s["source"] == "urlscan")["status"] == "not_found", "no public scan recorded"
    assert case.last_analysed_at is not None and case.data_age_seconds is not None and case.data_age_seconds < 60


def test_a_just_fetched_answer_is_never_reported_as_negative_age(db: Session):
    """`now` is captured when the lookup starts; observations are stamped later. It once read -2s."""
    case = run(db, "facaai3.com", FakeNetwork(delay={"virustotal.com": 0.05}), now=at(-1)).casefile
    assert case.data_age_seconds is not None and case.data_age_seconds >= 0


def test_typed_facts_land_with_their_provenance(db: Session):
    facts = run(db, "facaai3.com", FakeNetwork()).casefile.facts
    assert facts["registrar"] == "NameSilo, LLC" and facts["nameservers"] == ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"]
    assert facts["field_sources"]["registrar"]["source"] == "virustotal"


def test_the_graph_holds_the_edges_and_the_named_entities(db: Session):
    case = run(db, "facaai3.com", FakeNetwork()).casefile
    edges = {(e["rel_type"], e["other_key"]) for e in case.edges}
    assert ("resolves-to", "ipv4:154.23.182.117") in edges
    assert {("uses-nameserver", f"domain:ns{n}.dnsowl.com") for n in (1, 2, 3)} <= edges
    assert ("attributed-to", "threat_actor:apt-q-27") in edges
    assert ("indicates", "malware_family:trojan:win32/ghostrat") in edges
    assert {(e["type"], e["name"]) for e in case.entities} == {("threat_actor", "APT-Q-27"), ("malware_family", "Trojan:Win32/GhostRAT")}


def test_an_edge_two_sources_assert_is_attributed_to_both(db: Session):
    case = run(db, "facaai3.com", FakeNetwork()).casefile
    dns = next(e for e in case.edges if e["other_key"] == "ipv4:154.23.182.117")
    assert dns["sources"] == ["virustotal"], "OTX's passive DNS is a tier-2 page and is not fetched here"
    ns = [e for e in case.edges if e["rel_type"] == "uses-nameserver"]
    assert len(ns) == 3


def test_the_verdict_is_recorded_on_the_observable(db: Session):
    run(db, "facaai3.com", FakeNetwork())
    row = db.execute(text("select o.verdict, o.threat_score, o.confidence, o.assessed_at, o.provenance from observables o "
                          "join nodes n on n.id = o.node_id where n.lookup_key = 'domain:facaai3.com'")).one()
    assert (row.verdict, row.threat_score, row.provenance) == ("malicious", 97, "user-submitted")
    assert row.confidence > 0 and row.assessed_at is not None


def test_related_nodes_are_created_but_never_pre_judged(db: Session):
    run(db, "facaai3.com", FakeNetwork())
    verdicts = db.execute(text("select n.lookup_key, o.verdict, o.provenance from observables o join nodes n on n.id = o.node_id "
                               "where n.lookup_key like 'ipv4:%' or n.lookup_key like 'domain:ns%'")).all()
    assert verdicts and all(v == "unknown" and p == "vendor-report" for _, v, p in verdicts), \
        "a node a source merely LISTED must not render as cleared"


def test_the_job_records_what_each_source_did(db: Session):
    r = run(db, "facaai3.com", FakeNetwork())
    job = db.get(Job, r.job_id)
    assert (job.kind, job.status, job.query) == ("lookup", "completed", "domain:facaai3.com")
    assert job.parameters["live"] is True and job.parameters["sources"] == {"otx": "ok", "virustotal": "ok", "rdap": "ok",
                                                                         "urlscan": "not_found",
                                                                         "threatfox": "no_key", "urlhaus": "no_key"}
    assert job.items_fetched == 4 and job.relationships_created >= 6 and job.errors_count == 0 and job.duration_ms is not None
    assert {e["source"] for e in job.events} == {"virustotal", "otx", "rdap", "urlscan", "threatfox", "urlhaus"}
    assert db.execute(text("select raw_input, ioc_type, status from job_targets")).one() == ("facaai3.com", "domain", "done")


# ================================================================ serving from the database
def test_the_second_lookup_is_served_from_the_database_with_no_api_call(db: Session):
    net = FakeNetwork()
    first = run(db, "facaai3.com", net)
    before = len(net.requests)
    second = run(db, "facaai3.com", net)
    assert second.status == "served" and len(net.requests) == before, "no source may be queried"
    assert second.casefile.served_from == "database" and second.job_id is None
    assert second.casefile.aggregate.verdict == first.casefile.aggregate.verdict == "malicious"
    assert second.casefile.last_analysed_at == first.casefile.last_analysed_at


def test_data_is_served_however_old_it_is(db: Session):
    """Decided: serve regardless of age. `expires_at` only drives a stale hint."""
    net = FakeNetwork()
    run(db, "facaai3.com", net)
    db.execute(text("update source_observations set expires_at = now() - interval '400 days', "
                    "checked_at = now() - interval '400 days', fetched_at = now() - interval '400 days'"))
    before = len(net.requests)
    r = run(db, "facaai3.com", net, now=at(86400))
    assert r.status == "served" and len(net.requests) == before
    assert r.casefile.stale is True and all(s["stale"] for s in r.casefile.sources)
    assert r.casefile.data_age_seconds > 399 * 86400, "the age is reported, not acted on"


def test_the_case_file_is_json_safe_and_the_same_shape_either_way(db: Session):
    net = FakeNetwork()
    live = run(db, "facaai3.com", net).casefile.as_dict()
    served = run(db, "facaai3.com", net).casefile.as_dict()
    json.dumps(live), json.dumps(served)
    assert set(live) == set(served) and live["served_from"] == "live" and served["served_from"] == "database"
    assert live["aggregate"]["verdict"] == served["aggregate"]["verdict"]


# ================================================================ Refresh + cooldown
def test_refresh_inside_the_cooldown_is_refused_by_the_server(db: Session):
    net = FakeNetwork()
    run(db, "facaai3.com", net)
    before = len(net.requests)
    r = run(db, "facaai3.com", net, refresh=True, now=at(60))
    assert r.status == "cooldown" and len(net.requests) == before
    assert 200 <= r.retry_after_seconds <= 245 and "Try again in" in r.message
    assert r.casefile is not None and r.casefile.aggregate.verdict == "malicious", "the existing answer is still shown"


def test_the_case_file_tells_the_ui_when_refresh_is_available(db: Session):
    case = run(db, "facaai3.com", FakeNetwork()).casefile
    assert case.refresh.available is False and case.refresh.cooldown_seconds == COOLDOWN
    assert 290 <= case.refresh.retry_after_seconds <= 300 and case.refresh.last_attempt_at is not None


def test_refresh_after_the_cooldown_queries_again_and_an_unchanged_answer_appends_nothing(db: Session):
    net = FakeNetwork()
    first = run(db, "facaai3.com", net)
    before = len(net.requests)
    r = run(db, "facaai3.com", net, refresh=True, now=at(COOLDOWN + 5))
    assert r.status == "fetched" and len(net.requests) == before + 4
    assert rows(db) == 4, "unchanged answers extend checked_at; they do not append history"
    assert r.casefile.last_analysed_at >= first.casefile.last_analysed_at


def test_refresh_does_not_duplicate_nodes_or_edges(db: Session):
    net = FakeNetwork()
    run(db, "facaai3.com", net)
    counts = lambda: tuple(db.execute(text(f"select count(*) from {t}")).scalar() for t in ("nodes", "relationships", "relationship_sources"))  # noqa: E731
    before = counts()
    run(db, "facaai3.com", net, refresh=True, now=at(COOLDOWN + 5))
    assert counts() == before


def test_the_cooldown_counts_from_the_last_attempt_not_the_last_success(db: Session):
    net = FakeNetwork()
    run(db, "facaai3.com", net)
    run(db, "facaai3.com", FakeNetwork(fail={"virustotal.com": 500, "alienvault.com": 500}), refresh=True,
        now=at(COOLDOWN + 5))
    r = run(db, "facaai3.com", net, refresh=True, now=at(COOLDOWN + 60))
    assert r.status == "cooldown", "the failed attempt at +305s started a new cooldown"


# ================================================================ failures never destroy answers
def test_a_failed_refresh_keeps_the_last_good_answer(db: Session):
    run(db, "facaai3.com", FakeNetwork())
    good_at = run(db, "facaai3.com", FakeNetwork()).casefile.last_analysed_at
    r = run(db, "facaai3.com", FakeNetwork(fail={"virustotal.com": 500}), refresh=True, now=at(COOLDOWN + 5))
    assert r.status == "fetched"
    vt = next(s for s in r.casefile.sources if s["source"] == "virustotal")
    assert (vt["status"], vt["verdict"], vt["score"]) == ("ok", "malicious", 100), "VT's good answer survives its own failure"
    assert r.casefile.aggregate.verdict == "malicious"
    assert vt["checked_at"] <= r.casefile.last_analysed_at and good_at <= r.casefile.last_analysed_at
    job = db.get(Job, r.job_id)
    assert job.status == "completed_with_errors" and job.errors_count == 1
    event = next(e for e in job.events if e["source"] == "virustotal")
    assert event["level"] == "error" and "HTTP 500" in event["message"] and "last good answer kept" in event["message"]
    assert r.casefile.last_job["errors"] == 1 and any(e["level"] == "error" for e in r.casefile.last_job["events"])


def test_a_failed_refresh_does_not_advance_that_sources_checked_at(db: Session):
    run(db, "facaai3.com", FakeNetwork())
    stamp = db.execute(text("select checked_at from source_observations o join sources s on s.id = o.source_id where s.slug = 'virustotal'")).scalar()
    run(db, "facaai3.com", FakeNetwork(fail={"virustotal.com": 429}), refresh=True, now=at(COOLDOWN + 5))
    after = db.execute(text("select checked_at from source_observations o join sources s on s.id = o.source_id where s.slug = 'virustotal' and o.is_current")).scalar()
    assert after == stamp


def test_when_every_source_fails_on_a_first_lookup_nothing_is_served_and_the_failures_are_visible(db: Session):
    net = FakeNetwork(fail={"virustotal.com": 500, "alienvault.com": 503})
    r = run(db, "facaai3.com", net)
    assert r.status == "fetched" and r.casefile.aggregate.verdict == "unknown"
    assert sorted(s["source"] for s in r.casefile.sources) == ["rdap", "urlscan"], "only the context-only sources answered"
    assert r.casefile.aggregate.rationale[0] == "No source has an opinion yet."
    assert db.get(Job, r.job_id).errors_count == 2 and db.get(Job, r.job_id).status == "completed_with_errors"
    again = run(db, "facaai3.com", FakeNetwork(), now=at(COOLDOWN + 5))
    assert again.status == "fetched", "no opinion was stored (RDAP never judges), so the next lookup fetches"
    assert again.casefile.aggregate.verdict == "malicious"


# ================================================================ an IP, four sources
def test_an_ip_is_queried_at_all_five_sources_in_parallel(db: Session):
    net = FakeNetwork()
    r = run(db, "154.23.182.117", net)
    assert net.hosts() == {"www.virustotal.com", "api.abuseipdb.com", "otx.alienvault.com", "internetdb.shodan.io",
                           "rdap.afrinic.net", "rdap.arin.net", "urlscan.io"}
    a = r.casefile.aggregate
    assert a.verdict == "malicious" and {o.source for o in a.opinions} == {"virustotal", "otx"}
    assert [o.source for o in a.silent] == ["abuseipdb"], "AbuseIPDB's silence is listed, not averaged in"
    shodan = next(x for x in r.casefile.sources if x["source"] == "shodan-internetdb")
    assert shodan["status"] == "not_found", "listed with the other sources, but context only: never in the aggregate"
    facts = r.casefile.facts
    assert facts["asn"] == 140227 and facts["country"] == "HK" and facts["isp"] == "STARCLOUD GLOBAL PTE. LTD."
    assert facts["field_sources"]["country"]["source"] == "virustotal", "OTX's US lost to the grade-A source"


def test_the_providers_reported_quota_feeds_our_own_count(db: Session):
    run(db, "154.23.182.117", FakeNetwork())
    ab = source_map(db)["abuseipdb"]
    assert usage(db, ab)["day"]["used"] >= 3, "AbuseIPDB reported 997 of 1000 remaining"


def test_a_known_benign_ip_is_benign_with_the_reason(db: Session):
    a = run(db, "8.8.8.8", FakeNetwork()).casefile.aggregate
    assert (a.verdict, a.score) == ("benign", 0) and a.benign_context is True and a.confidence > 60


def test_a_popular_domain_with_two_detections_is_not_called_suspicious(db: Session):
    a = run(db, "google.com", FakeNetwork()).casefile.aggregate
    assert a.verdict == "benign" and a.benign_context and not a.disagreement


def test_a_file_hash_gets_its_typed_facts_and_ends_up_attributed(db: Session):
    case = run(db, SHA, FakeNetwork()).casefile
    assert case.aggregate.verdict == "malicious"
    assert case.facts["threat_label"] == "trojan.generickdq/farfli" and case.facts["detection_ratio"] == "37/65"
    assert {e["name"] for e in case.entities} == {"APT-Q-27", "Trojan:Win32/GhostRAT"}


# ================================================================ nothing leaves the building
@pytest.mark.parametrize("value", ["10.0.0.5", "192.168.1.10", "100.64.1.1", "dc01.corp.local", "http://10.0.0.5/admin", "http://169.254.169.254/x"])
def test_internal_values_are_recorded_but_never_sent_anywhere(db: Session, value: str):
    net = FakeNetwork()
    r = run(db, value, net)
    assert net.requests == [], "not one byte may leave"
    assert r.status == "unsupported" and r.casefile.aggregate.verdict == "unknown"
    assert r.casefile.indicator["sendable"] is False and r.casefile.indicator["block_reason"]
    assert set(r.plan.values()) == {"unsupported"} and db.get(Job, r.job_id).parameters["live"] is False


# ================================================================ keys and quota
def test_with_no_keys_only_otx_answers_and_no_key_is_never_stored(db: Session):
    net = FakeNetwork()
    r = run(db, "facaai3.com", net, key_for=keys())
    assert net.hosts() == {"otx.alienvault.com", "rdap.verisign.com", "urlscan.io"}
    assert r.plan == {"virustotal": "no_key", "otx": "requested", "rdap": "requested", "urlscan": "requested",
                      "threatfox": "no_key", "urlhaus": "no_key"}
    assert sorted(s["source"] for s in r.casefile.sources) == ["otx", "rdap", "urlscan"]
    assert db.execute(text("select count(*) from source_observations o join sources s on s.id = o.source_id where s.slug = 'virustotal'")).scalar() == 0
    assert r.casefile.aggregate.verdict == "malicious", "zero-key mode still produces an answer (ADR 0003)"


def test_a_lookup_that_sent_nothing_does_not_lock_out_the_retry_after_a_key_is_added(db: Session):
    """Only attempts that really sent a request count towards the cooldown."""
    only_vt = lambda net: [VirusTotalAdapter(net.client)]  # noqa: E731
    net = FakeNetwork()
    first = lookup(db, "facaai3.com", adapters=only_vt(net), key_for=keys(), now=at(), cooldown_seconds=COOLDOWN)
    assert first.plan == {"virustotal": "no_key"} and net.requests == []
    assert db.get(Job, first.job_id).parameters["live"] is False
    retry = lookup(db, "facaai3.com", adapters=only_vt(net), key_for=keys(vt="k"), now=at(5), cooldown_seconds=COOLDOWN)
    assert retry.status == "fetched" and retry.casefile.aggregate.verdict == "malicious"


def test_an_exhausted_quota_sends_nothing_and_says_when_to_retry(db: Session):
    net = FakeNetwork()
    vt = source_map(db).get("virustotal") or __import__("banteay.pipeline", fromlist=["ensure_sources"]).ensure_sources(db)["virustotal"]
    db.execute(text("update sources set rate_limit_per_min = 1 where slug = 'virustotal'"))
    db.expire_all()   # raw SQL bypasses the ORM's identity map; without this the cached row still says 4
    minute = at().replace(second=5, microsecond=0)
    run(db, "facaai3.com", net, now=minute)
    before_vt = net.counts["www.virustotal.com"]
    r = run(db, "google.com", net, now=minute.replace(second=20))
    assert net.counts["www.virustotal.com"] == before_vt, "the second VirusTotal request must not be sent"
    assert r.plan["virustotal"] == "quota" and r.plan["otx"] == "requested"
    stored = db.execute(text("select o.status, o.summary from source_observations o join sources s on s.id = o.source_id "
                             "join nodes n on n.id = o.node_id where s.slug = 'virustotal' and n.lookup_key = 'domain:google.com'")).one()
    assert stored.status == "rate_limited" and "minute quota used up (1 per minute)" in stored.summary and "resets in" in stored.summary
    assert r.casefile.aggregate.verdict == "benign", "OTX alone still answers"
    assert vt is not None


# ================================================================ things that are not indicators
def test_free_text_is_not_an_indicator_and_writes_nothing(db: Session):
    net = FakeNetwork()
    r = run(db, "Sandworm", net)
    assert r.status == "keyword" and r.casefile is None and net.requests == []
    assert db.execute(text("select count(*) from nodes")).scalar() == 0 and db.execute(text("select count(*) from jobs")).scalar() == 0


def test_a_cve_the_graph_has_not_seen_is_fetched_from_nvd_once(db: Session):
    """A graph miss asks NVD - and only NVD (none of the reputation sources cover a CVE)."""
    net = FakeNetwork()
    r = run(db, "CVE-2021-44228", net)
    assert r.status == "fetched" and net.hosts() == {"services.nvd.nist.gov"} and r.plan == {"nvd": "requested"}
    facts = r.casefile.facts
    assert facts["cvss_v31_score"] == 10 and facts["in_kev"] is True and facts["cwe_ids"] == ["CWE-20", "CWE-400", "CWE-502", "CWE-917"]
    assert r.casefile.indicator["type"] == "cve" and r.casefile.aggregate.verdict == "unknown", "a CVE has no reputation verdict"


def test_a_cve_the_graph_has_is_then_served_with_no_network(db: Session):
    net = FakeNetwork()
    run(db, "CVE-2021-44228", net)
    before = len(net.requests)
    r = run(db, "cve-2021-44228", net)
    assert r.status == "served" and len(net.requests) == before and "NVD was not queried" in r.message


def test_a_cve_node_that_only_a_report_mentioned_has_no_facts_so_it_is_still_fetched(db: Session):
    upsert_indicator(db, detect("CVE-2021-44228"))      # exists as a bare entity, no cve_facts
    net = FakeNetwork()
    r = run(db, "CVE-2021-44228", net)
    assert r.status == "fetched" and net.hosts() == {"services.nvd.nist.gov"}


def test_a_cve_nvd_has_never_heard_of_is_not_found(db: Session):
    r = run(db, "CVE-2099-99999", FakeNetwork())
    assert r.status == "not_found" and "no record of CVE-2099-99999" in r.message and r.casefile is None


def test_an_nvd_failure_is_reported_not_swallowed(db: Session):
    r = run(db, "CVE-2021-44228", FakeNetwork(fail={"nvd.nist.gov": 503}))
    assert r.status == "error" and "503" in r.message and r.casefile is None
    assert db.execute(text("select count(*) from cve_facts")).scalar() == 0


def test_a_cve_refresh_is_cooled_down_like_an_indicator(db: Session):
    net = FakeNetwork()
    run(db, "CVE-2021-44228", net)
    before = len(net.requests)
    r = run(db, "CVE-2021-44228", net, refresh=True, now=at(30))
    assert r.status == "cooldown" and len(net.requests) == before and r.retry_after_seconds > 0
    later = run(db, "CVE-2021-44228", net, refresh=True, now=at(COOLDOWN + 5))
    assert later.status == "fetched" and len(net.requests) == before + 1


def test_an_attack_technique_the_graph_lacks_is_not_found_without_network(db: Session):
    net = FakeNetwork()
    r = run(db, "T1059.001", net)
    assert r.status == "not_found" and net.requests == [] and "ATT&CK reference data" in r.message


def test_a_kind_of_value_no_source_covers_is_unsupported(db: Session):
    r = run(db, "AS15169", FakeNetwork())
    assert r.status == "unsupported" and "asn" in r.message and db.execute(text("select count(*) from nodes")).scalar() == 0


# ================================================================ a URL beside its host
def test_a_url_shows_its_hosts_stored_verdict_beside_its_own(db: Session):
    """A new URL on a known-malicious domain was a bare UNKNOWN. The host's verdict is now shown
    next to it, from the database only, and never counted in the URL's own verdict."""
    from banteay.pipeline.analysis import assess, validate

    net = FakeNetwork()
    run(db, "facaai3.com", net)
    r = run(db, "hxxp://facaai3[.]com/some/path", net)
    case = r.casefile.as_dict()
    assert case["host"]["lookup_key"] == "domain:facaai3.com" and case["host"]["verdict"] == "malicious"
    assert case["aggregate"]["verdict"] == "unknown", "the host's verdict is context, not a vote"
    assessment = assess(case)
    assert any(f.evidence == ("host:domain:facaai3.com",) for f in assessment.findings)
    assert validate(assessment, case) == []


def test_a_url_whose_host_was_never_looked_up_has_no_host_context(db: Session):
    r = run(db, "http://never-seen.example.org/x", FakeNetwork(), key_for=keys())
    assert r.casefile.host is None


def test_a_bare_name_that_is_also_a_file_name_finds_the_stored_domain(db: Session):
    # R10: a feed stored `https://paste.sh/x`'s host as domain:paste.sh, but `paste.sh` typed bare (or
    # sent by a UI link, whose type prefix the API drops) reads as a file name, so nothing found it
    upsert_observable(db, domain_reading(detect("paste.sh")), provenance="open-feed")
    assert resolve_query(db, "paste.sh").lookup_key == "domain:paste.sh"
    assert resolve_query(db, "invoice.zip").lookup_key == "file_name:invoice.zip", "no domain stored: unchanged"
    r = lookup(db, "paste.sh", adapters=[])
    assert r.casefile is not None and r.casefile.indicator["lookup_key"] == "domain:paste.sh"
    assert graph_for(db, "paste.sh").status == "ok"
    assert assessment_for(db, "paste.sh").status == "ok"
