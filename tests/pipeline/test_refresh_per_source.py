"""Refresh, per source (ADR 0039): each source cools down on its own, and a Refresh re-fetches the
relationship groups an analyst expanded before.

Same harness as test_lookup.py: the real pipeline (planning, quota, fan-out, adapters, persistence)
over recorded responses, with a fake network that counts requests per host.
"""

from __future__ import annotations

import datetime as dt

import pytest
from pipeline_helpers import ALL_KEYS, FakeNetwork, keys
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.db.models import Job
from banteay.indicators import detect
from banteay.pipeline import default_adapters, ensure_sources, expand, lookup, planned_requests
from banteay.pipeline.quota import reserve
from banteay.sources import NVDAdapter, VirusTotalAdapter
from banteay.validation.contracts import RelationPage

pytestmark = [pytest.mark.db, pytest.mark.integrity]
COOLDOWN = 300
IP = "154.23.182.117"
T0 = dt.datetime.now(dt.UTC).replace(second=0, microsecond=0)   # a minute boundary: quota windows are per minute


def at(seconds: float) -> dt.datetime:
    return T0 + dt.timedelta(seconds=seconds)


def run(db: Session, query: str, net: FakeNetwork, *, now: dt.datetime, refresh: bool = False, key_for=ALL_KEYS,
        adapters=None, **kw):
    return lookup(db, query, refresh=refresh, adapters=adapters or default_adapters(net.client), key_for=key_for,
                  now=now, cooldown_seconds=COOLDOWN, nvd_adapter=NVDAdapter(net.client), **kw)


def asked(r) -> set[str]:
    return {s for s, what in r.plan.items() if what == "requested"}


# ================================================================ per-source cooldown
def test_asking_one_source_does_not_cool_down_the_others(db: Session):
    net = FakeNetwork()
    assert asked(run(db, IP, net, now=at(0), only={"abuseipdb"})) == {"abuseipdb"}
    r = run(db, IP, net, now=at(60), refresh=True, only={"virustotal"})
    assert r.status == "fetched" and asked(r) == {"virustotal"}
    again = run(db, IP, net, now=at(90), refresh=True, only={"abuseipdb"})
    assert again.status == "cooldown" and 205 <= again.retry_after_seconds <= 210, "AbuseIPDB was asked 90 s ago"


def test_a_refresh_skips_the_sources_still_cooling_and_asks_the_rest(db: Session):
    net = FakeNetwork()
    run(db, IP, net, now=at(0), only={"abuseipdb"})
    before = net.counts["api.abuseipdb.com"]
    r = run(db, IP, net, now=at(60), refresh=True)
    assert r.status == "fetched" and "abuseipdb" not in asked(r) and r.plan["abuseipdb"] == "cooldown"
    assert {"virustotal", "otx"} <= asked(r) and net.counts["api.abuseipdb.com"] == before
    events = {e["source"]: e for e in db.get(Job, r.job_id).events if e.get("source")}
    assert events["abuseipdb"]["detail"] == {"status": "cooldown"}
    assert events["abuseipdb"]["message"] == "AbuseIPDB: not asked - asked recently; it can be asked again in 240s."
    sources = {s["source"]: s for s in r.casefile.sources}
    assert sources["abuseipdb"]["status"] == "ok", "the cooling source's last answer is still shown"


def test_a_source_that_was_not_asked_can_be_asked_at_once(db: Session):
    """No key at first: VirusTotal sent nothing, so adding the key must not wait out anyone's cooldown."""
    net = FakeNetwork()
    first = run(db, IP, net, now=at(0), key_for=keys(abuse="k", otx="k"))
    assert "virustotal" not in asked(first)
    r = run(db, IP, net, now=at(30), refresh=True)
    assert r.status == "fetched" and asked(r) == {"virustotal"}


def test_a_source_the_quota_refused_can_be_asked_when_the_quota_allows(db: Session):
    net = FakeNetwork()
    vt = ensure_sources(db)["virustotal"]
    for _ in range(4):                        # VirusTotal's 4 requests for this minute are gone
        assert reserve(db, vt, now=at(0)).allowed
    first = run(db, "facaai3.com", net, now=at(1))
    assert first.plan["virustotal"] == "quota"
    r = run(db, "facaai3.com", net, now=at(61), refresh=True)
    assert r.status == "fetched" and asked(r) == {"virustotal"}, "only VirusTotal is free: OTX and RDAP are cooling"


def test_the_case_file_says_which_sources_are_cooling(db: Session):
    net = FakeNetwork()
    case = run(db, IP, net, now=at(0), only={"abuseipdb"}).casefile
    assert case.refresh.available is True and set(case.refresh.cooling) == {"abuseipdb"}
    assert case.refresh.sources == ["virustotal", "abuseipdb", "otx", "shodan-internetdb", "rdap", "urlscan"], \
        "abuse.ch has no key in ALL_KEYS, so a Refresh would not ask it"
    assert 295 <= case.refresh.cooling["abuseipdb"] <= 300 and case.refresh.retry_after_seconds == 0
    case = run(db, IP, net, now=at(60), refresh=True).casefile
    assert case.refresh.available is False, "every source a Refresh would ask is cooling"
    assert 235 <= case.refresh.retry_after_seconds <= 240, "the earliest source to cool down decides"
    assert case.refresh.as_dict()["cooling"]["virustotal"] >= 295


def test_planned_requests_leaves_out_the_cooling_sources_like_the_lookup_does(db: Session):
    net = FakeNetwork()
    adapters = default_adapters(net.client)
    run(db, IP, net, now=at(0), only={"abuseipdb"}, adapters=adapters)
    planned = planned_requests(db, detect(IP), refresh=True, adapters=adapters, key_for=ALL_KEYS, now=at(60),
                               cooldown_seconds=COOLDOWN)
    assert "abuseipdb" not in planned and {"virustotal", "otx"} <= set(planned)
    assert sorted(planned) == sorted(asked(run(db, IP, net, now=at(60), refresh=True, adapters=adapters)))


def test_an_expansion_never_starts_a_cooldown(db: Session):
    net = FakeNetwork()
    run(db, "facaai3.com", net, now=at(0))
    expand(db, "facaai3.com", source="virustotal", group="resolutions", adapters=default_adapters(net.client),
           key_for=ALL_KEYS, now=at(COOLDOWN + 1))
    r = run(db, "facaai3.com", net, now=at(COOLDOWN + 5), refresh=True)
    assert r.status == "fetched" and "virustotal" in asked(r)


# ================================================================ expanded groups on Refresh
def _vt_paths(net: FakeNetwork) -> list[str]:
    return [r.url.path for r in net.requests if r.url.host == "www.virustotal.com"]


def test_a_refresh_re_fetches_the_groups_an_analyst_expanded_and_only_those(db: Session):
    net = FakeNetwork()
    adapters = default_adapters(net.client)
    run(db, "facaai3.com", net, now=at(0), adapters=adapters)
    expand(db, "facaai3.com", source="virustotal", group="resolutions", adapters=adapters, key_for=ALL_KEYS, now=at(10))
    before = len(_vt_paths(net))
    r = run(db, "facaai3.com", net, now=at(COOLDOWN + 5), refresh=True, adapters=adapters)
    paths = _vt_paths(net)[before:]
    assert sorted(paths) == ["/api/v3/domains/facaai3.com", "/api/v3/domains/facaai3.com/resolutions"], \
        "communicating_files was never expanded, so it is not fetched"
    job = db.get(Job, r.job_id)
    assert job.parameters["groups"] == {"virustotal/resolutions": "ok"} and job.parameters["asked"] == ["otx", "rdap", "urlscan", "virustotal"]
    row = db.execute(text("SELECT x.last_success_at, x.fetched, x.total FROM relation_expansions x "
                          "JOIN sources s ON s.id = x.source_id WHERE s.slug = 'virustotal' AND x.group_name = 'resolutions'")).one()
    assert row.last_success_at == at(COOLDOWN + 5) and row.fetched == 1 and row.total == 1


def test_a_lookup_that_is_not_a_refresh_fetches_no_group(db: Session):
    """The retry after a lookup that stored no answer asks the sources again, but not their groups."""
    net = FakeNetwork(fail={"virustotal.com": 500, "alienvault.com": 500, "verisign.com": 500})
    adapters = default_adapters(net.client)
    run(db, "facaai3.com", net, now=at(0), adapters=adapters)
    db.execute(text("INSERT INTO relation_expansions (node_id, source_id, group_name, fetched, pages, last_status, "
                    "last_attempt_at, last_success_at) SELECT n.id, s.id, 'resolutions', 1, 1, 'ok', :t, :t "
                    "FROM nodes n, sources s WHERE n.lookup_key = 'domain:facaai3.com' AND s.slug = 'virustotal'"),
               {"t": at(5)})
    net.fail.clear()
    before = len(_vt_paths(net))
    r = run(db, "facaai3.com", net, now=at(COOLDOWN + 5), adapters=adapters)
    assert r.status == "fetched" and _vt_paths(net)[before:] == ["/api/v3/domains/facaai3.com"]


def test_a_group_the_quota_refuses_is_skipped_and_the_object_still_refreshes(db: Session):
    net = FakeNetwork()
    adapters = default_adapters(net.client)
    run(db, "facaai3.com", net, now=at(0), adapters=adapters)
    expand(db, "facaai3.com", source="virustotal", group="resolutions", adapters=adapters, key_for=ALL_KEYS, now=at(10))
    vt = ensure_sources(db)["virustotal"]
    when = at(COOLDOWN + 60)                  # a fresh minute; leave VirusTotal exactly one request in it
    for _ in range(3):
        assert reserve(db, vt, now=when).allowed
    r = run(db, "facaai3.com", net, now=when, refresh=True, adapters=adapters)
    assert asked(r) >= {"virustotal"} and r.casefile.aggregate.verdict == "malicious"
    job = db.get(Job, r.job_id)
    assert job.parameters["groups"] == {"virustotal/resolutions": "rate_limited"}
    note = next(e for e in job.events if e.get("detail", {}).get("group") == "resolutions")
    assert note["level"] == "warning" and note["message"].startswith("VirusTotal resolutions: not re-fetched - ")
    assert note["detail"]["live"] is False, "not a request: source health must not count it"


class _BrokenGroups(VirusTotalAdapter):
    """VirusTotal whose relationship pages fail: one answers `error`, any other raises."""

    def fetch_relations(self, indicator, group, *, api_key, cursor=None, limit=10):  # type: ignore[override]
        if group == "resolutions":
            return RelationPage(source="virustotal", group=group, status="error", summary="injected", is_live=True,
                                latency_ms=5)
        raise RuntimeError("adapter bug")


def test_a_failing_group_keeps_what_it_had_and_never_spoils_the_refresh(db: Session):
    net = FakeNetwork()
    good = default_adapters(net.client)
    run(db, "facaai3.com", net, now=at(0), adapters=good)
    for group in ("resolutions", "communicating_files"):
        expand(db, "facaai3.com", source="virustotal", group=group, adapters=good, key_for=ALL_KEYS, now=at(10))
    edges = db.execute(text("SELECT count(*) FROM relationships")).scalar()
    broken = [_BrokenGroups(net.client), *good[1:]]
    r = run(db, "facaai3.com", net, now=at(COOLDOWN + 5), refresh=True, adapters=broken)
    assert r.status == "fetched" and r.casefile.aggregate.verdict == "malicious"
    assert db.execute(text("SELECT count(*) FROM relationships")).scalar() == edges, "no edge is deleted"
    job = db.get(Job, r.job_id)
    assert job.parameters["groups"] == {"virustotal/communicating_files": "error", "virustotal/resolutions": "error"}
    raised = next(e for e in job.events if e.get("detail", {}).get("group") == "communicating_files")
    assert raised["level"] == "error" and "raised RuntimeError: adapter bug" in raised["message"]
    counts = dict(db.execute(text("SELECT x.group_name, x.fetched FROM relation_expansions x")).all())
    assert counts["communicating_files"] == 3, "a failed page leaves the counts of the last good one"
