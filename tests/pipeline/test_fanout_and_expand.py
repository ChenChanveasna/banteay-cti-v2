"""Threading, failure containment, tier-2 expansion and concurrent users."""

from __future__ import annotations

import datetime as dt
import sys
import threading
import time

import pytest
from pipeline_helpers import ALL_KEYS, SHA, FakeNetwork, keys
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from banteay.db.models import FileFacts, Job
from banteay.indicators import Indicator, detect
from banteay.pipeline import default_adapters, expand, lookup
from banteay.pipeline.casefile import refresh_state
from banteay.pipeline.quota import reserve, usage
from banteay.repository import source_map
from banteay.repository.graph import node_id_for
from banteay.sources import VirusTotalAdapter, non_answer, otx

pytestmark = [pytest.mark.db, pytest.mark.integrity]
COOLDOWN = 300


def at(seconds: float = 0) -> dt.datetime:
    return dt.datetime.now(dt.UTC) + dt.timedelta(seconds=seconds)


def run(db, query, net, *, key_for=ALL_KEYS, adapters=None, **kw):
    return lookup(db, query, adapters=adapters or default_adapters(net.client), key_for=key_for,
                  now=kw.pop("now", None) or at(), cooldown_seconds=COOLDOWN, **kw)


# ================================================================== fan-out
def test_adapters_run_on_worker_threads_never_the_callers(db: Session):
    net = FakeNetwork()
    run(db, "154.23.182.117", net)
    # (Not "three threads": an instant fake network lets the pool reuse one worker.)
    assert net.threads and all(name.startswith("lookup") for name in net.threads)
    assert threading.current_thread().name not in net.threads


def test_sources_are_queried_in_parallel_not_one_after_another(db: Session):
    net = FakeNetwork(delay={"virustotal.com": 0.4, "abuseipdb.com": 0.4, "alienvault.com": 0.4})
    started = time.perf_counter()
    run(db, "154.23.182.117", net)
    elapsed = time.perf_counter() - started
    assert elapsed < 0.95, f"three 0.4 s sources took {elapsed:.2f}s - sequential would be 1.2 s"


def test_a_source_that_hangs_is_cut_off_and_the_others_still_answer(db: Session, monkeypatch):
    """The claim is about the FAN-OUT: it returns at the timeout, not when the hung source does.
    This test once timed the whole lookup (< 1.0 s) and failed once under load, which could not be
    reproduced (2026-09-21: 20 runs idle, 20 with every CPU busy, one full suite - fan-out 0.302-0.308 s,
    the rest 0.05-0.13 s, worst GC pause of the suite 0.125 s). Timing the whole call tied a threading
    guarantee to database speed. Now the fan-out is timed against the timeout, the total only against
    the hang (a lookup that waited for OTX would take 1.5 s), and a failure names the phase."""
    lookup_module = sys.modules["banteay.pipeline.lookup"]
    real_fan_out, phases = lookup_module._fan_out, {}

    def timed_fan_out(*args, **kwargs):
        t0 = time.perf_counter()
        try:
            return real_fan_out(*args, **kwargs)
        finally:
            phases["fan_out"] = time.perf_counter() - t0

    monkeypatch.setattr(lookup_module, "_fan_out", timed_fan_out)
    net = FakeNetwork(delay={"alienvault.com": 1.5})
    started = time.perf_counter()
    r = run(db, "facaai3.com", net, timeout_seconds=0.3)
    phases["total"] = time.perf_counter() - started
    assert 0.3 <= phases["fan_out"] < 0.6, f"fan-out not cut at the 0.3 s timeout: {phases}"
    assert phases["total"] < 1.5, f"the lookup waited for the hung source: {phases}"
    assert r.plan == {"virustotal": "requested", "otx": "requested", "rdap": "requested", "urlscan": "requested",
                      "threatfox": "no_key", "urlhaus": "no_key"}
    statuses = {s: e["level"] for s in ("otx",) for e in db.get(Job, r.job_id).events if e["source"] == s}
    assert statuses == {"otx": "error"}
    assert any("did not finish within 0.3s" in e["message"] for e in db.get(Job, r.job_id).events)
    assert {s["source"] for s in r.casefile.sources} == {"virustotal", "rdap", "urlscan"}, \
        "VirusTotal, RDAP and urlscan.io answered; OTX did not"
    assert r.casefile.aggregate.verdict == "malicious"


class Exploder:
    """An adapter that breaks the 'never raises' rule."""

    spec = otx.SPEC

    def supports(self, indicator): return True
    def will_request(self, indicator, *, api_key=None): return True
    def fetch(self, indicator, *, api_key): raise RuntimeError("boom: adapter bug")


def test_an_adapter_that_raises_is_contained_as_an_error_answer(db: Session):
    net = FakeNetwork()
    r = run(db, "facaai3.com", net, adapters=[VirusTotalAdapter(net.client), Exploder()])
    assert r.status == "fetched" and r.casefile.aggregate.verdict == "malicious"
    job = db.get(Job, r.job_id)
    assert job.errors_count == 1 and job.status == "completed_with_errors"
    assert any("raised RuntimeError" in e["message"] and e["source"] == "otx" for e in job.events)


class Spy:
    """Records exactly what a worker thread is handed."""

    spec = otx.SPEC

    def __init__(self) -> None:
        self.calls: list[tuple[str, list[type], bool]] = []

    def supports(self, indicator): return True
    def will_request(self, indicator, *, api_key=None): return True

    def fetch(self, indicator, *, api_key):
        self.calls.append((threading.current_thread().name, [type(indicator), type(api_key)],
                           threading.current_thread() is threading.main_thread()))
        return non_answer(self.spec, "unsupported", "spy")


def test_a_worker_receives_only_an_indicator_and_a_key_string_never_a_session(db: Session):
    """ADR 0002: the Session belongs to the calling thread."""
    spy = Spy()
    run(db, "facaai3.com", FakeNetwork(), adapters=[spy], key_for=keys(otx="secret-key"))
    (name, types, on_main), = spy.calls
    assert name.startswith("lookup") and not on_main
    assert types == [Indicator, str]


def test_all_database_writes_happen_on_the_calling_thread(db: Session):
    """If a worker touched the Session this would raise or corrupt; it returns plain data."""
    r = run(db, "154.23.182.117", FakeNetwork())
    assert r.status == "fetched" and db.get(Job, r.job_id).errors_count == 0


# ================================================================== tier 2
def domain_lookup(db, net):
    return run(db, "facaai3.com", net)


def test_expanding_communicating_files_writes_file_nodes_edges_and_typed_facts(db: Session):
    net = FakeNetwork()
    domain_lookup(db, net)
    r = expand(db, "facaai3.com", source="virustotal", group="communicating_files", adapters=default_adapters(net.client), key_for=ALL_KEYS)
    assert r.page.status == "ok" and (r.page.total, len(r.page.relations)) == (66, 3) and r.page.next_cursor
    assert r.nodes_created == 3 and r.relationships_created == 3 and r.job_id
    files = db.execute(text("select n.lookup_key, o.verdict, o.provenance from nodes n join observables o on o.node_id = n.id "
                            "where n.node_type = 'sha256' order by 1")).all()
    assert len(files) == 3 and all(v == "unknown" and p == "vendor-report" for _, v, p in files)
    edge = db.execute(text("select f.lookup_key, d.lookup_key, r.rel_type from relationships r join nodes f on f.id = r.source_node_id "
                           "join nodes d on d.id = r.target_node_id where r.rel_type = 'communicates-with' order by f.lookup_key limit 1")).one()
    assert edge == (f"sha256:{SHA}", "domain:facaai3.com", "communicates-with"), "file --communicates-with--> domain"
    facts = db.get(FileFacts, node_id_for(db, detect(SHA)))
    assert facts.threat_label == "trojan.generickdq/farfli" and facts.detection_ratio == "37/65"


def test_an_expansion_does_not_start_a_refresh_cooldown(db: Session):
    net = FakeNetwork()
    domain_lookup(db, net)
    later = at(COOLDOWN + 10)
    expand(db, "facaai3.com", source="virustotal", group="resolutions", adapters=default_adapters(net.client), key_for=ALL_KEYS, now=later)
    state = refresh_state(db, "domain:facaai3.com", sources=["virustotal", "otx", "rdap"], now=later, cooldown_seconds=COOLDOWN)
    assert state.available is True and state.cooling == {}
    job = db.execute(text("select parameters from jobs where parameters ? 'expand'")).scalar()
    assert job == {"expand": "resolutions", "source": "virustotal", "cursor": None}


def test_the_technique_ids_from_a_file_become_findable_entities(db: Session):
    """End to end proof of the entity-identity fix: ATT&CK ids written by the pipeline are
    found again by their own indicator."""
    net = FakeNetwork()
    run(db, SHA, net)
    r = expand(db, SHA, source="virustotal", group="mitre", adapters=default_adapters(net.client), key_for=ALL_KEYS)
    assert r.page.status == "ok" and r.page.total == 17
    node = node_id_for(db, detect("T1027.002"))
    assert node is not None
    kind = db.execute(text("select kind, node_type from nodes where id = :n"), {"n": node}).one()
    assert tuple(kind) == ("entity", "attack_technique")
    uses = db.execute(text("select count(*) from relationships where rel_type = 'uses'")).scalar()
    assert uses == 17


def test_a_shared_edge_from_a_second_source_is_attributed_not_duplicated(db: Session):
    """VirusTotal's DNS records and OTX's passive DNS both say the same four things."""
    net = FakeNetwork()
    domain_lookup(db, net)
    edges_before = db.execute(text("select count(*) from relationships")).scalar()
    r = expand(db, "facaai3.com", source="otx", group="passive_dns", adapters=default_adapters(net.client), key_for=ALL_KEYS)
    assert r.page.status == "ok" and len(r.page.relations) == 4
    assert db.execute(text("select count(*) from relationships")).scalar() == edges_before, "no new edges"
    shared = db.execute(text("""select count(*) from (select rs.relationship_id from relationship_sources rs
        join sources s on s.id = rs.source_id where s.slug in ('virustotal', 'otx') group by 1 having count(*) = 2) x""")).scalar()
    assert shared == 4, "each of the four edges now names both sources (RDAP also names the three NS edges)"


def test_passive_dns_without_a_key_is_refused_and_the_reserved_quota_is_refunded(db: Session):
    net = FakeNetwork()
    domain_lookup(db, net)
    src = source_map(db)["otx"]
    before = usage(db, src)
    requests_before = len(net.requests)
    r = expand(db, "facaai3.com", source="otx", group="passive_dns", adapters=default_adapters(net.client), key_for=keys())
    assert r.page.status == "no_key" and len(net.requests) == requests_before
    assert usage(db, src) == before, "nothing was sent, so the reservation must be given back"


def test_an_exhausted_quota_refuses_an_expansion_without_sending(db: Session):
    net = FakeNetwork()
    domain_lookup(db, net)
    db.execute(text("update sources set rate_limit_per_min = 1 where slug = 'virustotal'"))
    db.expire_all()
    vt = source_map(db)["virustotal"]
    minute = at().replace(second=10, microsecond=0)
    reserve(db, vt, now=minute)
    before = len(net.requests)
    r = expand(db, "facaai3.com", source="virustotal", group="resolutions", adapters=default_adapters(net.client), key_for=ALL_KEYS, now=minute.replace(second=30))
    assert r.page.status == "rate_limited" and "minute quota used up" in r.page.summary and len(net.requests) == before


@pytest.mark.parametrize("query, source, group, needle", [
    ("never-seen.example.org", "virustotal", "resolutions", "Look the indicator up first"),
    ("facaai3.com", "nonesuch", "resolutions", "no expandable relationship groups"),
    ("facaai3.com", "abuseipdb", "resolutions", "no expandable relationship groups"),
    ("facaai3.com", "virustotal", "urls", "no 'urls' group"),
])
def test_impossible_expansions_are_unsupported_and_send_nothing(db: Session, query, source, group, needle):
    net = FakeNetwork()
    domain_lookup(db, net)
    before = len(net.requests)
    r = expand(db, query, source=source, group=group, adapters=default_adapters(net.client), key_for=ALL_KEYS)
    assert r.page.status == "unsupported" and needle in r.page.summary and len(net.requests) == before and not r.page.relations


# ================================================== two users, one new indicator, real commits
def test_two_users_looking_up_the_same_new_indicator_at_once_do_not_crash_or_duplicate(engine):
    maker = sessionmaker(bind=engine, expire_on_commit=False)
    net = FakeNetwork(delay={"virustotal.com": 0.15, "abuseipdb.com": 0.15, "alienvault.com": 0.15})
    results, errors, barrier = [], [], threading.Barrier(2)

    def user():
        with maker() as s:
            barrier.wait()
            try:
                results.append(lookup(s, "154.23.182.117", adapters=default_adapters(net.client), key_for=ALL_KEYS,
                                      now=at(), cooldown_seconds=COOLDOWN))
                s.commit()
            except Exception as exc:
                s.rollback()
                errors.append(f"{type(exc).__name__}: {str(exc).splitlines()[0][:140]}")

    threads = [threading.Thread(target=user) for _ in range(2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    try:
        with maker() as s:
            counts = {
                "nodes": s.execute(text("select count(*) from nodes where lookup_key = 'ipv4:154.23.182.117'")).scalar(),
                "current_obs": s.execute(text("select count(*) from source_observations where is_current")).scalar(),
                "facts_rows": s.execute(text("select count(*) from ip_facts f join nodes n on n.id = f.node_id where n.lookup_key = 'ipv4:154.23.182.117'")).scalar(),
            }
    finally:
        with maker() as s:  # leave the shared test database as we found it
            s.execute(text("delete from jobs"))
            s.execute(text("delete from nodes"))
            s.execute(text("delete from sources where slug in ('virustotal','abuseipdb','otx')"))
            s.commit()
    assert not errors, errors
    assert counts == {"nodes": 1, "current_obs": 6, "facts_rows": 1}, counts   # VT, AbuseIPDB, OTX, InternetDB, RDAP, urlscan.io


# ================================================ two users, two RELATED indicators, real commits
def test_two_users_looking_up_related_indicators_at_once_do_not_deadlock(engine):
    """`facaai3.com` names `154.23.182.117` (its A record) and the IP's lookup names nodes the
    domain's does too; the two write the same unique keys in opposite orders. Without
    `lock_graph_writes` this raised DeadlockDetected in 2 of 4 runs (and 5 of 5 batch-worker runs)."""
    maker = sessionmaker(bind=engine, expire_on_commit=False)
    net = FakeNetwork(delay={"virustotal.com": 0.05, "abuseipdb.com": 0.05, "alienvault.com": 0.05})
    errors, barrier = [], threading.Barrier(4)

    def user(query):
        with maker() as s:
            barrier.wait()
            try:
                lookup(s, query, adapters=default_adapters(net.client), key_for=ALL_KEYS, now=at(), cooldown_seconds=COOLDOWN)
                s.commit()
            except Exception as exc:
                s.rollback()
                errors.append(f"{type(exc).__name__}: {str(exc).splitlines()[0][:140]}")

    threads = [threading.Thread(target=user, args=(q,)) for q in ("facaai3.com", "154.23.182.117", "google.com", "8.8.8.8")]
    [t.start() for t in threads]
    [t.join() for t in threads]
    try:
        with maker() as s:
            nodes = s.execute(text("select count(*) from nodes where lookup_key in "
                                   "('domain:facaai3.com', 'ipv4:154.23.182.117', 'domain:google.com', 'ipv4:8.8.8.8')")).scalar()
    finally:
        with maker() as s:
            s.execute(text("delete from jobs"))
            s.execute(text("delete from nodes"))
            s.execute(text("delete from sources"))
            s.commit()
    assert not errors, errors
    assert nodes == 4
