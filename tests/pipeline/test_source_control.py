"""Switching sources off, and choosing sources for one search (ADR 0020).

Every path that can send a request is covered: first lookup, Refresh, the viewer's "would it send?"
check, expansion, CVE (NVD) and batches. A left-out source is recorded in the job, so the case file
and the assessment say it was not asked instead of staying quiet about it.
"""

from __future__ import annotations

import datetime as dt

import pytest
from pipeline_helpers import ALL_KEYS, FakeNetwork
from sqlalchemy.orm import Session

from banteay.indicators import detect
from banteay.pipeline import (
    SourceSelectionError,
    create_batch,
    default_adapters,
    ensure_sources,
    expand,
    lookup,
    planned_requests,
    run_batch,
)
from banteay.pipeline.analysis import assess
from banteay.sources import NVDAdapter

pytestmark = [pytest.mark.db, pytest.mark.integrity]
COOLDOWN = 300
VT, OTX = "www.virustotal.com", "otx.alienvault.com"


def at(seconds: float = 0) -> dt.datetime:
    return dt.datetime.now(dt.UTC) + dt.timedelta(seconds=seconds)


def run(db: Session, query: str, net: FakeNetwork, **kw):
    return lookup(db, query, adapters=default_adapters(net.client), key_for=ALL_KEYS, now=kw.pop("now", None) or at(),
                  cooldown_seconds=COOLDOWN, nvd_adapter=NVDAdapter(net.client), **kw)


def switch(db: Session, slug: str, on: bool) -> None:
    ensure_sources(db)[slug].is_enabled = on
    db.flush()


def not_asked(result) -> dict[str, str]:
    return {e["source"]: e["status"] for e in result.casefile.last_job["events"]
            if e["status"] in ("disabled", "excluded")}


# ================================================================ admin switch
def test_a_switched_off_source_is_never_asked_and_the_case_file_says_so(db: Session):
    net = FakeNetwork()
    switch(db, "virustotal", False)
    r = run(db, "facaai3.com", net)
    assert r.status == "fetched" and net.counts[VT] == 0 and net.counts[OTX] >= 1
    assert "virustotal" not in r.plan and not_asked(r) == {"virustotal": "disabled"}
    assert not [s for s in r.casefile.sources if s["source"] == "virustotal"]
    notes = [f.text for f in assess(r.casefile.as_dict()).findings if f.kind == "caveat"]
    assert any("VirusTotal was not asked: an admin has switched it off" in t for t in notes)


def test_switching_off_keeps_the_stored_answer_but_stops_refreshing_it(db: Session):
    net = FakeNetwork()
    run(db, "facaai3.com", net)
    asked = net.counts[VT]
    switch(db, "virustotal", False)
    r = run(db, "facaai3.com", net, refresh=True, now=at(COOLDOWN + 5))
    assert net.counts[VT] == asked, "a Refresh does not ask a switched-off source"
    vt = next(s for s in r.casefile.sources if s["source"] == "virustotal")
    assert vt["enabled"] is False and vt["verdict"] == "malicious", "its last answer stays, marked"


def test_every_supporting_source_off_is_unsupported_with_a_reason(db: Session):
    net = FakeNetwork()
    for slug in ("virustotal", "abuseipdb", "otx", "threatfox", "urlhaus", "shodan-internetdb", "rdap", "urlscan"):
        switch(db, slug, False)
    r = run(db, "154.23.182.117", net)
    assert r.status == "unsupported" and "switched off by an admin" in r.message and not net.requests


def test_the_viewer_check_agrees_with_what_lookup_then_does(db: Session):
    net = FakeNetwork()
    switch(db, "abuseipdb", False)
    ind = detect("154.23.182.117")
    predicted = planned_requests(db, ind, adapters=default_adapters(net.client), key_for=ALL_KEYS, now=at(),
                                 cooldown_seconds=COOLDOWN, only={"virustotal", "abuseipdb", "otx"} - {"abuseipdb"})
    r = run(db, "154.23.182.117", net, only={"virustotal", "otx"})
    assert sorted(predicted) == sorted(k for k, v in r.plan.items() if v == "requested") == ["otx", "virustotal"]


def test_expanding_a_switched_off_source_sends_nothing(db: Session):
    net = FakeNetwork()
    run(db, "facaai3.com", net)
    switch(db, "virustotal", False)
    before = net.counts[VT]
    page = expand(db, "facaai3.com", source="virustotal", group="resolutions",
                  adapters=default_adapters(net.client), key_for=ALL_KEYS, now=at()).page
    assert page.status == "unsupported" and "switched off" in page.summary and net.counts[VT] == before


def test_a_cve_is_not_fetched_while_nvd_is_switched_off(db: Session):
    net = FakeNetwork()
    switch(db, "nvd", False)
    r = run(db, "CVE-2021-44228", net)
    assert r.status == "unsupported" and "NVD is switched off" in r.message
    assert net.counts["services.nvd.nist.gov"] == 0


def test_a_batch_never_asks_a_switched_off_source(db: Session):
    net = FakeNetwork()
    switch(db, "virustotal", False)
    job_id = create_batch(db, ["facaai3.com", "154.23.182.117"]).job_id
    run_batch(db, job_id, adapters=default_adapters(net.client), key_for=ALL_KEYS, clock=at,
              nvd_adapter=NVDAdapter(net.client), cooldown_seconds=COOLDOWN)
    assert net.counts[VT] == 0 and net.counts[OTX] >= 2


# ================================================================ one search, chosen sources
def test_choosing_sources_asks_only_those_and_records_the_rest_as_left_out(db: Session):
    net = FakeNetwork()
    r = run(db, "154.23.182.117", net, only={"virustotal"})
    assert net.counts[VT] >= 1 and net.counts[OTX] == 0 and net.counts["api.abuseipdb.com"] == 0
    assert not_asked(r) == {"otx": "excluded", "abuseipdb": "excluded", "shodan-internetdb": "excluded",
                            "rdap": "excluded", "threatfox": "excluded", "urlhaus": "excluded", "urlscan": "excluded"}
    assert r.casefile.last_job and r.job_id is not None
    notes = [f.text for f in assess(r.casefile.as_dict()).findings]
    assert any("AlienVault OTX was not asked: it was left out of this search" in t for t in notes)


def test_a_refresh_with_chosen_sources_leaves_the_others_answers_alone(db: Session):
    net = FakeNetwork()
    run(db, "facaai3.com", net)
    otx_before = net.counts[OTX]
    r = run(db, "facaai3.com", net, refresh=True, now=at(COOLDOWN + 5), only={"virustotal"})
    assert net.counts[OTX] == otx_before
    assert {s["source"] for s in r.casefile.sources} >= {"virustotal", "otx"}, "OTX's stored answer is still shown"


def test_a_stored_indicator_is_served_without_asking_anyone_whatever_is_chosen(db: Session):
    net = FakeNetwork()
    run(db, "facaai3.com", net)
    sent = len(net.requests)
    assert run(db, "facaai3.com", net, only={"virustotal"}).status == "served" and len(net.requests) == sent


@pytest.mark.parametrize(("only", "problem"), [
    ({"mandiant"}, "No such source: mandiant"),
    ({"abuseipdb"}, "None of abuseipdb covers domain indicators"),
])
def test_a_bad_choice_is_refused_before_anything_is_sent(db: Session, only, problem):
    net = FakeNetwork()
    with pytest.raises(SourceSelectionError, match=problem):
        run(db, "facaai3.com", net, only=only)
    assert not net.requests


def test_choosing_a_switched_off_source_is_refused(db: Session):
    net = FakeNetwork()
    switch(db, "otx", False)
    with pytest.raises(SourceSelectionError, match="Switched off by an admin: otx"):
        run(db, "facaai3.com", net, only={"otx", "virustotal"})
    assert not net.requests
