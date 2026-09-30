"""The lookup command's rendering: pure text from a real result (no terminal, no network)."""

from __future__ import annotations

import datetime as dt

import pytest
from pipeline_helpers import ALL_KEYS, FakeNetwork
from sqlalchemy.orm import Session

from banteay.cli import _fmt_age, render_lookup
from banteay.pipeline import default_adapters, lookup
from banteay.sources import NVDAdapter

pytestmark = [pytest.mark.db, pytest.mark.integrity]


def go(db: Session, query: str, net: FakeNetwork, **kw):
    return lookup(db, query, adapters=default_adapters(net.client), key_for=ALL_KEYS, cooldown_seconds=300,
                  now=kw.pop("now", None) or dt.datetime.now(dt.UTC), nvd_adapter=NVDAdapter(net.client), **kw)


def test_a_live_lookup_renders_the_verdict_the_reasons_and_the_graph(db: Session):
    text = render_lookup(go(db, "facaai3.com", FakeNetwork()), colour=False)
    assert "facaai3.com  [domain]" in text and "MALICIOUS" in text and "score 97/100" in text
    assert "live from the sources" in text and "available in" in text
    assert "VirusTotal (grade A, weight 1.5): malicious 100/100" in text
    assert "APT-Q-27 (attributed-to)" in text and "resolves-to" in text and "uses-nameserver" in text
    assert "registrar=NameSilo, LLC" in text


def test_a_served_lookup_says_no_api_call_was_made(db: Session):
    net = FakeNetwork()
    go(db, "facaai3.com", net)
    text = render_lookup(go(db, "facaai3.com", net), colour=False)
    assert "from the database (no API call)" in text and "Served from the database" in text


def test_a_conflict_is_flagged_in_the_output(db: Session):
    net = FakeNetwork()
    go(db, "facaai3.com", net)
    db.execute(__import__("sqlalchemy").text(
        "update source_observations set verdict = 'benign', score = 0 where source_id = (select id from sources where slug = 'otx')"))
    assert "SOURCES DISAGREE" in render_lookup(go(db, "facaai3.com", net), colour=False)


def test_a_failure_is_shown_next_to_the_answer_that_survived_it(db: Session):
    go(db, "facaai3.com", FakeNetwork())
    later = dt.datetime.now(dt.UTC) + dt.timedelta(seconds=400)
    text = render_lookup(go(db, "facaai3.com", FakeNetwork(fail={"virustotal.com": 500}), refresh=True, now=later), colour=False)
    assert "MALICIOUS" in text and "last good answer kept" in text and "HTTP 500" in text


def test_a_cooldown_and_free_text_render_plainly(db: Session):
    net = FakeNetwork()
    go(db, "facaai3.com", net)
    text = render_lookup(go(db, "facaai3.com", net, refresh=True), colour=False)
    assert "Try again in" in text and "MALICIOUS" in text
    assert render_lookup(go(db, "Sandworm", net), colour=False).startswith("KEYWORD:")
    assert render_lookup(go(db, "CVE-2099-99999", net), colour=False).startswith("NOT_FOUND:")


def test_colour_can_be_switched_off_and_on(db: Session):
    result = go(db, "8.8.8.8", FakeNetwork())
    assert "\033[" not in render_lookup(result, colour=False) and "\033[" in render_lookup(result, colour=True)


@pytest.mark.parametrize("seconds, expected", [(None, "never"), (5, "5s ago"), (90, "1m ago"), (7200, "2h ago"), (90000, "1d ago")])
def test_ages_are_human(seconds, expected):
    assert _fmt_age(seconds) == expected


def test_a_batch_report_renders_every_line_with_its_status_and_verdict(db: Session):
    from banteay.cli import render_batch_report
    from banteay.pipeline import batch_report, create_batch, run_batch

    net = FakeNetwork()
    created = create_batch(db, ["facaai3.com", "hello world", "FACAAI3.COM"], label="incident 42")
    run_batch(db, created.job_id, adapters=default_adapters(net.client), key_for=ALL_KEYS, cooldown_seconds=300,
              nvd_adapter=NVDAdapter(net.client))
    lines = render_batch_report(batch_report(db, created.job_id), colour=False).splitlines()
    assert lines[0] == f"batch {created.job_id}  'incident 42'   completed"
    assert "1 duplicate" in lines[1] and "1 fetched" in lines[1] and "1 invalid" in lines[1]
    assert "2 malicious" not in lines[2] and "1 malicious" in lines[2], "a duplicate is not counted twice"
    body = "\n".join(lines)
    assert "facaai3.com" in body and "MALICIOUS 97" in body and "not an indicator" in body


def test_a_name_search_lists_the_matches_and_carries_the_mitre_attribution(db: Session):
    from banteay.cli import render_lookup
    from banteay.pipeline.attack import load_attack_file, seed_attack
    from banteay.sources.attack import ATTRIBUTION, AttackCatalogue

    full = load_attack_file()
    keep = {"G0016", "G0007", "T1059", "T1059.001", "S0002"}
    seed_attack(db, AttackCatalogue(full.version, [o for o in full.objects if o.external_id in keep],
                                    [u for u in full.uses if u[0] in keep and u[1] in keep], {}))
    many = render_lookup(go(db, "bear", FakeNetwork()), colour=False)   # Cozy Bear and Fancy Bear, by text
    assert "G0016" in many and "G0007" in many and "[text]" in many and ATTRIBUTION in many
    one = render_lookup(go(db, "Cozy Bear", FakeNetwork()), colour=False)
    assert one.startswith("APT29 (G0016)  [attack_group]") and "aka         Blue Kitsune, Cozy Bear" in one
    assert "Showing the only exact match" in one and ATTRIBUTION in one and "verdict" not in one
    plain = render_lookup(go(db, "facaai3.com", FakeNetwork()), colour=False)
    assert ATTRIBUTION not in plain, "the notice goes with ATT&CK data, not on every screen"


@pytest.mark.parametrize("raw, shown", [
    ("[APT29](https://attack.mitre.org/groups/G0016) is a group.(Citation: A B)(Citation: C) It is.",
     "APT29 is a group. It is."),
    ("no markup\n\n here", "no markup here"),
    ("[not a link] and (Citation: open", "[not a link] and (Citation: open"),
])
def test_attack_descriptions_are_shown_as_prose(raw, shown):
    from banteay.cli import _plain

    assert _plain(raw) == shown


def test_the_graph_renders_as_a_tree_with_directions_sources_and_the_expand_menu(db: Session):
    from banteay.cli import render_graph
    from banteay.pipeline import expand
    from banteay.pipeline.graph import graph_for

    net = FakeNetwork()
    go(db, "facaai3.com", net)
    expand(db, "facaai3.com", source="virustotal", group="communicating_files", adapters=default_adapters(net.client),
           key_for=ALL_KEYS, limit=3)
    out = render_graph(graph_for(db, "facaai3.com", adapters=default_adapters(net.client)), colour=False)
    lines = out.splitlines()
    assert lines[0] == "facaai3.com [domain] MALICIOUS"
    assert any("--resolves-to--> 154.23.182.117 [ipv4]" in line and "(virustotal)" in line for line in lines)
    assert any("<--communicates-with-- " in line for line in lines), "an incoming edge points back at the root"
    assert "virustotal  communicating_files  3 of 66 - more available" in out
    assert "otx         malware              not fetched yet" in out
    missing = render_graph(graph_for(db, "nowhere.example.org"), colour=False)
    assert missing.startswith("NOT_FOUND:")


def test_a_value_that_is_never_sent_does_not_claim_a_live_answer(db: Session):
    """10.0.0.5 said "served live from the sources" beside "Not sent to any source"."""
    net = FakeNetwork()
    text = render_lookup(go(db, "10.0.0.5", net), colour=False)
    assert net.requests == [] and "live from the sources" not in text
    assert "nothing sent (never leaves the platform)" in text and "refresh     not applicable" in text


def test_a_kev_cve_profile_shows_its_cvss_and_exploitation(db: Session):
    """The CVE profile printed only the name and description; the stored CVSS and KEV facts were hidden."""
    text = render_lookup(go(db, "CVE-2021-44228", FakeNetwork()), colour=False)
    assert "cvss        10.0 CRITICAL" in text and "KNOWN EXPLOITED (CISA KEV)" in text


def test_a_free_text_lookup_lists_the_reports_that_name_it(db: Session):
    from banteay.pipeline import default_feed_adapters, run_feed

    run_feed(db, default_feed_adapters(FakeNetwork().client)["ransomware-live"], now=dt.datetime.now(dt.UTC))
    text = render_lookup(go(db, "Nightspire", FakeNetwork()), colour=False)
    assert "mention it, newest first:" in text and "Nightspire has just published" in text
