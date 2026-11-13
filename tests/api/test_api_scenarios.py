"""Real analyst scenarios, end to end over HTTP, on real recorded source responses.

Each test is one thing a person does with the product, and checks that the answer MEANS the right
thing - not only that it is well-formed. The data is real (recorded from VirusTotal, AbuseIPDB, OTX
and NVD on 2026-09-20): `facaai3.com` / `154.23.182.117` is a live Gh0stRAT/APT-Q-27 case targeting
Cambodia; `8.8.8.8` is Google's public resolver; the SHA-256 is a Farfli/Gh0st trojan.
"""

from __future__ import annotations

import pytest
from api_helpers import Api
from pipeline_helpers import SHA, keys

pytestmark = [pytest.mark.db]

CASEFILE_KEYS = {"aggregate", "data_age_seconds", "edges", "entities", "entity", "facts", "generated_at", "host",
                 "indicator", "last_analysed_at", "last_job", "node_id", "refresh", "report_count", "reports",
                 "served_from", "sources", "stale", "warninglists", "analyst"}


def lookup(api: Api, q: str, **params) -> dict:
    r = api.as_("ana").get("/api/v1/lookup", params={"q": q, **params})
    assert r.status_code in (200, 429), r.text
    return r.json()


@pytest.fixture
def ana(api: Api) -> Api:
    api.user("ana", "analyst")
    return api


def test_triage_of_a_malicious_domain_explains_the_verdict(ana: Api):
    body = lookup(ana, "facaai3.com")
    case = body["casefile"]
    assert set(case) == CASEFILE_KEYS                       # the shape the UI's case page is built on
    agg = case["aggregate"]
    assert (agg["verdict"], agg["score"]) == ("malicious", 97)
    assert {o["source"] for o in agg["opinions"]} == {"virustotal", "otx"}
    assert any("14 of 89 engines" in line for line in agg["rationale"])     # the reason, in words
    assert any("APT-Q-27" in o["summary"] for o in agg["opinions"])        # attribution reaches the page
    assert case["facts"]["registrar"] and case["last_analysed_at"]
    assert {e["rel_type"] for e in case["edges"]} >= {"resolves-to", "uses-nameserver"}


def test_silence_is_not_innocence(ana: Api):
    """AbuseIPDB has 0 reports for the C2 address: listed as silent, never averaged in as clean."""
    agg = lookup(ana, "154.23.182.117")["casefile"]["aggregate"]
    assert agg["verdict"] == "malicious"
    silent = {s["source"]: s for s in agg["silent"]}
    assert silent["abuseipdb"]["verdict"] == "unknown" and silent["abuseipdb"]["score"] is None
    assert "abuseipdb" not in {o["source"] for o in agg["opinions"]}


def test_sources_disagreeing_on_a_fact_keep_the_more_reliable_one(ana: Api):
    """OTX puts the address in the US, VirusTotal (grade A) in HK: HK is shown."""
    facts = lookup(ana, "154.23.182.117")["casefile"]["facts"]
    assert facts["country"] == "HK" and facts["asn"] == 140227


def test_known_benign_infrastructure_is_benign_with_its_reason(ana: Api):
    agg = lookup(ana, "8.8.8.8")["casefile"]["aggregate"]
    assert agg["verdict"] == "benign" and agg["benign_context"] is True
    assert any("Whitelisted" in o["summary"] for o in agg["opinions"])


def test_a_malware_hash_gets_its_family_and_file_facts(ana: Api):
    case = lookup(ana, SHA.upper())["casefile"]         # an uppercase paste is the same file
    assert case["indicator"]["value"] == SHA and case["aggregate"]["verdict"] == "malicious"
    assert case["facts"]["size_bytes"] > 0 and "farfli" in case["facts"]["threat_label"]


def test_a_private_address_is_never_sent_and_says_why(ana: Api):
    body = lookup(ana, "10.0.0.5")
    assert body["status"] == "unsupported"              # not "fetched": nothing was asked
    assert not ana.net.requests
    assert set(body["plan"].values()) == {"unsupported"}
    assert body["casefile"]["indicator"]["sendable"] is False
    assert "RFC 1918" in body["casefile"]["indicator"]["block_reason"]
    assert body["casefile"]["aggregate"]["verdict"] == "unknown"        # never "benign"


def test_a_defanged_paste_finds_the_same_indicator(ana: Api):
    lookup(ana, "facaai3.com")
    sent = len(ana.net.requests)
    for pasted in ("facaai3[.]com", "FACAAI3.COM", " facaai3.com. "):
        body = lookup(ana, pasted)
        assert body["status"] == "served" and body["casefile"]["indicator"]["value"] == "facaai3.com"
    assert len(ana.net.requests) == sent


def test_zero_key_mode_says_configure_a_key_never_benign(ana: Api):
    ana.ctx.key_for = keys()                          # no API key at all (ADR 0003)
    agg = lookup(ana, "facaai3.com")["casefile"]["aggregate"]
    assert agg["verdict"] != "benign"
    assert {s["status"] for s in agg["silent"] if s["source"] in ("virustotal", "abuseipdb")} <= {"no_key"}


def test_a_source_that_fails_does_not_hide_the_others(ana: Api):
    ana.net.fail["virustotal.com"] = 500
    body = lookup(ana, "154.23.182.117")
    agg = body["casefile"]["aggregate"]
    assert agg["verdict"] == "malicious"                        # OTX still answered
    assert "virustotal" not in {o["source"] for o in agg["opinions"]}   # an error carries no verdict


def test_the_source_quota_is_respected_and_shown(ana: Api):
    """VirusTotal's free tier is 4 requests a minute: the 5th new indicator is not sent to it."""
    for q in ("facaai3.com", "154.23.182.117", "8.8.8.8", SHA):
        lookup(ana, q)
    body = lookup(ana, "google.com")
    assert body["plan"]["virustotal"] == "quota"
    vt = {s["slug"]: s for s in ana.as_("ana").get("/api/v1/sources").json()["sources"]}["virustotal"]
    assert vt["quota"]["minute"] == {"used": 4, "limit": 4}


def test_a_cve_lookup_brings_the_nvd_record(ana: Api):
    body = lookup(ana, "cve-2021-44228")
    assert body["status"] == "fetched" and body["plan"] == {"nvd": "requested"}
    facts = body["casefile"]["facts"]
    assert "Log4j2" in facts["description"] and facts["cvss_v31_score"] == 10.0
    assert lookup(ana, "CVE-2021-44228")["status"] == "served"


def test_the_graph_gives_a_canvas_what_it_needs(ana: Api):
    lookup(ana, "facaai3.com")
    g = ana.as_("ana").get("/api/v1/graph", params={"q": "facaai3.com"}).json()
    nodes = {n["id"]: n for n in g["graph"]["nodes"]}
    root = next(n for n in nodes.values() if n["is_root"])
    assert root["label"] == "facaai3.com" and root["verdict"] == "malicious"
    for e in g["graph"]["edges"]:                          # every edge joins two nodes it returned
        assert e["source"] in nodes and e["target"] in nodes and e["sources"]
    assert g["graph"]["counts"] == {"nodes": len(nodes), "edges": len(g["graph"]["edges"])}


def test_expanding_then_redrawing_shows_the_new_neighbours_and_the_progress(ana: Api):
    lookup(ana, "facaai3.com")
    before = ana.as_("ana").get("/api/v1/graph", params={"q": "facaai3.com"}).json()["graph"]["counts"]["nodes"]
    r = ana.as_("ana").post("/api/v1/expand", json={"q": "facaai3.com", "source": "virustotal",
                                                    "group": "communicating_files"}).json()
    g = ana.as_("ana").get("/api/v1/graph", params={"q": "facaai3.com"}).json()
    assert g["graph"]["counts"]["nodes"] == before + r["nodes_created"]
    menu = {(m["source"], m["group"]): m for m in g["expansions"]}
    progress = menu[("virustotal", "communicating_files")]
    assert progress["fetched"] == r["returned"] and progress["total"] == r["total"]
    assert progress["has_more"] == r["has_more"]            # "10 of 66 - load more"


def test_a_shift_handover_batch_gives_one_row_per_pasted_line(ana: Api):
    paste = "facaai3[.]com\n154.23.182.117\n10.0.0.5\nnot an indicator\nfacaai3.com\n"
    job = ana.as_("ana").post("/api/v1/batches", json={"text": paste, "label": "night shift"}).json()
    report = ana.as_("ana").get(f"/api/v1/batches/{job['id']}").json()
    rows = [(r["raw_input"], r["status"], r["verdict"]) for r in report["rows"]]
    assert rows == [("facaai3[.]com", "fetched", "malicious"), ("154.23.182.117", "fetched", "malicious"),
                    ("10.0.0.5", "unsupported", "unknown"), ("not an indicator", "invalid", None),
                    ("facaai3.com", "duplicate", "malicious")]
    assert report["job"]["label"] == "night shift"


def test_every_node_on_the_graph_can_be_opened_by_its_lookup_key(ana: Api):
    """Clicking a node sends its lookup_key back. An indicator, CVE or ATT&CK node opens its case
    file (/lookup); a named entity from a source (threat actor, malware family) has no case file, so
    it opens as the root of its own graph (/graph) - its details are in /entities."""
    lookup(ana, "facaai3.com")
    ana.as_("ana").post("/api/v1/expand", json={"q": "facaai3.com", "source": "virustotal", "group": "communicating_files"})
    nodes = ana.as_("ana").get("/api/v1/graph", params={"q": "facaai3.com", "depth": 2}).json()["graph"]["nodes"]
    assert {n["type"] for n in nodes} >= {"domain", "ipv4", "sha256", "threat_actor", "malware_family"}
    for n in nodes:
        if n["kind"] == "observable":
            opened = lookup(ana, n["lookup_key"])["casefile"]["node_id"]
        else:
            g = ana.as_("ana").get("/api/v1/graph", params={"q": n["lookup_key"]}).json()
            opened = g["graph"]["root_id"] if g["graph"] else None
        assert opened == n["id"], f"{n['lookup_key']} opened {opened}"


# ------------------------------------------------------------- history, dashboard, ATT&CK matrix
def test_history_lists_my_own_searches_newest_first(ana: Api):
    ana.user("vic", "viewer")
    for q in ("facaai3.com", "facaai3[.]com", "10.0.0.5", "not an indicator at all"):
        lookup(ana, q)
    ana.as_("vic").get("/api/v1/lookup", params={"q": "10.0.0.9"})
    mine = ana.as_("ana").get("/api/v1/history").json()["items"]
    assert [(h["query"], h["status"], h["verdict"]) for h in mine] == [
        ("not an indicator at all", "keyword", None), ("10.0.0.5", "unsupported", "unknown"),
        ("facaai3[.]com", "served", "malicious"), ("facaai3.com", "fetched", "malicious")]
    assert mine[2]["lookup_key"] == "domain:facaai3.com"          # a click re-opens the same node
    assert [h["query"] for h in ana.as_("vic").get("/api/v1/history").json()["items"]] == ["10.0.0.9"]


def test_the_dashboard_numbers_agree_with_the_lists_behind_them(ana: Api):
    ana.user("root", "admin")
    for feed in ("cisa-kev", "ransomware-live"):
        ana.as_("root").post(f"/api/v1/feeds/{feed}/run")
    lookup(ana, "facaai3.com")
    lookup(ana, "8.8.8.8")
    d = ana.as_("ana").get("/api/v1/dashboard").json()
    c = d["counts"]
    total = lambda url, **p: ana.as_("ana").get(url, params=p).json()["total"]  # noqa: E731
    assert c["malicious"] == total("/api/v1/observables", verdict="malicious") >= 1
    assert c["benign"] == total("/api/v1/observables", verdict="benign") >= 1
    assert c["kev"] == total("/api/v1/cves", kev=True) and c["kev_ransomware"] == total("/api/v1/cves", ransomware=True)
    assert c["reports"] == total("/api/v1/reports") >= 1
    assert c["lookups_24h"] == 2
    # the domain's resolved address was geolocated by the search (ADR 0057) and OTX flags it: it is a stored malicious
    # indicator too, so the list holds both
    assert {m["value"] for m in d["latest_malicious"]} >= {"facaai3.com"}
    assert [s["query"] for s in d["my_recent_searches"]] == ["8.8.8.8", "facaai3.com"]
    assert len(d["latest_reports"]) <= 5 and len(d["kev_recently_added"]) <= 5


def test_the_attack_matrix_lights_up_what_a_sandbox_saw(ana: Api):
    from banteay.pipeline import load_attack_file, seed_attack

    seed_attack(ana.db, load_attack_file())
    matrix = ana.as_("ana").get("/api/v1/attack/matrix").json()
    names = [t["name"] for t in matrix["tactics"]]
    assert len(names) == 15 and names[0] == "Reconnaissance" and names[-1] == "Impact"
    assert "MITRE" in matrix["attribution"]
    assert not any(t["seen"] for tac in matrix["tactics"] for t in tac["techniques"])   # nothing seen yet

    lookup(ana, SHA)                           # a real Gh0st/Farfli sample...
    r = ana.as_("ana").post("/api/v1/expand", json={"q": SHA, "source": "virustotal", "group": "mitre"}).json()
    assert r["status"] == "ok" and r["returned"] > 0   # ...whose sandbox reports ATT&CK techniques
    matrix = ana.as_("ana").get("/api/v1/attack/matrix").json()
    seen = {t["external_id"] for tac in matrix["tactics"] for t in tac["techniques"] if t["seen"]}
    assert seen and all(i.startswith("T") for i in seen)
    t1059 = next(t for tac in matrix["tactics"] for t in tac["techniques"] if t["external_id"] == "T1059")
    assert t1059["used_by"] > 0                # reference usage (groups/software), counted apart
