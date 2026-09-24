"""Properties of the rule-based assessment over thousands of generated case files (no database).

Scenario tests (tests/pipeline/test_analysis.py) show it is right on real data; these show the rules
that must hold whatever the data: it never raises, always passes its own validator, and never
recommends containment on evidence that does not justify it.
"""

from __future__ import annotations

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.pipeline.analysis import assess, validate

SOURCES = [("virustotal", "VirusTotal", "A"), ("abuseipdb", "AbuseIPDB", "B"), ("otx", "AlienVault OTX", "C")]
VERDICTS = ["malicious", "suspicious", "benign"]
SILENT = ["ok", "not_found", "no_key", "unsupported", "rate_limited", "error"]
TYPES = ["ipv4", "domain", "url", "sha256", "md5", "email"]


@st.composite
def case_files(draw):
    ioc_type = draw(st.sampled_from(TYPES))
    picked = draw(st.lists(st.sampled_from(SOURCES), unique=True, max_size=3))
    has_opinion = draw(st.lists(st.booleans(), min_size=len(picked), max_size=len(picked)))
    opinions, silent = [], []
    for (slug, name, grade), opinion in zip(picked, has_opinion, strict=True):
        line = {"source": slug, "name": name, "grade": grade, "weight": 1.0, "summary": draw(st.text(max_size=40))}
        if opinion:
            opinions.append({**line, "status": "ok", "verdict": draw(st.sampled_from(VERDICTS)),
                             "score": draw(st.integers(0, 100))})
        else:
            silent.append({**line, "status": draw(st.sampled_from(SILENT)), "verdict": "unknown", "score": None})
    flagged = [o for o in opinions if o["verdict"] != "benign"]
    cleared = [o for o in opinions if o["verdict"] == "benign"]
    verdict = ("unknown" if not opinions else draw(st.sampled_from(VERDICTS)))
    entities = draw(st.lists(st.fixed_dictionaries({
        "type": st.sampled_from(["threat_actor", "malware_family", "attack_technique", "campaign"]),
        "name": st.sampled_from(["APT-Q-27", "T1059", "GhostRAT", "T1566.001"]),
        "node_id": st.integers(1, 50), "rel_type": st.sampled_from(["attributed-to", "indicates", "uses"]),
        "confidence": st.integers(0, 100), "sources": st.lists(st.sampled_from(["otx", "virustotal"]), max_size=2),
        "attributes": st.just({})}), max_size=4))
    edges = draw(st.lists(st.fixed_dictionaries({
        "id": st.integers(1, 99), "rel_type": st.sampled_from(["resolves-to", "communicates-with", "hosted-on", "uses"]),
        "direction": st.sampled_from(["in", "out"]), "other_name": st.text(min_size=1, max_size=20),
        "other_type": st.sampled_from(["domain", "ipv4", "sha256"]), "other_id": st.integers(1, 99),
        "sources": st.lists(st.sampled_from(["otx", "virustotal"]), max_size=2)}), max_size=8))
    reports = draw(st.lists(st.fixed_dictionaries({
        "id": st.integers(1, 999), "title": st.text(max_size=60), "source_name": st.sampled_from(["Cisco Talos", "RansomLook"]),
        "published_at": st.one_of(st.none(), st.just("2026-09-01T00:00:00+00:00")),
        "role": st.sampled_from(["mention", "victim"])}), max_size=3))
    facts = draw(st.one_of(st.none(), st.fixed_dictionaries({
        "registered_at": st.one_of(st.none(), st.sampled_from(["2026-09-01T00:00:00+00:00", "2019-01-01T00:00:00+00:00", "garbage"])),
        "registrar": st.one_of(st.none(), st.just("NameSilo")),
        "is_tor_exit": st.one_of(st.none(), st.booleans()),
        "field_sources": st.just({})})))
    return {
        "indicator": {"type": ioc_type, "value": "x", "display": "x", "lookup_key": f"{ioc_type}:x",
                      "sendable": draw(st.booleans()), "block_reason": None},
        "aggregate": {"verdict": verdict, "score": None if not opinions else draw(st.integers(0, 100)),
                      "confidence": draw(st.integers(0, 100)) if opinions else 0,
                      "disagreement": bool(flagged and cleared), "benign_context": draw(st.booleans()),
                      "opinions": opinions, "silent": silent, "rationale": []},
        "sources": opinions + silent, "facts": facts, "edges": edges, "entities": entities, "reports": reports,
        "entity": None, "stale": draw(st.booleans()), "data_age_seconds": draw(st.integers(0, 10**7)),
        "last_analysed_at": "2026-09-20T00:00:00+00:00", "generated_at": "2026-09-24T00:00:00+00:00",
        "last_job": {"events": [{"source": s, "status": draw(st.sampled_from(SILENT))} for s, _, _ in SOURCES]},
    }


FUZZ = settings(max_examples=3000, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))


@FUZZ
@given(case_files())
def test_it_never_raises_and_always_passes_its_own_validator(case):
    a = assess(case)
    assert validate(a, case) == []
    assert a.summary and a.recommendations and all(f.kind in ("fact", "judgment", "caveat") for f in a.findings)


@FUZZ
@given(case_files())
def test_containment_needs_two_agreeing_sources_and_no_counterweight(case):
    a = assess(case)
    agg = case["aggregate"]
    blocks = [r.action for r in a.recommendations if r.action.startswith(("Block", "Add the hash"))]
    flagged = [o for o in agg["opinions"] if o["verdict"] in ("malicious", "suspicious")]
    if blocks:
        assert agg["verdict"] in ("malicious", "suspicious")
        assert len(flagged) >= 2 and not agg["disagreement"] and not agg["benign_context"]
        assert agg["confidence"] >= 45 and not (case["facts"] or {}).get("is_tor_exit")


@FUZZ
@given(case_files())
def test_unknown_is_never_presented_as_safe(case):
    a = assess(case)
    if not case["aggregate"]["opinions"]:
        assert a.verdict == "unknown" and "not cleared" in a.summary and a.confidence_label == "none"
        assert not any("No action needed" in r.action for r in a.recommendations)


@FUZZ
@given(case_files())
def test_every_confidence_is_explained_and_victims_are_never_attackers(case):
    a = assess(case)
    assert any(f.text.startswith("Confidence") or "no verdict to be confident about" in f.text for f in a.findings)
    if any(r["role"] == "victim" for r in case["reports"]):
        assert any("names a victim, not an attacker" in f.text for f in a.findings)
