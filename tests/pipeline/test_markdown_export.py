"""Markdown export of a case file (ADR 0040), against the test database and recorded responses.

The decisions under test: the report carries the verdict and why, the rule-based assessment, every
source's answer, facts, relationships, reports and the team's verdict; indicator values are
unclickable; data cannot inject HTML, links or table columns; internal values and TLP:AMBER/RED never
appear (left out and counted, or the export refused when it is the subject); notes never appear; demo
data is labelled; ATT&CK data carries MITRE's attribution. Same refusals as STIX (ADR 0029).
"""

from __future__ import annotations

import pytest
from pipeline_helpers import ALL_KEYS, FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.indicators import EntityType, RelType, detect
from banteay.pipeline import default_adapters, lookup
from banteay.pipeline.markdown import cell, export_markdown
from banteay.pipeline.stix import ExportRefused
from banteay.repository import upsert_relationship
from banteay.repository.annotations import add_note, add_tag, set_verdict
from banteay.repository.graph import upsert_entity, upsert_observable

pytestmark = [pytest.mark.db, pytest.mark.integrity]


@pytest.fixture
def domain(db: Session) -> int:
    lookup(db, "facaai3.com", adapters=default_adapters(FakeNetwork().client), key_for=ALL_KEYS)
    db.flush()
    return db.execute(text("SELECT id FROM nodes WHERE lookup_key = 'domain:facaai3.com'")).scalar()


def link(db: Session, a: int, value: str, rel: RelType = RelType.RESOLVES_TO, **kw) -> int:
    nid = upsert_observable(db, detect(value), provenance="vendor-report", **kw)[0]
    upsert_relationship(db, source_node_id=a, target_node_id=nid, rel_type=rel, confidence=70)
    return nid


def test_a_case_file_becomes_a_readable_report(db: Session, domain: int):
    out = export_markdown(db, detect("facaai3.com"))
    md = out.text
    assert md.startswith("# facaai3\\[.\\]com\n") and out.filename == "banteay-facaai3.com.md" and out.withheld == 0
    assert "| Verdict | MALICIOUS, score 97/100, confidence" in md
    for heading in ("## Why this verdict", "## Assessment", "**Recommended actions**", "## Sources", "## Facts",
                    "## Relationships"):
        assert heading in md, heading
    assert "| VirusTotal | A | ok | malicious | 100 |" in md
    assert "**registrar**: NameSilo, LLC" in md
    assert "| → resolves\\-to →" not in md and "| → resolves-to → | ipv4 | 154\\[.\\]23\\[.\\]182\\[.\\]117 |" in md
    assert "_Rule-based assessment" in md


def test_indicator_values_are_never_clickable(db: Session, domain: int):
    link(db, domain, "http://facaai3.com/login.php", RelType.HOSTED_ON)
    md = export_markdown(db, detect("facaai3.com")).text
    assert "hxxp://facaai3\\[.\\]com/login\\[.\\]php" in md or "hxxp://facaai3\\[.\\]com/login.php" in md
    assert "http://facaai3.com" not in md and "facaai3.com" not in md.replace("facaai3\\[.\\]com", "")


@pytest.mark.parametrize("value, rendered", [
    ("<img src=x onerror=alert(1)>", "&lt;img src=x onerror=alert(1)&gt;"),
    ("[click](javascript:alert(1))", "\\[click\\](javascript:alert(1))"),
    ("a | b", "a \\| b"),
    ("*bold* _it_ `code` ~~gone~~", "\\*bold\\* \\_it\\_ \\`code\\` \\~\\~gone\\~\\~"),
    ("two\nlines\r\n‮evil", "two lines evil"),
    ("ftp://files.example.com/x", "ftp\\[://\\]files\\[.\\]example\\[.\\]com/x"),
    ("Registrar: NameSilo, LLC. Seen 2026-05-22.", "Registrar: NameSilo, LLC. Seen 2026-05-22."),
    ("ATT&CK T1059.001 via user@mail.example.com", "ATT&amp;CK T1059.001 via user\\[at\\]mail\\[.\\]example\\[.\\]com"),
])
def test_data_cannot_inject_markup(value: str, rendered: str):
    assert cell(value) == rendered


def test_a_hostile_report_title_stays_one_safe_line(db: Session, domain: int, source):
    rid = db.execute(text(
        "INSERT INTO intel_reports (source_id, title, url, published_at, tlp) VALUES "
        "(:s, :t, 'https://news.example.com/a(1)', now(), 'clear') RETURNING id"),
        {"s": source.id, "t": "Breach | <script>x</script>\n## Fake heading [link](http://evil.example/)"}).scalar()
    db.execute(text("INSERT INTO report_nodes (report_id, node_id, role) VALUES (:r, :n, 'mention')"),
               {"r": rid, "n": domain})
    md = export_markdown(db, detect("facaai3.com")).text
    title = "Breach \\| &lt;script&gt;x&lt;/script&gt; ## Fake heading \\[link\\](hxxp://evil\\[.\\]example/)"
    line = next(x for x in md.splitlines() if x.startswith("- [Breach"))
    assert line.startswith(f"- [{title}]")
    finding = next(x for x in md.splitlines() if x.startswith("- **") and "Breach" in x)
    assert title in finding, "the assessment quotes the title: escaped the same way"
    assert "(https://news.example.com/a%281%29)" in line, "the report link works; its parentheses cannot end it early"
    assert "\n## Fake heading" not in md


def test_internal_and_restricted_neighbours_are_left_out_and_counted(db: Session, domain: int, source):
    link(db, domain, "10.20.30.40")
    link(db, domain, "203.0.113.9", tlp="amber")
    md = export_markdown(db, detect("facaai3.com"))
    assert "10\\[.\\]20" not in md.text and "203.0.113" not in md.text and "203\\[.\\]0" not in md.text, \
        "nowhere: not in the relationships, and not in the assessment written from them"
    assert "154\\[.\\]23\\[.\\]182\\[.\\]117" in md.text, "the public neighbour is still there"
    assert md.withheld == 2 and "2 related item(s) were left out" in md.text


def test_an_internal_value_in_the_facts_is_left_out_too(db: Session, domain: int):
    from banteay.repository import merge_facts, source_map
    merge_facts(db, node_id=domain, ioc_type="domain", source=source_map(db)["virustotal"],
                facts={"resolved_ips": ["154.23.182.117", "10.9.9.9"]})
    md = export_markdown(db, detect("facaai3.com"))
    assert "10\\[.\\]9" not in md.text and md.withheld == 1


@pytest.mark.parametrize("value, setup, code", [
    ("never-seen.example.org", None, "not_found"),
    ("10.0.0.5", {}, "internal_value"),
    ("198.51.100.77", {"tlp": "red"}, "restricted_tlp"),
])
def test_the_subject_itself_can_be_refused(db: Session, value: str, setup, code: str):
    if setup is not None:
        upsert_observable(db, detect(value), **setup)
    with pytest.raises(ExportRefused) as refused:
        export_markdown(db, detect(value))
    assert refused.value.code == code


def test_the_team_verdict_and_tags_are_in_it_but_never_the_notes(db: Session, domain: int):
    set_verdict(db, domain, verdict="benign", reason="Our own test domain", username="sokha-k77")
    add_tag(db, domain, "phishing-campaign-sept")
    add_note(db, domain, body="internal: ticket INC-4411, call Dara", username="sokha-k77")
    md = export_markdown(db, detect("facaai3.com")).text
    assert "Team verdict: **benign**" in md and "Our own test domain" in md and "phishing\\-campaign" not in md
    assert "Tags: phishing-campaign-sept" in md
    assert "INC-4411" not in md and "Dara" not in md


def test_demo_data_is_labelled(db: Session):
    upsert_observable(db, detect("198.51.100.23"), verdict="malicious", is_synthetic=True)
    assert "**[DEMO]** Synthetic demonstration data" in export_markdown(db, detect("198.51.100.23")).text


def test_attack_data_carries_mitres_attribution(db: Session, domain: int):
    nid, _ = upsert_entity(db, ent_type=EntityType.ATTACK_GROUP, name="APT28", external_id="G0007")
    upsert_relationship(db, source_node_id=domain, target_node_id=nid, rel_type=RelType.ATTRIBUTED_TO, confidence=60)
    md = export_markdown(db, detect("facaai3.com")).text
    assert "© 2026 The MITRE Corporation" in md
    assert "© 2026 The MITRE Corporation" not in export_markdown(db, detect("154.23.182.117")).text
