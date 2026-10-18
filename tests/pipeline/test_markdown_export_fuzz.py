"""Random neighbourhoods through the real database and the Markdown export (ADR 0040).

Whatever surrounds an indicator - internal addresses, every TLP, demo data, every relationship type
in either direction, named things of every kind with any text as a name - the export never raises,
never contains an internal value or anything TLP:AMBER/RED (raw or defanged), and no name can add
markup: no `<`, no heading, no extra table column.
"""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy.orm import Session

from banteay.indicators import EntityType, RelType, detect
from banteay.pipeline.markdown import cell, export_markdown
from banteay.repository import upsert_relationship
from banteay.repository.graph import upsert_entity, upsert_observable

pytestmark = [pytest.mark.db, pytest.mark.fuzz]

PUBLIC = ["203.0.113.7", "198.51.100.0/24", "2001:db8::7", "evil-c2.example.com", "http://evil.example.com/a'b",
          "a" * 64, "b" * 32, "c" * 40, "x'y@example.com", "AS64500", "payload'1.exe"]
INTERNAL = ["10.0.0.5", "192.168.7.7", "dc01.corp.local", "http://10.1.1.1/admin", "169.254.169.254", "fe80::1",
            "files.internal", "http://intranet.lan/x"]
TLPS = ["clear", "green", "amber", "amber+strict", "red"]
neighbour = st.one_of(
    st.tuples(st.just("obs"), st.sampled_from(PUBLIC + INTERNAL), st.sampled_from(TLPS), st.booleans(),
              st.sampled_from(list(RelType)), st.booleans()),
    st.tuples(st.just("ent"), st.sampled_from(list(EntityType)), st.text(min_size=1, max_size=60), st.booleans(),
              st.sampled_from(list(RelType)), st.booleans()))


@settings(max_examples=80, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(st.lists(neighbour, max_size=10), st.sampled_from(["malicious", "suspicious", "benign", None]), st.booleans())
def test_any_neighbourhood_exports_safely(db: Session, neighbours, verdict, demo):
    with db.begin_nested():
        subject = upsert_observable(db, detect("subject.example.org"), verdict=verdict, is_synthetic=demo)[0]
        for i, (kind, a, b, c, rel, outward) in enumerate(neighbours):
            if kind == "obs":
                nid = upsert_observable(db, detect(a), tlp=b, is_synthetic=c, provenance="vendor-report")[0]
            else:
                ext = {EntityType.CVE: f"CVE-2021-{44228 + i}", EntityType.ATTACK_TECHNIQUE: f"T{1000 + i}",
                       EntityType.ATTACK_TACTIC: f"TA{1 + i:04d}", EntityType.ATTACK_GROUP: f"G{1 + i:04d}",
                       EntityType.ATTACK_SOFTWARE: f"S{1 + i:04d}"}.get(a)
                nid = upsert_entity(db, ent_type=a, name=f"{b} {i}", external_id=ext, is_synthetic=c)[0]
            if nid != subject:
                src, dst = (subject, nid) if outward else (nid, subject)
                upsert_relationship(db, source_node_id=src, target_node_id=dst, rel_type=rel)
        md = export_markdown(db, detect("subject.example.org")).text
        db.rollback()
    for value in INTERNAL:
        assert value not in md and cell(value) not in md, value
    stored_tlp: dict[str, str] = {}         # the FIRST write sets an observable's TLP; later ones keep it
    for kind, a, b, *_ in neighbours:
        if kind == "obs":
            stored_tlp.setdefault(a, b)
    for value, tlp in stored_tlp.items():
        if tlp in ("amber", "amber+strict", "red") and value in PUBLIC:
            assert cell(value) not in md, (value, tlp)
    assert "<" not in md, "every < from data is escaped"
    lines = md.splitlines()
    headings = [x for x in lines if x.startswith("#")]
    assert headings[0].startswith("# ") and all(x.startswith("## ") for x in headings[1:]), "only our own headings"
    for row in (x for x in lines if x.startswith(("| →", "| ←"))):
        assert row.replace("\\|", "").count("|") == 5, f"a name added a table column: {row}"
