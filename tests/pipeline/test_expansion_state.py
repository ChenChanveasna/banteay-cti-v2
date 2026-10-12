"""Saved expansion state: "10 of 66 - load more" survives the request that learned it.

End to end through `expand()` against recorded responses, plus a property test of the state machine
in `repository.expansions` against a reference model over random sequences of attempts.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pipeline_helpers import ALL_KEYS, FakeNetwork, keys
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from banteay.db.models import RelationExpansion
from banteay.indicators import detect
from banteay.pipeline import default_adapters, ensure_sources, expand, lookup
from banteay.pipeline.lookup import expansions_for
from banteay.repository.expansions import record_expansion

pytestmark = [pytest.mark.db, pytest.mark.integrity]


def looked_up(db: Session, net: FakeNetwork, query: str = "facaai3.com") -> None:
    lookup(db, query, adapters=default_adapters(net.client), key_for=ALL_KEYS, cooldown_seconds=300)


def go(db: Session, net: FakeNetwork, group: str, *, source: str = "virustotal", query: str = "facaai3.com",
       key_for=ALL_KEYS, **kw):
    return expand(db, query, source=source, group=group, adapters=default_adapters(net.client), key_for=key_for, **kw)


def state(db: Session, group: str, source: str = "virustotal", query: str = "facaai3.com") -> dict | None:
    rows = [r for r in expansions_for(db, detect(query), adapters=default_adapters(FakeNetwork().client))
            if r["source"] == source and r["group"] == group]
    return rows[0] if rows else None


def rows(db: Session) -> int:
    return db.query(RelationExpansion).count()


# ================================================================ end to end
def test_the_first_page_records_total_fetched_and_that_more_exists(db: Session):
    net = FakeNetwork()
    looked_up(db, net)
    r = go(db, net, "communicating_files", limit=3)
    assert r.page.status == "ok" and r.page.total == 66
    s = state(db, "communicating_files")
    assert (s["fetched"], s["total"], s["has_more"], s["ever_fetched"], s["last_status"]) == (3, 66, True, True, "ok")


def test_load_more_continues_from_the_stored_cursor_and_adds_up(db: Session):
    net = FakeNetwork()
    looked_up(db, net)
    go(db, net, "communicating_files", limit=3)
    before = len(net.requests)
    r = go(db, net, "communicating_files", more=True, limit=3)
    assert r.page.status == "ok" and len(net.requests) == before + 1
    assert "cursor=" in str(net.requests[-1].url), "load more sent the stored cursor"
    assert state(db, "communicating_files")["fetched"] == 6


def test_load_more_before_anything_was_fetched_sends_nothing(db: Session):
    net = FakeNetwork()
    looked_up(db, net)
    before = len(net.requests)
    r = go(db, net, "communicating_files", more=True)
    assert r.page.status == "unsupported" and "never fetched" in r.page.summary and len(net.requests) == before


def test_load_more_when_everything_is_loaded_sends_nothing(db: Session):
    net = FakeNetwork()
    looked_up(db, net)
    go(db, net, "resolutions")                     # the domain has 1 resolution: one page, no cursor
    assert state(db, "resolutions")["has_more"] is False
    before = len(net.requests)
    r = go(db, net, "resolutions", more=True)
    assert r.page.status == "ok" and "already loaded" in r.page.summary and len(net.requests) == before


def test_a_failed_load_more_keeps_the_cursor_and_the_counts(db: Session):
    net = FakeNetwork()
    looked_up(db, net)
    go(db, net, "communicating_files", limit=3)
    broken = FakeNetwork(fail={"virustotal.com": 500})
    r = go(db, broken, "communicating_files", more=True, limit=3)
    assert r.page.status == "error"
    s = state(db, "communicating_files")
    assert (s["fetched"], s["has_more"], s["last_status"]) == (3, True, "error")
    go(db, net, "communicating_files", more=True, limit=3)            # the retry continues where it was
    assert state(db, "communicating_files")["fetched"] == 6


def test_no_key_is_never_stored(db: Session):
    net = FakeNetwork()
    looked_up(db, net)
    r = go(db, net, "passive_dns", source="otx", key_for=keys(vt="k"))
    assert r.page.status == "no_key" and rows(db) == 0


def test_a_quota_refusal_is_recorded_as_the_last_attempt_only(db: Session):
    net = FakeNetwork()
    looked_up(db, net)
    go(db, net, "communicating_files", limit=3)
    ensure_sources(db)["virustotal"].rate_limit_per_min = 1
    db.flush()
    db.execute(text("update source_quota_usage set request_count = 99"))
    r = go(db, net, "communicating_files", more=True)
    assert r.page.status == "rate_limited"
    s = state(db, "communicating_files")
    assert (s["fetched"], s["has_more"], s["last_status"]) == (3, True, "rate_limited")


def test_a_source_with_nothing_is_complete_with_zero(db: Session):
    net = FakeNetwork()
    looked_up(db, net, "154.23.182.117")
    go(db, net, "url_list", source="otx", query="154.23.182.117")
    s = state(db, "url_list", source="otx", query="154.23.182.117")
    assert s["ever_fetched"] and s["has_more"] is False


@pytest.mark.parametrize("group", ["", "nope", "../../etc/passwd", "RESOLUTIONS", "resolutions; drop table x",
                                   "a" * 1000, "resolutions\x00", "mitre"])
def test_an_unknown_group_is_refused_before_anything_is_sent_or_stored(db: Session, group):
    net = FakeNetwork()
    looked_up(db, net)
    before = len(net.requests)
    r = go(db, net, group)
    assert r.page.status == "unsupported" and len(net.requests) == before and rows(db) == 0


def test_an_internal_address_has_no_expansions_and_is_never_sent(db: Session):
    net = FakeNetwork()
    looked_up(db, net, "10.0.0.1")
    before = len(net.requests)
    r = go(db, net, "resolutions", query="10.0.0.1")
    assert r.page.status == "unsupported" and "not sent" in r.page.summary and len(net.requests) == before
    assert expansions_for(db, detect("10.0.0.1"), adapters=default_adapters(net.client)) == []


def test_the_menu_lists_every_group_with_where_it_stands(db: Session):
    net = FakeNetwork()
    looked_up(db, net)
    go(db, net, "communicating_files", limit=3)
    menu = {(m["source"], m["group"]): m for m in expansions_for(db, detect("facaai3.com"), adapters=default_adapters(net.client))}
    assert set(menu) == {("virustotal", "resolutions"), ("virustotal", "communicating_files"),
                         ("otx", "passive_dns"), ("otx", "url_list"), ("otx", "malware"),
                         ("crt-sh", "subdomains")}
    assert menu[("virustotal", "communicating_files")]["fetched"] == 3
    assert menu[("otx", "malware")]["ever_fetched"] is False and menu[("otx", "malware")]["total"] is None


def test_the_database_refuses_a_stored_no_key_and_a_malformed_group(db: Session):
    net = FakeNetwork()
    looked_up(db, net)
    node = db.execute(text("select id from nodes where lookup_key = 'domain:facaai3.com'")).scalar()
    src = ensure_sources(db)["virustotal"].id
    for status, group in (("no_key", "resolutions"), ("ok", "Bad Group")):
        nested = db.begin_nested()
        with pytest.raises(DBAPIError):
            db.execute(text("insert into relation_expansions (node_id, source_id, group_name, last_status) "
                            "values (:n, :s, :g, CAST(:st AS observation_status_t))"),
                       {"n": node, "s": src, "g": group, "st": status})
        nested.rollback()


# ================================================================ the state machine, against a model
ATTEMPT = st.tuples(st.sampled_from(["ok", "ok", "ok", "not_found", "error", "rate_limited", "unsupported", "no_key"]),
                    st.sampled_from(["first", "stored", "stale"]), st.integers(0, 10), st.none() | st.integers(0, 100),
                    st.booleans())


@pytest.mark.fuzz
@settings(max_examples=200, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
@given(st.lists(ATTEMPT, min_size=1, max_size=15))
def test_recorded_state_matches_the_reference_model(db: Session, attempts):
    nested = db.begin_nested()
    try:
        node = db.execute(text("insert into nodes (kind, node_type, lookup_key, display_name) "
                               "values ('observable', 'domain', 'domain:model.example', 'm') "
                               "on conflict (lookup_key) do update set display_name = 'm' returning id")).scalar()
        src = ensure_sources(db)["virustotal"].id
        model: dict | None = None
        cursor_seq = 0
        for status, which, n, total, has_next in attempts:
            stored = model["next"] if model else None
            used = None if which == "first" else (stored if which == "stored" and stored else f"stale-{cursor_seq}")
            cursor_seq += 1
            nxt = f"c{cursor_seq}" if has_next else None
            record_expansion(db, node_id=node, source_id=src, group="resolutions", status=status, total=total,
                             fetched=n, next_cursor=nxt, summary=status, cursor_used=used)
            # ---- the model
            if status == "no_key":
                continue
            if status not in ("ok", "not_found"):
                model = model or {"total": None, "fetched": 0, "pages": 0, "next": None}
                model["last"] = status
                continue
            t, k, c = (0, 0, None) if status == "not_found" else (total, n, nxt)
            if used is None:
                model = {"total": t, "fetched": k, "pages": 1, "next": c, "last": status}
            elif model and model["next"] is not None and used == model["next"]:
                model.update(total=t if t is not None else model["total"], fetched=model["fetched"] + k,
                             pages=model["pages"] + 1, next=c, last=status)
            else:
                model = model or {"total": None, "fetched": 0, "pages": 0, "next": None}
                model["last"] = status
        row = db.execute(text("select total, fetched, pages, next_cursor, last_status from relation_expansions "
                              "where node_id = :n"), {"n": node}).first()
        if model is None:
            assert row is None
        else:
            assert row is not None and tuple(row) == (model["total"], model["fetched"], model["pages"], model["next"],
                                                      model["last"])
    finally:
        if nested.is_active:
            nested.rollback()


# ================================================================ schema discipline
def test_every_table_the_migrations_create_has_an_orm_model():
    """models.py mirrors the schema; a table without a model is invisible to half the code base."""
    from banteay.db.models import Base

    root = Path(__file__).resolve().parents[2]
    created = set()
    for sql in sorted((root / "db" / "migrations").glob("*.sql")):
        created |= set(re.findall(r"CREATE TABLE (?:IF NOT EXISTS )?([a-z_]+)", sql.read_text()))
    assert created == set(Base.metadata.tables)
