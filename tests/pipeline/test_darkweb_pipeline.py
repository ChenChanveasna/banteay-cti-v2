"""Dark-web search end to end (ADR 0045): the stored answer first, Tor only when needed.

The decisions under test: off by default (an admin switches it on) and then nothing is sent or shown;
a fresh stored search is served without asking Tor; a stale one, or "Search again", asks again; the
same query is cooled down, a failed attempt included; a search no engine answered is never stored;
hits are stored apart from observations and linked to the node when the graph knows the indicator;
the content filter's count is kept; an IP, a hash or an internal name is refused before anything is sent.
"""

from __future__ import annotations

import datetime as dt

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from banteay.config import settings
from banteay.db.models import DarkwebHit, DarkwebSearch, SourceObservation
from banteay.indicators import detect
from banteay.pipeline import darkweb as pd
from banteay.pipeline import ensure_sources
from banteay.repository.graph import upsert_indicator
from banteay.sources.darkweb import DarkwebResult, EngineReport, Hit

pytestmark = [pytest.mark.db, pytest.mark.integrity]

ONION_A = "http://abcdefghij234567abcdefghij234567abcdefghij234567abcdefgh.onion/leak"
ONION_B = "http://zzzzzzzzzz234567zzzzzzzzzz234567zzzzzzzzzz234567zzzzzzzz.onion"
T0 = dt.datetime(2026, 10, 20, 12, 0, tzinfo=dt.UTC)


def at(seconds: float = 0) -> dt.datetime:
    return T0 + dt.timedelta(seconds=seconds)


class FakeTor:
    """Records every query it is asked, answers with a canned result."""

    def __init__(self, result: DarkwebResult | None = None) -> None:
        self.asked: list[str] = []
        self.result = result or good()

    def __call__(self, indicator):
        self.asked.append(indicator.lookup_key)
        return self.result


def good(withheld: int = 0, ok: int = 2, asked: int = 3) -> DarkwebResult:
    engines = [EngineReport(f"E{i}", "ok" if i < ok else "error", hits=2 if i < ok else 0,
                            error=None if i < ok else "HTTP 503") for i in range(asked)]
    hits = [Hit(ONION_A, "ShinyHunters leak site", "abcdefghij234567abcdefghij234567abcdefghij234567abcdefgh.onion",
                True, ("Ahmia", "Tor66")),
            Hit(ONION_B, "Another page", "zzzzzzzzzz234567zzzzzzzzzz234567zzzzzzzzzz234567zzzzzzzz.onion", True, ("Ahmia",))]
    return DarkwebResult(hits, withheld, engines, 4200, asked=asked)


DOWN = DarkwebResult([], 0, [EngineReport("E0", "error", error="ConnectError")], 90, asked=1)


@pytest.fixture(autouse=True)
def _fresh_cooldowns() -> None:
    pd._asked.clear()


@pytest.fixture
def on(db: Session) -> Session:
    ensure_sources(db)["darkweb"].is_enabled = True
    db.flush()
    return db


def after_cooldown(took_ms: int = 4200) -> float:
    """Seconds after the first search's start when a new one may run: the cooldown counts from when Tor
    finished (`good()` takes 4.2 s)."""
    return settings.darkweb_cooldown_seconds + took_ms / 1000 + 1


def ask(db: Session, q: str, tor: FakeTor, *, now: dt.datetime | None = None, refresh: bool = False):
    return pd.search_darkweb(db, q, user_id=None, refresh=refresh, now=now or at(), searcher=tor)


# --------------------------------------------------------------------- the switch
def test_it_is_off_until_an_admin_switches_it_on(db: Session):
    row = ensure_sources(db)["darkweb"]
    assert row.is_enabled is False and row.category == "darkweb"
    tor = FakeTor()
    out = ask(db, "ShinyHunters", tor)
    assert out.status == "off" and tor.asked == []
    assert pd.stored_view(db, "ShinyHunters").status == "off"


def test_reseeding_the_catalogue_does_not_undo_the_admins_switch(db: Session):
    from banteay.sources.catalogue import SPECS, register_sources

    ensure_sources(db)["darkweb"].is_enabled = True
    db.flush()
    register_sources(db, SPECS)
    assert ensure_sources(db)["darkweb"].is_enabled is True


# --------------------------------------------------------------------- database first
def test_the_first_search_asks_tor_and_stores_the_answer(on: Session):
    tor = FakeTor()
    out = ask(on, "ShinyHunters", tor)
    assert out.status == "fetched" and tor.asked == ["keyword:shinyhunters"]
    assert [h["url"] for h in out.hits] == [ONION_A, ONION_B]
    assert out.search["engines_ok"] == 2 and out.search["engines_asked"] == 3 and out.search["status"] == "partial"
    assert on.scalar(select(func.count()).select_from(DarkwebSearch)) == 1
    assert on.scalar(select(func.count()).select_from(DarkwebHit)) == 2


def test_a_fresh_search_is_served_without_asking_tor(on: Session):
    tor = FakeTor()
    ask(on, "ShinyHunters", tor)
    again = ask(on, "ShinyHunters", tor, now=at(3600))
    assert again.status == "served" and again.fresh and len(again.hits) == 2
    assert tor.asked == ["keyword:shinyhunters"]    # still the one


def test_the_query_is_matched_by_its_canonical_form(on: Session):
    tor = FakeTor()
    ask(on, "ShinyHunters", tor)
    assert ask(on, "  shinyhunters ", tor, now=at(60)).status == "served"
    assert len(tor.asked) == 1


def test_a_stale_search_is_asked_again(on: Session):
    tor = FakeTor()
    ask(on, "ShinyHunters", tor)
    later = at(settings.darkweb_cache_seconds + 10)
    assert pd.stored_view(on, "ShinyHunters", now=later).fresh is False     # shown, marked stale
    out = ask(on, "ShinyHunters", tor, now=later)
    assert out.status == "fetched" and len(tor.asked) == 2
    assert on.scalar(select(func.count()).select_from(DarkwebSearch)) == 2   # history of searches, not an overwrite


def test_search_again_forces_a_new_search_after_the_cooldown(on: Session):
    tor = FakeTor()
    ask(on, "ShinyHunters", tor)
    out = ask(on, "ShinyHunters", tor, now=at(5), refresh=True)
    assert out.status == "cooldown" and 0 < out.retry_after_seconds <= settings.darkweb_cooldown_seconds
    assert len(out.hits) == 2 and len(tor.asked) == 1                      # the stored hits are still shown
    assert ask(on, "ShinyHunters", tor, now=at(after_cooldown()), refresh=True).status == "fetched"
    assert len(tor.asked) == 2


# --------------------------------------------------------------------- failure is not an answer
def test_a_search_no_engine_answered_is_not_stored_and_is_cooled_down_too(on: Session):
    tor = FakeTor(DOWN)
    out = ask(on, "ShinyHunters", tor)
    assert out.status == "unreachable" and "nothing was stored" in out.message.lower()
    assert on.scalar(select(func.count()).select_from(DarkwebSearch)) == 0
    assert ask(on, "ShinyHunters", tor, now=at(10)).status == "cooldown"     # an unreachable proxy is not hammered
    assert len(tor.asked) == 1
    tor.result = good()
    assert ask(on, "ShinyHunters", tor, now=at(settings.darkweb_cooldown_seconds + 1)).status == "fetched"


def test_a_failed_refresh_keeps_showing_the_stored_hits(on: Session):
    tor = FakeTor()
    ask(on, "ShinyHunters", tor)
    tor.result = DOWN
    out = ask(on, "ShinyHunters", tor, now=at(after_cooldown()), refresh=True)
    assert out.status == "unreachable" and len(out.hits) == 2


def test_the_database_refuses_a_search_no_engine_answered(on: Session):
    from banteay.repository import record_search

    with pytest.raises(ValueError):
        record_search(on, query_text="x", query_key="keyword:x", query_type="keyword", node_id=None, user_id=None,
                      started_at=at(), duration_ms=1, engines_asked=1, engine_report=[{"name": "E", "status": "error"}],
                      hits=[], withheld=0)


# --------------------------------------------------------------------- what is stored, and where
def test_hits_are_never_observations(on: Session):
    ask(on, "facaai3.com", FakeTor())
    assert on.scalar(select(func.count()).select_from(SourceObservation)) == 0


def test_a_known_observable_links_to_its_node_and_a_keyword_does_not(on: Session):
    node_id, _ = upsert_indicator(on, detect("facaai3.com"))
    ask(on, "facaai3.com", FakeTor())
    ask(on, "ShinyHunters", FakeTor())
    rows = {s.query_key: s for s in on.scalars(select(DarkwebSearch)).all()}
    assert rows["domain:facaai3.com"].node_id == node_id and rows["keyword:shinyhunters"].node_id is None


def test_an_unknown_domain_is_searched_without_creating_a_node(on: Session):
    from banteay.db.models import Node

    before = on.scalar(select(func.count()).select_from(Node))
    ask(on, "never-seen-zz9.com", FakeTor())
    assert on.scalar(select(func.count()).select_from(Node)) == before


def test_what_the_filter_withheld_is_counted_with_the_search(on: Session):
    out = ask(on, "ShinyHunters", FakeTor(good(withheld=3)))
    assert out.search["hits_withheld"] == 3 and out.search["hit_count"] == 2


def test_old_searches_are_pruned_when_a_new_one_is_stored(on: Session):
    from banteay.repository.darkweb import RETENTION_DAYS

    ask(on, "ShinyHunters", FakeTor(), now=at())
    ask(on, "lockbit", FakeTor(), now=at(RETENTION_DAYS * 86400 + 3600))
    keys = {s.query_key for s in on.scalars(select(DarkwebSearch)).all()}
    assert keys == {"keyword:lockbit"}
    assert on.scalar(select(func.count()).select_from(DarkwebHit)) == 2     # the old hits went with their search


# --------------------------------------------------------------------- what is never sent
@pytest.mark.parametrize("q", ["8.8.8.8", "10.0.0.5", "intranet.local", "CVE-2024-1234", "ab",
                               "00ef65d6480a793cfcd2a357edd2b738e3c4fe8b5d44b53effc2888b890ea965"])
def test_an_ip_a_hash_an_internal_name_or_an_id_is_refused_before_tor(on: Session, q: str):
    tor = FakeTor()
    out = ask(on, q, tor)
    assert out.status == "unsupported" and out.message and tor.asked == []
    assert pd.stored_view(on, q).status == "unsupported"


# --------------------------------------------------------------------- the integrity check
def test_the_integrity_check_passes_for_stored_searches_and_catches_a_wrong_count(on: Session):
    from sqlalchemy import text

    from banteay.validation.checks import run_checks

    ask(on, "ShinyHunters", FakeTor())
    assert [r.violations for r in run_checks(on, only="darkweb_search_counts_match")] == [0]
    on.execute(text("UPDATE darkweb_searches SET hit_count = hit_count + 5"))
    (bad,) = run_checks(on, only="darkweb_search_counts_match")
    assert bad.violations == 1 and bad.check.severity == "error"
    on.execute(text("UPDATE darkweb_searches SET hit_count = hit_count - 5"))
    on.execute(text("UPDATE darkweb_hits SET url = 'javascript:alert(1)' WHERE position = 0"))
    assert run_checks(on, only="darkweb_search_counts_match")[0].violations == 1


# --------------------------------------------------------------------- a filter tightened after storing
def stored_with_a_bad_hit(db: Session):
    """A search stored by an older, looser filter: one fine link and one the current filter withholds."""
    bad = Hit("http://qqqqqqqqqq234567qqqqqqqqqq234567qqqqqqqqqq234567qqqqqqqq.onion", "BEST CP PLATFORM", "q.onion", True, ("Ahmia",))
    result = good()
    result = DarkwebResult([*result.hits, bad], 0, result.engines, 100, asked=3)
    return ask(db, "ShinyHunters", FakeTor(result))


def test_a_stored_hit_the_current_filter_withholds_is_not_shown(on: Session):
    stored_with_a_bad_hit(on)
    out = pd.stored_view(on, "ShinyHunters", now=at(60))
    assert [h["title"] for h in out.hits] == ["ShinyHunters leak site", "Another page"]


def test_purge_removes_such_hits_and_keeps_the_counts_true(on: Session):
    from banteay.validation.checks import run_checks

    stored_with_a_bad_hit(on)
    assert on.scalar(select(func.count()).select_from(DarkwebHit)) == 3
    assert pd.refilter_stored(on) == 1
    assert pd.refilter_stored(on) == 0                                       # nothing left to remove
    row = on.scalars(select(DarkwebSearch)).one()
    assert (row.hit_count, row.hits_withheld) == (2, 1)
    assert [r.violations for r in run_checks(on, only="darkweb_search_counts_match")] == [0]


@pytest.mark.parametrize("q", ["cocaine", "best cp", "porn", "buy guns"])
def test_a_query_the_filter_withholds_is_never_sent(on: Session, q: str):
    tor = FakeTor()
    out = ask(on, q, tor)
    assert out.status == "unsupported" and "content filter" in out.message and tor.asked == []


def test_stored_menu_links_are_not_shown_and_the_purge_removes_them(on: Session):
    from banteay.validation.checks import run_checks

    menu = Hit("http://amndir7jfxnt5glt2tsevwjlnwdvknttxygubw27ulq5c433en75piyd.onion/?cat=1", "Marketplaces",
               "amndir.onion", True, ("Torgol",))
    base = good()
    ask(on, "ShinyHunters", FakeTor(DarkwebResult([*base.hits, menu], 0, base.engines, 100, asked=3)))
    shown = [h["title"] for h in pd.stored_view(on, "ShinyHunters", now=at(60)).hits]
    assert "Marketplaces" not in shown and len(shown) == 2
    assert pd.refilter_stored(on) == 1
    row = on.scalars(select(DarkwebSearch)).one()
    assert (row.hit_count, row.hits_withheld) == (2, 0)      # a menu link was never a result: not "withheld"
    assert [r.violations for r in run_checks(on, only="darkweb_search_counts_match")] == [0]


def test_two_requests_for_the_same_query_at_once_ask_tor_once(monkeypatch):
    """Found in review (2026-10-24): the cooldown was checked outside the lock and claimed inside it, so two
    requests arriving together both saw "not asked yet" and both sent the query. The cooldown check is made
    slow here to hold that window open; no database is needed (gate and stored row are stubbed)."""
    import threading
    import time

    monkeypatch.setattr(pd, "_gate", lambda session, q: (detect(q), None))
    monkeypatch.setattr(pd, "latest_search", lambda session, key: None)
    real = pd._cooldown_left

    def slow(*args):
        left = real(*args)
        time.sleep(0.2)    # after reading the cooldown, before claiming it: the window a second request fell into
        return left

    monkeypatch.setattr(pd, "_cooldown_left", slow)
    tor = FakeTor(DOWN)        # not answered: nothing is stored, so no session is touched
    outcomes: list[str] = []
    threads = [threading.Thread(target=lambda: outcomes.append(
        pd.search_darkweb(None, "ShinyHunters", user_id=None, now=at(), searcher=tor).status)) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert tor.asked == ["keyword:shinyhunters"]
    assert sorted(outcomes) == ["cooldown", "unreachable"]



# --------------------------------------------------------------------- descriptions, matches, engine health (ADR 0047)
def test_the_description_is_stored_and_each_hit_says_whether_it_mentions_the_query(on: Session):
    hits = [Hit("http://a1.onion", "Hosting", "a1.onion", True, ("Ahmia",), "cheap hosting for anyone"),
            Hit("http://a2.onion", "Data leak blog", "a2.onion", True, ("Ahmia", "Torland"), "files from facaai3.com posted")]
    result = DarkwebResult(hits, 0, [EngineReport("Ahmia", "ok", hits=2, ads=1), EngineReport("Torland", "ok", hits=1)], 50, asked=2)
    out = ask(on, "facaai3.com", FakeTor(result))
    assert [(h["url"], h["match"]) for h in out.hits] == [("http://a2.onion", "exact"), ("http://a1.onion", "none")]
    assert out.hits[0]["snippet"] == "files from facaai3.com posted" and out.hits[0]["agreement"] == 2
    assert out.search["mentions"] == 1 and "1 of 2 links mention it" in out.message
    stored = on.scalars(select(DarkwebHit).order_by(DarkwebHit.position)).all()
    assert [h.snippet for h in stored] == ["cheap hosting for anyone", "files from facaai3.com posted"]


def test_engine_health_summarises_the_stored_searches_engine_reports(on: Session):
    first = DarkwebResult(good().hits, 0, [EngineReport("Ahmia", "ok", hits=2, latency_ms=4000, ads=0),
                                           EngineReport("Excavator", "timeout", latency_ms=40000, error="no answer within 40s"),
                                           EngineReport("Tor66", "ok", hits=0, latency_ms=9000, layout=False)], 100, asked=3)
    ask(on, "ShinyHunters", FakeTor(first), now=at())
    second = DarkwebResult(good().hits, 0, [EngineReport("Ahmia", "ok", hits=3, latency_ms=6000, ads=2),
                                            EngineReport("Excavator", "ok", hits=1, latency_ms=8000)], 100, asked=2)
    ask(on, "lockbit", FakeTor(second), now=at(60))
    rows = {r["name"]: r for r in pd.engine_health(on, days=7, now=at(120))}
    assert (rows["Ahmia"]["searches"], rows["Ahmia"]["answered"], rows["Ahmia"]["links"], rows["Ahmia"]["ads"]) == (2, 2, 5, 2)
    assert rows["Ahmia"]["median_ms"] == 6000
    assert (rows["Excavator"]["timeouts"], rows["Excavator"]["answered"]) == (1, 1)
    assert rows["Excavator"]["last_error"] == "no answer within 40s"
    assert rows["Tor66"]["unreadable"] == 1 and rows["Tor66"]["with_links"] == 0
    assert rows["OSS"]["active"] is False and rows["OSS"]["inactive_reason"]
    assert rows["Ahmia-clearnet"]["same_index_as"] == "Ahmia"
    assert pd.engine_health(on, days=1, now=at(3 * 86400))[0]["searches"] == 0    # outside the window


def test_the_cooldown_runs_from_when_tor_finished_not_from_when_it_was_asked(on: Session):
    """A search that took 100 s left only 20 s of a 120 s cooldown, measured from its start (found end-to-end)."""
    slow = DarkwebResult(good().hits, 0, good().engines, 100_000, asked=3)
    tor = FakeTor(slow)
    ask(on, "ShinyHunters", tor)
    out = ask(on, "ShinyHunters", tor, now=at(110), refresh=True)       # 10 s after Tor finished
    assert out.status == "cooldown" and out.retry_after_seconds == settings.darkweb_cooldown_seconds - 10
    assert ask(on, "ShinyHunters", tor, now=at(100 + settings.darkweb_cooldown_seconds + 1), refresh=True).status == "fetched"
