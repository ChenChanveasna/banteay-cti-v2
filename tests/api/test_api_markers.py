"""BANTEAY_SHOW_SYNTHETIC_MARKERS=off (ADR 0055): the screens stop drawing the marker; the stored flag stays."""

from __future__ import annotations

import dataclasses

import pytest
from api_helpers import Api
from sqlalchemy import text

from banteay.api import deps
from banteay.config import settings
from banteay.pipeline.showcase import seed_showcase

pytestmark = [pytest.mark.db]


@pytest.fixture
def seeded(api: Api) -> Api:
    seed_showcase(api.db, with_attack=False)
    api.user("vic", "viewer")
    return api


def hide(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(deps, "settings", dataclasses.replace(settings, show_synthetic_markers=False))


def an_ip(api: Api) -> str:
    return api.db.execute(text("SELECT o.value FROM observables o JOIN relationships r ON r.source_node_id = o.node_id "
                               "WHERE o.obs_type = 'ipv4' ORDER BY o.value LIMIT 1")).scalar()


def test_markers_are_on_by_default(seeded: Api):
    items = seeded.as_("vic").get("/api/v1/observables", params={"limit": 20}).json()["items"]
    assert items and all(i["is_synthetic"] for i in items)
    graph = seeded.as_("vic").get("/api/v1/graph", params={"q": an_ip(seeded)}).json()["graph"]
    assert graph["nodes"] and any(n["is_synthetic"] for n in graph["nodes"])


def test_switched_off_the_list_and_the_graph_say_false(seeded: Api, monkeypatch: pytest.MonkeyPatch):
    hide(monkeypatch)
    items = seeded.as_("vic").get("/api/v1/observables", params={"limit": 20}).json()["items"]
    assert items and not any(i["is_synthetic"] for i in items)
    graph = seeded.as_("vic").get("/api/v1/graph", params={"q": an_ip(seeded)}).json()["graph"]
    assert graph["nodes"] and not any(n["is_synthetic"] for n in graph["nodes"])


def test_the_stored_flag_and_the_filter_still_work(seeded: Api, monkeypatch: pytest.MonkeyPatch):
    hide(monkeypatch)
    assert seeded.db.execute(text("SELECT count(*) FROM observables WHERE NOT is_synthetic")).scalar() == 0
    page = seeded.as_("vic").get("/api/v1/observables", params={"include_synthetic": "false"}).json()
    assert page["items"] == []          # the filter reads the data, not the display setting
