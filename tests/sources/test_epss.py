"""EPSS adapter: parsing, batching and hostile input - offline, against the real recording."""

from __future__ import annotations

import datetime as dt
import random

import httpx
import pytest
from adapter_helpers import Recorder, golden, replying
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from test_feed_adapters import mutate_json, well_formed

from banteay.sources import EpssAdapter
from banteay.sources.epss import MAX_IDS_PER_REQUEST, MAX_PARAM_CHARS, batches, parse_scores
from banteay.validation.contracts import CveFactsContract, FeedItem

pytestmark = pytest.mark.contract

RECORDING = "epss_scores_kev4_xz_unknown.json"
ASKED = ["CVE-2026-53266", "CVE-2025-39964", "CVE-2025-39682", "CVE-2021-44228", "CVE-2024-3094", "CVE-2099-99999"]


def by_cve(items: list[FeedItem]) -> dict[str, dict]:
    return {i.payload["cve_id"]: i.payload["facts"] for i in items}


# ================================================================== parsing the real answer
def test_the_real_answer_scores_every_known_cve_and_leaves_out_the_unknown_one():
    items, skipped = parse_scores(golden(RECORDING))
    facts = by_cve(items)
    assert skipped == 0
    assert sorted(facts) == sorted(ASKED[:5]), "CVE-2099-99999 does not exist: EPSS leaves it out"
    assert facts["CVE-2021-44228"] == {"epss_score": 0.99999, "epss_percentile": 1.0, "epss_date": dt.date(2026, 10, 8)}
    assert facts["CVE-2024-3094"]["epss_score"] == pytest.approx(0.85974)


def test_a_kev_entry_can_have_a_low_epss_and_the_adapter_does_not_hide_it():
    """CVE-2025-39964 is in KEV (exploited) yet EPSS gives it 1.3 %. Both are kept as they are."""
    facts = by_cve(parse_scores(golden(RECORDING))[0])["CVE-2025-39964"]
    assert facts["epss_score"] == pytest.approx(0.01276) and facts["epss_percentile"] == pytest.approx(0.69069)


def test_items_carry_only_epss_facts_so_they_cannot_overwrite_nvd_or_kev_fields():
    for item in parse_scores(golden(RECORDING))[0]:
        assert set(item.payload["facts"]) == {"epss_score", "epss_percentile", "epss_date"}
        assert item.kind == "vulnerability" and item.url.startswith("https://api.first.org/")


@pytest.mark.parametrize("row", [
    {"cve": "CVE-2021-44228", "epss": "abc", "percentile": "0.5", "date": "2026-10-08"},
    {"cve": "CVE-2021-44228", "epss": "1.5", "percentile": "0.5", "date": "2026-10-08"},
    {"cve": "CVE-2021-44228", "epss": "-0.1", "percentile": "0.5", "date": "2026-10-08"},
    {"cve": "CVE-2021-44228", "epss": "0.5", "percentile": None, "date": "2026-10-08"},
    {"cve": "CVE-2021-44228", "epss": "0.5", "percentile": "0.5", "date": "yesterday"},
    {"cve": "CVE-2021-44228", "epss": "0.5", "percentile": "0.5", "date": "2099-01-01"},
    {"cve": "not-a-cve", "epss": "0.5", "percentile": "0.5", "date": "2026-10-08"},
    {"cve": "CVE-2021-44228", "epss": "nan", "percentile": "0.5", "date": "2026-10-08"},
    "a string, not a row",
])
def test_a_malformed_row_is_skipped_and_counted_and_the_good_row_survives(row):
    good = {"cve": "CVE-2024-3094", "epss": "0.85974", "percentile": "0.99726", "date": "2026-10-08"}
    items, skipped = parse_scores({"status": "OK", "data": [row, good]})
    assert skipped == 1 and [i.payload["cve_id"] for i in items] == ["CVE-2024-3094"]


@pytest.mark.parametrize("body", [{"status": "error", "data": []}, {"data": []}, {"status": "OK"}, [], "x"])
def test_something_that_is_not_an_epss_answer_raises_so_the_adapter_reports_error(body):
    with pytest.raises(ValueError):
        parse_scores(body)


# ================================================================== batching
def test_batches_canonicalise_dedupe_and_drop_what_is_not_a_cve():
    assert batches(["cve-2021-44228", "CVE-2021-44228", " CVE-2024-3094 ", "8.8.8.8", "", "CVE-1-1"]) == [
        ["CVE-2021-44228", "CVE-2024-3094"]]
    assert batches([]) == []


def test_batches_stay_under_the_count_and_the_measured_length_cliff():
    """Over ~2,000 characters the real API answers `total: 0` with status 200 (measured), which
    would read as "none of these CVEs is scored". Every batch must stay well under it."""
    ids = [f"CVE-2024-{n:07d}" for n in range(1, 1001)]           # the longest ids layer 0 accepts
    groups = batches(ids)
    assert [c for g in groups for c in g] == ids, "every id once, in order"
    assert all(len(g) <= MAX_IDS_PER_REQUEST for g in groups)
    assert all(len(",".join(g)) <= MAX_PARAM_CHARS < 1989 for g in groups)


def test_fetch_sends_the_list_and_always_sends_limit():
    """The default `limit` is 100 (measured: 101 ids gave 100 rows); sending it keeps that from cutting a batch."""
    net = replying(200, golden(RECORDING))
    batch = EpssAdapter(net.client).fetch_scores(ASKED)
    (request,) = net.requests
    assert request.url.params["cve"] == ",".join(ASKED) and request.url.params["limit"] == "6"
    assert batch.status == "ok" and batch.total == 5 and batch.is_live and batch.body
    assert batch.summary == "EPSS scored 5 of 6 CVEs."


def test_a_row_for_a_cve_that_was_not_asked_about_is_dropped():
    net = replying(200, golden(RECORDING))
    batch = EpssAdapter(net.client).fetch_scores(["CVE-2021-44228"])
    assert [i.payload["cve_id"] for i in batch.items] == ["CVE-2021-44228"]


def test_collect_makes_one_request_per_batch_lazily_and_none_without_ids():
    net = Recorder(lambda _: httpx.Response(200, json={"status": "OK", "data": []}))
    adapter = EpssAdapter(net.client)
    assert list(adapter.collect(cve_ids=[])) == [] and net.requests == []
    ids = [f"CVE-2023-{n:05d}" for n in range(10000, 10250)]
    pages = adapter.collect(cve_ids=ids)
    next(pages)
    assert len(net.requests) == 1, "the next batch is fetched only when asked for"
    assert len(list(pages)) == 2 and len(net.requests) == 3
    assert len(list(adapter.collect(cve_ids=ids, limit=120))) == 2


# ================================================================== failures carry nothing
@pytest.mark.parametrize("status, expected", [(429, "rate_limited"), (500, "error"), (503, "error"), (404, "not_found")])
def test_a_failed_request_is_a_non_answer_with_no_items(status, expected):
    batch = EpssAdapter(replying(status, {"message": "nope"}).client).fetch_scores(ASKED)
    well_formed(batch)
    assert batch.items == [] and batch.status != "ok"


def test_a_200_that_is_not_json_is_an_error_not_an_empty_answer():
    batch = EpssAdapter(replying(200, "<html>maintenance</html>").client).fetch_scores(ASKED)
    assert batch.status == "error" and batch.items == [] and "could not be understood" in batch.summary


def test_nothing_to_score_makes_no_request():
    net = replying(200, golden(RECORDING))
    assert EpssAdapter(net.client).fetch_scores(["8.8.8.8"]).status == "unsupported" and net.requests == []


# ================================================================== the contract
@pytest.mark.parametrize("facts", [{"epss_score": 1.01}, {"epss_score": -0.01}, {"epss_percentile": 2},
                                   {"epss_date": dt.date(2099, 1, 1)}])
def test_the_contract_rejects_impossible_epss_values(facts):
    with pytest.raises(ValueError):
        CveFactsContract.model_validate(facts)


# ================================================================== corruption fuzz
FUZZ = settings(max_examples=250, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))


@FUZZ
@given(st.randoms(use_true_random=False), st.integers(1, 8))
def test_corrupted_epss_never_raises(rnd: random.Random, n: int):
    body = mutate_json(golden(RECORDING), rnd, n)
    batch = EpssAdapter(replying(200, body).client).fetch_scores(ASKED)
    well_formed(batch)
    for item in batch.items:
        assert item.payload["cve_id"] in ASKED
        CveFactsContract.model_validate(item.payload["facts"])
