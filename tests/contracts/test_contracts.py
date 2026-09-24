"""Contract tests - what a source is allowed to hand us.

No database, no network. These run in milliseconds and are the tier that
catches "the source changed its response shape" before anything reaches the
repository.

Two halves:
  1. The contract rejects malformed payloads, and rejects them for the right
     reason.
  2. Recorded/constructed source payloads (tests/fixtures/golden) still
     parse - so a change to a parser is caught against a fixed sample rather
     than against whatever the live API happens to return today.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from banteay.indicators import IocType
from banteay.validation import (
    ContractError,
    DomainFactsContract,
    FileFactsContract,
    IpFactsContract,
    validate_feed_item,
    validate_observation,
)

pytestmark = pytest.mark.contract

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "golden"


def _golden(name: str) -> dict[str, Any]:
    return json.loads((GOLDEN / name).read_text(encoding="utf-8"))


# ------------------------------------------------------- a valid observation
def test_a_well_formed_observation_passes() -> None:
    observation = validate_observation(
        "virustotal",
        {
            "status": "ok",
            "verdict": "malicious",
            "score": 92,
            "summary": "12/74 engines flag this address",
            "facts": {"asn": 64496, "country": "us", "as_owner": "EXAMPLE-AS"},
            "is_live": True,
            "latency_ms": 310,
        },
        IocType.IPV4,
    )
    assert observation.score == 92
    assert observation.source == "virustotal"


# -------------------------------------------- the rules that catch real bugs
def test_a_source_that_did_not_answer_cannot_carry_a_verdict() -> None:
    """The single most consequential rule in the file.

    A source that errored has no opinion. If an error row carries
    verdict='benign' it is counted in the aggregate, and "we could not check
    this" silently becomes "this is clean" - an unchecked indicator
    presented to an analyst as cleared.
    """
    with pytest.raises(ContractError, match="cannot carry a verdict"):
        validate_observation(
            "virustotal", {"status": "error", "verdict": "benign"}, IocType.IPV4
        )


def test_rate_limited_is_not_an_opinion_either() -> None:
    with pytest.raises(ContractError):
        validate_observation(
            "virustotal", {"status": "rate_limited", "score": 0}, IocType.IPV4
        )


def test_not_found_cannot_be_malicious() -> None:
    with pytest.raises(ContractError):
        validate_observation(
            "virustotal",
            {"status": "not_found", "verdict": "malicious", "summary": "x"},
            IocType.IPV4,
        )


def test_an_ok_answer_must_explain_itself() -> None:
    """A verdict with no summary cannot be shown to an analyst."""
    with pytest.raises(ContractError, match="summary"):
        validate_observation(
            "virustotal", {"status": "ok", "verdict": "malicious", "score": 90}, IocType.IPV4
        )


def test_a_live_answer_must_have_measured_its_latency() -> None:
    """is_live=True with no latency means no request was actually made.

    In the previous build the adapter error path always reported
    live=False/latency=0 regardless, so 'tried and was rejected' could not
    be told apart from 'never attempted'.
    """
    with pytest.raises(ContractError, match="latency"):
        validate_observation(
            "virustotal",
            {"status": "ok", "verdict": "benign", "summary": "clean", "is_live": True},
            IocType.IPV4,
        )


@pytest.mark.parametrize("score", [-1, 101, 1000])
def test_scores_outside_0_100_are_refused(score: int) -> None:
    with pytest.raises(ContractError):
        validate_observation(
            "virustotal",
            {"status": "ok", "verdict": "malicious", "score": score, "summary": "x"},
            IocType.IPV4,
        )


def test_an_unknown_top_level_key_is_refused() -> None:
    """extra='forbid'. An unexpected key means either the source changed
    shape or an adapter is writing a field nobody reads - both worth a loud
    failure here rather than silence in production."""
    with pytest.raises(ContractError):
        validate_observation(
            "virustotal",
            {"status": "ok", "verdict": "benign", "summary": "x", "confidence_level": "high"},
            IocType.IPV4,
        )


def test_facts_are_refused_for_a_type_with_no_fact_table() -> None:
    with pytest.raises(ContractError, match="no fact table"):
        validate_observation(
            "virustotal",
            {"status": "ok", "verdict": "benign", "summary": "x", "facts": {"asn": 1}},
            IocType.URL,
        )


# --------------------------------------------------------- fact validation
def test_country_codes_are_normalised_to_uppercase() -> None:
    """Sources disagree ('us' vs 'US'), and two spellings of one country
    make every country filter wrong."""
    assert IpFactsContract.model_validate({"country": "us"}).country == "US"


def test_an_invalid_country_code_is_refused() -> None:
    with pytest.raises(ValidationError):
        IpFactsContract.model_validate({"country": "USA"})


def test_a_malformed_network_is_refused() -> None:
    with pytest.raises(ValidationError):
        IpFactsContract.model_validate({"network": "203.0.113.0/99"})


def test_a_network_is_canonicalised() -> None:
    assert IpFactsContract.model_validate({"network": "203.0.113.44/24"}).network == \
           "203.0.113.0/24"


def test_hashes_are_lowercased_and_length_checked() -> None:
    contract = FileFactsContract.model_validate(
        {"md5": "D41D8CD98F00B204E9800998ECF8427E"}
    )
    assert contract.md5 == "d41d8cd98f00b204e9800998ecf8427e"

    with pytest.raises(ValidationError):
        FileFactsContract.model_validate({"md5": "tooshort"})


def test_a_domain_cannot_expire_before_it_was_registered() -> None:
    with pytest.raises(ValidationError):
        DomainFactsContract.model_validate(
            {"registered_at": "2026-01-01T00:00:00Z", "expires_at": "2020-01-01T00:00:00Z"}
        )


def test_a_registration_date_in_the_future_is_refused() -> None:
    """A wrongly-parsed date sorts above every genuine item forever."""
    with pytest.raises(ValidationError):
        DomainFactsContract.model_validate({"registered_at": "2099-01-01T00:00:00Z"})


# ------------------------------------------------------------- feed items
def test_a_feed_indicator_must_carry_a_value() -> None:
    with pytest.raises(ContractError, match="payload\\['value'\\]"):
        validate_feed_item("urlhaus", {"kind": "indicator", "title": "x", "payload": {}})


def test_a_feed_report_must_carry_a_url() -> None:
    """The URL is the deduplication key for a report; without one every
    re-ingest creates a duplicate."""
    with pytest.raises(ContractError, match="url"):
        validate_feed_item("cisa", {"kind": "report", "title": "Advisory"})


def test_a_future_publication_date_is_dropped_and_the_item_kept() -> None:
    # Was a refusal; that lost the whole report over one bad field (RSS defect R6, 2026-09-24).
    item = validate_feed_item(
        "cisa",
        {
            "kind": "report",
            "title": "Advisory",
            "url": "https://example.org/a",
            "published_at": "2099-01-01T00:00:00Z",
        },
    )
    assert item.published_at is None and item.title == "Advisory"


def test_a_report_url_that_is_not_absolute_http_is_refused() -> None:
    with pytest.raises(ContractError, match="absolute http"):
        validate_feed_item("cisa", {"kind": "report", "title": "Advisory", "url": "javascript:alert(1)"})


# ------------------------------------------------- golden files still parse
def test_every_golden_file_declares_its_provenance() -> None:
    """A constructed fixture must never be mistaken for evidence of what a
    live API returns - see tests/fixtures/golden/README.md for why that
    distinction cost real debugging time once already."""
    files = sorted(GOLDEN.glob("*.json"))
    assert files, "no golden files found"
    for path in files:
        meta = json.loads(path.read_text(encoding="utf-8")).get("_meta", {})
        assert meta.get("kind") in ("recorded", "constructed"), path.name
        assert meta.get("source"), path.name


def test_virustotal_golden_maps_onto_the_contract() -> None:
    """The shape of the adapter that will be written in layer 3, asserted
    now against a fixed sample."""
    attributes = _golden("virustotal_ip_203.0.113.44.json")["data"]["attributes"]
    stats = attributes["last_analysis_stats"]
    total = sum(stats.values())

    observation = validate_observation(
        "virustotal",
        {
            "status": "ok",
            "verdict": "malicious",
            "score": round((stats["malicious"] + 0.5 * stats["suspicious"]) / total * 100),
            "summary": f"{stats['malicious']}/{total} engines flag this address",
            "facts": {
                "asn": attributes["asn"],
                "as_owner": attributes["as_owner"],
                "network": attributes["network"],
                "country": attributes["country"],
                "continent": attributes["continent"],
                "rir": attributes["regional_internet_registry"],
            },
            "is_live": True,
            "latency_ms": 244,
        },
        IocType.IPV4,
    )
    assert observation.facts["asn"] == 64496


def test_abuseipdb_golden_maps_onto_the_contract() -> None:
    data = _golden("abuseipdb_ip_203.0.113.44.json")["data"]
    observation = validate_observation(
        "abuseipdb",
        {
            "status": "ok",
            "verdict": "suspicious",
            "score": data["abuseConfidenceScore"],
            "summary": f"{data['totalReports']} reports from "
                       f"{data['numDistinctUsers']} distinct sources",
            "facts": {
                "country": data["countryCode"],
                "usage_type": data["usageType"],
                "isp": data["isp"],
                "hostnames": data["hostnames"],
                "abuse_reports": data["totalReports"],
            },
            "is_live": True,
            "latency_ms": 180,
        },
        IocType.IPV4,
    )
    assert observation.facts["abuse_reports"] == 128


def test_urlhaus_golden_dates_need_the_abusech_suffix_stripped() -> None:
    """abuse.ch appends a literal ' UTC' that fromisoformat rejects. The
    fixture keeps the real format precisely so this stays tested."""
    import datetime as dt

    entries = _golden("urlhaus_feed_recent.json")["urls"]
    raw_date = entries[0]["date_added"]
    assert raw_date.endswith(" UTC")

    parsed = dt.datetime.fromisoformat(raw_date[:-4]).replace(tzinfo=dt.UTC)
    item = validate_feed_item(
        "urlhaus",
        {
            "kind": "indicator",
            "title": f"URLhaus {entries[0]['threat']}",
            "url": entries[0]["urlhaus_reference"],
            "published_at": parsed,
            "summary": "malware distribution URL",
            "payload": {"value": entries[0]["url"], "url_status": entries[0]["url_status"]},
        },
    )
    assert item.payload["value"].startswith("http://203.0.113.77/")
