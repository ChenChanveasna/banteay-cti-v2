"""Contract behaviour under hostile input. Found by fuzzing on 2026-09-20.

Three defects lived here:
  * `validate_observation` validated the facts and then returned the caller's
    ORIGINAL dict, discarding every normalisation the contract performs;
  * NUL bytes and NaN passed the contract and then crashed the database write;
  * a list longer than its cap (an IP with 500 co-hosted domains) raised
    `ContractError`, throwing away the whole observation, verdict included.
"""

from __future__ import annotations

import contextlib
import datetime as dt
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.indicators import IocType
from banteay.validation.contracts import ContractError, validate_feed_item, validate_observation

pytestmark = [pytest.mark.contract, pytest.mark.fuzz]

FUZZ = settings(max_examples=400, deadline=None, derandomize=True,
                suppress_health_check=list(HealthCheck))
OK = {"status": "ok", "verdict": "malicious", "score": 90, "summary": "14 engines flagged it"}


def _validate(ioc_type: IocType, **extra: Any):
    return validate_observation("virustotal", {**OK, **extra}, ioc_type)


# --------------------------------------------- normalisation reaches the caller
def test_facts_come_back_normalised_not_as_the_caller_sent_them() -> None:
    facts = _validate(IocType.IPV4, facts={"country": "hk", "network": "154.23.182.117/22"}).facts
    assert facts["country"] == "HK"
    assert facts["network"] == "154.23.180.0/22"


def test_uppercase_hash_is_lowercased_on_the_way_out() -> None:
    upper = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
    assert _validate(IocType.SHA256, facts={"sha256": upper}).facts["sha256"] == upper.lower()


def test_normalised_facts_keep_only_what_the_source_supplied() -> None:
    facts = _validate(IocType.IPV4, facts={"country": "HK"}).facts
    assert facts == {"country": "HK"}, "defaults must not be invented and merged over real data"


# ---------------------------------------------- untrusted data is repaired
def test_nul_bytes_are_removed_everywhere() -> None:
    o = _validate(IocType.DOMAIN, summary="bad\x00name", evidence={"names": ["ev\x00il.exe"]},
                  raw={"k\x00": "a\x00b"})
    assert o.summary == "badname"
    assert o.evidence == {"names": ["evil.exe"]}
    assert o.raw == {"k": "ab"}


def test_nan_and_infinity_become_null() -> None:
    o = _validate(IocType.DOMAIN, evidence={"a": float("nan"), "b": float("inf"), "c": 1.5})
    assert o.evidence == {"a": None, "b": None, "c": 1.5}


def test_datetimes_sets_and_lone_surrogates_become_json_safe() -> None:
    when = dt.datetime(2026, 9, 20, 12, 0, tzinfo=dt.UTC)
    o = _validate(IocType.DOMAIN, evidence={"when": when, "tags": {"b", "a"}, "s": "x\ud800y"})
    assert o.evidence["when"] == when.isoformat()
    assert o.evidence["tags"] == ["a", "b"]
    assert "\ud800" not in o.evidence["s"]


# -------------------------------------------------- lists are capped, not fatal
def test_ip_with_hundreds_of_hostnames_keeps_its_verdict() -> None:
    hostnames = [f"d{i}.example.net" for i in range(500)]
    observation = _validate(IocType.IPV4, facts={"hostnames": hostnames})
    assert observation.verdict == "malicious"
    assert observation.facts["hostnames"] == hostnames[:64]


@pytest.mark.parametrize("field, cap", [("nameservers", 32), ("resolved_ips", 64), ("categories", 32)])
def test_domain_list_caps(field: str, cap: int) -> None:
    values = [f"v{i}.example.com" for i in range(cap * 3)]
    assert len(_validate(IocType.DOMAIN, facts={field: values}).facts[field]) == cap


# ---------------------------------- only ContractError may ever escape
JUNK = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=20),
    lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=8), inner, max_size=4),
    max_leaves=12,
)
PAYLOAD = st.fixed_dictionaries({}, optional={
    "status": st.sampled_from(["ok", "not_found", "no_key", "unsupported", "rate_limited",
                               "error", "bogus", None, 3]),
    "verdict": st.sampled_from(["unknown", "benign", "suspicious", "malicious", "bogus", None]),
    "score": JUNK, "summary": JUNK, "facts": JUNK, "evidence": JUNK, "raw": JUNK,
    "is_live": JUNK, "latency_ms": JUNK, "http_status": JUNK, "evidence_url": JUNK,
})


@FUZZ
@given(PAYLOAD, st.sampled_from(list(IocType)))
def test_only_contract_error_escapes_validate_observation(payload: dict, ioc_type: IocType) -> None:
    with contextlib.suppress(ContractError):
        validate_observation("virustotal", payload, ioc_type)


@FUZZ
@given(st.dictionaries(st.text(max_size=8), JUNK, max_size=6))
def test_only_contract_error_escapes_validate_feed_item(payload: dict) -> None:
    with contextlib.suppress(ContractError):
        validate_feed_item("feed", payload)


@FUZZ
@given(st.sampled_from(["ok", "not_found"]), st.sampled_from(["benign", "suspicious", "malicious"]),
       st.integers(0, 100))
def test_a_non_answer_can_never_carry_a_verdict(status: str, verdict: str, score: int) -> None:
    for non_answer in ("error", "rate_limited", "unsupported", "no_key"):
        with pytest.raises(ContractError):
            validate_observation("s", {"status": non_answer, "verdict": verdict, "score": score},
                                 IocType.DOMAIN)
