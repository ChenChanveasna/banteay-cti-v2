"""Hostile and random input for the TLP rules (ADR 0031).

Properties that must hold for ANY input, not only the cases thought of:
* `pulse_tlp` never raises on any pulse shape, and never answers LESS restricted than a label it was
  given (white = clear; an unknown label counts as amber, so it can only make the answer stricter);
* the OTX answer carries exactly that TLP, whatever else the pulses contain;
* in the database, after ANY sequence of writes, an indicator's TLP is the most restricted one ever
  written: no later write lowers it.
"""

from __future__ import annotations

import itertools

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.indicators import detect
from banteay.repository.graph import upsert_observable
from banteay.sources.otx import parse_general, pulse_tlp
from banteay.validation.contracts import TLP_ORDER

pytestmark = [pytest.mark.fuzz]

KNOWN = ["white", "clear", "green", "amber", "amber+strict", "red"]
label = st.one_of(
    st.sampled_from(KNOWN),
    st.sampled_from(KNOWN).map(lambda t: f" {t.upper()} "),          # case and padding
    st.text(max_size=20),                                              # anything at all
    st.none(), st.integers(), st.booleans(), st.lists(st.text(max_size=5), max_size=2),
)
pulse = st.one_of(st.fixed_dictionaries({"TLP": label}, optional={"name": st.text(max_size=20), "id": st.text(max_size=8)}),
                  st.none(), st.integers(), st.text(max_size=10), st.lists(st.integers(), max_size=2))


def level(t: str) -> int:
    return TLP_ORDER.index(t)


def floor_of(raw: object) -> int:
    """The least restricted answer a pulse with this label allows."""
    t = str(raw or "").strip().lower()      # None, 0, False, [] and blanks are "no label"
    if not t:
        return 0
    t = "clear" if t == "white" else t
    return level(t) if t in TLP_ORDER else level("amber")


@pytest.mark.unit
@settings(max_examples=3000, deadline=None)
@given(st.lists(pulse, max_size=12))
def test_pulse_tlp_never_raises_and_never_lowers_a_label(pulses):
    got = pulse_tlp(pulses)
    assert got in TLP_ORDER
    labels = [p.get("TLP") for p in pulses if isinstance(p, dict)]
    assert level(got) == max([floor_of(t) for t in labels], default=0)


@pytest.mark.contract
@settings(max_examples=500, deadline=None)
@given(st.lists(pulse, max_size=12))
def test_the_otx_answer_carries_the_pulse_tlp(pulses):
    payload = {"pulse_info": {"count": len(pulses), "pulses": pulses}}
    assert parse_general(detect("facaai3.com"), payload).tlp == pulse_tlp(pulses)


_fresh = itertools.count()


@pytest.mark.db
@settings(max_examples=200, deadline=None, suppress_health_check=list(HealthCheck))
@given(st.lists(st.sampled_from([None, *TLP_ORDER]), min_size=1, max_size=8))
def test_any_write_sequence_leaves_the_most_restricted_tlp(db: Session, writes):
    indicator = detect(f"tlp-{next(_fresh)}.example.com")     # a fresh row per example
    for t in writes:
        upsert_observable(db, indicator, **({} if t is None else {"tlp": t}))
    got = db.execute(text("SELECT o.tlp::text FROM observables o JOIN nodes n ON n.id = o.node_id "
                          "WHERE n.lookup_key = :k"), {"k": indicator.lookup_key}).scalar_one()
    assert got == TLP_ORDER[max(level(t or "clear") for t in writes)]
