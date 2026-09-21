"""Hostile and random input through the batch path: parse -> create -> run -> report.

A batch is the one place an analyst pastes thousands of lines at once, copied from wherever
(firewall exports, spreadsheets, chat). Properties that must hold for ANY input:

* parsing never raises below the size cap, and never keeps a blank line or a comment;
* creating either succeeds or raises `BatchInputError` - never anything else;
* every target gets a status from the audited vocabulary, positions are 0..n-1, and each distinct
  indicator is pending exactly once (a repeat is a `duplicate` of an earlier line);
* running finishes with nothing pending, never sends a non-sendable value (private address,
  internal hostname) to a source, and leaves every integrity check green;
* the report has one row per line and is JSON-serialisable.
"""

from __future__ import annotations

import datetime as dt
import json

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pipeline_helpers import ALL_KEYS, FakeNetwork
from sqlalchemy.orm import Session

from banteay.indicators import IocType, detect
from banteay.pipeline import (
    BatchInputError,
    batch_report,
    create_batch,
    default_adapters,
    parse_batch_input,
    run_batch,
)
from banteay.sources import NVDAdapter
from banteay.validation import run_checks
from banteay.validation.checks import JOB_TARGET_STATUSES

pytestmark = [pytest.mark.fuzz, pytest.mark.db, pytest.mark.integrity]

FUZZ = settings(max_examples=150, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
SLOW = settings(max_examples=25, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))

ANY = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=120)
REAL = st.sampled_from([
    "facaai3.com", "FACAAI3.COM", "facaai3[.]com", "hxxp://facaai3[.]com/x", "154.23.182.117", "154.23.182[.]117",
    "8.8.8.8", "google.com", "10.0.0.1", "192.168.1.1:443", "100.64.1.1", "169.254.169.254", "127.0.0.1",
    "dc01.corp.local", "printer.lan", "http://10.0.0.5/admin", "fe80::1%eth0", "2606:4700:4700::1111",
    "CVE-2021-44228", "cve-2021-44228", "T1059", "T1059.001", "AS15169", "user@example.com",
    "00ef65d6480a793cfcd2a357edd2b738e3c4fe8b5d44b53effc2888b890ea965", "d41d8cd98f00b204e9800998ecf8427e",
    "sha256=00EF65D6480A793CFCD2A357EDD2B738E3C4FE8B5D44B53EFFC2888B890EA965",
    "# a comment", "", "   ", "\x00", "a\x00b.com", "hello world", "indicator,notes", "' OR 1=1 --",
    "https://" + "a" * 3000 + ".example.com/", "x" * 9000,
])
LINE = st.one_of(REAL, REAL, ANY)
LINES = st.lists(LINE, min_size=0, max_size=40)
T0 = dt.datetime.now(dt.UTC).replace(second=5, microsecond=0)


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> dt.datetime:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += dt.timedelta(seconds=seconds)


@FUZZ
@given(st.one_of(ANY, st.lists(LINE, max_size=30).map("\n".join), st.lists(LINE, max_size=30).map("\r\n".join)))
def test_parsing_never_raises_and_never_keeps_blank_or_comment_lines(text_in):
    lines = parse_batch_input(text_in)
    assert all(line and line == line.strip() and not line.startswith("#") for line in lines)


def _in_savepoint(db: Session, body) -> None:
    nested = db.begin_nested()
    try:
        body()
    finally:
        if nested.is_active:   # run_batch commits (releasing it); the fixture's outer rollback still cleans up
            nested.rollback()


@FUZZ
@given(LINES)
def test_creating_a_batch_from_any_lines_is_well_formed(db: Session, lines):
    def body():
        try:
            created = create_batch(db, lines, max_targets=35)
        except BatchInputError:
            kept = [v.strip() for v in lines if v.strip()]
            assert not kept or len(kept) > 35
            return
        report = batch_report(db, created.job_id)
        rows = report.rows
        assert [r["line"] for r in rows] == list(range(1, created.total + 1))
        assert {r["status"] for r in rows} <= JOB_TARGET_STATUSES
        pending = [detect(r["raw_input"]).lookup_key for r in rows if r["status"] == "pending"]
        assert len(pending) == len(set(pending)), "an indicator is pending twice"
        for r in rows:
            if r["status"] == "duplicate":
                assert detect(r["raw_input"]).lookup_key in pending
            if r["status"] == "pending":
                assert detect(r["raw_input"]).type is not IocType.KEYWORD
        json.dumps(report.as_dict())
    _in_savepoint(db, body)


@SLOW
@given(st.lists(st.one_of(REAL, ANY.filter(lambda s: len(s) < 60)), min_size=1, max_size=12))
def test_running_any_batch_finishes_sends_nothing_internal_and_keeps_the_database_consistent(db: Session, lines):
    net = FakeNetwork()

    def body():
        try:
            created = create_batch(db, lines)
        except BatchInputError:
            return
        clock = Clock()
        result = run_batch(db, created.job_id, adapters=default_adapters(net.client), key_for=ALL_KEYS, clock=clock,
                           sleep=clock.sleep, wait_for_quota=True, cooldown_seconds=300, nvd_adapter=NVDAdapter(net.client))
        assert result.status in ("completed", "completed_with_errors") and result.remaining == 0
        report = batch_report(db, created.job_id)
        assert len(report.rows) == created.total and "pending" not in report.counts
        sent = " ".join(str(r.url) for r in net.requests)
        for r in report.rows:
            indicator = detect(r["raw_input"])
            if indicator.outbound_block_reason is not None and indicator.value:   # private / internal
                assert indicator.value not in sent, f"{indicator.value!r} was sent to a source"
        failed = [x.check.name for x in run_checks(db) if not x.passed and x.check.severity == "error"]
        assert failed == []
        json.dumps(report.as_dict())
    _in_savepoint(db, body)
