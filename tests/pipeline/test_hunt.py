"""Retro-hunt: match the indicators in a pasted log against the database (ADR 0033).

The decisions under test: nothing from the log is ever sent to a source; an indicator the database
knows is a match, with the lines it was on; a match is flagged by the analyst's verdict when there is
one (a false positive stops being a hit), otherwise by the stored aggregate; an indicator known but
never assessed is `unknown`, never clean; an indicator the database does not know is listed as
unknown, never as a match; internal addresses in the log are not indicators; the hunt is one job of
kind `hunt` whose stored result is what was returned (verdicts at hunt time); the case file says
"seen in our logs"; oversized input is refused, a long line is cut, not dropped.
"""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pipeline_helpers import ALL_KEYS, FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.db.models import Job, JobTarget
from banteay.indicators import detect
from banteay.pipeline import (
    HuntInputError,
    build_casefile,
    default_adapters,
    hunt,
    hunt_report,
    list_hunts,
    lookup,
)
from banteay.pipeline.hunt import (
    MAX_EXAMPLE_CHARS,
    MAX_INPUT_BYTES,
    MAX_LINE_CHARS,
    MAX_LINE_NUMBERS,
)
from banteay.repository.annotations import set_verdict
from banteay.validation import run_checks

pytestmark = [pytest.mark.db, pytest.mark.integrity]

LOG = """\
2026-10-01 09:14:02 ALLOW TCP 10.0.5.22:51234 -> 154.23.182.117:443
Oct  1 09:15:11 fw01 kernel: SRC=10.0.5.31 DST=8.8.8.8 PROTO=UDP DPT=53
10.0.5.22 - - [01/Oct/2026:09:20:00 +0000] "CONNECT facaai3.com:443 HTTP/1.1" 200 0

2026-10-01 09:30:00 DNS 10.0.5.31 query never-seen-before-zz9.com
2026-10-01 09:31:00 DNS 10.0.5.31 query facaai3.com from dc01.corp.local
"""


@pytest.fixture
def known(db: Session) -> FakeNetwork:
    """The database after one ordinary lookup of facaai3.com (malicious 97; its A record
    154.23.182.117 becomes a node too, never assessed on its own)."""
    net = FakeNetwork()
    lookup(db, "facaai3.com", adapters=default_adapters(net.client), key_for=ALL_KEYS)
    return net


def by_key(result: dict) -> dict[str, dict]:
    return {h["lookup_key"]: h for h in result["hits"]}


def test_a_known_bad_domain_in_the_log_is_a_flagged_match_with_its_lines(db: Session, known: FakeNetwork):
    sent = len(known.requests)
    r = hunt(db, LOG, label="fw export")
    assert len(known.requests) == sent, "a hunt sends nothing to any source"

    hits = by_key(r)
    dom = hits["domain:facaai3.com"]
    assert (dom["verdict"], dom["score"], dom["flagged"]) == ("malicious", 97, True)
    assert dom["lines"] == [3, 6] and dom["line_count"] == 2      # line 4 is blank, still counted
    assert dom["example"].startswith("10.0.5.22 - - [01/Oct/2026")
    assert r["hits"][0]["lookup_key"] == "domain:facaai3.com", "flagged matches come first"
    assert (r["lines"], r["known"], r["flagged"]) == (5, len(r["hits"]), 1)


def test_known_but_never_assessed_is_unknown_not_clean(db: Session, known: FakeNetwork):
    ip = by_key(hunt(db, LOG))["ipv4:154.23.182.117"]
    assert ip["verdict"] == "unknown" and ip["score"] is None and ip["confidence"] is None
    assert ip["flagged"] is False and ip["lines"] == [1]


def test_an_indicator_the_database_does_not_know_is_listed_as_unknown_never_as_a_match(db: Session, known):
    r = hunt(db, LOG)
    assert "never-seen-before-zz9.com" in r["unknown"] and "8.8.8.8" in r["unknown"]
    assert not any(h["value"] == "never-seen-before-zz9.com" for h in r["hits"])
    assert r["unknown_count"] == len(r["unknown"]) and r["indicators"] == r["known"] + r["unknown_count"] + r["internal_unknown"]


def test_private_addresses_are_not_indicators_and_internal_names_are_never_offered_for_lookup(db: Session, known):
    r = hunt(db, LOG)
    every = [h["value"] for h in r["hits"]] + r["unknown"]
    assert not any(v.startswith("10.") or v.endswith(".local") for v in every), every
    assert r["internal_unknown"] == 1                                # dc01.corp.local: counted only


def test_an_analyst_false_positive_stops_being_a_hit_but_the_sources_verdict_is_still_shown(db: Session, known):
    node = detect("facaai3.com")
    node_id = db.execute(text("select id from nodes where lookup_key = :k"), {"k": node.lookup_key}).scalar_one()
    set_verdict(db, node_id, verdict="benign", reason="our own test domain", username="ana")
    dom = by_key(hunt(db, LOG))["domain:facaai3.com"]
    assert (dom["analyst_verdict"], dom["analyst_reason"]) == ("benign", "our own test domain")
    assert dom["verdict"] == "malicious" and dom["flagged"] is False


def test_an_analyst_can_flag_an_indicator_the_sources_never_scored(db: Session, known):
    ip_id = db.execute(text("select id from nodes where lookup_key = 'ipv4:154.23.182.117'")).scalar_one()
    set_verdict(db, ip_id, verdict="malicious", reason="C2 seen in our incident 2026-09", username="ana")
    r = hunt(db, LOG)
    assert [h["lookup_key"] for h in r["hits"] if h["flagged"]] == ["domain:facaai3.com", "ipv4:154.23.182.117"]


def test_the_hunt_is_one_job_and_its_stored_result_is_what_was_returned(db: Session, known):
    r = hunt(db, LOG, label="fw export")
    job = db.get(Job, r["id"])
    assert (job.kind, job.status, job.query, job.items_fetched) == ("hunt", "completed", "fw export", r["known"])
    targets = db.query(JobTarget).filter_by(job_id=job.id).order_by(JobTarget.position).all()
    assert [(t.raw_input, t.status) for t in targets] == [(h["lookup_key"], "match") for h in r["hits"]]
    assert all(t.node_id for t in targets)
    assert hunt_report(db, job.id) == r
    assert list_hunts(db)[0] == {"id": job.id, "label": "fw export", "started_at": r["started_at"],
                                      "lines": 5, "indicators": r["indicators"], "known": r["known"], "flagged": 1}
    assert not [c.check.name for c in run_checks(db) if not c.passed and c.check.severity == "error"]


def test_a_stored_hunt_keeps_the_verdicts_it_had_when_it_ran(db: Session, known):
    r = hunt(db, LOG)
    node_id = by_key(r)["domain:facaai3.com"]["node_id"]
    set_verdict(db, node_id, verdict="benign", reason="later: a false positive", username="ana")
    assert by_key(hunt_report(db, r["id"]))["domain:facaai3.com"]["flagged"] is True


def test_the_case_file_says_seen_in_our_logs(db: Session, known):
    r = hunt(db, LOG, label="fw export")
    case = build_casefile(db, detect("facaai3.com")).as_dict()
    assert [(h["id"], h["label"], h["note"]) for h in case["hunts"]] == [(r["id"], "fw export", "2 line(s), first on line 3")]
    assert build_casefile(db, detect("154.23.182.117")).as_dict()["hunts"][0]["id"] == r["id"]


def test_a_hunt_id_that_is_another_kind_of_job_is_not_a_hunt(db: Session, known):
    lookup_job = db.execute(text("select id from jobs where kind = 'lookup' limit 1")).scalar_one()
    assert hunt_report(db, lookup_job) is None and hunt_report(db, 10**12) is None


# ------------------------------------------------------------------ input limits
def test_an_empty_or_oversized_log_is_refused(db: Session):
    with pytest.raises(HuntInputError, match="empty"):
        hunt(db, " \n\n\t")
    with pytest.raises(HuntInputError, match="larger than 2 MB"):
        hunt(db, "a" * (MAX_INPUT_BYTES + 1))
    assert hunt(db, "nothing to see here\n")["indicators"] == 0     # no indicator is fine: recorded


def test_a_long_line_is_cut_not_dropped_and_line_numbers_are_capped(db: Session, known):
    long_line = "GET facaai3.com " + "x" * (MAX_LINE_CHARS + 50)
    r = hunt(db, long_line + "\n" + "\n".join(["DNS facaai3.com"] * 30))
    dom = by_key(r)["domain:facaai3.com"]
    assert r["lines_cut"] == 1 and dom["line_count"] == 31
    assert dom["lines"] == list(range(1, MAX_LINE_NUMBERS + 1))
    assert len(dom["example"]) == MAX_EXAMPLE_CHARS


def test_hostile_text_is_stored_as_text(db: Session, known):
    r = hunt(db, '<script>alert(1)</script> facaai3.com \x00 \ud800 "; DROP TABLE jobs; --')
    assert by_key(r)["domain:facaai3.com"]["example"].startswith("<script>alert(1)</script>")
    assert "\x00" not in str(hunt_report(db, r["id"]))


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.text(min_size=1, max_size=400))
def test_any_text_either_hunts_or_is_refused_with_a_reason(db: Session, junk: str):
    try:
        r = hunt(db, junk)
    except HuntInputError:
        return
    assert r["indicators"] == r["known"] + r["unknown_count"] + r["internal_unknown"] and r["flagged"] <= r["known"]


# ------------------------------------------------------------------------- CLI
def test_the_cli_runs_shows_and_lists_a_hunt(db: Session, known, tmp_path, monkeypatch, capsys):
    import contextlib

    from banteay import cli

    monkeypatch.setattr(cli, "session_scope", lambda: contextlib.nullcontext(db))
    log = tmp_path / "fw.log"
    log.write_text(LOG, encoding="utf-8")
    assert cli.main(["hunt", "run", str(log)]) == 0
    out = capsys.readouterr().out
    assert "5 lines" in out and "1 flagged" in out and "(nothing was sent)" in out
    assert "! domain:facaai3.com" in out and "malicious 97" in out and "lines 3, 6" in out
    assert "never-seen-before-zz9.com" in out
    hunt_id = db.execute(text("select max(id) from jobs where kind = 'hunt'")).scalar_one()
    assert cli.main(["hunt", "show", str(hunt_id)]) == 0 and "! domain:facaai3.com" in capsys.readouterr().out
    assert cli.main(["hunt", "list"]) == 0 and "fw.log" in capsys.readouterr().out
    assert cli.main(["hunt", "show", "abc"]) == 2 and cli.main(["hunt", "show", "999999999"]) == 2
    assert cli.main(["hunt", "run", str(tmp_path / "missing.log")]) == 2
