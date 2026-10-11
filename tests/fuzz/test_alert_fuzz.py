"""Hostile and random input for the Telegram alert code (ADR 0028), no database.

Each test states a property that must hold for ANY input, not just the cases thought of:
* `show()` output has no control or format characters (NUL, right-to-left override, zero-width
  space) that could hide or reorder what a reader sees, no clickable scheme, no bare dot;
* a message stays within Telegram's limit as TELEGRAM counts it (UTF-16 code units: an emoji is 2);
* the rules never raise on a malformed summary or hits;
* the update parser only emits chat ids a BIGINT column can hold, and titles without NUL bytes
  (either would make the database write fail on every retry: a "poison" update);
* `BANTEAY_PUBLIC_URL` is either refused or a plain http(s) URL.
"""

from __future__ import annotations

import re
import unicodedata

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.alerts import messages
from banteay.alerts.messages import Finding, run_alert, show
from banteay.alerts.rules import decide, worse_verdict
from banteay.alerts.telegram import chat_events
from banteay.config import _public_url

pytestmark = [pytest.mark.unit, pytest.mark.fuzz]

INT64 = (-(2**63), 2**63 - 1)
TRICKY = "‮‭​‍⁦⁩\x00\x1b\x7f﻿؜"     # RLO, LRO, ZWSP, ZWJ, isolates, NUL, ESC, DEL, BOM, ALM
nasty_text = st.text(alphabet=st.characters(codec="utf-8") | st.sampled_from(list(TRICKY) + list("<>&\"'./:@") + ["😈", "\U0001d556"]),
                     max_size=400)


def utf16_len(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


@settings(max_examples=1500, deadline=None)
@given(nasty_text)
def test_show_leaves_nothing_hidden_or_clickable(value):
    out = show(value)
    bad = [c for c in out if unicodedata.category(c) in ("Cc", "Cf")]
    assert not bad, f"control/format characters survived: {[hex(ord(c)) for c in bad]}"
    assert re.search(r"(?<!hxxp)(?<!hxxps)(?<!\[)://", out) is None, "a live scheme (ftp://, tg://)"
    assert re.search(r"(?<!\[)\.(?!\])", out) is None, "a dot that is not defanged"


@settings(max_examples=300, deadline=None)
@given(st.lists(st.tuples(nasty_text, nasty_text), max_size=40), nasty_text)
def test_a_message_fits_telegram_as_telegram_counts(items, name):
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(messages, "MAX_FINDINGS", 40)
        text = run_alert(schedule_name=name, query=name, summary="s", reasons=["r"],
                         findings=[Finding("New report", v, note=n) for v, n in items])
    assert utf16_len(text) <= 4096


@pytest.mark.parametrize("value, shown", [("tg://resolve?domain=x", "tg[://]resolve?domain=x"),
                                          ("ftp://a.b/c", "ftp[://]a[.]b/c"), ("http://a.b", "hxxp://a[.]b"),
                                          ("://", "[://]")])
def test_every_scheme_is_defanged(value, shown):
    assert show(value) == shown


def test_an_all_emoji_message_fits():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(messages, "MAX_FINDINGS", 50)
        text = run_alert(schedule_name="😈" * 100, query="😈" * 200, summary="s", reasons=["r"],
                         findings=[Finding("New report", "😈" * 200) for _ in range(50)])
    assert utf16_len(text) <= 4096


json_ish = st.recursive(st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=10),
                        lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=8), inner, max_size=3),
                        max_leaves=10)


@settings(max_examples=1000, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.text(max_size=12), st.dictionaries(st.sampled_from(["first_run", "verdict_before", "verdict_now", "x"]), json_ish),
       st.lists(st.dictionaries(st.sampled_from(["kind", "is_new", "detail"]), json_ish), max_size=6))
def test_the_rules_never_raise(status, summary, hits):
    d = decide(status, summary, hits)
    assert d.reasons
    worse_verdict(summary.get("verdict_before"), summary.get("verdict_now"))


chat = st.fixed_dictionaries({"id": st.integers() | st.text(max_size=5), "type": st.sampled_from(["group", "supergroup", "private"]),
                              "title": nasty_text})


@settings(max_examples=1000, deadline=None)
@given(st.lists(st.one_of(
    st.builds(lambda u, c, s: {"update_id": u, "my_chat_member": {"chat": c, "new_chat_member": {"status": s}}},
              st.integers(), chat, st.sampled_from(["member", "left", "administrator", "kicked"])),
    st.builds(lambda u, c, m: {"update_id": u, "message": {"chat": c, **({"migrate_to_chat_id": m} if m is not None else {})}},
              st.integers(), chat, st.none() | st.integers())), max_size=8))
def test_parsed_updates_always_fit_the_database(updates):
    for e in chat_events(updates):
        assert INT64[0] <= e.chat_id <= INT64[1] and INT64[0] <= e.update_id <= INT64[1]
        assert e.migrate_to is None or INT64[0] <= e.migrate_to <= INT64[1]
        assert "\x00" not in e.title and len(e.title) <= 256


@settings(max_examples=1000, deadline=None)
@given(st.one_of(nasty_text, st.builds(lambda s, r: s + r, st.sampled_from(["http://", "https://", "HTTPS://", "javascript:"]), nasty_text)))
def test_the_public_url_is_plain_http_or_nothing(value):
    out = _public_url(value)
    if out:
        assert re.fullmatch(r"https?://[^\s\"'<>`]+", out, re.I), out
        assert not any(unicodedata.category(c) in ("Cc", "Cf") for c in out)
