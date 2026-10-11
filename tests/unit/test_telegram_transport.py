"""The Telegram Bot API client (ADR 0028, alerts/telegram.py), against a mock transport.

The decisions under test: nothing here raises, whatever Telegram (or the network) does; one retry on
a short 429 and none on a long one; a supergroup move and a removed bot are reported, not hidden;
a malformed token sends no request; the token never appears in a result, an error or a log line;
the update parser takes only groups and survives any garbage.
"""

from __future__ import annotations

import json
import logging

import httpx
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from banteay.alerts import telegram
from banteay.alerts.telegram import (
    chat_events,
    get_me,
    get_updates,
    scrub,
    send_message,
    token_problem,
)

pytestmark = pytest.mark.unit
TOKEN = "123456789:AAH" + "z" * 32


def client(*answers: httpx.Response | Exception) -> tuple[httpx.Client, list[httpx.Request]]:
    seen: list[httpx.Request] = []
    queue = list(answers)

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        answer = queue.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    return httpx.Client(transport=httpx.MockTransport(handle)), seen


def ok(result: object) -> httpx.Response:
    return httpx.Response(200, json={"ok": True, "result": result})


def refused(code: int, description: str, **parameters: object) -> httpx.Response:
    return httpx.Response(code, json={"ok": False, "error_code": code, "description": description,
                                      **({"parameters": parameters} if parameters else {})})


def test_a_message_is_sent_as_html_without_link_previews():
    c, seen = client(ok({"message_id": 99}))
    r = send_message(c, TOKEN, -100123, "<b>hi</b>")
    assert r.status == "sent" and r.message_id == 99
    body = json.loads(seen[0].content)
    assert seen[0].url.path == f"/bot{TOKEN}/sendMessage"
    assert body == {"chat_id": -100123, "text": "<b>hi</b>", "parse_mode": "HTML", "link_preview_options": {"is_disabled": True}}


def test_a_short_429_is_retried_once():
    waits: list[float] = []
    c, seen = client(refused(429, "Too Many Requests: retry after 3", retry_after=3), ok({"message_id": 1}))
    assert send_message(c, TOKEN, 1, "x", sleep=waits.append).status == "sent"
    assert waits == [3] and len(seen) == 2


@pytest.mark.parametrize("answers", [
    [refused(429, "Too Many Requests", retry_after=600)],
    [refused(429, "Too Many Requests", retry_after=1), refused(429, "Too Many Requests", retry_after=1)],
])
def test_a_long_or_repeated_429_fails_without_waiting_long(answers):
    waits: list[float] = []
    c, _ = client(*answers)
    r = send_message(c, TOKEN, 1, "x", sleep=waits.append)
    assert r.status == "failed" and "Too Many Requests" in r.reason and sum(waits) <= 1


def test_a_group_that_became_a_supergroup_is_reported():
    c, _ = client(refused(400, "Bad Request: group chat was upgraded to a supergroup chat",
                          migrate_to_chat_id=-1001234567890))
    r = send_message(c, TOKEN, -55, "x")
    assert r.status == "failed" and r.migrate_to_chat_id == -1001234567890


def test_a_removed_bot_is_reported():
    c, _ = client(refused(403, "Forbidden: bot was kicked from the supergroup chat"))
    r = send_message(c, TOKEN, -55, "x")
    assert r.status == "failed" and r.chat_gone and "kicked" in r.reason


@pytest.mark.parametrize("answer, words", [
    (httpx.ReadTimeout("slow"), "did not answer"),
    (httpx.ConnectError("no route"), "Could not reach Telegram"),
    (httpx.Response(502, text="<html>bad gateway</html>"), "not JSON"),
    (httpx.Response(200, json=[1, 2]), "unexpected shape"),
    (refused(401, "Unauthorized"), "Unauthorized"),
])
def test_network_and_api_failures_never_raise(answer, words):
    c, _ = client(answer)
    r = send_message(c, TOKEN, 1, "x")
    assert r.status == "failed" and words in r.reason


@pytest.mark.parametrize("bad", ["", "abc", "123:short", f"{TOKEN}/../getMe", f"{TOKEN}?x=1", " " + TOKEN])
def test_a_malformed_token_sends_nothing(bad):
    c, seen = client()
    assert send_message(c, bad, 1, "x").status == "failed"
    assert get_updates(c, bad)[1] and get_me(c, bad)[1] and token_problem(bad)
    assert seen == []


def test_the_token_never_leaves_in_text_or_logs(caplog):
    caplog.set_level(logging.DEBUG)
    c, _ = client(refused(400, f"Bad Request: echo bot{TOKEN} and {TOKEN}"))
    r = send_message(c, TOKEN, 1, "x")
    assert TOKEN not in r.reason and "<token>" in r.reason
    c2, _ = client(ok({"message_id": 1}))
    send_message(c2, TOKEN, 1, "x")
    logged = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "api.telegram.org" in logged, "httpx logs the request line"
    assert TOKEN not in logged and "bot<token>" in logged


def test_scrub_removes_any_bot_token():
    assert scrub(f"https://api.telegram.org/bot{TOKEN}/getMe") == "https://api.telegram.org/bot<token>/getMe"
    assert scrub("plain text") == "plain text"


def test_updates_are_read_and_confirmed_with_an_offset():
    c, seen = client(ok([{"update_id": 5}]))
    updates, error = get_updates(c, TOKEN, offset=5)
    assert not error and updates == [{"update_id": 5}]
    assert json.loads(seen[0].content)["offset"] == 5


def test_chat_events_take_groups_only():
    def member(uid, chat, status, **extra):
        return {"update_id": uid, "my_chat_member": {"chat": chat, "new_chat_member": {"status": status, **extra}}}

    group = {"id": -100, "title": "SOC", "type": "supergroup"}
    events = chat_events([
        member(1, group, "member"),
        member(2, group, "kicked"),
        member(3, {"id": 7, "type": "private", "first_name": "Bob"}, "member"),       # a direct message: ignored
        member(4, {"id": -200, "title": "News", "type": "channel"}, "administrator"),  # a channel: ignored
        member(5, group, "restricted", is_member=False),
        {"update_id": 6, "message": {"chat": {"id": -5, "title": "Old", "type": "group"}, "migrate_to_chat_id": -1009}},
        {"update_id": 7, "message": {"chat": {"id": -300, "title": "Talk", "type": "group"}, "text": "/start"}},
        {"update_id": 8, "edited_message": {"chat": group}},
    ])
    assert [(e.update_id, e.chat_id, e.present, e.migrate_to) for e in events] == [
        (1, -100, True, None), (2, -100, False, None), (5, -100, False, None), (6, -5, False, -1009),
        (7, -300, True, None)]
    assert events[0].title == "SOC" and events[0].chat_type == "supergroup"


json_values = st.recursive(st.none() | st.booleans() | st.integers() | st.text(max_size=20),
                           lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=12), inner, max_size=4),
                           max_leaves=20)


@settings(max_examples=500, deadline=None)
@given(st.lists(st.dictionaries(st.sampled_from(["update_id", "message", "my_chat_member", "x"]), json_values,
                                max_size=3), max_size=10))
def test_garbage_updates_never_raise(updates):
    for e in chat_events(updates):
        assert isinstance(e.chat_id, int) and e.chat_type in telegram.GROUP_TYPES
