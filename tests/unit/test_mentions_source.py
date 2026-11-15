"""The open-web mentions source (ADR 0058): what may be asked, what each place is asked, how each answer is read, and that a
place that cannot answer never blocks the others.

No network: every answer is a recorded-shape document served by an httpx mock transport.
"""

from __future__ import annotations

import dataclasses
import json

import httpx
import pytest

from banteay.config import settings
from banteay.indicators import detect
from banteay.sources import mentions as m

pytestmark = pytest.mark.unit


def client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def channels(monkeypatch, value: str) -> None:
    """`settings` is frozen: swap the one the source module reads."""
    monkeypatch.setattr(m, "settings", dataclasses.replace(settings, mentions_telegram_channels=value))


NO_SLEEP = lambda seconds: None   # noqa: E731  (the pacing between requests is not under test)


@pytest.fixture(autouse=True)
def _no_keys(monkeypatch):
    for name in ("GITHUB_TOKEN", "BRAVE_API_KEY", "HUDSONROCK_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    channels(monkeypatch, "")
    monkeypatch.setattr(m.time, "sleep", NO_SLEEP)


# ------------------------------------------------------------------ what may be asked
@pytest.mark.parametrize("value", ["10.0.0.1", "8.8.8.8", "evil@example.com", "d41d8cd98f00b204e9800998ecf8427e",
                                   "https://example.com/x", "internal.corp", "CVE-2024-3400", "ab"])
def test_only_keywords_and_public_domains_may_leave(value: str):
    assert m.eligibility(detect(value)) is not None


def test_a_keyword_and_a_public_domain_are_eligible_and_sent_cleanly():
    assert m.eligibility(detect("cadt databreach")) is None and m.eligibility(detect("sec.gov.ph")) is None
    assert m.query_text(detect("Philippines   SEC")) == "philippines sec" and m.query_text(detect("SEC.GOV.PH")) == "sec.gov.ph"


def test_a_refused_search_sends_nothing():
    def boom(request):
        raise AssertionError("a request was sent")
    result = m.search(detect("10.0.0.1"), client=client(boom))
    assert result.status == "unsupported" and result.providers == [] and result.items == []


# ------------------------------------------------------------------ plain text and links
def test_untrusted_text_is_flattened_and_clipped():
    assert m.plain("<b>Hi</b>&amp; <script>x</script>  there", 50) == "Hi & x there"
    assert len(m.plain("a" * 1000, 100)) == 100 and m.plain(None, 10) == ""


def test_only_web_links_are_kept():
    assert m._web_url("javascript:alert(1)") is None and m._web_url("data:text/html,x") is None
    assert m._web_url("https://github.com/a/b") == "https://github.com/a/b" and m._web_url(None) is None


# ------------------------------------------------------------------ GitHub
REPOS = {"items": [{"full_name": "acme/cadt-leak-tools", "html_url": "https://github.com/acme/cadt-leak-tools",
                    "description": "Scripts for the CADT databreach", "pushed_at": "2026-11-01T08:00:00Z"},
                   {"full_name": "x/unrelated", "html_url": "https://github.com/x/unrelated",
                    "description": "A databreach notifier", "pushed_at": "2026-10-01T08:00:00Z"}]}
ISSUES = {"items": [{"title": "CADT databreach: is this ours?", "html_url": "https://github.com/acme/web/issues/7",
                     "body": "<b>Seen</b> on a forum", "created_at": "2026-11-02T08:00:00Z"}]}
CODE = {"items": [{"path": "config/.env", "html_url": "https://github.com/acme/web/blob/main/config/.env",
                   "repository": {"full_name": "acme/web", "description": "Website"}}]}


def github_handler(seen: list[str]):
    def handler(request: httpx.Request) -> httpx.Response:
        kind = request.url.path.rsplit("/", 1)[-1]
        seen.append(f"{kind}:{request.headers.get('authorization', '-')[:12]}")
        return httpx.Response(200, json={"repositories": REPOS, "issues": ISSUES, "code": CODE}[kind])
    return handler


def test_github_without_a_token_searches_repositories_and_issues_and_drops_a_generic_only_hit():
    seen: list[str] = []
    got = m.github(client(github_handler(seen)), "cadt databreach", "keyword")
    assert [s.split(":")[0] for s in seen] == ["repositories", "issues"] and all(s.endswith(":-") for s in seen)
    assert got.report.status == "ok" and "no GITHUB_TOKEN" in got.report.message
    titles = [i.title for i in got.items]
    assert titles == ["acme/cadt-leak-tools", "CADT databreach: is this ours?"]    # "A databreach notifier" is not about CADT
    assert got.items[1].snippet == "Seen on a forum" and got.items[1].place == "issue in acme/web"


def test_github_with_a_token_adds_code_search_and_marks_it_listed(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test")
    seen: list[str] = []
    got = m.github(client(github_handler(seen)), "acme.org", "domain")
    assert [s.split(":")[0] for s in seen] == ["repositories", "issues", "code"] and seen[0].endswith("Bearer ghp_t")
    code = [i for i in got.items if i.place.startswith("code in")]
    assert code and code[0].match == "listed" and code[0].title == "acme/web: config/.env"


def test_github_rate_limit_and_errors_are_reported_not_raised():
    limited = m.github(client(lambda r: httpx.Response(403, headers={"x-ratelimit-remaining": "0"}, json={})), "acme", "keyword")
    assert limited.report.status == "rate_limited" and limited.items == []
    down = m.github(client(lambda r: httpx.Response(500)), "acme", "keyword")
    assert down.report.status == "error" and "HTTP 500" in down.report.message


# ------------------------------------------------------------------ Telegram
CHANNEL = """<html><body>
<div class="tgme_widget_message_wrap"><div class="tgme_widget_message_text">CADT databreach: 2 GB of staff data for sale</div>
 <a class="tgme_widget_message_date" href="https://t.me/leakzone/101"><time datetime="2026-11-03T10:00:00+00:00">3 Nov</time></a></div>
<div class="tgme_widget_message_wrap"><div class="tgme_widget_message_text">FREE DATABREACH SEARCHES, doxx anyone</div>
 <a class="tgme_widget_message_date" href="https://t.me/leakzone/102"><time datetime="2026-11-04T10:00:00+00:00">4 Nov</time></a></div>
<div class="tgme_widget_message_wrap"><div class="tgme_widget_message_text">CADT databreach again</div>
 <a class="tgme_widget_message_date" href="javascript:alert(1)"></a></div>
</body></html>"""


def test_a_channel_preview_keeps_only_messages_that_mention_the_search():
    items = m.parse_channel(CHANNEL, "leakzone", "cadt databreach", "keyword")
    assert [i.url for i in items] == ["https://t.me/leakzone/101"]                 # the promo and the javascript: link are gone
    assert items[0].source == "Telegram" and items[0].place == "@leakzone" and items[0].published_at.year == 2026


def test_channel_names_are_read_from_settings_and_validated(monkeypatch):
    channels(monkeypatch, "@leakzone, https://t.me/DarkFeed , bad name,x, leakzone")
    assert m.telegram_channels() == ["leakzone", "DarkFeed"]


def test_telegram_without_channels_is_not_configured_and_sends_nothing():
    def boom(request):
        raise AssertionError("a request was sent")
    got = m.telegram(client(boom), "acme", "keyword")
    assert got.report.status == "not_configured" and got.report.name == "Telegram channels" and got.items == []


def test_telegram_asks_each_listed_channel_and_survives_one_failing(monkeypatch):
    channels(monkeypatch, "leakzone,deadchan")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["q"] == "cadt databreach"
        return httpx.Response(200, text=CHANNEL) if "/s/leakzone" in str(request.url) else httpx.Response(500)
    got = m.telegram(client(handler), "cadt databreach", "keyword")
    assert got.report.status == "ok" and got.report.count == 1 and "1 of 2 channels answered" in got.report.message


# ------------------------------------------------------------------ telegra.ph, X, Facebook (Brave)
def brave(request: httpx.Request) -> httpx.Response:
    q = request.url.params["q"]
    host = "t.me" if "site:t.me" in q else "telegra.ph" if "telegra.ph" in q else "x.com" if "x.com" in q else "facebook.com"
    return httpx.Response(200, json={"web": {"results": [
        {"title": "Acme <strong>breach</strong> claim", "url": f"https://{host}/acme-breach",
         "description": "Acme staff data leaked", "page_age": "2026-11-05T00:00:00"},
        {"title": "Acme breach claim", "url": "https://evil.example/acme-breach", "description": "Acme"},   # not the asked place
        {"title": "Cooking tips", "url": f"https://{host}/cooking", "description": "pasta"},               # does not mention it
    ]}})


def searx(monkeypatch, url: str = "http://searxng:8080") -> None:
    monkeypatch.setattr(m, "settings", dataclasses.replace(m.settings, mentions_searxng_url=url))


SEARX = {"results": [
    {"title": "Acme breach sale - Telegram", "url": "https://t.me/leakzone/55", "content": "Acme staff data for sale",
     "publishedDate": "2026-11-05T09:00:00", "engines": ["duckduckgo"]},
    {"title": "Acme breach elsewhere", "url": "https://evil.example/acme", "content": "Acme"},          # not the asked place
    {"title": "Pasta tips", "url": "https://t.me/cooking/1", "content": "recipes"}],                     # does not mention it
    "unresponsive_engines": [["brave", "too many requests"]]}


def test_with_no_brave_key_and_no_searxng_each_place_is_not_set_up_and_nothing_is_sent():
    def boom(request):
        raise AssertionError("a request was sent")
    got = m.web(client(boom), "acme", "keyword", pause=0)
    assert [a.report.name for a in got] == ["Telegram", "telegra.ph", "X", "Facebook"] and {a.report.status for a in got} == {"no_key"}


def test_without_a_brave_key_the_stacks_searxng_is_asked_once_per_place_and_says_what_failed(monkeypatch):
    searx(monkeypatch)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=SEARX)
    got = m.web(client(handler), "acme breach", "keyword", pause=0)
    assert [a.report.name for a in got] == ["Telegram", "telegra.ph", "X", "Facebook"] and len(seen) == 4
    assert {r.url.host for r in seen} == {"searxng"} and seen[0].url.params["format"] == "json"
    assert [r.url.params["q"] for r in seen][:2] == ["site:t.me acme breach", "site:telegra.ph acme breach"]
    first = got[0].items[0]                                  # the other host and the unrelated page are dropped
    assert first.url == "https://t.me/leakzone/55" and first.title == "Acme breach sale - Telegram" and got[0].report.count == 1
    assert first.published_at.year == 2026 and "brave (too many requests)" in got[0].report.message


def test_searxng_with_nothing_found_and_failed_engines_is_an_error_report_not_a_quiet_zero(monkeypatch):
    searx(monkeypatch)
    body = {"results": [], "unresponsive_engines": [["duckduckgo", "CAPTCHA"], ["brave", "Suspended: too many requests"]]}
    got = m.web(client(lambda r: httpx.Response(200, json=body)), "acme", "keyword", pause=0)
    assert {a.report.status for a in got} == {"error"} and "duckduckgo (CAPTCHA)" in got[0].report.message
    quiet = m.web(client(lambda r: httpx.Response(200, json={"results": []})), "acme", "keyword", pause=0)
    assert {a.report.status for a in quiet} == {"ok"} and quiet[0].report.count == 0       # engines answered: nothing found is an answer


def test_searxng_being_down_is_reported_per_place_not_raised(monkeypatch):
    searx(monkeypatch)
    got = m.web(client(lambda r: httpx.Response(500)), "acme", "keyword", pause=0)
    assert {a.report.status for a in got} == {"error"} and "SearXNG answered HTTP 500" in got[0].report.message


def test_a_brave_key_takes_precedence_over_searxng(monkeypatch):
    searx(monkeypatch)
    monkeypatch.setenv("BRAVE_API_KEY", "k")
    hosts: set[str] = set()
    m.web(client(lambda r: (hosts.add(r.url.host), httpx.Response(200, json={}))[1]), "acme", "keyword", pause=0)
    assert hosts == {"api.search.brave.com"}


def test_web_asks_one_place_at_a_time_and_keeps_only_that_place_and_only_what_mentions_it(monkeypatch):
    monkeypatch.setenv("BRAVE_API_KEY", "k")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.params["q"])
        assert request.headers["x-subscription-token"] == "k" and request.url.params["safesearch"] == "strict"
        return brave(request)
    got = m.web(client(handler), "acme breach", "keyword", pause=0)
    assert seen == ["site:t.me acme breach", "site:telegra.ph acme breach", "(site:x.com OR site:twitter.com) acme breach", "site:facebook.com acme breach"]
    assert [(a.report.name, a.report.count) for a in got] == [("Telegram", 1), ("telegra.ph", 1), ("X", 1), ("Facebook", 1)]
    first = got[1].items[0]
    assert first.title == "Acme breach claim" and first.url == "https://telegra.ph/acme-breach" and first.source == "telegra.ph"
    assert got[0].items[0].source == "Telegram" and got[0].items[0].url == "https://t.me/acme-breach"


def test_a_domain_is_quoted_for_the_web_search(monkeypatch):
    monkeypatch.setenv("BRAVE_API_KEY", "k")
    seen: list[str] = []
    m.web(client(lambda r: (seen.append(r.url.params["q"]), httpx.Response(200, json={}))[1]), "acme.org", "domain", pause=0)
    assert seen[0] == 'site:t.me "acme.org"' and seen[1] == 'site:telegra.ph "acme.org"'


# ------------------------------------------------------------------ Hudson Rock
def test_hudson_rock_gives_counts_only_and_never_reads_credentials():
    item, note = m.parse_hudson({"total": 120, "employees": 5, "users": 100, "third_parties": 15,
                                 "data": {"employees_urls": [{"url": "https://acme.org/login", "password": "hunter2"}]}}, "acme.org")
    assert note == "" and item is not None and "120 infostealer infections" in item.title
    assert "5 employees" in item.snippet and "hunter2" not in json.dumps(item.__dict__ if hasattr(item, "__dict__") else str(item), default=str)
    assert "hunter2" not in item.snippet and "acme.org/login" not in item.snippet


def test_hudson_rock_with_nothing_recorded_or_an_unknown_answer_makes_no_item():
    assert m.parse_hudson({"total": 0}, "acme.org") == (None, "no infostealer infection recorded")
    assert m.parse_hudson({"hello": 1}, "acme.org")[1] == "answer in an unrecognised format"
    assert m.parse_hudson([1, 2], "acme.org")[1] == "unreadable answer"


def test_hudson_rock_is_asked_about_domains_only():
    def boom(request):
        raise AssertionError("a request was sent")
    assert m.hudson_rock(client(boom), "cadt databreach", "keyword").report.status == "skipped"


def test_hudson_rock_unrecognised_answer_is_an_error_report_not_a_false_zero():
    got = m.hudson_rock(client(lambda r: httpx.Response(200, json={"hello": "world"})), "acme.org", "domain")
    assert got.report.status == "error" and got.items == []


# ------------------------------------------------------------------ the whole search
def everything(request: httpx.Request) -> httpx.Response:
    host = request.url.host
    if host == "api.github.com":
        return github_handler([])(request)
    if host == "t.me":
        return httpx.Response(200, text=CHANNEL)
    if host == "api.search.brave.com":
        return brave(request)
    if host == "cavalier.hudsonrock.com":
        return httpx.Response(200, json={"total": 7, "employees": 2})
    raise AssertionError(host)


def test_one_search_asks_every_place_ranks_exact_first_and_reports_each(monkeypatch):
    monkeypatch.setenv("BRAVE_API_KEY", "k")
    channels(monkeypatch, "leakzone")
    monkeypatch.setattr(m.time, "sleep", lambda s: None)
    result = m.search(detect("acme.org"), client=client(everything))
    reports = {p.name: p.status for p in result.providers}
    assert reports == {"GitHub": "ok", "Telegram": "ok", "Telegram channels": "ok", "telegra.ph": "ok", "X": "ok", "Facebook": "ok", "Hudson Rock": "ok"}
    assert [p.name for p in result.providers] == list(m.PROVIDER_ORDER)
    assert result.status == "ok" and result.searched == "acme.org"
    assert any(i.source == "Hudson Rock" for i in result.items) and len({i.key for i in result.items}) == len(result.items)


def test_a_place_that_fails_never_blocks_the_others(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            raise httpx.ConnectError("down")
        return httpx.Response(200, json={"total": 3})
    result = m.search(detect("acme.org"), client=client(handler))
    by = {p.name: p for p in result.providers}
    assert by["GitHub"].status == "error" and by["Hudson Rock"].status == "ok" and result.status == "ok"
    assert [i.source for i in result.items] == ["Hudson Rock"]


def test_when_no_place_answers_the_search_says_so(monkeypatch):
    result = m.search(detect("acme.org"), client=client(lambda r: httpx.Response(500)))
    assert result.status == "error" and "No place answered" in result.message and result.items == []


def test_a_timeout_names_the_place_that_timed_out_not_the_whole_search():
    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow")
    got = m.hudson_rock(client(slow), "acme.org", "domain")
    assert got.report.status == "error" and got.report.message.startswith("Hudson Rock did not answer")
    assert "Open-web mentions" not in got.report.message


# ------------------------------------------------------------------ switches and the engine listing (admin tree)
def test_a_place_an_admin_switched_off_is_skipped_and_not_asked(monkeypatch):
    searx(monkeypatch)
    seen: list[str] = []
    got = m.web(client(lambda r: (seen.append(r.url.params["q"]), httpx.Response(200, json=SEARX))[1]), "acme", "keyword",
                pause=0, disabled=frozenset({"X", "Facebook"}))
    by = {a.report.name: a.report for a in got}
    assert by["X"].status == "skipped" and "Switched off by an admin" in by["X"].message and by["Facebook"].status == "skipped"
    assert by["Telegram"].status == "ok" and len(seen) == 2 and not any("x.com" in q or "facebook" in q for q in seen)


def test_every_place_off_sends_nothing(monkeypatch):
    searx(monkeypatch)

    def boom(request):
        raise AssertionError("a request was sent")
    got = m.web(client(boom), "acme", "keyword", pause=0, disabled=frozenset(n for n, _, _ in m.WEB_GROUPS))
    assert {a.report.status for a in got} == {"skipped"}


def test_with_the_searxng_source_switched_off_it_is_not_asked_and_the_reason_says_so(monkeypatch):
    searx(monkeypatch)

    def boom(request):
        raise AssertionError("a request was sent")
    got = m.web(client(boom), "acme", "keyword", pause=0, searxng=False)
    assert {a.report.status for a in got} == {"no_key"} and "SearXNG is switched off" in got[0].report.message


def test_a_brave_key_still_answers_when_searxng_is_switched_off(monkeypatch):
    searx(monkeypatch)
    monkeypatch.setenv("BRAVE_API_KEY", "k")
    hosts: set[str] = set()
    m.web(client(lambda r: (hosts.add(r.url.host), httpx.Response(200, json={}))[1]), "acme", "keyword", pause=0, searxng=False)
    assert hosts == {"api.search.brave.com"}


def test_the_engine_list_is_read_from_searxng_itself_enabled_ones_first(monkeypatch):
    searx(monkeypatch)
    body = {"engines": [{"name": "yahoo", "enabled": False, "categories": ["general"]},
                        {"name": "brave", "enabled": True, "categories": ["general", "web"]},
                        {"name": "bing", "enabled": True, "categories": ["general"]}, {"enabled": True}]}
    engines, error = m.searxng_engines(client(lambda r: httpx.Response(200, json=body)))
    assert error == "" and [(e["name"], e["enabled"]) for e in engines] == [("bing", True), ("brave", True), ("yahoo", False)]


def test_the_engine_list_says_why_when_it_cannot_be_read(monkeypatch):
    assert m.searxng_engines(client(lambda r: httpx.Response(200, json={})))[1] == "No SearXNG is configured (BANTEAY_SEARXNG_URL)."
    searx(monkeypatch)
    assert m.searxng_engines(client(lambda r: httpx.Response(503)))[1] == "SearXNG answered HTTP 503."
    assert "did not answer" in m.searxng_engines(client(lambda r: (_ for _ in ()).throw(httpx.ReadTimeout("slow"))))[1]
