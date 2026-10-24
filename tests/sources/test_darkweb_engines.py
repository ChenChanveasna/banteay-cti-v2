"""Dark-web search (ADR 0045), offline: engine pages are synthetic, the transport is a `MockTransport`.

The decisions under test: a result page is parsed into (title, link) pairs, redirect wrappers are
unwrapped and the engine's own links dropped; the same link from two engines is one hit; the content
filter withholds and counts; only keywords, domains, e-mails and BTC addresses are searched, never an IP,
a hash or an internal name; an engine that fails is a report, not an exception; `TOR_SOCKS_URL` is
validated and `socks5` becomes `socks5h`; the module never touches the database (ADR 0002).
"""

from __future__ import annotations

import pathlib
import sys
import time

import httpx
import pytest

from banteay.config import DEFAULT_TOR_SOCKS_URL, _tor_url
from banteay.indicators import detect
from banteay.sources import darkweb as dw

pytestmark = pytest.mark.unit

ONION_A = "http://abcdefghij234567abcdefghij234567abcdefghij234567abcdefgh.onion"
ONION_B = "http://zzzzzzzzzz234567zzzzzzzzzz234567zzzzzzzzzz234567zzzzzzzz.onion"
AHMIA = dict(dw.ENGINES)["Ahmia"]

PAGE = f"""<html><body>
<a href="/">Home page</a>
<ul>
<li class="result"><a href="/redirect/?redirect_url=http%3A%2F%2Fabcdefghij234567abcdefghij234567abcdefghij234567abcdefgh.onion%2Fleak%2F">ShinyHunters leak site</a></li>
<li class="result"><a href="{ONION_B}/">Another page about it</a></li>
<li class="result"><a href="{ONION_B}/">Another page about it (again)</a></li>
<li class="result"><a href="http://example.org/news">A clearnet news item</a></li>
<li class="result"><a href="x">no</a></li>
</ul></body></html>"""


def fake_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


# --------------------------------------------------------------------- parsing
def test_results_are_titles_and_canonical_links():
    got = dw.parse_results("Ahmia", AHMIA, PAGE)
    assert ("ShinyHunters leak site", f"{ONION_A}/leak") in got       # unwrapped, trailing slash gone
    assert ("Another page about it", ONION_B) in got
    assert ("A clearnet news item", "http://example.org/news") in got   # the clearnet fallback
    assert len([u for _, u in got if u == ONION_B]) == 1               # one link, once per page
    assert all(len(t) >= 4 for t, _ in got)


def test_a_link_back_to_the_engine_itself_is_not_a_result():
    own = AHMIA.split("/search")[0]
    page = f'<li class="result"><a href="{own}/about">About this search engine</a></li>'
    assert dw.parse_results("Ahmia", AHMIA, page) == []


@pytest.mark.parametrize("html", ["", "<", "<a href=", "\x00\x00", "<a href='http://[::1'>broken link text</a>",
                                  "<a href='" + "http://a.onion/" + "x" * 5000 + "'>an oversized link</a>"])
def test_hostile_pages_never_raise(html):
    assert isinstance(dw.parse_results("Ahmia", AHMIA, html), list)


def test_canonical_url_refuses_what_is_not_a_web_link():
    assert dw.canonical_url("HTTP://Evil.ONION/A/?q=1#frag") == "http://evil.onion/A?q=1"
    for bad in ["javascript:alert(1)", "ftp://a.onion/", "http://", "", "http://a b.onion/", "file:///etc/passwd"]:
        assert dw.canonical_url(bad) is None


def test_one_hit_per_link_with_every_engine_that_returned_it():
    hits, withheld = dw.merge_hits([("Ahmia", [("Leak site", ONION_A), ("Other", ONION_B)]),
                                    ("Tor66", [("The leak site", ONION_A)])])
    assert withheld == 0
    assert [h.url for h in hits] == [ONION_A, ONION_B]   # agreed-on first
    assert hits[0].engines == ("Ahmia", "Tor66") and hits[0].is_onion and hits[0].host.endswith(".onion")
    assert hits[0].title == "Leak site"                   # the first title seen


def test_the_content_filter_withholds_and_counts():
    hits, withheld = dw.merge_hits([("Ahmia", [("A fine title here", ONION_A), ("child porn archive", ONION_B),
                                               ("Totally normal", "http://abc.onion/snuff-video")])])
    assert [h.url for h in hits] == [ONION_A] and withheld == 2


def test_the_link_is_filtered_too_but_a_random_onion_host_is_not_read():
    assert dw.is_content_safe(dw.link_text("http://abcdefgh.onion/best-cp-links")) is False
    assert dw.is_content_safe(dw.link_text("http://pornhub.com/")) is False
    # a v3 address is 56 random characters; a chance word in it means nothing
    assert dw.is_content_safe(dw.link_text("http://xxxsexpornxxxsexpornxxxsexpornxxxsexpornxxxsexpornxx.onion/news")) is True


# Titles measured live on 2026-10-22 through Tor, for a plain "ransomware" search. The first group got past
# OpenTor's own filter (child-abuse listings among them); a threat-intel tool must never show them.
LIVE_UNSAFE = [
    "\U0001f4a6 Only Kids | Best Video Streaming \U0001f4a6",
    "\u2764\ufe0f BABYTUBE \U0001f4a6 BEST CP PLATFORM \u2764\ufe0f",
    "\U0001f5a4 VOID - PREMIUM VIDEO STREAMING PORN \U0001f5a4",
    "\u2764\ufe0f INCUBATOR PORN VIDEO \u2764\ufe0f",
    "\u2b50\u2b50\u2b50 DARKNET LINKS \U0001f6e1\ufe0f TORLIB \u2b50\u2b50\u2b50 \u2764\ufe0f Porn /// Markets /// Search en",
    "ransomware Group Sites - market cards link chat free sex porn vi",
    "Tor Bay Darkmarket | #1 Dark web Market | Buy drugs, guns, passports",
]
LIVE_SAFE = [
    "Ransomware Group Sites", "Canon ransomware update", "RansomLook Open ransomware intelligence",
    "RANSOMWARE FOR HIRE | BUY RANSOMWARE | RANSOMWARE AS A SERVICE DARKNET", "Hospital Ransomware: High Stakes and Deadly Profits",
    "Press Room", "Hire a Hacker | Database Hacking, Social Media, Malware, Ransomware", "WalletWatch", "Tor Browser",
    "Locky ransomware Archives - professional hackers", "Lockbit \u00b7 RansomLook", "Data Keeper - Main page",
    "The Gentlemen Ransomware Leak: Tactics and Data Exposed", "Anonymous Carding shop cc \u00bb Carding shop the Verified CVV shop",
    "Wixer Hacked databases store", "RANION (RaaS) | FUD ransomware", "Hacking Services - Lumos Hacking Group",
    "Fletchen Stealer Clipper Keylogger Drainer Ransomware", "Nx Ransomware - Yale Lodge shop \U0001f510",
    "\u0413\u043b\u0430\u0432\u043d\u0430\u044f \u0441\u0442\u0440\u0430\u043d\u0438\u0446\u0430", "depth charge",
]


@pytest.mark.parametrize("title", LIVE_UNSAFE)
def test_titles_that_slipped_past_opentors_filter_are_withheld(title):
    assert dw.is_content_safe(title) is False


@pytest.mark.parametrize("title", LIVE_SAFE)
def test_threat_intelligence_titles_are_kept(title):
    assert dw.is_content_safe(title) is True


@pytest.mark.parametrize("text", [
    "best cp links", "best c.p links", "C-P collection", "c p", "CP", "PTHC archive", "ptsc", "cheese pizza", "hussyfan",
    "p*rn", "pr0n", "P0rn videos", "\uff50\uff4f\uff52\uff4e", "teen cam girls", "young girls video", "kids chat",
    "babytube", "snuff-video", "xxx",
])
def test_abuse_material_short_names_and_masked_spellings_are_withheld(text):
    assert dw.is_content_safe(text) is False


@pytest.mark.parametrize("text", [
    "buy cocaine", "fentanyl vendor", "cheap firearms and ammo", "AK ammunition", "hire a hitman", "contract killer",
    "fake passports and ID cards", "counterfeit euros", "human organs for sale", "bomb making guide", "weed shop",
    "gore videos",
])
def test_illegal_goods_and_services_that_are_not_threat_intel_are_withheld(text):
    assert dw.is_content_safe(text) is False


@pytest.mark.parametrize("text,safe", [("ShinyHunters ransomware leak", True), ("lockbit victims list", True),
                                       ("brute-force the raped data", True), ("exploit kit for sale", True),
                                       ("stolen credentials dump", True), ("CVV shop", True), ("rape video site", False),
                                       ("csam", False)])
def test_content_filter_cases(text, safe):
    assert dw.is_content_safe(text) is safe


def test_a_bare_cp_is_withheld_even_where_it_means_the_copy_command():
    """A known cost: `cp` is also a shell command. The filter prefers to withhold it."""
    assert dw.is_content_safe("cp command in linux scripts") is False


def test_hits_are_ranked_by_how_well_the_title_matches_the_query_then_by_agreement():
    hits, _ = dw.merge_hits([("Ahmia", [("Press Room", ONION_B), ("Ransomware Group Sites", ONION_A)]),
                             ("Tor66", [("Press Room", ONION_B)])], query="ransomware")
    assert [h.url for h in hits] == [ONION_A, ONION_B]      # the title match beats two engines agreeing
    unranked, _ = dw.merge_hits([("Ahmia", [("Press Room", ONION_B), ("Ransomware Group Sites", ONION_A)]),
                                 ("Tor66", [("Press Room", ONION_B)])])
    assert [h.url for h in unranked] == [ONION_B, ONION_A]   # no query: agreement only


# --------------------------------------------------------------------- what may be searched
@pytest.mark.parametrize("q", ["ShinyHunters", "facaai3.com", "evil@example.com", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"])
def test_keywords_domains_emails_and_btc_addresses_may_be_searched(q):
    assert dw.eligibility(detect(q)) is None


@pytest.mark.parametrize("q", ["8.8.8.8", "154.23.182.117", "10.0.0.5", "intranet.local", "CVE-2024-1234", "T1059",
                                "00ef65d6480a793cfcd2a357edd2b738e3c4fe8b5d44b53effc2888b890ea965", "ab", "child porn"])
def test_anything_else_is_refused_before_a_request(q):
    assert dw.eligibility(detect(q)) is not None


def test_a_refused_query_sends_nothing():
    calls = []
    result = dw.search(detect("10.0.0.5"), client=fake_client(lambda r: calls.append(r) or httpx.Response(200)))
    assert calls == [] and result.refused and not result.answered


# --------------------------------------------------------------------- the fan-out
def page_for(*engines: str):
    hosts = {dict(dw.ENGINES)[e].split("/")[2] for e in engines}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=PAGE) if request.url.host in hosts else httpx.Response(503)
    return handler


def test_engines_are_asked_in_parallel_and_their_answers_merged():
    result = dw.search(detect("ShinyHunters"), client=fake_client(page_for("Ahmia", "Tor66")))
    assert result.answered and result.engines_ok == 2 and result.asked == len(dw.ENGINES)
    by = {e.name: e for e in result.engines}
    assert by["Ahmia"].status == "ok" and by["Ahmia"].hits == 3
    assert by["Excavator"].status == "error" and by["Excavator"].error == "HTTP 503"
    assert [e.name for e in result.engines] == [n for n, _ in dw.ENGINES]   # engine order, not arrival order
    top = result.hits[0]
    assert set(top.engines) == {"Ahmia", "Tor66"}


def test_the_query_is_encoded_into_the_engine_url():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, text="")
    dw.search(detect("evil@example.com"), client=fake_client(handler), engines=["Tor66"])
    assert seen and seen[0].startswith(dict(dw.ENGINES)["Tor66"].split("{")[0]) and "evil%40example.com" in seen[0]


def test_no_engine_answering_is_not_an_answer():
    result = dw.search(detect("ShinyHunters"), client=fake_client(lambda r: httpx.Response(503)))
    assert not result.answered and result.hits == [] and result.refused is None


def test_zero_hits_from_an_answering_engine_is_an_answer():
    result = dw.search(detect("ShinyHunters"), client=fake_client(lambda r: httpx.Response(200, text="<p>nothing</p>")),
                       engines=["Ahmia"])
    assert result.answered and result.hits == []


def test_a_connection_failure_is_retried_once_a_timeout_is_not():
    attempts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(request.url.host or "")
        if "tor66" in (request.url.host or ""):
            raise httpx.ConnectError("circuit failed")
        raise httpx.ReadTimeout("slow")
    result = dw.search(detect("ShinyHunters"), client=fake_client(handler), engines=["Tor66", "Excavator"])
    by = {e.name: e for e in result.engines}
    assert by["Tor66"].status == "error" and by["Tor66"].error == "ConnectError"
    assert by["Excavator"].status == "timeout"
    assert attempts.count(dict(dw.ENGINES)["Tor66"].split("/")[2]) == 2 and attempts.count(dict(dw.ENGINES)["Excavator"].split("/")[2]) == 1


def test_an_engine_that_never_answers_cannot_hold_the_search_past_its_deadline():
    def handler(request: httpx.Request) -> httpx.Response:
        if "juhanur" in (request.url.host or ""):
            time.sleep(1.5)
        return httpx.Response(200, text=PAGE)
    started = time.perf_counter()
    result = dw.search(detect("ShinyHunters"), client=fake_client(handler), engines=["Ahmia", "Tor66"],
                       deadline_seconds=0.3)
    assert time.perf_counter() - started < 1.2
    by = {e.name: e for e in result.engines}
    assert by["Ahmia"].status == "timeout" and by["Tor66"].status == "ok" and result.answered


# What most engines return when they have nothing for the query (measured live 2026-10-22: the same links for
# ShinyHunters and for a nonsense word): their menus, a sponsored ad, a featured directory. Structure only.
MENU_PAGE = """<html><head><title>Search results for ShinyHunters</title></head><body><div class="nav">
<a href="http://amndir7jfxnt5glt2tsevwjlnwdvknttxygubw27ulq5c433en75piyd.onion/?cat=1">Marketplaces</a>
<a href="http://amndir7jfxnt5glt2tsevwjlnwdvknttxygubw27ulq5c433en75piyd.onion/?cat=2">Directories</a>
<a href="http://amndir7jfxnt5glt2tsevwjlnwdvknttxygubw27ulq5c433en75piyd.onion/?cat=3">Hacking</a>
<a href="http://shadowm4vpk2xffxqx5ngu5ckrq63oraoyb6hs7w23yaaaaaaaaaaaaaa.onion">Sponsored SHADOW MARKET a secure market</a>
<a href="http://dnlinksokifwzfjbvedvxu3xdiyn7sjr6msbau3bmaoaaaaaaaaaaaaaa.onion">Discover the Best Darknet Links Directory</a>
</div></body></html>"""
AMNESIA = dict(dw.ENGINES)["Amnesia"]


def test_an_engines_menus_and_ads_are_not_results_for_a_query():
    assert dw.parse_results("Amnesia", AMNESIA, MENU_PAGE, "ShinyHunters") == []
    # without a query to check against, OpenTor's take-every-link behaviour is kept
    assert len(dw.parse_results("Amnesia", AMNESIA, MENU_PAGE)) == 5


def test_a_link_on_such_a_page_counts_when_it_mentions_the_query_even_as_a_shorter_word():
    page = MENU_PAGE.replace("</div></body>", f'<a href="{ONION_A}/post">ShinyHunters leak thread</a></div></body>')
    assert dw.parse_results("Amnesia", AMNESIA, page, "ShinyHunters") == [("ShinyHunters leak thread", f"{ONION_A}/post")]
    assert dw.parse_results("Amnesia", AMNESIA, page, "Shinyhunter")[0][0] == "ShinyHunters leak thread"   # a typo that drops a letter
    assert dw.parse_results("Amnesia", AMNESIA, page, "lockbit") == []


def test_a_recognised_result_layout_is_trusted_whatever_the_title_says():
    got = dw.parse_results("Ahmia", AHMIA, PAGE, "totally unrelated words")
    assert ("Another page about it", ONION_B) in got and len(got) == 3


def test_a_domain_query_matches_a_clearnet_host_but_a_random_onion_host_matches_nothing():
    assert dw.relevance("facaai3.com", "News", "http://facaai3.com/post") > 0
    assert dw.relevance("facaai3", "News", "http://facaai3zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz.onion/") == 0


def test_a_search_over_menu_only_engines_finds_nothing_and_says_the_engines_answered():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=MENU_PAGE)
    result = dw.search(detect("ShinyHunters"), client=fake_client(handler), engines=["Amnesia", "Excavator"])
    assert result.answered and result.hits == [] and [e.hits for e in result.engines] == [0, 0]


def test_stored_menu_links_are_recognised_as_unrelated():
    assert dw.is_unrelated("ShinyHunters", "Marketplaces", "http://a.onion/?cat=1", ["Amnesia"]) is True
    assert dw.is_unrelated("ShinyHunters", "Marketplaces", "http://a.onion/?cat=1", ["Amnesia", "Ahmia"]) is False
    assert dw.is_unrelated("ShinyHunters", "ShinyHunters leak", "http://a.onion/", ["Amnesia"]) is False


AHMIA_HOME = '<form id="searchForm" action="/search/"><input name="q"><input type="hidden" name="e0e3ab" value="3f63aa"></form>'


def test_hidden_form_fields_are_read_from_the_search_form_only():
    assert dw.hidden_fields(AHMIA_HOME) == {"e0e3ab": "3f63aa"}
    other = '<form><input name="user"><input type="hidden" name="csrf" value="x"></form>' + AHMIA_HOME
    assert dw.hidden_fields(other) == {"e0e3ab": "3f63aa"}
    assert dw.hidden_fields("") == {} and dw.hidden_fields("<form><input name='q'></form>") == {}


def test_an_engine_with_a_hidden_token_gets_it_from_its_home_page_first():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path + ("?" + request.url.query.decode() if request.url.query else ""))
        if request.url.path == "/":
            return httpx.Response(200, text=AHMIA_HOME)
        return httpx.Response(200, text=PAGE) if "e0e3ab=3f63aa" in request.url.query.decode() else httpx.Response(302)
    result = dw.search(detect("ShinyHunters"), client=fake_client(handler), engines=["Ahmia"])
    assert result.engines[0].status == "ok" and result.engines[0].hits == 3
    assert seen[0] == "/" and "q=shinyhunters" in seen[1] and "e0e3ab=3f63aa" in seen[1]


def test_an_unusable_proxy_url_sends_nothing():
    result = dw.search(detect("ShinyHunters"), proxy_url="")
    assert result.refused and "TOR_SOCKS_URL" in result.refused and not result.answered


# --------------------------------------------------------------------- TOR_SOCKS_URL
@pytest.mark.parametrize("value,expected", [
    ("", DEFAULT_TOR_SOCKS_URL),
    ("socks5h://127.0.0.1:9050", "socks5h://127.0.0.1:9050"),
    ("socks5://127.0.0.1:9050", "socks5h://127.0.0.1:9050"),       # upgraded: Tor must resolve the names
    ("SOCKS5H://100.64.0.7:9050", "socks5h://100.64.0.7:9050"),    # a Tailscale address
    ("socks5h://[::1]:9050", "socks5h://[::1]:9050"),
    ("http://127.0.0.1:9050", ""), ("socks4://127.0.0.1:9050", ""), ("socks5h://127.0.0.1", ""),
    ("socks5h://127.0.0.1:99999", ""), ("socks5h://:9050", ""), ("socks5h://h:1/path", ""),
    ("socks5h://h:1 ", "socks5h://h:1"), ("socks5h://h:1\n", "socks5h://h:1"), ("socks5h://h :1", ""),
])
def test_tor_socks_url_is_validated(value, expected):
    assert _tor_url(value) == expected


def test_tor_status_says_when_nothing_listens():
    assert dw.tor_status("").configured is False
    status = dw.tor_status("socks5h://127.0.0.1:1", timeout=1)
    assert status.configured and not status.reachable and "make tor-up" in status.detail


# --------------------------------------------------------------------- found in review (2026-10-24)
ONIONLAND = dict(dw.ENGINES)["OnionLand"]


def test_a_redirect_link_on_an_unrecognised_page_is_unwrapped_and_does_not_break_the_page():
    """The redirect's parameters once replaced the query, so the next relevance check raised and the engine
    lost every result. OnionLand has no recognised layout: its links are judged against the query."""
    page = (f'<a href="/redirect/?redirect_url={ONION_A}%2Fshinyhunters">ShinyHunters leak site</a>'
            f'<a href="{ONION_B}/menu">Engine menu</a>'
            f'<a href="{ONION_B}/shinyhunters-mirror">A mirror of it</a>')
    assert dw.parse_results("OnionLand", ONIONLAND, page, "ShinyHunters") == [
        ("ShinyHunters leak site", f"{ONION_A}/shinyhunters"), ("A mirror of it", f"{ONION_B}/shinyhunters-mirror")]
    assert len(dw.parse_results("OnionLand", ONIONLAND, page, None)) == 3     # no query: every link, as OpenTor


def test_a_link_with_an_impossible_port_is_skipped_not_fatal_to_the_page():
    page = (f'<div class="result"><a href="{ONION_A}:99999/x">Bad port link</a></div>'
            f'<div class="result"><a href="{ONION_B}/leak">Good link</a></div>')
    assert dw.canonical_url(f"{ONION_A}:99999/x") is None
    assert dw.parse_results("Ahmia", AHMIA, page, "leak") == [("Good link", f"{ONION_B}/leak")]


def test_a_query_longer_than_what_is_sent_is_refused_not_cut():
    """A cut-down text was sent to the engines, then the full one could not be stored (500, no audit row)."""
    assert dw.eligibility(detect("a" * dw.MAX_QUERY_CHARS)) is None
    assert "at most" in (dw.eligibility(detect("a" * (dw.MAX_QUERY_CHARS + 1))) or "")


@pytest.mark.parametrize("text, safe", [
    ("Torpedo ransomware group leaks", True), ("Stuxnet torpedo control firmware", True),
    ("pedo forum", False), ("PedoBear archive", False), ("paedophile network", False), ("pedo-videos", False),
])
def test_pedo_is_read_at_the_start_of_a_word_only(text, safe):
    assert dw.is_content_safe(text) is safe


def test_tor_status_never_names_the_proxy_address():
    """The detail reaches every viewer's browser (GET /darkweb/status, the switch's tooltip)."""
    status = dw.tor_status("socks5h://127.0.0.1:1", timeout=1)
    assert "127.0.0.1" not in status.detail and ":1" not in status.detail


# --------------------------------------------------------------------- the rule that makes it thread-safe
def test_the_module_never_imports_the_database_or_the_repository():
    """ADR 0002: it runs on worker threads, so it must not be able to reach a Session."""
    mods = [m for m in sys.modules if m.startswith("banteay.sources.darkweb")]
    assert mods
    source = pathlib.Path(dw.__file__).read_text(encoding="utf-8")
    for forbidden in ("banteay.db", "..db", "..repository", "sqlalchemy"):
        assert f"import {forbidden}" not in source and f"from {forbidden}" not in source
