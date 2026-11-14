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

# Ahmia's result page, as measured live 2026-10-25 (structure only): `li.result` > `h4 a` title, `p` description,
# `cite` host. The first link is Ahmia's own redirect wrapper.
PAGE = f"""<html><body>
<a href="/">Home page</a>
<ol class="searchResults">
<li class="result"><h4><a href="/search/redirect?search_term=x&redirect_url=http%3A%2F%2Fabcdefghij234567abcdefghij234567abcdefghij234567abcdefgh.onion%2Fleak%2F">ShinyHunters leak site</a></h4>
  <p>Data stolen by ShinyHunters, posted for sale.</p><cite>abcdefgh.onion</cite></li>
<li class="result"><h4><a href="{ONION_B}/">Another page about it</a></h4><p>No description provided</p></li>
<li class="result"><h4><a href="{ONION_B}/">Another page about it (again)</a></h4><p></p></li>
<li class="result"><h4><a href="http://example.org/news">A clearnet news item</a></h4><p>News.</p></li>
<li class="result"><h4><a href="x">no</a></h4></li>
</ol></body></html>"""


def pairs(found) -> list[tuple[str, str]]:
    return [(f.title, f.url) for f in found]


def fake_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


# --------------------------------------------------------------------- parsing
def test_results_are_titles_and_canonical_links():
    found = dw.parse_results("Ahmia", AHMIA, PAGE)
    got = pairs(found)
    assert ("ShinyHunters leak site", f"{ONION_A}/leak") in got       # unwrapped, trailing slash gone
    assert found[0].snippet == "Data stolen by ShinyHunters, posted for sale."   # the engine's description
    assert ("Another page about it", ONION_B) in got
    assert ("A clearnet news item", "http://example.org/news") in got   # the clearnet fallback
    assert len([u for _, u in got if u == ONION_B]) == 1               # one link, once per page
    assert all(len(t) >= 4 for t, _ in got)


def test_a_link_back_to_the_engine_itself_is_not_a_result():
    own = AHMIA.split("/search")[0]
    page = f'<li class="result"><h4><a href="{own}/about">About this search engine</a></h4></li>'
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
    """Each named engine answers with its own (structure-faithful) result page; every other engine with 503."""
    pages = {dict(dw.ENGINES)[e].split("/")[2]: ENGINE_PAGES.get(e, PAGE) for e in engines}

    def handler(request: httpx.Request) -> httpx.Response:
        page = pages.get(request.url.host or "")
        return httpx.Response(200, text=page) if page is not None else httpx.Response(503)
    return handler


def test_engines_are_asked_in_parallel_and_their_answers_merged():
    result = dw.search(detect("ShinyHunters"), client=fake_client(page_for("Ahmia", "Torland")))
    active = [n for n, _ in dw.ENGINES if n not in dw.INACTIVE]
    assert result.answered and result.engines_ok == 2 and result.asked == len(active)
    by = {e.name: e for e in result.engines}
    assert by["Ahmia"].status == "ok" and by["Ahmia"].hits == 3
    assert by["Excavator"].status == "error" and by["Excavator"].error == "HTTP 503"
    assert [e.name for e in result.engines] == active   # engine order, not arrival order; inactive ones not asked
    assert {e for h in result.hits for e in h.engines} == {"Ahmia", "Torland"}
    assert result.hits[0].snippet                      # the engine's description travels with the hit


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
# An engine with no layout (Torgol answers with an empty page) falls back to OpenTor's reading of every link.
TORGOL = dict(dw.ENGINES)["Torgol"]


def test_an_engines_menus_and_ads_are_not_results_for_a_query():
    assert dw.parse_results("Torgol", TORGOL, MENU_PAGE, "ShinyHunters") == []
    # without a query to check against, OpenTor's take-every-link behaviour is kept
    assert len(dw.parse_results("Torgol", TORGOL, MENU_PAGE)) == 5
    # an engine with a layout finds no result in a page of menus, whatever the query
    assert dw.parse_results("Amnesia", dict(dw.ENGINES)["Amnesia"], MENU_PAGE) == []


def test_a_link_on_such_a_page_counts_when_it_mentions_the_query_even_as_a_shorter_word():
    page = MENU_PAGE.replace("</div></body>", f'<a href="{ONION_A}/post">ShinyHunters leak thread</a></div></body>')
    assert pairs(dw.parse_results("Torgol", TORGOL, page, "ShinyHunters")) == [("ShinyHunters leak thread", f"{ONION_A}/post")]
    assert dw.parse_results("Torgol", TORGOL, page, "Shinyhunter")[0].title == "ShinyHunters leak thread"   # a typo that drops a letter
    assert dw.parse_results("Torgol", TORGOL, page, "lockbit") == []


def test_a_recognised_result_layout_is_trusted_whatever_the_title_says():
    got = pairs(dw.parse_results("Ahmia", AHMIA, PAGE, "totally unrelated words"))
    assert ("Another page about it", ONION_B) in got and len(got) == 3


def test_a_domain_query_matches_a_clearnet_host_but_a_random_onion_host_matches_nothing():
    assert dw.relevance("facaai3.com", "News", "http://facaai3.com/post") > 0
    assert dw.relevance("facaai3", "News", "http://facaai3zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz.onion/") == 0


def test_a_search_over_menu_only_engines_finds_nothing_and_says_the_engines_answered():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=MENU_PAGE)
    result = dw.search(detect("ShinyHunters"), client=fake_client(handler), engines=["Excavator", "Torgol"])
    assert result.answered and result.hits == [] and [e.hits for e in result.engines] == [0, 0]
    assert [e.layout for e in result.engines] == [True, False]     # "nothing listed" vs "page not understood"


def test_stored_menu_links_are_recognised_as_unrelated():
    assert dw.is_unrelated("ShinyHunters", "Marketplaces", "http://a.onion/?cat=1", ["Torgol"]) is True
    assert dw.is_unrelated("ShinyHunters", "Marketplaces", "http://a.onion/?cat=1", ["Torgol", "Ahmia"]) is False
    assert dw.is_unrelated("ShinyHunters", "ShinyHunters leak", "http://a.onion/", ["Torgol"]) is False
    assert dw.is_unrelated("ShinyHunters", "Marketplaces", "http://a.onion/", ["Torgol"], "ShinyHunters leak") is False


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
    lost every result. On an engine with no layout, links are judged against the query."""
    page = (f'<a href="/redirect/?redirect_url={ONION_A}%2Fshinyhunters">ShinyHunters leak site</a>'
            f'<a href="{ONION_B}/menu">Engine menu</a>'
            f'<a href="{ONION_B}/shinyhunters-mirror">A mirror of it</a>')
    assert pairs(dw.parse_results("Torgol", TORGOL, page, "ShinyHunters")) == [
        ("ShinyHunters leak site", f"{ONION_A}/shinyhunters"), ("A mirror of it", f"{ONION_B}/shinyhunters-mirror")]
    assert len(dw.parse_results("Torgol", TORGOL, page, None)) == 3     # no query: every link, as OpenTor


def test_a_link_with_an_impossible_port_is_skipped_not_fatal_to_the_page():
    page = (f'<li class="result"><h4><a href="{ONION_A}:99999/x">Bad port link</a></h4></li>'
            f'<li class="result"><h4><a href="{ONION_B}/leak">Good link</a></h4></li>')
    assert dw.canonical_url(f"{ONION_A}:99999/x") is None
    assert pairs(dw.parse_results("Ahmia", AHMIA, page, "leak")) == [("Good link", f"{ONION_B}/leak")]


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


# --------------------------------------------------------------------- each engine's own layout (ADR 0049)
# One result page per engine, with the STRUCTURE measured live on 2026-10-25 (searches for "lockbit" and
# "ransomware") and the content replaced by safe text. Each has one result about ShinyHunters, and the ads or
# menus the real page had around it. OpenTor's reading (every link) returned the menus and ads, and missed
# OnionLand's results entirely (their links are encrypted redirects).
LEAK = "http://leakleakleakleak234567leakleakleak234567leakleakleak234567aa.onion/shinyhunters"
AD = "/ads/click?s=eyJpdiI6ImFkIn0="
ENGINE_PAGES: dict[str, str] = {
    "OnionLand": f"""<div class="result-block"><div class="title"><a data-category="sponsored-text" href="{AD}">Buy cheap hosting</a></div>
        <div class="link">http://adadadad.onion</div><div class="desc">An advert.</div></div>
      <div class="result-block"><div class="title"><a data-category="text-result" href="/r?s=eyJpdiI6InJlYWwifQ==">ShinyHunters leak blog</a></div>
        <div class="link">{LEAK}</div><div class="desc">Posts by <strong>ShinyHunters</strong> about stolen data.</div></div>
      <div class="suggestions"><a href="/search?q=shinyhunters+leak&related=1">shinyhunters leak</a></div>""",
    "Amnesia": f"""<ul><li><a href="http://amndir7jfxnt5glt2tsevwjlnwdvknttxygubw27ulq5c433en75piyd.onion/?cat=1">Marketplaces</a></li></ul>
      <div class="results"><h2><a href="{LEAK}" target="_blank">ShinyHunters leak blog</a></h2>
        <a href="{LEAK}">{LEAK}</a><p class="site_desc">Posts by ShinyHunters about stolen data.</p></div>""",
    "Torland": f"""<div class="searchResults"><div class="rezultat"><h3><a href="{LEAK}"><strong>ShinyHunters</strong> leak blog</a>
        <a class="websnapr" href="{LEAK}"><img src="x.png"/></a></h3> Posts by ShinyHunters about stolen data.<br/>
        <cite>{LEAK}</cite> - <span class="date">14 Jul 2025</span></div></div>""",
    "Excavator": f"""<div class="pricing-header mx-auto text-center"><h1><a href="http://2fd6cemt4gmccflhm6imvdfvli3nf7zn6rfrwpsy7uhxrgbypvwf5fad.onion">EXCAVATOR</a></h1></div>
      <div class="container"><div class="mx-auto"><h6 class="text-truncate"><a href="{LEAK}">ShinyHunters leak blog</a></h6>
        {LEAK} <p class="text-truncate"><b>ShinyHunters</b> posts about stolen data.</p></div></div>""",
    "Onionway": f"""<article class="card"><div class="card-body"><div class="placement-label">Sponsored</div><h5 class="title">TOP ONIONS</h5>
        <p class="desc">An advert.</p><div class="result-url">http://adadadad.onion/</div></div></article>
      <article class="row s_result organic-result"><div class="col"><div class="card"><div class="card-body">
        <a href="{LEAK}"><h2 class="title"><mark>ShinyHunters</mark> leak blog</h2></a>
        <p class="desc">Posts by <mark>ShinyHunters</mark> about stolen data.</p><div class="result-url">{LEAK}</div></div></div></div></article>""",
    "TheDeepSearches": f"""<div class="docs"><div class="doc"><a class="title" href="{AD}"><b>Buy cheap hosting</b></a><br/>
        <span class="label-ad">Ad</span><a class="link" href="{AD}">http://adadadad.onion</a><p class="desc">An advert.</p></div>
      <div class="doc"><a class="title" href="{LEAK}"><b>ShinyHunters leak blog</b></a><br/><a class="link" href="{LEAK}">{LEAK}</a><br/>
        <p class="desc">Posts by <strong>ShinyHunters</strong> about stolen data.</p></div></div>""",
    "DuckDuckGo-Tor": """<div class="result results_links web-result"><div class="links_main result__body"><h2 class="result__title">
        <a class="result__a" href="/l/?uddg=https%3A%2F%2Fnews.example.org%2Fshinyhunters&amp;rut=abc">ShinyHunters leak blog</a></h2>
        <a class="result__snippet" href="/l/?uddg=https%3A%2F%2Fnews.example.org%2Fshinyhunters">Posts by <b>ShinyHunters</b> about stolen data.</a>
        </div></div>""",
    "Tor66": f"""<div class="sresults"><form action="/search"><input name="q" value="shinyhunters"/></form>
      <b><a href="{LEAK}">ShinyHunters leak blog</a></b> <br/>Posts by ShinyHunters about stolen data. <br/>
      <a href="/serviceinfo/?dom=leak.onion">i</a> <a href="{LEAK}">{LEAK}</a> <br/><hr/></div>""",
}


@pytest.mark.parametrize("engine", sorted(ENGINE_PAGES))
def test_each_engine_layout_finds_its_one_result_with_its_description_and_skips_its_ads(engine):
    page = dw.parse_page(engine, dict(dw.ENGINES)[engine], ENGINE_PAGES[engine], "ShinyHunters")
    assert page.layout is True
    assert len(page.found) == 1, page.found
    found = page.found[0]
    assert found.title == "ShinyHunters leak blog"
    expected = "https://news.example.org/shinyhunters" if engine == "DuckDuckGo-Tor" else LEAK
    assert found.url == expected
    assert "stolen data" in found.snippet and LEAK not in found.snippet
    # OnionLand and TheDeepSearches put ads among their results (skipped, counted); Onionway's sponsored card is
    # not an `organic-result`, so the layout never reads it
    assert page.ads == (1 if engine in ("OnionLand", "TheDeepSearches") else 0)


def test_onionland_takes_the_real_address_from_its_link_line_not_the_encrypted_redirect():
    found = dw.parse_results("OnionLand", dict(dw.ENGINES)["OnionLand"], ENGINE_PAGES["OnionLand"])
    assert [f.url for f in found] == [LEAK]


def test_an_engine_whose_page_has_no_layout_says_so():
    page = dw.parse_page("Torgol", TORGOL, "<html><body></body></html>", "ShinyHunters")
    assert page.layout is False and page.found == []


# --------------------------------------------------------------------- does it mention the query?
@pytest.mark.parametrize("query,qtype,title,url,snippet,expected", [
    # a domain is an exact string: "Njalla — .com" is not about facaai3.com (measured: Ahmia listed it)
    ("facaai3.com", "domain", "Njalla — .com", "http://njalla.onion", "Privacy domains", "none"),
    ("facaai3.com", "domain", "C2 list", "http://a.onion/x", "seen calling facaai3.com:443", "exact"),
    ("facaai3.com", "domain", "C2 list", "http://a.onion/x", "seen calling api.facaai3.com", "exact"),   # a subdomain
    ("facaai3.com", "domain", "C2 list", "http://a.onion/x", "defanged: facaai3[.]com", "exact"),
    ("facaai3.com", "domain", "Other", "http://a.onion/x", "notfacaai3.com is different", "none"),
    ("facaai3.com", "domain", "Other", "http://a.onion/x", "facaai3.company", "none"),
    ("evil@example.com", "email", "not Evil", "http://a.onion", "nothing evil here", "none"),
    ("evil@example.com", "email", "Combo list", "http://a.onion", "evil(at)example.com:hunter2", "exact"),
    ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "btc_address", "Wallet", "http://a.onion", "send to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "exact"),
    ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "btc_address", "Wallet", "http://a.onion", "1a1zp1ep5qgefi2dmpttfl5slmv7divfna", "none"),
    ("lockbit leak", "keyword", "LockBit leak site", "http://a.onion", "", "exact"),
    ("lockbit leak", "keyword", "LockBit blog", "http://a.onion", "", "partial"),
    ("lockbit leak", "keyword", "LockBit blog", "http://a.onion", "the leak list", "exact"),   # in the description
    ("lockbit", "keyword", "Hacking services", "http://a.onion", "", "none"),
])
def test_match_kind(query, qtype, title, url, snippet, expected):
    assert dw.match_kind(query, qtype, title, url, snippet) == expected


# Titles and queries measured 2026-11-14 (stored searches 13-18): a generic word ("databreach") matched every
# leak-forum and Telegram promo, and "sec" matched "op-sec" and "security".
@pytest.mark.parametrize("query,title,snippet,expected", [
    # only the generic word: not a result for CADT / the Philippine SEC
    ("cadt databreach", "⭐⭐⭐TELEGRAM FREE DATABREACH SEARCHES - DOXX ANYONE!⭐⭐⭐", "search databreaches, info leaks", "none"),
    ("cadt databreach", "361M telegram combolis or gen/2026 ig databreach? • Dark Hacker Zone", "", "none"),
    ("philippines sec databreach", "How can I reach and download databreach from wattpad at 2020?", "", "none"),
    # one of two specific words alone is not enough either
    ("philippines sec databreach", "Philippines - BBC Sport", "Death toll from Philippines ferry fire", "none"),
    ("philippines sec databreach", "Netflix/Op-sec-ads: Op sec ads to promote good opsec", "", "none"),
    ("philippines sec databreach", "Grayscale wins its lawsuit against the SEC", "", "none"),
    # the specific word is there: a result, exact when everything is
    ("cadt databreach", "CADT databreach claimed by a ransomware group", "", "exact"),
    ("cadt databreach", "CADT staff portal", "", "partial"),
    ("philippines sec databreach", "Philippines SEC databreach: 2M records", "", "exact"),
    ("philippines sec databreach", "Philippine SEC leak", "", "exact"),      # singular; "leak" is the same event as "databreach"
    ("philippines sec databreach", "Philippines databreach sale", "", "none"),                     # one specific word + the generic one
    ("philippines sec databreach", "SEC Philippines advisory on the new filing rules", "", "partial"),   # both specific words
    # 2026-11-14: one specific word plus a word of the breach family is still a namesake, not the Philippine SEC
    ("philippines sec databreach", "GHOST SEC - Kerala Data Leaking Network", "40TB+ exclusive Kerala leaked content", "none"),
    ("philippines sec databreach", "US SEC Approves Wall Street Data Breach Reporting Regs", "", "none"),
    ("philippines sec databreach", "SEC Transfers Green Equity Label Accreditation to PSE", "", "none"),
    # the SEC's own advisory calls it a "data security incident": the same event as a "databreach"
    ("philippines sec databreach", "SEC Philippines on X: Advisory on Data Security Incident", "the Securities and Exchange Commission (SEC) became aware of reports", "exact"),
    # whole words: "sec" is not in "security" or "second"
    ("sec", "Security tips", "second thoughts", "none"),
    ("sec", "SEC filing pre-release", "", "exact"),
    # a query made only of generic words is read as before
    ("data breach", "Breach Bound", "", "partial"),
    ("ransomware", "Ransomware gang list", "", "exact"),
    # plurals either way
    ("shinyhunter", "ShinyHunters leak", "", "exact"),
    ("qilin ransomware", "Qilin blog", "", "partial"),
    ("qilin ransomware", "Ransomware as a service", "", "none"),
])
def test_a_generic_word_or_half_an_entity_is_not_a_result(query, title, snippet, expected):
    assert dw.match_kind(query, "keyword", title, "http://a.onion/", snippet) == expected


def test_results_that_mention_the_query_come_first_then_independent_agreement():
    hits, _ = dw.merge_hits([
        ("Ahmia", [dw.Found("Hosting", "http://h.onion", "cheap hosting"), dw.Found("Leak about LockBit", "http://l.onion", "")]),
        ("Ahmia-clearnet", [dw.Found("Hosting", "http://h.onion", "")]),
        ("Torland", [dw.Found("LockBit mirror", "http://m.onion", "")]),
        ("Tor66", [dw.Found("LockBit mirror", "http://m.onion", "")]),
    ], query="lockbit")
    assert [h.url for h in hits] == ["http://m.onion", "http://l.onion", "http://h.onion"]
    assert dw.agreement(("Ahmia", "Ahmia-clearnet")) == 1 and dw.agreement(("Torland", "Tor66")) == 2


def test_a_description_the_filter_would_withhold_withholds_the_result():
    hits, withheld = dw.merge_hits([("Ahmia", [dw.Found("Innocent title", "http://a.onion", "best cp links here"),
                                               dw.Found("LockBit blog", "http://b.onion", "leak list")])], query="lockbit")
    assert [h.url for h in hits] == ["http://b.onion"] and withheld == 1


def test_inactive_engines_are_not_asked_unless_named():
    asked: set[str] = set()

    def handler(request: httpx.Request) -> httpx.Response:
        asked.add(request.url.host or "")
        return httpx.Response(200, text="")
    dw.search(detect("ShinyHunters"), client=fake_client(handler))
    hosts = {n: u.split("/")[2] for n, u in dw.ENGINES}
    assert not {hosts[n] for n in dw.INACTIVE} & asked
    assert set(dw.INACTIVE) == {"OSS", "Torgol"}
    named = dw.search(detect("ShinyHunters"), client=fake_client(handler), engines=["Torgol"])
    assert [e.name for e in named.engines] == ["Torgol"]


def test_duckduckgo_is_asked_through_its_plain_html_page():
    """Its .onion front page is JavaScript only (measured: the word searched appears only inside <script>)."""
    assert "/html/?q=" in dict(dw.ENGINES)["DuckDuckGo-Tor"]


# 2026-11-14, `cadt databreach` on the open web: the two real reports never say "databreach", the namesakes never say anything about one.
@pytest.mark.parametrize("title,snippet,expected", [
    ("The Threat Wire on X: \"Cambodia's CADT and IDT Systems ...", "CADT and IDT Systems Allegedly Breached via RCE Threat actor", "exact"),
    ("VECERT Analyzer on X: ALLEGED ...", "alleged exfiltration of a 5.8-gigabyte data dump belonging to the Cambodia Academy (CADT)", "exact"),
    ("Telegram: View @cadt_official", "CADT is striving to be a national flagship research and education institution", "partial"),
    ("CADT confessions - Facebook", "There is no refuge from confession but suicide", "partial"),
    ("CAD+T Solutions | Ansfelden", "cadt-solutions events training", "partial"),
    ("Telegram: View @databreach", "free databreach searches", "none"),
])
def test_a_report_of_the_event_matches_even_without_the_literal_word(title, snippet, expected):
    assert dw.match_kind("cadt databreach", "keyword", title, "http://a.example/", snippet) == expected


def test_a_generic_word_family_does_not_make_unrelated_words_match():
    assert dw.match_kind("qilin ransomware", "keyword", "Qilin breach claimed", "http://a.onion/", "") == "partial"   # breach is not ransomware
    assert dw.match_kind("qilin ransomware", "keyword", "Qilin extortion site", "http://a.onion/", "") == "exact"
    assert dw.match_kind("cadt databreach", "keyword", "CADT breakfast menu", "http://a.onion/", "") == "partial"     # whole words only
