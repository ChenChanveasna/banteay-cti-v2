"""Real analyst inputs: what `detect()` and `extract_iocs()` do with them.

Found by running ~110 hand-picked inputs through the code on 2026-09-20; see
"Known defects" in CLAUDE.md. `CORRECT` was right from the start. Everything
under "formerly gaps" was mis-handled and is now fixed - each was first pinned as
`xfail(strict=True)`, which is how the fix was proven (the marker flipped to
XPASS(strict) the moment the behaviour changed) before being turned into an
ordinary test.
"""

from __future__ import annotations

import pytest

from banteay.indicators import IocType, detect, extract_iocs, url_host

pytestmark = [pytest.mark.unit, pytest.mark.fuzz]

CORRECT = [
    ("1.2.3.4", IocType.IPV4, "1.2.3.4"),
    (" 1.2.3.4 ", IocType.IPV4, "1.2.3.4"),
    ("1[.]2[.]3[.]4", IocType.IPV4, "1.2.3.4"),
    ("1.2.3.4/24", IocType.CIDR, "1.2.3.0/24"),
    ("2001:DB8:0:0:0:0:0:1", IocType.IPV6, "2001:db8::1"),
    ("001.002.003.004", IocType.KEYWORD, "001.002.003.004"),   # ambiguous octal: refused on purpose
    ("EXAMPLE.com", IocType.DOMAIN, "example.com"),
    ("example.com.", IocType.DOMAIN, "example.com"),
    ("münchen.de", IocType.DOMAIN, "xn--mnchen-3ya.de"),
    ("MÜNCHEN.DE", IocType.DOMAIN, "xn--mnchen-3ya.de"),
    ("facaai3.com", IocType.DOMAIN, "facaai3.com"),
    ("example.com/path", IocType.URL, "http://example.com/path"),
    ("hxxp://a[.]com/x", IocType.URL, "http://a.com/x"),
    ("HTTP://EXAMPLE.COM/PATH", IocType.URL, "http://example.com/PATH"),   # path case is significant
    ("https://a.com#frag", IocType.URL, "https://a.com/"),
    ("http://a.com./x", IocType.URL, "http://a.com/x"),
    ("http://münchen.de/x", IocType.URL, "http://xn--mnchen-3ya.de/x"),
    ("D41D8CD98F00B204E9800998ECF8427E", IocType.MD5, "d41d8cd98f00b204e9800998ecf8427e"),
    ("CVE-2021-44228", IocType.CVE, "CVE-2021-44228"),
    ("cve-2021-44228", IocType.CVE, "CVE-2021-44228"),
    ("T1059.001", IocType.ATTACK_TECHNIQUE, "T1059.001"),
    ("t1059", IocType.ATTACK_TECHNIQUE, "T1059"),
    ("as15169", IocType.ASN, "AS15169"),
    ("A@B.com", IocType.EMAIL, "A@b.com"),
    ("a@b[.]com", IocType.EMAIL, "a@b.com"),
    ("C:\\Windows\\System32\\cmd.exe", IocType.FILE_PATH, "C:\\Windows\\System32\\cmd.exe"),
    ("evil.exe", IocType.FILE_NAME, "evil.exe"),
    ("report.zip", IocType.FILE_NAME, "report.zip"),           # .zip is also a TLD; the file reading wins
    ("Sandworm", IocType.KEYWORD, "sandworm"),
    ("javascript:alert(1)", IocType.KEYWORD, "javascript:alert(1)"),
    ("ex\u0430mple.com", IocType.DOMAIN, "xn--exmple-4nf.com"),
]


@pytest.mark.parametrize("raw, expected_type, expected_value", CORRECT)
def test_correct_classification(raw: str, expected_type: IocType, expected_value: str) -> None:
    indicator = detect(raw)
    assert (indicator.type, indicator.value) == (expected_type, expected_value)


def test_homoglyph_domain_does_not_merge_with_the_real_one() -> None:
    assert detect("ex\u0430mple.com").lookup_key != detect("example.com").lookup_key


# ------------------------------------------------------- formerly gaps, now fixed


@pytest.mark.parametrize("raw, expected", [
    ("1.2.3.4:443", "ipv4:1.2.3.4"),                  # firewall/netstat exports are ip:port
    ("[2001:db8::1]:443", "ipv6:2001:db8::1"),
    ("1.2.3.4.", "ipv4:1.2.3.4"),                     # trailing dot works for domains, not IPs
])
def test_fixed_ip_with_port_or_trailing_dot(raw: str, expected: str) -> None:
    assert detect(raw).lookup_key == expected


def test_port_is_dropped_but_said_so() -> None:
    indicator = detect("1.2.3.4:443")
    assert indicator.confidence < 100
    assert any("port 443" in note for note in indicator.notes)


@pytest.mark.parametrize("raw", ["1:2", "12:30", "localhost:8080", "a.b:80", "1.2.3.4:0",
                                 "1.2.3.4:65536", "example.com:", "2001:db8::1:99999"])
def test_host_port_rule_does_not_swallow_non_endpoints(raw: str) -> None:
    assert detect(raw).type is IocType.KEYWORD or detect(raw).type is IocType.IPV6


def test_fixed_backslash_hosts_cannot_smuggle_a_second_host() -> None:
    # (`evil.com\\.good.com` is deliberately not tested: `\\.` is a common
    # defang spelling of a dot, so that input is ambiguous rather than wrong.)
    assert url_host(detect("http://evil.com\\@good.com/x").value) == "evil.com"


def test_fixed_host_with_port_is_a_domain() -> None:
    assert detect("www.example.com:8080").lookup_key == "domain:www.example.com"


@pytest.mark.parametrize("raw", [
    "md5:d41d8cd98f00b204e9800998ecf8427e",
    "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "0xd41d8cd98f00b204e9800998ecf8427e",
    "D4:1D:8C:D9:8F:00:B2:04:E9:80:09:98:EC:F8:42:7E",
])
def test_fixed_prefixed_or_colon_hash(raw: str) -> None:
    assert detect(raw).type in (IocType.MD5, IocType.SHA1, IocType.SHA256)


def test_fixed_ipv6_zone_id_spellings_are_one_node() -> None:
    assert detect("fe80::1%eth0").lookup_key == detect("FE80::1%ETH0").lookup_key


def test_fixed_default_port_with_leading_zero_dedupes() -> None:
    assert detect("http://a.com:0080/").lookup_key == detect("http://a.com/").lookup_key


@pytest.mark.parametrize("raw", ["AS0", "AS4294967296"])
def test_fixed_out_of_range_asn_is_not_an_asn(raw: str) -> None:
    assert detect(raw).type is not IocType.ASN


def test_fixed_backslash_url_host_matches_the_browser() -> None:
    """Browsers treat `\\` as `/`, so this goes to evil.com. url_host() says
    good.com, which creates a wrong hosted-on edge and can dodge a stoplist."""
    assert url_host(detect("http://evil.com\\@good.com/x").value) == "evil.com"


# ---------------------------------------------------- extraction, formerly gaps
@pytest.mark.parametrize("prose", [
    "call os.path.join and System.Net.WebClient",
    "requests.get(url) then self.assertTrue",
])
def test_fixed_code_identifiers_are_not_domains(prose: str) -> None:
    assert [i for i in extract_iocs(prose) if i.type is IocType.DOMAIN] == []


def test_fixed_ipv6_in_prose_is_extracted() -> None:
    assert "ipv6:2606:4700:4700::1111" in {
        i.lookup_key for i in extract_iocs("resolver [2606:4700:4700::1111]:53 answered")}


def test_fixed_cidr_in_prose_keeps_its_prefix() -> None:
    assert "cidr:198.51.100.0/24" in {i.lookup_key for i in extract_iocs("block 198.51.100.0/24 now")}


def test_fixed_url_with_balanced_parentheses_is_not_cut() -> None:
    urls = [i.value for i in extract_iocs("see https://en.wikipedia.org/wiki/Foo_(bar) for more")]
    assert "https://en.wikipedia.org/wiki/Foo_(bar)" in urls


# --------------------------------------------------------- extraction, right
def test_ipv6_extraction_ignores_times_macs_and_private_addresses() -> None:
    text = "at 12:30:45 from aa:bb:cc:dd:ee:ff via fe80::1 and ::1 then 2606:4700:4700::1111"
    assert [i.value for i in extract_iocs(text) if i.type is IocType.IPV6] == ["2606:4700:4700::1111"]


def test_private_cidr_is_dropped_but_public_kept() -> None:
    keys = {i.lookup_key for i in extract_iocs("nets 10.0.0.0/8 and 192.168.0.0/16 and 198.51.100.0/24")}
    assert keys == {"cidr:198.51.100.0/24"}


def test_url_wrapped_in_prose_punctuation_still_loses_it() -> None:
    found = extract_iocs("(see http://evil.com/x) and [http://evil.com/y], then http://evil.com/z.")
    urls = {i.value for i in found if i.type is IocType.URL}
    assert urls == {"http://evil.com/x", "http://evil.com/y", "http://evil.com/z"}


def test_real_domains_survive_the_tld_allowlist() -> None:
    text = "C2 at evil-example.ru, update.xn--p1ai, phish.kh and staging.dc01.corp.local"
    domains = {i.value for i in extract_iocs(text) if i.type is IocType.DOMAIN}
    assert {"evil-example.ru", "update.xn--p1ai", "phish.kh", "staging.dc01.corp.local"} <= domains


def test_extraction_of_a_defanged_report() -> None:
    text = ("The actor used hxxps://update-check[.]xyz/a.php and dropped C:\\Users\\Public\\svc.exe "
            "(sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855). "
            "C2 at 154[.]23[.]182[.]117:443, also mail@evil[.]co.")
    keys = {i.lookup_key for i in extract_iocs(text)}
    assert {"url:https://update-check.xyz/a.php", "domain:update-check.xyz", "ipv4:154.23.182.117",
            "email:mail@evil.co", "file_name:svc.exe",
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"} <= keys


def test_extraction_drops_private_and_loopback_addresses() -> None:
    text = "192.168.1.10 10.1.1.1 172.16.0.4 127.0.0.1 169.254.169.254 and 8.8.8.8"
    assert [i.value for i in extract_iocs(text)] == ["8.8.8.8"]


def test_extraction_ignores_version_numbers_and_prose() -> None:
    text = "Upgrade to version 10.2.3.4 or v2.0.1.7; Dr. Smith e.g. i.e. U.S.A."
    assert extract_iocs(text) == []


# ------------------------------------------- plain English is not defang syntax
@pytest.mark.parametrize("prose, expected", [
    ("hosted at evil.com", {"domain:evil.com"}),
    ("the server at update-check.xyz responded", {"domain:update-check.xyz"}),
    ("C2 at evil-example.ru", {"domain:evil-example.ru"}),
    ("the red dot indicates it", set()),
])
def test_english_at_and_dot_are_not_defang_syntax(prose: str, expected: set[str]) -> None:
    """`hosted at evil.com` became the EMAIL `hosted@evil.com` and the domain was
    lost; `red dot indicates` became `red.indicates`."""
    assert {i.lookup_key for i in extract_iocs(prose)} == expected


@pytest.mark.parametrize("defanged, expected", [
    ("user at example dot com", "email:user@example.com"),
    ("admin at corp dot co dot uk", "email:admin@corp.co.uk"),
    ("user[at]evil[.]com", "email:user@evil.com"),
    ("user(at)evil(dot)com", "email:user@evil.com"),
    ("evil dot com", "domain:evil.com"),
])
def test_real_defang_spellings_still_work(defanged: str, expected: str) -> None:
    assert detect(defanged).lookup_key == expected
