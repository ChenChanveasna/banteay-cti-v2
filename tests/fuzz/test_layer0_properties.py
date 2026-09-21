"""Layer-0 properties, found by fuzzing on 2026-09-20.

Every test here states something that must be true for *all* inputs, not for
the handful an example-based test happens to list. `derandomize=True` makes
each run deterministic, so a failure in CI reproduces locally.

The properties that passed on first contact are kept too: they are what makes
the deduplication guarantee real, and a future tweak to `normalise_*()` is
exactly the kind of change that would break one silently.
"""

from __future__ import annotations

import ipaddress
import time

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from banteay.indicators import (
    IocType,
    detect,
    extract_iocs,
    ip_context,
    make_lookup_key,
    outbound_block_reason,
)

pytestmark = [pytest.mark.unit, pytest.mark.fuzz]

FUZZ = settings(
    max_examples=300, deadline=None, derandomize=True,
    suppress_health_check=list(HealthCheck),
)

ANY = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=200)
STRUCTURAL = st.text(alphabet="0123456789abcdefABCDEF.:/[]@-_%~?=&#\\ \t\nhxtpsw:", max_size=120)
TEXT = st.one_of(ANY, STRUCTURAL)
HEX = "0123456789abcdef"


# ------------------------------------------------------------ never crash
@FUZZ
@given(TEXT)
def test_detect_never_raises_and_is_wellformed(query: str) -> None:
    indicator = detect(query)
    assert indicator.lookup_key == make_lookup_key(indicator.type.value, indicator.value)
    if indicator.type is not IocType.KEYWORD:
        assert indicator.value != ""
        assert "\x00" not in indicator.lookup_key  # PostgreSQL text cannot hold NUL


@FUZZ
@given(TEXT)
def test_canonical_form_is_a_fixpoint(query: str) -> None:
    """Searching for what we display must find the same node, not create a
    second one."""
    indicator = detect(query)
    assume(indicator.type is not IocType.KEYWORD)
    assert detect(indicator.value).lookup_key == indicator.lookup_key


@FUZZ
@given(TEXT)
def test_extract_agrees_with_detect(text: str) -> None:
    for found in extract_iocs(text):
        assert detect(found.value).lookup_key == found.lookup_key


# --------------------------------------------------------- dedup variants
@FUZZ
@given(st.sampled_from([32, 40, 64, 128]), st.data())
def test_hash_case_and_padding_collapse(length: int, data: st.DataObject) -> None:
    digest = "".join(data.draw(st.lists(st.sampled_from(HEX), min_size=length, max_size=length)))
    keys = {detect(digest).lookup_key, detect(digest.upper()).lookup_key,
            detect("  " + digest + "\n").lookup_key}
    assert len(keys) == 1


@FUZZ
@given(st.integers(1, 140).filter(lambda n: n not in (32, 40, 64, 128)), st.data())
def test_wrong_length_hex_is_not_a_hash(length: int, data: st.DataObject) -> None:
    digest = "".join(data.draw(st.lists(st.sampled_from(HEX), min_size=length, max_size=length)))
    assert detect(digest).type not in (IocType.MD5, IocType.SHA1, IocType.SHA256, IocType.SHA512)


@FUZZ
@given(*[st.integers(0, 255)] * 4, st.sampled_from(["[.]", "(.)", "{.}", "[dot]", "(dot)"]))
def test_ipv4_defang_variants_collapse(a: int, b: int, c: int, d: int, sep: str) -> None:
    assert detect(f"{a}.{b}.{c}.{d}").lookup_key == detect(sep.join(map(str, (a, b, c, d)))).lookup_key


@FUZZ
@given(st.from_regex(r"[a-z0-9]{1,12}(\.[a-z0-9]{1,12}){1,3}\.(com|net|org|io|ru|cn)", fullmatch=True),
       st.sampled_from(["[.]", "(.)", "[dot]"]), st.booleans())
def test_domain_case_defang_and_trailing_dot_collapse(domain: str, sep: str, upper: bool) -> None:
    spelled = domain.upper() if upper else domain
    assert detect(spelled).lookup_key == detect(spelled.replace(".", sep)).lookup_key \
        == detect(domain + ".").lookup_key


@FUZZ
@given(st.from_regex(r"[a-z0-9]{1,10}\.(com|net|org)", fullmatch=True),
       st.sampled_from(["", ":80", ":443", ":8080"]),
       st.sampled_from(["http", "https", "HTTP", "hxxp", "hXXps"]),
       st.from_regex(r"(/[A-Za-z0-9_.~-]{0,8}){0,3}", fullmatch=True))
def test_url_host_case_collapses(host: str, port: str, scheme: str, path: str) -> None:
    assert detect(f"{scheme}://{host}{port}{path}").lookup_key \
        == detect(f"{scheme}://{host.upper()}{port}{path}").lookup_key


# ------------------------------------------- DEFECT #1: CGNAT was routable
V4_PREFIXES = ["0.", "10.", "100.64.", "100.127.", "127.", "169.254.", "172.16.", "172.31.",
               "192.0.0.", "192.0.2.", "192.88.99.", "192.168.", "198.18.", "198.19.",
               "198.51.100.", "203.0.113.", "224.", "239.", "240.", "255."]
V6_PREFIXES = ["::", "::1", "::ffff:", "64:ff9b::", "100::", "2001::", "2001:db8::", "2001:10::",
               "2002:", "fc00::", "fd00::", "fe80::", "fec0::", "ff02::", "2001:20::", "3fff::"]


@FUZZ
@given(st.sampled_from(V4_PREFIXES), *[st.integers(0, 255)] * 3)
def test_v4_never_called_routable_when_stdlib_says_not_global(prefix: str, x: int, y: int, z: int) -> None:
    """The dangerous direction only: calling a non-public address routable
    sends it to a third party (docs/adr/0004). Over-blocking is safe."""
    ip = ".".join(map(str, [*prefix.rstrip(".").split("."), x, y, z][:4]))
    context = ip_context(ip)
    if context.is_documentation:
        return
    assert (not context.is_routable) or ipaddress.ip_address(ip).is_global, ip


@FUZZ
@given(st.sampled_from(V6_PREFIXES), st.integers(0, 0xFFFF), st.integers(0, 0xFFFF))
def test_v6_never_called_routable_when_stdlib_says_not_global(prefix: str, x: int, y: int) -> None:
    ip = f"{prefix}{x:x}" if prefix.endswith("::") else f"{prefix}{x:x}:{y:x}"
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        assume(False)
    context = ip_context(ip)
    if context.is_documentation:
        return
    assert (not context.is_routable) or address.is_global, ip


def test_every_v4_slash16_agrees_with_stdlib() -> None:
    """Exhaustive over the whole IPv4 space at /16 granularity (65,536 blocks,
    four probes each): the only leak found was 100.64.0.0/10."""
    leaks = []
    for x in range(256):
        for y in range(256):
            for tail in ("0.0", "0.1", "128.7", "255.255"):
                ip = f"{x}.{y}.{tail}"
                context = ip_context(ip)
                if not context.is_documentation and context.is_routable \
                        and not ipaddress.ip_address(ip).is_global:
                    leaks.append(ip)
    assert not leaks, leaks[:5]


def test_extraction_drops_carrier_grade_nat() -> None:
    assert [i.value for i in extract_iocs("hosts 100.64.1.1 and 8.8.8.8")] == ["8.8.8.8"]


# ------------------------------------------ DEFECT #2: hostnames and URLs
@pytest.mark.parametrize("value", [
    "dc01.corp.local", "printer.local", "fileserver.lan", "host.internal", "nas.home.arpa",
    "srv.localdomain", "intranet.company.intranet", "db1.prod.svc.cluster.local", "router.home",
    "http://intranet.corp.local/login", "http://10.0.0.5/admin", "http://192.168.1.1:8080/",
    "http://localhost/x", "http://[::1]/x", "http://169.254.169.254/latest/meta-data/",
    "http://100.64.0.9/x", "100.64.1.1", "10.0.0.5", "fe80::1",
])
def test_internal_values_are_never_sendable(value: str) -> None:
    indicator = detect(value)
    assert indicator.is_enrichable, f"{value}: expected an enrichable TYPE to make this meaningful"
    assert not indicator.is_sendable
    assert outbound_block_reason(indicator)


@pytest.mark.parametrize("value", [
    "8.8.8.8", "github.com", "facaai3.com", "http://facaai3.com/x", "https://www.google.com/",
    "203.0.113.9", "evil.example.com", "2606:4700:4700::1111",
    "d41d8cd98f00b204e9800998ecf8427e",
])
def test_public_and_documentation_values_are_sendable(value: str) -> None:
    assert detect(value).is_sendable


@FUZZ
@given(st.from_regex(r"[a-z0-9]{1,10}(\.[a-z0-9]{1,10}){0,2}\.(local|lan|internal|corp|home|intranet|localdomain)",
                     fullmatch=True))
def test_any_internal_suffix_is_blocked(host: str) -> None:
    indicator = detect(host)
    assume(indicator.type is IocType.DOMAIN)
    assert not indicator.is_sendable
    assert not detect(f"http://{host}/x").is_sendable


# -------------------------------------- DEFECT #5: long values are indexable
@pytest.mark.parametrize("length", [1500, 2500, 5000, 20000])
def test_lookup_key_always_fits_a_btree_index(length: int) -> None:
    url = "http://evil.example.com/" + "".join(chr(97 + (i * 7 + i // 26) % 26) for i in range(length))
    key = detect(url).lookup_key
    assert len(key.encode()) <= 2100, len(key.encode())  # PostgreSQL btree maximum is 2704


def test_long_keys_are_deterministic_and_distinct() -> None:
    prefix = "http://evil.example.com/" + "a" * 3000
    one, two = detect(prefix + "1").lookup_key, detect(prefix + "2").lookup_key
    assert one != two, "two long URLs sharing a prefix must not collapse to one node"
    assert one == detect(prefix + "1").lookup_key
    assert one == detect(detect(prefix + "1").value).lookup_key  # still a fixpoint


def test_short_keys_are_unchanged() -> None:
    assert detect("http://a.com/x").lookup_key == "url:http://a.com/x"


# ------------------------------------------------ DEFECT #3: ReDoS in extract
@pytest.mark.parametrize("label, text, budget", [
    ("dots", "a." * 20000, 2.0),                       # was 11 s
    ("ip_like", "1.2.3." * 20000, 2.0),                # was > 25 s (never finished)
    ("email_dots", "a." * 20000 + "@b.com", 2.0),      # was 11 s
    ("many_labels", "a." * 20000 + "com", 2.0),        # was 1.3 s
    # Just under the 253-character guard, so it cannot be skipped: bounded, not free.
    ("near_limit_runs", ("a." * 125 + " ") * 400, 10.0),
    # Patterns added in the second round: each must stay linear on its worst input.
    ("colons", ":" * 40000, 2.0),
    ("hex_groups", "dead:beef:" * 8000, 2.0),
    ("cidr_slashes", "1.2.3.4/" * 10000, 2.0),
    ("url_close_parens", "http://a.com/" + ")" * 200000, 2.0),   # was quadratic: 40k took 0.46 s
    ("url_unbalanced_brackets", "http://a.com/" + "[)" * 100000, 2.0),
    ("spelled_at_dot", "a at b dot " * 20000, 2.0),
    ("host_port", "a.b:1 " * 20000, 2.0),
])
def test_extraction_is_bounded_on_hostile_input(label: str, text: str, budget: float) -> None:
    started = time.perf_counter()
    extract_iocs(text)
    elapsed = time.perf_counter() - started
    assert elapsed < budget, f"{label}: {len(text)} chars took {elapsed:.1f}s (budget {budget}s)"


def test_realistic_prose_still_extracts_after_the_redos_guard() -> None:
    found = {i.lookup_key for i in extract_iocs(
        "C2 evil-example.com and dropped run_me.exe from 8.8.4.4; mail a@b-corp.ru")}
    assert {"domain:evil-example.com", "file_name:run_me.exe", "ipv4:8.8.4.4",
            "email:a@b-corp.ru"} <= found
