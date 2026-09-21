"""Invariants of layer 0 - the properties that must hold for *every* input.

The tests in `test_detect.py` check specific known cases. These check
universal rules, and they are the ones that catch bugs nobody thought to
write a case for.

If any test in this file fails, the deduplication guarantee of the whole
platform is broken, and the symptom downstream will be duplicated nodes and
split enrichment histories rather than an exception anyone can trace back
to here.
"""

from __future__ import annotations

import random
import string

import pytest

from banteay.indicators import IocType, detect, extract_iocs

pytestmark = pytest.mark.unit


# --------------------------------------------------------------- idempotence
#: Inputs spanning every indicator shape the platform handles.
CORPUS = [
    "8.8.8.8",
    "2001:db8::1",
    "10.0.0.0/24",
    "evil.com",
    "xn--mnchen-3ya.de",
    "http://evil.com/a?b=1",
    "https://evil.com:8443/x",
    "attacker@evil.com",
    "AS15169",
    "d41d8cd98f00b204e9800998ecf8427e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "cf83e1357eefb8bd" * 8,  # sha512
    "CVE-2021-44228",
    "T1059.001",
    "TA0005",
    "G0016",
    "S0154",
    "invoice.zip",
    "payload.exe",
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
    r"C:\Users\victim\AppData\evil.exe",
    "LockBit",
    "Scattered Spider",
]


@pytest.mark.parametrize("value", CORPUS)
def test_canonical_form_is_a_fixed_point(value: str) -> None:
    """detect(detect(x).value) must equal detect(x).

    This is what makes the canonical value *canonical*. If normalising a
    value a second time changes it, then whether two records deduplicate
    depends on how many times each happened to be processed - which is a
    non-deterministic corruption bug, and the hardest kind to reproduce.
    """
    once = detect(value)
    twice = detect(once.value)
    assert twice.type is once.type, f"{value!r}: type changed on re-detection"
    assert twice.value == once.value, f"{value!r}: value changed on re-detection"


@pytest.mark.parametrize("value", CORPUS)
def test_lookup_key_is_type_prefixed_and_reversible(value: str) -> None:
    """`lookup_key` is a UNIQUE database column. Its format is a contract."""
    indicator = detect(value)
    prefix = f"{indicator.type.value}:"
    assert indicator.lookup_key.startswith(prefix)
    assert indicator.lookup_key[len(prefix) :] == indicator.value


# ------------------------------------------------------- equivalence classes
#: Every group here MUST collapse to a single lookup_key. Each entry is a
#: real spelling that has appeared in a feed, a report or an analyst's paste.
EQUIVALENT = {
    "ipv4 defanging": ["1.2.3.4", "1[.]2[.]3[.]4", "1(.)2(.)3(.)4", " 1.2.3.4 "],
    "url case + port + fragment": [
        "http://evil.com/a",
        "HTTP://EVIL.COM/a",
        "http://evil.com:80/a",
        "http://EVIL.com/a#top",
        "hxxp://evil[.]com/a",
        "http://evil.com./a",
    ],
    "hash case": [
        "D41D8CD98F00B204E9800998ECF8427E",
        "d41d8cd98f00b204e9800998ecf8427e",
        " d41d8cd98f00b204e9800998ecf8427e ",
    ],
    "asn spelling": ["AS15169", "as15169", "AS015169"],
    "ipv6 spelling": ["2001:0db8::0001", "2001:db8::1", "2001:DB8::1"],
    "domain case + trailing dot": ["Evil.COM", "evil.com", "evil.com.", "evil[.]com"],
    "cidr host address": ["10.0.0.0/24", "10.0.0.5/24", "10.0.0.255/24"],
    "cve case": ["CVE-2021-44228", "cve-2021-44228", "Cve-2021-44228"],
}


@pytest.mark.parametrize("label", list(EQUIVALENT))
def test_equivalent_spellings_collapse_to_one_key(label: str) -> None:
    keys = {detect(v).lookup_key for v in EQUIVALENT[label]}
    assert len(keys) == 1, f"{label}: {EQUIVALENT[label]} produced {keys}"


#: Pairs that must NEVER collapse. The mirror image of the test above, and
#: just as important: over-normalising silently merges two different things
#: into one node, which is worse than a duplicate because it is invisible.
DISTINCT = [
    ("http://evil.com/Login", "http://evil.com/login", "URL paths are case-sensitive"),
    ("http://evil.com/a", "https://evil.com/a", "scheme is part of the identity"),
    ("http://evil.com/a", "http://evil.com/b", "path is part of the identity"),
    ("http://evil.com/a?id=1", "http://evil.com/a?id=2", "query is part of the identity"),
    ("http://evil.com:8080/a", "http://evil.com/a", "non-default port matters"),
    ("Admin@evil.com", "admin@evil.com", "email local part is case-sensitive"),
    ("evil.com", "sub.evil.com", "a subdomain is a different host"),
    ("1.2.3.4", "1.2.3.5", "different addresses"),
    ("10.0.0.0/24", "10.0.0.0/25", "different prefix length"),
]


@pytest.mark.parametrize(("left", "right", "reason"), DISTINCT)
def test_distinct_indicators_never_merge(left: str, right: str, reason: str) -> None:
    assert detect(left).lookup_key != detect(right).lookup_key, reason


# ---------------------------------------------------------------- robustness
FUZZ_ALPHABET = string.printable + "äöü漢字кириллица\x00\x1b\u200b\ufeff"


def test_detect_never_raises_on_arbitrary_input() -> None:
    """Layer 0 sits in front of every feed, every report body and every
    search box. A crash here takes down ingestion for a whole source, so it
    must return *something* for any string at all."""
    rng = random.Random(20260919)  # fixed seed: a failure must be reproducible
    for _ in range(2000):
        length = rng.randint(0, 120)
        sample = "".join(rng.choice(FUZZ_ALPHABET) for _ in range(length))
        result = detect(sample)
        assert result.type in IocType
        assert isinstance(result.value, str)


def test_extract_never_raises_on_arbitrary_input() -> None:
    rng = random.Random(20260920)
    for _ in range(300):
        sample = "".join(rng.choice(FUZZ_ALPHABET) for _ in range(rng.randint(0, 400)))
        assert isinstance(extract_iocs(sample), list)


def test_pathologically_long_input_is_handled() -> None:
    """A 100 kB paste must not hang the request thread (catastrophic
    backtracking is the usual cause)."""
    assert detect("a" * 100_000).type is IocType.KEYWORD
    assert detect("a." * 50_000).type in (IocType.KEYWORD, IocType.DOMAIN)


# ------------------------------------------------- enum coverage (meta-test)
#: Types that detection deliberately never produces from a single input.
#: Every other member of IocType must be reachable, or it is dead code that
#: will confuse the next person to read the enum.
_NOT_PRODUCED_BY_DETECT: set[IocType] = {
    IocType.MUTEX,  # only ever supplied by a sandbox report, never typed in
}


def test_every_indicator_type_is_reachable() -> None:
    """Catches the 'added an enum value, forgot to wire up a rule' bug.

    Without this, a new IocType can sit in the codebase for months looking
    supported while nothing can ever produce it.
    """
    produced = {detect(value).type for value in CORPUS}
    produced |= {IocType.KEYWORD}
    unreachable = set(IocType) - produced - _NOT_PRODUCED_BY_DETECT
    assert not unreachable, (
        f"these IocType members are never produced by detect(): "
        f"{sorted(t.value for t in unreachable)}. Either add a detection rule, "
        f"add a corpus example above, or list it in _NOT_PRODUCED_BY_DETECT "
        f"with a comment saying why."
    )
