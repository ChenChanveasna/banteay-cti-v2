"""Classification tests for layer 0.

Structured as one test per *decision*, not one per function. A test named
`test_zip_file_is_not_a_domain` tells the next developer what rule they
just broke; `test_detect_3` does not.
"""

from __future__ import annotations

import pytest

from banteay.indicators import DETECTION_ORDER, IocType, Kind, detect, domain_reading

pytestmark = pytest.mark.unit


# --------------------------------------------------------------- hashes
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("d41d8cd98f00b204e9800998ecf8427e", IocType.MD5),
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", IocType.SHA1),
        ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", IocType.SHA256),
        ("cf83e1357eefb8bd" * 8, IocType.SHA512),
    ],
)
def test_hashes_are_detected_by_length(value: str, expected: IocType) -> None:
    assert detect(value).type is expected


def test_hashes_are_lowercased() -> None:
    """Hex is case-insensitive. Storing both cases would double every sample."""
    upper = detect("D41D8CD98F00B204E9800998ECF8427E")
    lower = detect("d41d8cd98f00b204e9800998ecf8427e")
    assert upper.lookup_key == lower.lookup_key


def test_a_hash_length_that_is_not_a_real_algorithm_is_not_a_hash() -> None:
    """48 hex chars is not MD5/SHA1/SHA256/SHA512 - it must not be guessed at."""
    assert detect("a" * 48).type is not IocType.MD5
    assert detect("a" * 48).type in (IocType.KEYWORD, IocType.DOMAIN)


# --------------------------------------------------- catalogue identifiers
@pytest.mark.parametrize(
    ("value", "expected", "canonical"),
    [
        ("CVE-2021-44228", IocType.CVE, "CVE-2021-44228"),
        ("cve-2021-44228", IocType.CVE, "CVE-2021-44228"),
        ("CVE-2024-1234567", IocType.CVE, "CVE-2024-1234567"),
        ("T1059", IocType.ATTACK_TECHNIQUE, "T1059"),
        ("t1059.001", IocType.ATTACK_TECHNIQUE, "T1059.001"),
        ("TA0005", IocType.ATTACK_TACTIC, "TA0005"),
        ("G0016", IocType.ATTACK_GROUP, "G0016"),
        ("S0154", IocType.ATTACK_SOFTWARE, "S0154"),
    ],
)
def test_catalogue_identifiers(value: str, expected: IocType, canonical: str) -> None:
    result = detect(value)
    assert result.type is expected
    assert result.value == canonical
    assert result.kind is Kind.ENTITY


def test_malformed_cve_is_not_a_cve() -> None:
    assert detect("CVE-21-4422").type is not IocType.CVE


# -------------------------------------------------------------- addresses
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("8.8.8.8", IocType.IPV4),
        ("2001:4860:4860::8888", IocType.IPV6),
        ("10.0.0.5/24", IocType.CIDR),
        ("2001:db8::/32", IocType.CIDR),
    ],
)
def test_network_addresses(value: str, expected: IocType) -> None:
    assert detect(value).type is expected


def test_ipv4_with_leading_zeros_is_rejected() -> None:
    """`010.1.1.1` is ambiguous (octal in some parsers, decimal in others).

    Python's ipaddress module rejects it, which is the behaviour we want -
    an indicator that two systems would resolve differently must not be
    silently canonicalised into one of the two readings.
    """
    assert detect("010.1.1.1").type is not IocType.IPV4


def test_ipv6_is_canonicalised_to_one_spelling() -> None:
    """The same address has many legal spellings; only one may be stored."""
    keys = {
        detect(v).lookup_key
        for v in ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1", "2001:DB8::1")
    }
    assert len(keys) == 1


def test_cidr_is_reduced_to_its_network_address() -> None:
    assert detect("10.0.0.5/24").value == "10.0.0.0/24"


def test_private_addresses_are_flagged_not_rejected() -> None:
    """An analyst may legitimately look one up; it just must never be sent
    to a third party. Detection records the fact, the pipeline enforces it."""
    result = detect("192.168.1.50")
    assert result.type is IocType.IPV4
    assert any("private" in note for note in result.notes)


# ------------------------------------------------------------------- URLs
def test_url_scheme_and_host_are_lowercased_but_path_is_not() -> None:
    """`/Login` and `/login` can be different pages. Folding them merges two
    genuinely distinct indicators."""
    assert detect("HTTP://EXAMPLE.COM/Login").value == "http://example.com/Login"


def test_default_port_is_removed() -> None:
    assert detect("http://evil.com:80/a").value == detect("http://evil.com/a").value
    assert detect("https://evil.com:443/a").value == detect("https://evil.com/a").value


def test_nondefault_port_is_kept() -> None:
    assert ":8080" in detect("http://evil.com:8080/a").value


def test_fragment_is_dropped_but_query_is_kept() -> None:
    result = detect("http://evil.com/a?id=1#section")
    assert result.value == "http://evil.com/a?id=1"


def test_empty_path_becomes_slash() -> None:
    assert detect("http://evil.com").value == "http://evil.com/"


def test_schemeless_host_with_path_is_a_url_and_says_it_guessed() -> None:
    result = detect("evil.com/payload.exe")
    assert result.type is IocType.URL
    assert result.value == "http://evil.com/payload.exe"
    assert result.confidence < 100
    assert result.notes, "a guess must always be explained"


# ------------------------------------------------------------- defanging
@pytest.mark.parametrize(
    "defanged",
    [
        "hxxp://evil[.]com/a",
        "hXXp://evil(.)com/a",
        "http://evil[dot]com/a",
        "http://evil\\.com/a",
    ],
)
def test_defanged_urls_normalise_to_the_real_value(defanged: str) -> None:
    assert detect(defanged).value == "http://evil.com/a"


def test_defanged_flag_is_recorded() -> None:
    assert detect("1[.]2[.]3[.]4").was_defanged is True
    assert detect("1.2.3.4").was_defanged is False


def test_raw_input_is_always_preserved() -> None:
    """The canonical value is lossy by design; the original must survive so
    an analyst can see exactly what they pasted."""
    assert detect("  hxxp://evil[.]com  ").raw == "  hxxp://evil[.]com  "


def test_unicode_homographs_are_folded_before_classification() -> None:
    """Fullwidth characters must not create a second node for a host that is
    visually identical to one already tracked."""
    # Escapes, not literals: the whole point is that the two strings look
    # identical, so a reader must be able to tell them apart in source.
    fullwidth = "\uff45\uff56\uff49\uff4c.com"
    assert detect(fullwidth).value == detect("evil.com").value


# ------------------------------------------------------ the ambiguous cases
def test_zip_file_is_not_a_domain() -> None:
    """.zip is a real TLD. In a CTI corpus `invoice.zip` is a filename."""
    result = detect("invoice.zip")
    assert result.type is IocType.FILE_NAME
    assert result.confidence < 100, "an ambiguous call must not claim certainty"
    assert result.notes


def test_an_ambiguous_file_name_has_a_domain_reading() -> None:
    """`paste.sh` alone is a file name, but `https://paste.sh/x` made it a domain node (R10); a caller
    that knows the domain is stored can ask for that reading."""
    other = domain_reading(detect("Paste.SH"))
    assert other is not None and other.lookup_key == "domain:paste.sh" and other.raw == "Paste.SH"
    assert other.notes and other.confidence < 100
    assert domain_reading(detect("invoice.exe")) is None, ".exe is not a top-level domain"
    assert domain_reading(detect("evil.com")) is None, "already a domain"


def test_media_file_is_not_a_domain() -> None:
    """Regression: `sandworm.opus` (an audio file on a Tor directory index)
    was stored as a domain because media extensions were missing from the
    extension list."""
    assert detect("sandworm.opus").type is IocType.FILE_NAME


def test_a_real_domain_is_still_a_domain() -> None:
    assert detect("evil-c2.example.net").type is IocType.DOMAIN


def test_email_is_not_split_into_a_domain() -> None:
    result = detect("attacker@evil.com")
    assert result.type is IocType.EMAIL
    assert result.value == "attacker@evil.com"


def test_email_local_part_case_is_preserved() -> None:
    """RFC 5321: the local part is case-sensitive, the domain is not."""
    assert detect("Admin@EVIL.COM").value == "Admin@evil.com"


def test_asn_forms_collapse_to_one() -> None:
    keys = {detect(v).lookup_key for v in ("AS15169", "as15169", "AS015169")}
    assert len(keys) == 1


def test_unrecognised_text_is_a_keyword() -> None:
    """Actor and malware names enter the system this way."""
    result = detect("Scattered Spider")
    assert result.type is IocType.KEYWORD
    assert result.kind is Kind.KEYWORD
    assert result.value == "scattered spider"


def test_empty_input_is_a_keyword_not_a_crash() -> None:
    for value in ("", "   ", None):  # type: ignore[arg-type]
        assert detect(value).type is IocType.KEYWORD


# --------------------------------------------------------- the rule order
def test_detection_order_is_stable() -> None:
    """The order of these rules *is* the classification algorithm.

    If this test fails you have changed how every ambiguous input in the
    product is classified. That may be correct - but it is never incidental,
    so update this list deliberately and say why in the commit message.
    """
    assert DETECTION_ORDER == (
        "hash",
        "catalogue_id",
        "ip",
        "host_port",
        "cidr",
        "url",
        "schemeless_url",
        "email",
        "asn",
        "btc",
        "registry_key",
        "file_path",
        "file_name",
        "domain",
    )


def test_file_name_rule_runs_before_domain_rule() -> None:
    """The specific ordering relationship that the .zip/.mov TLDs depend on."""
    assert DETECTION_ORDER.index("file_name") < DETECTION_ORDER.index("domain")


def test_ip_rule_runs_before_domain_rule() -> None:
    """`8.8.8.8` matches the domain shape too."""
    assert DETECTION_ORDER.index("ip") < DETECTION_ORDER.index("domain")


def test_email_rule_runs_before_domain_rule() -> None:
    assert DETECTION_ORDER.index("email") < DETECTION_ORDER.index("domain")
