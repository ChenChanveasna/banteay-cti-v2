"""Extraction tests - pulling indicators out of prose.

The risk here is not misclassification but *volume*: one loose pattern turns
every version string in a blog post into a permanent graph node. Most of
these tests are therefore about what must NOT be extracted.
"""

from __future__ import annotations

import pytest

from banteay.indicators import IocType, extract_iocs

pytestmark = pytest.mark.unit

REPORT = """
    Between March and May 2026 the actor deployed a loader
    (SHA256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855)
    which beaconed to hxxps://cdn.evil-c2[.]net/gate.php over port 443 and
    resolved to 203.0.113.44. A second stage was fetched from
    198.51.100.7 after exploiting CVE-2021-44228 (T1190). Victims received
    the file Invoice_March.docx from billing@evil-c2[.]net. Internal
    triage showed lateral movement from 192.168.1.50 to 10.0.0.23.
    Reference: https://www.cisa.gov/advisory/aa26-100a
"""


def _by_type(text: str, ioc_type: IocType) -> list[str]:
    return [i.value for i in extract_iocs(text) if i.type is ioc_type]


def test_extracts_the_real_indicators() -> None:
    values = {i.value for i in extract_iocs(REPORT)}
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in values
    assert "https://cdn.evil-c2.net/gate.php" in values
    assert "cdn.evil-c2.net" in values
    assert "203.0.113.44" in values
    assert "CVE-2021-44228" in values
    assert "T1190" in values
    assert "billing@evil-c2.net" in values


def test_private_addresses_are_never_extracted() -> None:
    """A report describing someone else's internal network must not put
    192.168.x.x in our graph: it can never be enriched, and it collides with
    every other environment's addressing."""
    ips = _by_type(REPORT, IocType.IPV4)
    assert "192.168.1.50" not in ips
    assert "10.0.0.23" not in ips


def test_documentation_ranges_are_extracted() -> None:
    """RFC 5737 ranges are the deliberate exception - the demo corpus is
    built from them and they are safe by definition."""
    ips = _by_type(REPORT, IocType.IPV4)
    assert "203.0.113.44" in ips
    assert "198.51.100.7" in ips


def test_url_host_is_extracted_once_not_twice() -> None:
    """A URL contributes its host as a separate node, but the path must not
    also leak a second bogus domain."""
    domains = _by_type(REPORT, IocType.DOMAIN)
    assert domains.count("cdn.evil-c2.net") == 1
    assert "gate.php" not in domains


def test_email_domain_is_not_also_extracted_as_a_bare_domain() -> None:
    """`billing@evil-c2.net` is one indicator, not two. The email pass runs
    before the domain pass and removes what it consumed."""
    result = extract_iocs("contact billing@only-here.example for details")
    domains = [i.value for i in result if i.type is IocType.DOMAIN]
    assert "only-here.example" not in domains


def test_stoplisted_hosts_are_dropped() -> None:
    """Every advisory links to cisa.gov. Those links are not intelligence."""
    domains = _by_type(REPORT, IocType.DOMAIN)
    assert not any("cisa.gov" in d for d in domains)


def test_filenames_in_prose_are_not_domains() -> None:
    result = extract_iocs("Victims received Invoice_March.docx and setup.exe today.")
    kinds = {i.value: i.type for i in result}
    assert kinds.get("invoice_march.docx") is IocType.FILE_NAME
    assert kinds.get("setup.exe") is IocType.FILE_NAME
    assert IocType.DOMAIN not in kinds.values()


def test_version_numbers_are_not_indicators() -> None:
    """`Apache 2.4.57` and `v1.2.3` are the single largest source of false
    positives in advisory text."""
    result = extract_iocs("Affected: Apache 2.4.57, nginx 1.25.3, app v1.2.3.")
    assert not [i for i in result if i.type in (IocType.IPV4, IocType.DOMAIN)]


def test_results_are_deduplicated_but_order_is_stable() -> None:
    """Idempotent ingestion depends on both halves of this."""
    text = "evil.example twice: evil.example and again evil.example"
    first = extract_iocs(text)
    second = extract_iocs(text)
    assert [i.lookup_key for i in first] == [i.lookup_key for i in second]
    assert len({i.lookup_key for i in first}) == len(first)


def test_defanged_report_text_is_refanged_before_extraction() -> None:
    result = extract_iocs("beacon to hxxp://bad[.]example[.]org/x and 8[.]8[.]8[.]8")
    values = {i.value for i in result}
    assert "http://bad.example.org/x" in values
    assert "8.8.8.8" in values


def test_empty_and_none_input() -> None:
    assert extract_iocs("") == []
    assert extract_iocs(None) == []  # type: ignore[arg-type]


def test_registry_keys_and_paths_are_not_extracted_from_prose() -> None:
    """They are valid indicator *types*, but in running text they are almost
    always illustrative examples, so extraction leaves them alone."""
    text = r"persistence via HKLM\Software\Microsoft\Windows\CurrentVersion\Run"
    assert not [i for i in extract_iocs(text) if i.type is IocType.REGISTRY_KEY]


# ---------------------------------------------------- feed noise (R8, R12; 2026-09-24)
@pytest.mark.parametrize("text", [
    "Detection Name: W32.228C316455-95.SBX.TG",      # .tg is Togo's real TLD
    "Detection Name: Win.Dropper.Miner::95.sbx.tg**",
    "flagged as W64.Agent.gen and Win32.Trojan.x",
])
def test_antivirus_detection_names_are_not_domains(text: str) -> None:
    assert _by_type(text, IocType.DOMAIN) == []


def test_a_real_tg_domain_is_still_a_domain() -> None:
    assert _by_type("C2 at update-check.tg", IocType.DOMAIN) == ["update-check.tg"]


@pytest.mark.parametrize("platform", ["workers.dev", "vercel.app", "github.io", "pages.dev", "netlify.app",
                                      "herokuapp.com", "azurewebsites.net", "trycloudflare.com"])
def test_a_bare_hosting_platform_is_not_an_indicator_but_a_site_on_it_is(platform: str) -> None:
    text = f"attackers abuse {platform}: the payload sat on evil-kit.{platform}"
    assert _by_type(text, IocType.DOMAIN) == [f"evil-kit.{platform}"]


def test_own_hosts_drops_a_publishers_site_with_its_links_and_addresses() -> None:
    text = ("See https://talosintelligence.com/talos_file_reputation?s=abc and blog.talosintelligence.com, "
            "mail intel@talosintelligence.com; C2 bad-host.net")
    found = {i.lookup_key for i in extract_iocs(text, own_hosts=frozenset({"talosintelligence.com"}))}
    assert found == {"domain:bad-host.net"}


def test_the_global_stoplist_still_keeps_a_url_on_a_stoplisted_host() -> None:
    # A repository on github.com is a real indicator even though github.com itself is not.
    assert "url:https://github.com/evil/kit" in {i.lookup_key for i in extract_iocs("got https://github.com/evil/kit")}


@pytest.mark.parametrize("text", ["LLM prompt obfuscation (AML.T0068)", "AML.T0051.000 and aml.t0054"])
def test_mitre_atlas_ids_are_not_attack_techniques(text: str) -> None:
    # MITRE ATLAS (AI attacks) numbers its techniques AML.T####; the T#### part is not an ATT&CK id.
    # A Microsoft post citing AML.T0068 had become the nameless technique T0068 (make check warned).
    assert _by_type(text, IocType.ATTACK_TECHNIQUE) == []


def test_attack_ids_next_to_punctuation_are_still_found() -> None:
    text = "used T1059.001 (T1190), see attack.mitre.org/techniques/T1566/ and [T1027]."
    assert _by_type(text, IocType.ATTACK_TECHNIQUE) == ["T1059.001", "T1190", "T1566", "T1027"]
