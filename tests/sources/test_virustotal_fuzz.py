"""An adapter must never raise, whatever the API sends.

Real recordings are corrupted at random - keys deleted, values replaced by the
wrong type, enormous strings, nested junk - and pushed through the WHOLE adapter
(HTTP mapping, parsing, contracts). Two outcomes are acceptable: a valid `ok`
answer, or a non-answer that carries no verdict. An exception, or a verdict on a
non-answer, is a bug.
"""

from __future__ import annotations

import pytest
from adapter_helpers import FAKE_KEY, SHA, assert_well_formed, corrupt, golden, replying
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.indicators import detect
from banteay.sources import VirusTotalAdapter

pytestmark = [pytest.mark.contract, pytest.mark.fuzz]

FUZZ = settings(max_examples=250, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))

OBJECTS = [
    ("facaai3.com", "virustotal_domain_facaai3.com.json"),
    ("google.com", "virustotal_domain_google.com.json"),
    ("154.23.182.117", "virustotal_ip_154.23.182.117.json"),
    ("8.8.8.8", "virustotal_ip_8.8.8.8.json"),
    (SHA, f"virustotal_file_{SHA}.json"),
    ("http://facaai3.com/", "virustotal_url_http___facaai3.com_.json"),
]
PAGES = [
    ("facaai3.com", "resolutions", "virustotal_domain_resolutions_facaai3.com.json"),
    ("154.23.182.117", "resolutions", "virustotal_ip_resolutions_154.23.182.117.json"),
    ("facaai3.com", "communicating_files", "virustotal_domain_communicating_files_facaai3.com.json"),
    (SHA, "mitre", f"virustotal_file_behaviour_mitre_{SHA}.json"),
    (SHA, "contacted_domains", f"virustotal_file_contacted_domains_{SHA}.json"),
    (SHA, "contacted_ips", f"virustotal_file_contacted_ips_{SHA}.json"),
    (SHA, "contacted_urls", f"virustotal_file_contacted_urls_constructed_{SHA}.json"),
    (SHA, "dropped_files", f"virustotal_file_dropped_files_{SHA}.json"),
]
@FUZZ
@given(st.sampled_from(OBJECTS), st.randoms(use_true_random=False), st.integers(1, 6))
def test_corrupted_object_responses_never_raise(case, rnd, n):
    value, name = case
    body = corrupt(golden(name), rnd, n)
    result = VirusTotalAdapter(replying(200, body).client).fetch(detect(value), api_key=FAKE_KEY)
    assert_well_formed(result)


@FUZZ
@given(st.sampled_from(PAGES), st.randoms(use_true_random=False), st.integers(1, 6))
def test_corrupted_relation_pages_never_raise(case, rnd, n):
    value, group, name = case
    body = corrupt(golden(name), rnd, n)
    page = VirusTotalAdapter(replying(200, body).client).fetch_relations(detect(value), group, api_key=FAKE_KEY)
    assert_well_formed(page)


JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=20),
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4), max_leaves=15)


@FUZZ
@given(st.sampled_from(OBJECTS), JSON, st.sampled_from([200, 200, 200, 201, 204, 301, 400, 404, 418, 429, 500, 503]))
def test_arbitrary_json_with_any_status_never_raises(case, body, status):
    value, _ = case
    result = VirusTotalAdapter(replying(status, body).client).fetch(detect(value), api_key=FAKE_KEY)
    assert_well_formed(result)


@FUZZ
@given(st.text(max_size=200), st.sampled_from([200, 404, 500]))
def test_arbitrary_text_bodies_never_raise(text, status):
    result = VirusTotalAdapter(replying(status, text).client).fetch(detect("facaai3.com"), api_key=FAKE_KEY)
    assert_well_formed(result)


def test_an_answer_that_survives_corruption_is_still_repaired_for_the_database():
    """A NUL byte in a real VT field (file names, exif) must not survive to the write."""
    body = golden(f"virustotal_file_{SHA}.json")
    body["data"]["attributes"]["meaningful_name"] = "evil\x00.exe"
    o = VirusTotalAdapter(replying(200, body).client).fetch(detect(SHA), api_key=FAKE_KEY)
    assert o.status == "ok" and "\x00" not in o.model_dump_json().replace("\\u0000", "<NUL>")
    assert o.facts["names"][0] == "evil.exe"
