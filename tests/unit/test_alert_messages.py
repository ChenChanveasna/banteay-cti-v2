"""What a Telegram alert says (ADR 0028, alerts/messages.py).

The decisions under test: every value from data is defanged and escaped, so nothing in the chat is
clickable and hostile text cannot break or inject markup; a message never exceeds Telegram's 4,096
characters however much is found; a demo item keeps its label; a failure message carries no error text.
"""

from __future__ import annotations

import re

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from banteay.alerts import messages
from banteay.alerts.messages import Finding, connected_alert, failure_alert, run_alert, show

pytestmark = pytest.mark.unit
ALLOWED_TAGS = re.compile(r"</?(b|i|code|a)( href=\"[^\"]*\")?>")


def visible_tags(text: str) -> list[str]:
    return re.findall(r"<[^>]*>", text)


def alert(findings: list[Finding], **kw) -> str:
    return run_alert(**{"schedule_name": "facaai3 watch", "query": "facaai3.com", "summary": "2 new since the previous run.",
                        "reasons": ["2 new malicious or suspicious indicators"], "findings": findings, **kw})


def test_indicators_are_defanged_and_nothing_is_clickable():
    text = alert([messages.indicator_finding("malicious", "url", "http://evil.com/a.php"),
                  messages.indicator_finding("malicious", "ipv4", "154.23.182.117"),
                  messages.indicator_finding("suspicious", "email", "bob@evil.com")])
    assert "hxxp://evil[.]com/a[.]php" in text and "154[.]23[.]182[.]117" in text and "bob[at]evil[.]com" in text
    assert "http://" not in text and "evil.com" not in text
    assert "New malicious URL" in text and "New malicious IP" in text
    assert "<code>facaai3[.]com</code>" in text           # the watched query too


def test_hostile_labels_cannot_inject_markup():
    text = alert([Finding("New report", '<script>alert(1)</script> & <a href="x">', note="<b>src</b>")],
                 schedule_name="<i>boss</i>")
    assert all(ALLOWED_TAGS.fullmatch(t) for t in visible_tags(text)), visible_tags(text)
    assert "&lt;script&gt;" in text and "&lt;i&gt;boss&lt;/i&gt;" in text and "&amp;" in text


def test_a_value_cannot_add_lines():
    text = alert([Finding("New report", "line one\nFAKE: line two\r\nthree")])
    assert "line one FAKE: line two three" in text


def test_a_long_value_is_cut_before_escaping():
    cut = show("&" * 1000)
    assert cut.endswith("…") and "&amp" not in cut[-6:-1].replace("&amp;", "")   # never half an escape
    assert cut.count("&amp;") == messages.MAX_VALUE - 1


def test_findings_beyond_the_limit_are_counted_not_listed():
    text = alert([messages.indicator_finding("malicious", "domain", f"bad{i}.com") for i in range(12)])
    assert text.count("New malicious domain") == messages.MAX_FINDINGS and "…and 7 more" in text


def test_ten_thousand_character_titles_still_fit():
    big = [messages.report_finding("T" * 10_000, "S" * 10_000) for _ in range(50)]
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(messages, "MAX_FINDINGS", 50)
        text = alert(big, withheld=3, link="https://banteay.example.org/schedules/runs/9")
    assert len(text) <= 4096 and "more" in text and "Open this run in Banteay" in text and "3 items not shown" in text


@settings(max_examples=300, deadline=None)
@given(st.lists(st.tuples(st.text(max_size=300), st.text(max_size=300), st.booleans()), max_size=30),
       st.text(max_size=300), st.text(max_size=300))
def test_any_input_gives_a_valid_message_under_the_limit(items, name, query):
    text = run_alert(schedule_name=name, query=query, summary="x", reasons=["r"],
                     findings=[Finding("New report", v, note=n, demo=d) for v, n, d in items], withheld=len(items))
    assert len(text) <= 4096
    assert all(ALLOWED_TAGS.fullmatch(t) for t in visible_tags(text))


def test_demo_data_keeps_its_label():
    assert "[DEMO]" in alert([messages.indicator_finding("malicious", "ipv4", "198.51.100.7", demo=True)])


def test_the_link_is_escaped_and_optional():
    assert "href" not in alert([])
    text = alert([], link='https://b.example/schedules/runs/5"><b>x')
    assert 'href="https://b.example/schedules/runs/5&quot;&gt;&lt;b&gt;x"' in text


def test_a_failure_message_says_only_that_it_failed():
    text = failure_alert(schedule_name="w", query="10.0.0.5")
    assert "failed" in text and "Details are in Banteay" in text and "Error" not in text


def test_the_connected_message_names_the_group():
    assert "SOC <team>" not in connected_alert(chat_title="SOC <team>")
    assert "SOC &lt;team&gt;" in connected_alert(chat_title="SOC <team>", bot_username="b")
