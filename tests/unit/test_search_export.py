"""Download of a free-text search (ADR 0059): what the Markdown and STIX files hold, and that hostile text stays inert.

No network, no database: the page's content is a plain document; the files are parsed back to prove what is in them.
"""

from __future__ import annotations

import datetime as dt
import json
import re

import pytest
import stix2

from banteay.pipeline.search_export import (
    AiReading,
    Finding,
    NothingToExport,
    Reference,
    SearchExportIn,
    Sentence,
    render,
    render_markdown,
    render_stix,
)

pytestmark = pytest.mark.unit
NOW = dt.datetime(2026, 11, 14, 8, 30, tzinfo=dt.UTC)


def refs() -> list[Reference]:
    return [
        Reference(n=1, id="news:aa11", kind="news headline", title="CADT breach reported", source="SunStar", date="4 November 2026",
                  url="https://news.google.com/rss/articles/AAA"),
        Reference(n=2, id="mention:bb22", kind="open-web mention", title="The Threat Wire on X: CADT Allegedly Breached via RCE",
                  source="X", place="x.com", date="26 Oct 2026", snippet="CADT and IDT Systems Allegedly Breached via RCE",
                  url="https://x.com/ThreatWire/status/1", match="exact", relevant=True),
        Reference(n=3, id="hit:0", kind="dark-web link", title="Leak index", source="an .onion site", snippet="listing", match="partial",
                  engines=2, url="http://abcdefghijklmnop.onion/page", onion=True),
    ]


def body(**kw) -> SearchExportIn:
    base = dict(q="CADT Databreach", references=refs(), coverage=["News: searched Google News for: cadt databreach.",
                                                                  "Dark web: 8 of 10 engines answered."],
                paragraphs=[[Sentence(t="The open-web search found 1 post that mentions “CADT Databreach” as a whole.", refs=["mention:bb22"]),
                             Sentence(t="The news search found a headline.", refs=["news:aa11"])]])
    return SearchExportIn(**{**base, **kw})


# ------------------------------------------------------------------ Markdown
def test_the_markdown_holds_the_summary_with_citations_and_every_reference():
    out = render_markdown(body(), now=NOW, user="admin")
    text = out.body
    assert text.startswith("# Search report: CADT Databreach") and "2026-11-14 08:30 UTC by admin" in text
    assert "found 1 post that mentions" in text and "[2]" in text and "[1]" in text           # the summary, cited
    assert "## What was asked" in text and "8 of 10 engines answered" in text
    assert "## References (3)" in text
    assert "1. **CADT breach reported**" in text and "2. **The Threat Wire on X" in text and "3. **Leak index**" in text
    assert "**AI: about this search**" in text and "listed by 2 engines" in text and "match: exact" in text
    assert out.filename == "banteay-search-cadt-databreach-20261114-0830.md" and out.parts == 3 and out.media_type.startswith("text/markdown")


def test_every_web_address_is_unclickable_and_a_dark_web_one_says_where_to_open_it():
    text = render_markdown(body(), now=NOW, user="admin").body
    assert "http://" not in text and "https://" not in text and "abcdefghijklmnop.onion" not in text
    # `cell()` escapes the brackets for Markdown: the file holds `x\[.\]com`, which a reader sees as `x[.]com`
    assert "hxxps://x\\[.\\]com/ThreatWire/status/1" in text and "hxxp://abcdefghijklmnop\\[.\\]onion/page" in text
    assert "open it only in Tor Browser" in text


def test_the_ai_reading_is_included_with_its_findings_and_checked_citations():
    ai = AiReading(summary="One X post reports that CADT was breached.", model="deepseek-flash", sent=3, relevant=["mention:bb22", "nope:1"],
                   findings=[Finding(kind="fact", text="A post says CADT was allegedly breached.", evidence=["mention:bb22", "nope:1"])])
    text = render_markdown(body(ai=ai), now=NOW, user="admin").body
    assert "**AI reading**" in text and "it read 3 items" in text and "One X post reports" in text
    assert "- *fact*: A post says CADT was allegedly breached. [2]" in text          # the unknown id gets no number, never an invented one
    assert "judged 1 of the 3 items it read to be about this search: [2]" in text


def test_hostile_text_is_flattened_escaped_and_cannot_make_a_link_or_a_heading():
    evil = Reference(n=1, id="mention:x", kind="open-web mention", source="X",
                     title="# Heading\n[click](javascript:alert(1)) <script>alert(1)</script> ‮evil",
                     snippet="line one\n## second\n| a | b |\n![img](https://evil.example/x.png) mail me@evil.example", url="javascript:alert(1)")
    text = render_markdown(body(references=[evil], paragraphs=[], coverage=[]), now=NOW, user="a\nb").body
    assert "‮" not in text and "<script>" not in text and "\n## second" not in text and "![img]" not in text
    assert not re.search(r"(?<!\\)\]\(", text)                                  # no unescaped "](": no Markdown link can form
    assert "me@evil" not in text and "me\\[at\\]evil" in text and "Address:" not in text.split("## References")[1]   # javascript: is not listed
    assert not [ln for ln in text.splitlines()[1:] if ln.startswith("# ")]                  # no second heading from the data


def test_a_search_with_nothing_still_makes_a_truthful_file():
    text = render_markdown(SearchExportIn(q="nothing here"), now=NOW, user="admin").body
    assert "The page showed no summary" in text and "## References (0)" in text and "None: no source listed anything" in text


# ------------------------------------------------------------------ STIX
def test_the_stix_bundle_is_valid_and_holds_a_report_of_unverified_notes_only():
    out = render_stix(body(ai=AiReading(summary="One X post reports a breach.", model="m", sent=3)), now=NOW, user="admin")
    bundle = stix2.parse(out.body, allow_custom=False)
    kinds = sorted(o["type"] for o in bundle.objects)
    assert kinds == ["identity", "marking-definition", "note", "note", "note", "report"] and out.parts == 3
    assert not {"indicator", "observed-data", "relationship", "ipv4-addr", "domain-name", "url"} & set(kinds)   # leads, never intelligence
    report = next(o for o in bundle.objects if o["type"] == "report")
    notes = [o for o in bundle.objects if o["type"] == "note"]
    assert set(report["object_refs"]) == {n["id"] for n in notes} and report["labels"] == ["unverified-lead"]
    assert all(n["object_refs"] == [report["id"]] and "unverified-lead" in n["labels"] for n in notes)
    assert "AI reading: One X post reports a breach." in report["description"] and out.media_type.startswith("application/stix+json")
    assert out.filename.endswith("-20261114-0830.json")


def test_stix_never_carries_a_dark_web_address_and_defangs_web_addresses_in_text():
    out = render_stix(body(references=[*refs(), Reference(n=4, id="mention:c", kind="open-web mention", title="Post",
                                                          snippet="see https://evil.example/x now", url="ftp://nope.example/x")]),
                      now=NOW, user="admin")
    data = json.loads(out.body)
    notes = [o for o in data["objects"] if o["type"] == "note"]
    assert "abcdefghijklmnop" not in out.body
    urls = [r.get("url") for n in notes for r in n["external_references"]]
    assert urls.count("https://x.com/ThreatWire/status/1") == 1 and not any(u and ("onion" in u or u.startswith("ftp")) for u in urls)
    assert "hxxps://evil.example/x" in out.body and "https://evil.example" not in out.body


def test_stix_with_no_references_is_refused_rather_than_invalid():
    with pytest.raises(NothingToExport):
        render("stix", SearchExportIn(q="x"), now=NOW, user="admin")


def test_stix_ids_are_stable_for_the_same_search_and_minute_and_differ_otherwise():
    a = json.loads(render_stix(body(), now=NOW, user="admin").body)["objects"]
    b = json.loads(render_stix(body(), now=NOW, user="admin").body)["objects"]
    c = json.loads(render_stix(body(q="another"), now=NOW, user="admin").body)["objects"]
    ids = lambda objs: sorted(o["id"] for o in objs if o["type"] in ("report", "note"))   # noqa: E731
    assert ids(a) == ids(b) and ids(a) != ids(c)


def test_the_markdown_carries_the_ais_story_and_timeline_with_checked_citations():
    ai = AiReading(summary="A hacker claims a breach.", model="m", sent=3, relevant=["mention:bb22"],
                   story=[{"text": "On 26 Oct 2026 a post alleged CADT was breached.", "evidence": ["mention:bb22", "nope:1"]}],
                   timeline=[{"date": "26 October 2026", "text": "A post alleged a breach.", "evidence": ["mention:bb22"]}],
                   findings=[Finding(kind="fact", text="A post says so.", evidence=["mention:bb22"])])
    text = render_markdown(body(ai=ai), now=NOW, user="admin").body
    assert "### The story so far" in text and "On 26 Oct 2026 a post alleged CADT was breached. [2]" in text
    assert "### Timeline (as claimed, not verified)" in text and "- **26 October 2026**: A post alleged a breach. [2]" in text
    assert "### Findings" in text and text.index("The story so far") < text.index("Timeline") < text.index("### Findings")
    stix = json.loads(render_stix(body(ai=ai), now=NOW, user="admin").body)
    assert "On 26 Oct 2026 a post alleged CADT was breached." in next(o for o in stix["objects"] if o["type"] == "report")["description"]
