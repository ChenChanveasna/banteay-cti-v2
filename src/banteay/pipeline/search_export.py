"""Download of a free-text search as Markdown or STIX (ADR 0059).

A free-text search has no case file behind it, so `export/markdown` and `export/stix` (ADR 0029, 0040) refuse it. What it has is
what the search page shows: a summary (rule-based, or the AI reading when an analyst asked for it) with numbered citations, and a
numbered list of references from the feeds, the news, the open web and the dark web. This module turns exactly that into a file.

How it is built, and why the page sends the content:

* The summary is composed in the browser from fixed rules (and the AI reading is held there), so the page sends what it shows:
  paragraphs, the AI reading, the numbered references and a coverage list. This module **renders and sanitises** it; it adds
  nothing and checks nothing against the world. The file says so ("compiled from what the search page showed").
* **Every value goes through `markdown.cell()`** (one line, control and format characters removed, cut, URLs and host names made
  unclickable, Markdown characters escaped). Titles and snippets are written by strangers.
* **STIX carries leads, not intelligence**: one Report whose members are Notes labelled `unverified-lead`, one per reference. No
  indicator, no observable, no relationship: a post or a headline says someone wrote something (ADR 0052, 0058). Dark-web addresses
  are never an `external_reference` URL (a consumer might fetch it); a clearnet URL is, without text around it.
* Audited by the route (`export.search_markdown` / `export.search_stix`), because a file can leave the building.
"""

from __future__ import annotations

import datetime as dt
import re
import unicodedata
import uuid
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit

import stix2
from pydantic import BaseModel, Field

from .markdown import cell
from .stix import EPOCH, NAMESPACE, _sdo_id

UTC = dt.UTC
MAX_REFS = 400


class Sentence(BaseModel):
    t: str = Field(max_length=2000)
    refs: list[str] = Field(default_factory=list, max_length=20)


class Reference(BaseModel):
    n: int = Field(ge=1, le=100_000)
    id: str = Field(max_length=160)                    # report:12 | news:ab12 | mention:ab12 | link:ab12 | hit:3
    kind: str = Field(max_length=80)                   # "feed report", "news headline", "open-web mention", "dark-web link", ...
    title: str = Field(max_length=500)
    source: str = Field(default="", max_length=160)    # publisher, platform, feed name, host
    place: str = Field(default="", max_length=160)
    date: str | None = Field(default=None, max_length=60)
    snippet: str = Field(default="", max_length=1200)
    url: str | None = Field(default=None, max_length=2048)
    onion: bool = False
    match: str | None = Field(default=None, max_length=20)
    engines: int | None = Field(default=None, ge=0, le=100)
    relevant: bool = False                             # the AI judged it to be about the search


class Finding(BaseModel):
    kind: str = Field(max_length=20)
    text: str = Field(max_length=2000)
    evidence: list[str] = Field(default_factory=list, max_length=20)


class StoryParagraph(BaseModel):
    text: str = Field(max_length=2000)
    evidence: list[str] = Field(default_factory=list, max_length=20)


class TimelineEntry(BaseModel):
    date: str = Field(max_length=60)
    text: str = Field(max_length=2000)
    evidence: list[str] = Field(default_factory=list, max_length=20)


class AiReading(BaseModel):
    summary: str = Field(max_length=4000)
    story: list[StoryParagraph] = Field(default_factory=list, max_length=6)
    timeline: list[TimelineEntry] = Field(default_factory=list, max_length=10)
    findings: list[Finding] = Field(default_factory=list, max_length=12)
    relevant: list[str] = Field(default_factory=list, max_length=400)
    model: str = Field(default="", max_length=80)
    sent: int = Field(default=0, ge=0, le=10_000)


class SearchExportIn(BaseModel):
    q: str = Field(max_length=300)
    paragraphs: list[list[Sentence]] = Field(default_factory=list, max_length=12)
    ai: AiReading | None = None
    references: list[Reference] = Field(default_factory=list, max_length=MAX_REFS)
    coverage: list[str] = Field(default_factory=list, max_length=40)


@dataclass(slots=True)
class SearchFile:
    body: str
    media_type: str
    filename: str
    parts: int                  # references in the file


# ------------------------------------------------------------------ helpers
def _slug(q: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", q.lower()).strip("-")[:40] or "search"


def _filename(q: str, now: dt.datetime, ext: str) -> str:
    return f"banteay-search-{_slug(q)}-{now.astimezone(UTC):%Y%m%d-%H%M}.{ext}"


def _stamp(now: dt.datetime) -> str:
    return now.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _cites(ids: list[str], numbers: dict[str, int]) -> str:
    """` [3][7]` for the ids the page numbered (an id with no number is dropped, never invented)."""
    return "".join(f" [{numbers[i]}]" for i in dict.fromkeys(ids) if i in numbers)


_HTTP = re.compile(r"\bhttp(s?)://", re.I)


def _plain(value: object, limit: int) -> str:
    """Text for a STIX property: one line, control and format characters removed, web addresses defanged, cut."""
    text = " ".join(str(value if value is not None else "").split())
    text = "".join(c for c in text if unicodedata.category(c) not in ("Cc", "Cf"))
    text = _HTTP.sub(r"hxxp\1://", text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


# ------------------------------------------------------------------ Markdown
def render_markdown(body: SearchExportIn, *, now: dt.datetime, user: str) -> SearchFile:
    numbers = {r.id: r.n for r in body.references}
    lines: list[str] = [f"# Search report: {cell(body.q, 200)}", "",
                        f"*Compiled {_stamp(now)} by {cell(user, 80)} from what the Banteay search page showed. "
                        "Banteay did not re-check it. Everything below is a lead, not a finding: headlines are what publishers report, "
                        "posts and dark-web pages are unverified, a partial match can be about a namesake, and no link was opened. "
                        "Web addresses are made unclickable (`hxxp`, `[.]`): put them back only in a safe environment.*", ""]

    lines += ["## Summary", ""]
    ai = body.ai
    if ai is not None:
        lines += [f"**AI reading** ({cell(ai.model or 'model', 60)}; it read {ai.sent} items; its citations were checked against what it was given): "
                  f"{cell(ai.summary, 1500)}", ""]
        if ai.story:
            lines += ["### The story so far", ""]
            lines += [f"{cell(p.text, 1500)}{_cites(p.evidence, numbers)}\n" for p in ai.story]
        if ai.timeline:
            lines += ["### Timeline (as claimed, not verified)", ""]
            lines += [f"- **{cell(t.date, 60)}**: {cell(t.text, 900)}{_cites(t.evidence, numbers)}" for t in ai.timeline] + [""]
        if ai.findings:
            lines += ["### Findings", ""]
        for f in ai.findings:
            lines.append(f"- *{cell(f.kind, 20)}*: {cell(f.text, 900)}{_cites(f.evidence, numbers)}")
        if ai.findings:
            lines.append("")
        marked = [numbers[i] for i in ai.relevant if i in numbers]
        lines += [f"The model judged {len(marked)} of the {ai.sent} items it read to be about this search"
                  f"{': ' + ', '.join(f'[{n}]' for n in sorted(set(marked))) if marked else ''}.", ""]
    for paragraph in body.paragraphs:
        text = " ".join(f"{cell(s.t, 1200)}{_cites(s.refs, numbers)}" for s in paragraph)
        if text.strip():
            lines += [text, ""]
    if ai is None and not any(body.paragraphs):
        lines += ["The page showed no summary for this search.", ""]

    if body.coverage:
        lines += ["## What was asked", ""] + [f"- {cell(c, 500)}" for c in body.coverage] + [""]

    lines += [f"## References ({len(body.references)})", ""]
    if not body.references:
        lines += ["None: no source listed anything for this search.", ""]
    for r in sorted(body.references, key=lambda x: x.n):
        facts = [cell(r.kind, 80)]
        if r.source:
            facts.append(cell(r.source, 160))
        if r.place and r.place != r.source:
            facts.append(cell(r.place, 160))
        facts.append(cell(r.date, 60) if r.date else "undated")
        if r.match:
            facts.append(f"match: {cell(r.match, 20)}")
        if r.engines:
            facts.append(f"listed by {r.engines} engine{'s' if r.engines != 1 else ''}")
        if r.relevant:
            facts.append("**AI: about this search**")
        lines.append(f"{r.n}. **{cell(r.title, 300)}** ({'; '.join(facts)})")
        if r.snippet and r.snippet != r.title:
            lines.append(f"   - Says: {cell(r.snippet, 600)}")
        if r.url and urlsplit(r.url).scheme in ("http", "https"):   # a javascript:, data: or file: address is not listed at all
            lines.append(f"   - Address{' (a .onion site: open it only in Tor Browser)' if r.onion else ''}: {cell(r.url, 2048)}")
    lines += ["", "---", "*Unverified leads from public sources and search engines. Not part of any verdict or score.*", ""]
    return SearchFile("\n".join(lines), "text/markdown; charset=utf-8", _filename(body.q, now, "md"), len(body.references))


# ------------------------------------------------------------------ STIX
class NothingToExport(Exception):
    """A STIX Report must reference at least one object, and a search with no references has none."""


def _external_reference(r: Reference) -> dict[str, str]:
    ref = {"source_name": _plain(r.source or r.kind, 100) or "source", "description": _plain(r.title, 300)}
    parts = urlsplit(r.url or "")
    if r.url and not r.onion and parts.scheme in ("http", "https") and parts.hostname and not parts.hostname.endswith(".onion"):
        ref["url"] = r.url
    return ref


def render_stix(body: SearchExportIn, *, now: dt.datetime, user: str) -> SearchFile:
    if not body.references:
        raise NothingToExport("This search has no references, so there is nothing to put in a STIX report.")
    when = now.astimezone(UTC).replace(microsecond=0)
    me = stix2.Identity(id=_sdo_id("identity", "banteay-cti"), name="Banteay CTI", identity_class="system",
                        description="On-demand CTI aggregator (export of a free-text search)", created=EPOCH, modified=EPOCH)
    marking = stix2.TLP_WHITE
    report_id = f"report--{uuid.uuid5(NAMESPACE, f'search:{body.q.lower()}:{when.isoformat()}')}"
    notes: list[Any] = []
    for r in sorted(body.references, key=lambda x: x.n):
        content = " ".join(x for x in (
            f"[{r.n}] {_plain(r.kind, 80)}" + (f" from {_plain(r.source, 100)}" if r.source else "") + (f" ({_plain(r.date, 40)})" if r.date else ""),
            _plain(r.snippet, 800) if r.snippet and r.snippet != r.title else "",
            "Found by a search of public sources; unverified: it says someone wrote this, not that it is true or about the subject.",
            "Dark-web listing: address withheld." if r.onion else "") if x)
        notes.append(stix2.Note(
            id=f"note--{uuid.uuid5(NAMESPACE, f'{report_id}:{r.id}')}", created=when, modified=when, created_by_ref=me.id,
            abstract=_plain(r.title, 200) or "untitled", content=content, object_refs=[report_id],
            labels=["unverified-lead", re.sub(r"[^a-z0-9]+", "-", (r.source or r.kind).lower()).strip("-")[:40] or "source"],
            external_references=[_external_reference(r)], object_marking_refs=[marking.id]))
    summary = " ".join(" ".join(s.t for s in p) for p in body.paragraphs).strip()
    if body.ai is not None:
        story = " ".join(p.text for p in body.ai.story)
        summary = f"AI reading: {body.ai.summary} {story} {summary}".strip()
    report = stix2.Report(
        id=report_id, name=f"Banteay search: {_plain(body.q, 200)}", published=when, created=when, modified=when,
        report_types=["threat-report"], created_by_ref=me.id, object_refs=[n.id for n in notes], labels=["unverified-lead"],
        description=_plain(summary or "No summary was shown for this search.", 4000) +
        f" Compiled by {_plain(user, 80)} from what the Banteay search page showed; leads, not findings.",
        object_marking_refs=[marking.id])
    bundle = stix2.Bundle(objects=[me, marking, report, *notes])
    return SearchFile(bundle.serialize(pretty=True), "application/stix+json;version=2.1", _filename(body.q, now, "json"), len(notes))


def render(fmt: Literal["markdown", "stix"], body: SearchExportIn, *, now: dt.datetime, user: str) -> SearchFile:
    return render_markdown(body, now=now, user=user) if fmt == "markdown" else render_stix(body, now=now, user=user)
