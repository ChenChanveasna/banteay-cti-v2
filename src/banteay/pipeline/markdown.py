"""Markdown export of one case file (ADR 0040): "Download as Markdown" on the lookup page.

STIX (ADR 0029) is for tools; this is the same case file for people: a report an analyst can paste
into a ticket, an e-mail or a wiki page. It holds the verdict and why, the rule-based assessment
(ADR 0019, never the LLM's), each source's answer, the merged facts, the relationships, named
entities, reports and the team's verdict.

Same rules as STIX, because a file can leave the building:
* the subject is refused if it is not in the database, internal (`outbound_block_reason`) or
  TLP:AMBER/AMBER+STRICT/RED; a neighbour or report that is internal or restricted is left out and
  counted at the bottom;
* analyst notes and retro-hunt results (our own logs) are never in it;
* the rule-based assessment is written from the same redacted case file, so its findings cannot name
  what the report leaves out (found by the test: "Resolves to …, 10.20.30.40");
* synthetic demo data says [DEMO] at the top.

Every value that came from data goes through `cell()`: one line, cut, made unclickable
(`hxxp://`, `evil[.]com`) and escaped, so a report title cannot inject HTML, links or table columns
into the file. Our own words (headings, labels) are written as they are.
"""

from __future__ import annotations

import datetime as dt
import html
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from ..indicators import Indicator, IocType, detect
from ..sources.attack import ATTRIBUTION as ATTACK_ATTRIBUTION
from .analysis import assess, validate
from .casefile import build_casefile
from .stix import RESTRICTED_TLP, ExportRefused, node_rows

UTC = dt.UTC
EDGES_SHOWN = 100
_HTTP = re.compile(r"\bhttp(s?)://", re.I)
_OTHER_SCHEME = re.compile(r"(?<!hxxp)(?<!hxxps)://")
#: a host name, file name or IPv4 address inside any text: its dots become [.] (prose keeps its full stops)
_HOSTLIKE = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b")
#: what can make a link, emphasis, code or a new table column (`<` and `>` are HTML-escaped)
_MD_SPECIAL = re.compile(r"([\\`*_\[\]|~])")
_ATTACK_TYPES = {"attack_group", "attack_software", "attack_technique", "attack_tactic"}


@dataclass(slots=True)
class MarkdownExport:
    text: str
    filename: str
    withheld: int = 0                  # left out: internal value or TLP:AMBER/RED


def cell(value: object, limit: int = 300) -> str:
    """A data value made safe for Markdown: one line, no control characters, cut, unclickable, escaped."""
    text = " ".join(str(value if value is not None else "").split())
    text = "".join(c for c in text if unicodedata.category(c) not in ("Cc", "Cf"))
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    text = _OTHER_SCHEME.sub("[://]", _HTTP.sub(r"hxxp\1://", text)).replace("@", "[at]")
    text = _HOSTLIKE.sub(lambda m: m.group(0).replace(".", "[.]"), text)
    return _MD_SPECIAL.sub(r"\\\1", html.escape(text, quote=False))


def _internal(value: object) -> bool:
    """An indicator that is never sent out (private address, internal host name): never exported either."""
    found = detect(str(value))
    return found.type is not IocType.KEYWORD and found.outbound_block_reason is not None


def _when(value: Any) -> str:
    if isinstance(value, str):
        try:
            value = dt.datetime.fromisoformat(value)
        except ValueError:
            return cell(value, 40)
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC") if isinstance(value, dt.datetime) else "-"


def export_markdown(session: Session, indicator: Indicator, *, now: dt.datetime | None = None) -> MarkdownExport:
    """The case file of `indicator` as a Markdown report. Reads the database only."""
    now = (now or dt.datetime.now(UTC)).replace(microsecond=0)
    cf = build_casefile(session, indicator, now=now)
    if cf is None:
        raise ExportRefused("not_found", f"{indicator.value} is not in the database. Look it up first.")
    if indicator.outbound_block_reason:
        raise ExportRefused("internal_value", f"Not exported: {indicator.outbound_block_reason}.")
    rows = node_rows(session, [cf.node_id] + [e["other_id"] for e in cf.edges])
    subject = rows.get(cf.node_id) or {}
    if subject.get("tlp") in RESTRICTED_TLP:
        raise ExportRefused("restricted_tlp", f"Not exported: {indicator.value} is TLP:{subject['tlp'].upper()}.")

    # Leave out first, then write: every section below (and the assessment) sees only what may leave.
    withheld, edges = 0, []
    for e in cf.edges:
        row = rows.get(e["other_id"]) or {}
        value = row.get("value") or row.get("name") or e["other_name"]
        if row.get("tlp") in RESTRICTED_TLP or (row.get("kind") == "observable" and _internal(value)):
            withheld += 1
        else:
            edges.append((e, value))
    reports = [r for r in cf.reports if r.get("tlp") not in RESTRICTED_TLP]
    withheld += len(cf.reports) - len(reports)
    facts: dict[str, Any] = {}
    for k, v in (cf.facts or {}).items():
        if k in ("field_sources", "updated_at") or v in (None, "", [], {}):
            continue
        kept = [x for x in v if not _internal(x)] if isinstance(v, list) else v if not _internal(v) else None
        withheld += (len(v) - len(kept)) if isinstance(v, list) and isinstance(kept, list) else int(kept is None)
        if kept not in (None, []):
            facts[k] = kept
    data = cf.as_dict()
    shown = {e["id"] for e, _ in edges}
    data.update(edges=[e for e in data["edges"] if e["id"] in shown], hunts=[],
                entities=[x for x in data["entities"] if x["node_id"] in {e["other_id"] for e, _ in edges}],
                reports=[r for r in data["reports"] if r.get("tlp") not in RESTRICTED_TLP],
                facts={**facts, "field_sources": (data["facts"] or {}).get("field_sources", {})} if data["facts"] else None,
                analyst={**data["analyst"], "notes": []})

    agg = cf.aggregate
    name = cf.entity["name"] if cf.entity else cf.indicator["display"]
    out = [f"# {cell(name, 200)}", ""]
    if subject.get("is_synthetic"):
        out += ["> **[DEMO]** Synthetic demonstration data, not real intelligence.", ""]
    verdict = (f"{agg.verdict.upper()}, score {agg.score}/100, confidence {agg.confidence}%"
               if agg.score is not None else f"{agg.verdict.upper()} (no source gave an opinion)")
    out += ["| | |", "|---|---|", f"| Type | {cell(cf.indicator['type'])} |",
            f"| Value | {cell(cf.indicator['value'], 500)} |"]
    if not cf.entity:
        out.append(f"| Verdict | {verdict} |")
    out += [f"| TLP | {(cf.indicator.get('tlp') or 'clear').upper()} |",
            f"| Last analysed | {_when(cf.last_analysed_at)} (when Banteay last pulled the sources) |",
            f"| Exported | {_when(now)} by Banteay CTI |", ""]
    if agg.rationale and not cf.entity:
        out += ["## Why this verdict", ""] + [f"- {cell(r, 500)}" for r in agg.rationale] + [""]

    assessment = assess(data)
    out += ["## Assessment", ""]
    if validate(assessment, data):   # invariant 12: what cites evidence the case file lacks is never shown
        out += ["The written assessment failed its own evidence check and is not included.", ""]
    else:
        out += [cell(assessment.summary, 2000), ""]
        out += [f"- **{f.kind}**: {cell(f.text, 1000)}" for f in assessment.findings] + [""]
        if assessment.recommendations:
            out += ["**Recommended actions**", ""]
            out += [f"{i}. {cell(r.action, 500)} ({cell(r.why, 500)})" for i, r in enumerate(assessment.recommendations, 1)]
            out.append("")
        out += [f"_Rule-based assessment, {assessment.engine} {assessment.version}._", ""]

    if cf.sources:
        out += ["## Sources", "", "| Source | Grade | Answer | Verdict | Score | Checked | Summary |",
                "|---|---|---|---|---|---|---|"]
        out += [f"| {cell(s.get('name'))} | {cell(s.get('grade'))} | {cell(s.get('status'))} | "
                f"{cell('context only' if s.get('context_only') else s.get('verdict') or '-')} | "
                f"{s['score'] if s.get('score') is not None else '-'} | {_when(s.get('checked_at'))} | "
                f"{cell(s.get('summary'), 300)} |" for s in cf.sources]
        out.append("")

    if facts:
        out += ["## Facts", ""]
        out += [f"- **{cell(k.replace('_', ' '))}**: "
                f"{', '.join(cell(x, 200) for x in v[:20]) + (' …' if len(v) > 20 else '') if isinstance(v, list) else cell(v, 300)}"
                for k, v in sorted(facts.items())] + [""]

    lines = []
    attack = subject.get("node_type") in _ATTACK_TYPES or any(e["other_type"] in _ATTACK_TYPES for e, _ in edges)
    for e, value in edges[:EDGES_SHOWN]:
        arrow = f"→ {e['rel_type']} →" if e["direction"] == "out" else f"← {e['rel_type']} ←"
        lines.append(f"| {arrow} | {cell(e['other_type'])} | {cell(value, 200)} | {cell(', '.join(e['sources'] or []))} |")
    if lines:
        more = f" (first {EDGES_SHOWN} of {len(edges)})" if len(edges) > EDGES_SHOWN else ""
        out += [f"## Relationships{more}", "", "| Relationship | Type | Other end | Asserted by |",
                "|---|---|---|---|", *lines, ""]

    report_lines = []
    for r in reports:
        url = str(r.get("url") or "")
        title = cell(r.get("title") or "untitled", 300)
        link = (f"[{title}]({url.replace('(', '%28').replace(')', '%29').replace(' ', '%20')})"
                if url.startswith(("http://", "https://")) else title)
        role = " (names it as a victim: a leak-site claim)" if r.get("role") == "victim" else ""
        report_lines.append(f"- {link}: {cell(r.get('source_name') or r.get('publisher') or 'report')}, "
                            f"{_when(r.get('published_at'))}{role}")
    if report_lines:
        out += [f"## Reports ({cf.report_count})", "", *report_lines, ""]

    team = cf.analyst.get("verdict") if isinstance(cf.analyst.get("verdict"), dict) else None
    tags = [t["tag"] for t in (cf.analyst.get("tags") or []) if isinstance(t, dict) and t.get("tag")]
    if team or tags:
        out += ["## Analyst", ""]
        if team:
            out.append(f"- Team verdict: **{cell(team.get('verdict'))}**, {_when(team.get('created_at'))}: "
                       f"{cell(team.get('reason'), 500)}")
        if tags:
            out.append("- Tags: " + ", ".join(cell(t, 60) for t in tags))
        out.append("")

    out += ["---", "", "Indicator values are made unclickable (`hxxp://`, `[.]`). "
            "Analyst notes and our own log matches are never exported."]
    if withheld:
        out.append(f"{withheld} related item(s) were left out: internal values (private addresses, internal "
                   "hostnames) and TLP:AMBER/RED data are never exported by Banteay CTI.")
    if attack:
        out += ["", ATTACK_ATTRIBUTION]
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", cf.indicator["display"])[:80].strip("_") or "indicator"
    return MarkdownExport(text="\n".join(out) + "\n", filename=f"banteay-{safe}.md", withheld=withheld)
