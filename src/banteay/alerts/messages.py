"""WHAT a Telegram alert says (ADR 0028). Change the wording and layout here.

Messages are Telegram HTML (`<b>`, `<i>`, `<code>`, `<a href>`; nothing else is allowed by Telegram).
Three rules hold for every message, whatever the wording:

1. **Every value that came from data goes through `show()`**: cut to a length, made unclickable
   (`hxxp://`, `evil[.]com`, `1.2.3[.]4`, `user[at]x[.]com`) and HTML-escaped. A report title or a
   schedule name is data too. Do not put a value into a message without it: an unescaped `<` breaks
   the message, and a clickable indicator in a chat is one tap from a malicious site.
2. **What may not leave Banteay never reaches this file**: internal addresses, TLP:AMBER/RED items
   are removed by `pipeline/alerts.py` before a message is built; only their count arrives here.
3. **A message stays under Telegram's 4,096 characters**: findings are added until `MAX_LENGTH`,
   then "...and N more".

Functions are pure (no database, no network); tests/unit/test_alert_messages.py shows the output.
`summary` and `reasons` are our own words (counts, verdict names), so they are escaped but not defanged.
"""

from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass

from ..indicators import refang

# ---------------------------------------------------------------- the knobs
MAX_FINDINGS = 5          # findings listed in one message; the rest are counted
MAX_VALUE = 200           # characters of one value before "…"
MAX_LENGTH = 3900         # under Telegram's 4,096, leaving room for the footer
APP_NAME = "Banteay CTI"


_OTHER_SCHEME = re.compile(r"(?<!hxxp)(?<!hxxps)://")


@dataclass(frozen=True, slots=True)
class Finding:
    """One line of an alert: `what` is our own words ("New malicious domain"), `value` is data
    (an indicator, a report title), `note` is data too (the report's source)."""

    what: str
    value: str
    note: str = ""
    demo: bool = False      # synthetic demo data: always labelled, never passed off as real


#: How an indicator type is named in a message.
TYPE_NAMES = {"ipv4": "IP", "ipv6": "IP", "domain": "domain", "url": "URL", "md5": "file", "sha1": "file",
              "sha256": "file", "sha512": "file", "email": "e-mail address", "cve": "CVE"}


def verdict_finding(before: str, now: str, value: str, *, demo: bool = False) -> Finding:
    return Finding(f"Verdict {before} → {now}", value, demo=demo)


def indicator_finding(verdict: str, ioc_type: str, value: str, *, demo: bool = False) -> Finding:
    return Finding(f"New {verdict} {TYPE_NAMES.get(ioc_type, ioc_type or 'indicator')}", value, demo=demo)


def report_finding(title: str, source: str | None) -> Finding:
    return Finding("New report", title, note=source or "")


def show(value: object, limit: int = MAX_VALUE) -> str:
    """A data value made safe for a Telegram HTML message: cut, defanged, escaped (in that order,
    so the cut can never split an escape like `&amp;`)."""
    text = " ".join(str(value or "").split())          # no newlines from data: one value, one line
    # no control or format characters: a right-to-left override or a zero-width space would let a
    # value display as something it is not (fuzz finding F1)
    text = "".join(c for c in text if unicodedata.category(c) not in ("Cc", "Cf"))
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    # refang covers http(s); any other scheme (ftp://, tg:// - Telegram's own links need no dot) too
    return html.escape(_OTHER_SCHEME.sub("[://]", refang(text)), quote=True)


def _link(url: str | None, label: str) -> str:
    return f'<a href="{html.escape(url, quote=True)}">{html.escape(label)}</a>' if url else ""


def _finding(f: Finding) -> str:
    line = f"• {html.escape(f.what)}: <code>{show(f.value)}</code>"
    if f.note:
        line += f" ({show(f.note, 80)})"
    if f.demo:
        line += " <b>[DEMO]</b>"
    return line


def run_alert(*, schedule_name: str, query: str, summary: str, reasons: list[str] | tuple[str, ...],
              findings: list[Finding], withheld: int = 0, link: str | None = None) -> str:
    """A scheduled run found something that matters."""
    head = [f"🚨 <b>{html.escape(APP_NAME)}: {show(schedule_name, 100)}</b>",
            f"Watching: <code>{show(query)}</code>",
            f"Why: {html.escape('; '.join(reasons))}",
            html.escape(summary[:400])]          # our own words (counts only, never values)
    foot = []
    if withheld:
        foot.append(f"<i>{withheld} item{'s' if withheld != 1 else ''} not shown here (internal value or "
                    "TLP:AMBER/RED). See Banteay.</i>")
    if link:
        foot.append(_link(link, "Open this run in Banteay"))
    return _fit(head, [_finding(f) for f in findings[:MAX_FINDINGS]], len(findings) - min(len(findings), MAX_FINDINGS), foot)


def failure_alert(*, schedule_name: str, query: str, link: str | None = None) -> str:
    """A scheduled run failed. Deliberately no error text: it can hold internal details (database
    messages, addresses); the run's page in Banteay has them."""
    lines = [f"⚠️ <b>{html.escape(APP_NAME)}: {show(schedule_name, 100)}</b>",
             f"The scheduled search for <code>{show(query)}</code> failed. Details are in Banteay.",
             "<i>At most one failure message per day for this search.</i>"]
    if link:
        lines.append(_link(link, "Open this run in Banteay"))
    return "\n".join(lines)


def connected_alert(*, chat_title: str, bot_username: str = "") -> str:
    """Sent by `banteay alert test` / POST /admin/alerts/test."""
    who = f" (@{show(bot_username, 64)})" if bot_username else ""
    return (f"✅ <b>{html.escape(APP_NAME)}</b>{who} is connected to <b>{show(chat_title, 100)}</b>.\n"
            "Scheduled searches with alerts switched on will post here.")


def tg_len(text: str) -> int:
    """Length as Telegram counts it: UTF-16 code units, so an emoji counts 2 (fuzz finding F2: 200
    emoji per value made a "3,900-character" message 7,090 units long, and Telegram refuses it)."""
    return len(text.encode("utf-16-le")) // 2


def _fit(head: list[str], lines: list[str], more: int, foot: list[str]) -> str:
    """head + as many finding lines as fit under MAX_LENGTH (Telegram's count) + "…and N more" + foot."""
    fixed = tg_len("\n".join(head + foot)) + 40
    kept: list[str] = []
    for line in lines:
        if fixed + tg_len("\n".join([*kept, line])) > MAX_LENGTH:
            break
        kept.append(line)
    more += len(lines) - len(kept)
    body = kept + ([f"…and {more} more"] if more else [])
    return "\n".join(head + (["", *body] if body else []) + (["", *foot] if foot else []))
