"""What the database already holds about the organisation behind a host name (ADR 0052).

A breach is reported against `dotr.gov.ph`, or "DOTr"; the analyst searched `caraga.dotr.gov.ph`. For a
sub-domain this finds, among what is *already stored* and sends nothing to anyone:

  * feed reports whose title or summary contain the parent domain, or name the organisation as a whole word
    next to incident wording (breach, leak, hack, ransomware, ...);
  * dark-web links (from any earlier search) that do the same. They are shown only while the admin's dark-web
    switch is on (ADR 0045) and pass the content filter again on the way out.

Read-only and labelled: these are about the parent, not the searched host, and the page says so. Nothing here
is evidence about the host; it never touches the verdict.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from typing import Any

from sqlalchemy.orm import Session

from ..indicators import IocType, detect, organisation_label, parent_domain
from ..repository.browse import list_reports
from ..repository.darkweb import hits_mentioning, hits_of, latest_search
from ..sources.darkweb import agreement, is_content_safe, link_text
from .darkweb import is_enabled as darkweb_enabled

UTC = dt.UTC
MAX_REPORTS = 5
MAX_LINKS = 15
#: Words that make a mention of an organisation a security story. A prefix match (`\m`): `leak` finds leaked, leaks.
INCIDENT = r"\m(breach|leak|hack|ransom|cyber|stolen|exposed|compromis|extort|data theft)"
#: The same words in Python's regex, for the checks done after the query.
_INCIDENT = re.compile(r"\b(breach|leak|hack|ransom|cyber|stolen|exposed|compromis|extort|data theft)", re.I)
#: A name this short is a common word in too many texts to treat as the organisation without its domain.
MIN_LABEL = 4


def link_key(url: str) -> str:
    return hashlib.sha1(url.encode()).hexdigest()[:10]


def related_for(session: Session, q: str, *, links: bool = True) -> dict[str, Any]:
    """`{parent, label, reports, links, darkweb}` for a domain that has a parent; `parent: None` otherwise."""
    indicator = detect(q)
    parent = parent_domain(indicator.value) if indicator.type is IocType.DOMAIN else None
    if parent is None:
        return {"parent": None, "label": None, "reports": [], "links": [], "darkweb": False}
    label = organisation_label(parent)
    word = label if len(label) >= MIN_LABEL else None
    reports = list_reports(session, contains=parent, org_word=word, incident=INCIDENT, limit=MAX_REPORTS)
    found: list[dict[str, Any]] = []
    on = darkweb_enabled(session)
    if on and links:
        own = latest_search(session, indicator.lookup_key)
        shown = {h.url_key for h in hits_of(session, own.id)} if own else set()   # already in the panel below
        for h in hits_mentioning(session, parent, org_word=word, incident=INCIDENT):
            if h.url_key in shown or not (is_content_safe(h.title) and is_content_safe(link_text(h.url))
                                          and is_content_safe(h.snippet or "")):
                continue
            host = h.host.lower().removeprefix("www.")
            if (host == parent or host.endswith("." + parent)) and not _INCIDENT.search(f"{h.title} {h.snippet or ''}"):
                continue   # the organisation's own page that merely carries its name is not news about it
            found.append({"key": link_key(h.url), "url": h.url, "title": h.title, "host": h.host, "is_onion": h.is_onion,
                          "snippet": h.snippet or "", "engines": list(h.engines), "agreement": agreement(h.engines)})
        found.sort(key=lambda link: -link["agreement"])   # stable: newest stored first within the same agreement
        del found[MAX_LINKS:]
    return {"parent": parent, "label": label, "reports": reports.items, "report_total": reports.total, "links": found,
            "darkweb": on and links}
