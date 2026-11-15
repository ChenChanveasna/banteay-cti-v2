"""Register the code-defined sources in the `sources` table.

Kept apart from the adapters on purpose: this is the one module in
`banteay.sources` that MAY touch the repository, because it runs on the calling
thread at startup (or from the admin API), never on a worker. The adapters
themselves must not - a test enforces that.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from ..db.models import Source
from ..repository import upsert_source
from . import (
    abuseipdb,
    attack,
    crtsh,
    darkweb,
    epss,
    internetdb,
    kev,
    malwarebazaar,
    mentions,
    news,
    nvd,
    otx,
    rdap,
    threatfox,
    urlhaus,
    urlscan,
    virustotal,
)
from .base import SourceSpec
from .rss import RSS_FEEDS

#: Every source the code knows how to query. Add each adapter's SPEC here.
SPECS: tuple[SourceSpec, ...] = (virustotal.SPEC, abuseipdb.SPEC, otx.SPEC, threatfox.SPEC, urlhaus.SPEC, malwarebazaar.SPEC,
                                internetdb.SPEC, rdap.SPEC, urlscan.SPEC, crtsh.SPEC, kev.SPEC, nvd.SPEC, epss.SPEC, *RSS_FEEDS.values(),
                                attack.SPEC, darkweb.SPEC, news.SPEC, mentions.SPEC, mentions.SPEC_SEARXNG)


def register_sources(session: Session, specs: tuple[SourceSpec, ...] = SPECS) -> dict[str, Source]:
    """Create or update one `sources` row per spec. Idempotent; returns slug -> row."""
    return {
        spec.slug: upsert_source(
            session, slug=spec.slug, name=spec.name, category=spec.category, **spec.as_fields()
        )
        for spec in specs
    }
