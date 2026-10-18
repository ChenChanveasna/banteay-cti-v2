"""Layer 3: one adapter per external source (fetch + parse, never write).

`base` is the small shared contract; each source has its own module. Adapters
import from layers 0 and the validation contracts only - never the database
session or the repository (ADR 0002) - so they are safe on worker threads.
"""

from .abuseipdb import AbuseIPDBAdapter
from .base import FeedAdapter, SourceAdapter, SourceSpec, non_answer, precheck
from .crtsh import CrtShAdapter
from .epss import EpssAdapter
from .internetdb import InternetDBAdapter
from .kev import CisaKevAdapter
from .malwarebazaar import MalwareBazaarAdapter
from .nvd import NVDAdapter
from .otx import OTXAdapter
from .rdap import RDAPAdapter
from .rss import RSS_FEEDS, RSSAdapter
from .threatfox import ThreatFoxAdapter
from .urlhaus import URLhausAdapter
from .urlscan import URLScanAdapter
from .virustotal import VirusTotalAdapter

__all__ = ["RSS_FEEDS", "AbuseIPDBAdapter", "CisaKevAdapter", "CrtShAdapter", "EpssAdapter", "FeedAdapter", "InternetDBAdapter", "MalwareBazaarAdapter", "NVDAdapter", "OTXAdapter", "RDAPAdapter", "RSSAdapter", "SourceAdapter", "SourceSpec", "ThreatFoxAdapter", "URLScanAdapter", "URLhausAdapter", "VirusTotalAdapter", "non_answer", "precheck"]
