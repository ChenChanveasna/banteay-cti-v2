"""Layer 0 - indicator identity.

The bottom of the stack. Pure functions, no I/O, no database, no config, no
imports from any other banteay package. Everything above depends on this;
this depends on nothing.

    from banteay.indicators import detect, extract_iocs, IocType

    detect("hxxp://evil[.]com/a").value      -> 'http://evil.com/a'
    detect("8.8.8.8").lookup_key             -> 'ipv4:8.8.8.8'
    extract_iocs(report_text)                -> [Indicator, ...]

Read `detect.py`'s module docstring first: the ordering of the rules is the
algorithm, and it is the thing most likely to be broken by a well-meaning
refactor.
"""

from .detect import DETECTION_ORDER, RULES, Rule, detect, domain_reading
from .domains import organisation_label, parent_domain, registrable_domain
from .entities import (
    entity_lookup_key,
    name_match_key,
    normalise_entity_name,
    normalise_entity_type,
    ransomware_group_key,
)
from .extract import extract_iocs
from .normalise import (
    defang,
    ip_context,
    normalise_cidr,
    normalise_domain,
    normalise_hash,
    normalise_ip,
    normalise_url,
    refang,
    url_host,
)
from .patterns import (
    DOMAIN_STOPLIST,
    FILE_EXTENSIONS,
    TLD_AND_EXTENSION,
    extension_preference,
)
from .scope import INTERNAL_SUFFIXES, is_internal_hostname, outbound_block_reason
from .types import (
    CATALOGUE_ENTITY_TYPES,
    ENRICHABLE_TYPES,
    HASH_TYPES,
    EntityType,
    Indicator,
    IocType,
    IpContext,
    Kind,
    RelType,
    kind_of,
    make_lookup_key,
    normalise_rel_type,
)

__all__ = [
    "CATALOGUE_ENTITY_TYPES",
    "DETECTION_ORDER",
    "DOMAIN_STOPLIST",
    "ENRICHABLE_TYPES",
    "FILE_EXTENSIONS",
    "HASH_TYPES",
    "INTERNAL_SUFFIXES",
    "RULES",
    "TLD_AND_EXTENSION",
    "EntityType",
    "Indicator",
    "IocType",
    "IpContext",
    "Kind",
    "RelType",
    "Rule",
    "defang",
    "detect",
    "domain_reading",
    "entity_lookup_key",
    "extension_preference",
    "extract_iocs",
    "ip_context",
    "is_internal_hostname",
    "kind_of",
    "make_lookup_key",
    "name_match_key",
    "normalise_cidr",
    "normalise_domain",
    "normalise_entity_name",
    "normalise_entity_type",
    "normalise_hash",
    "normalise_ip",
    "normalise_rel_type",
    "normalise_url",
    "organisation_label",
    "outbound_block_reason",
    "parent_domain",
    "ransomware_group_key",
    "refang",
    "registrable_domain",
    "url_host",
]
