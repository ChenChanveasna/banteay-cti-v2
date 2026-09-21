"""Entity identity: the one place an entity's `lookup_key` is built.

Two kinds of entity, two rules:

* **Catalogue entities** (CVE, ATT&CK technique / tactic / group / software) *are*
  layer-0 indicators. Their key is derived by `detect()`, so it is identical to
  `Indicator.lookup_key` by construction. It was not: `upsert_entity` lowercased its
  own key (`cve:cve-2021-44228`) while `detect("CVE-2021-44228")` produces
  `cve:CVE-2021-44228`, so no CVE or technique could ever be found again by its own
  indicator (measured: 5 of 5 catalogue types unfindable). That would have silently
  broken serving from the database for every CVE.
* **Named entities** (threat actors, malware families) have no canonical string
  form, so they get a *normalised name*: Unicode-folded, case-folded, whitespace
  collapsed. Merging genuine aliases (`Gh0stRAT` vs `Trojan:Win32/GhostRAT`) is a
  separate, later problem; this only stops `APT-Q-27` and `apt-q-27` being two nodes.
"""

from __future__ import annotations

import re
import unicodedata

from .detect import detect
from .types import CATALOGUE_ENTITY_TYPES, EntityType, make_lookup_key


def normalise_entity_type(value: str | EntityType) -> EntityType:
    """`'Threat-Actor'`, `' threat_actor '` and `EntityType.THREAT_ACTOR` are one type.
    Raises ValueError for anything outside the vocabulary: an unknown type is a typo
    or a missing decision, and neither should be stored."""
    text = str(value.value if isinstance(value, EntityType) else value).strip().lower().replace("-", "_")
    try:
        return EntityType(text)
    except ValueError:
        raise ValueError(
            f"unknown entity type {value!r}; expected one of {sorted(t.value for t in EntityType)}"
        ) from None


def normalise_entity_name(name: str) -> str:
    """NFKC, case-folded, whitespace collapsed. `APT-Q-27`, `apt-q-27` and ` APT-Q-27 ` agree."""
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", name or "")).strip().casefold()


def entity_lookup_key(ent_type: str | EntityType, *, name: str, external_id: str | None = None) -> str:
    """The `nodes.lookup_key` for an entity. See the module docstring for the two rules."""
    etype = normalise_entity_type(ent_type)
    if etype in CATALOGUE_ENTITY_TYPES:
        identifier = (external_id or name or "").strip()
        detected = detect(identifier)
        if detected.type.value != etype.value:
            raise ValueError(
                f"a {etype.value} entity needs an id layer 0 recognises as {etype.value}; "
                f"{identifier!r} is a {detected.type.value}"
            )
        return detected.lookup_key
    normalised = normalise_entity_name(name)
    if not normalised:
        raise ValueError(f"a {etype.value} entity needs a non-empty name")
    return make_lookup_key(etype.value, normalised)
