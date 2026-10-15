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


def ransomware_group_key(name: str) -> str:
    """One key per ransomware group however a tracker writes it (ADR 0037): NFKC, case-folded, letters
    and digits only, a trailing word "ransomware" dropped. `the gentlemen` (RansomLook) and `Thegentlemen`
    (ransomware.live) agree, as do `Vexy ransomware` and `vexy`. Digits stay: they are part of names
    (`N0n`, `M3rx`, `Secp0`), and `Lockbit5` is not LockBit 3.0. No spelling tolerance and no
    minimum length (`n0n` is a real group): this names a tracker's group, it does not guess a match."""
    core = re.sub(r"\s+ransomware$", "", normalise_entity_name(name))
    return re.sub(r"[\W_]+", "", core)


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
    normalised = ransomware_group_key(name) if etype is EntityType.RANSOMWARE_GROUP else normalise_entity_name(name)
    if not normalised:
        raise ValueError(f"a {etype.value} entity needs a non-empty name")
    return make_lookup_key(etype.value, normalised)


#: A vendor detection name wraps the family: `Trojan:Win32/GhostRAT!MTB`, `Backdoor:MSIL/Remcos.A`.
_DETECTION_PREFIX = re.compile(r"^[A-Za-z-]+:[A-Za-z0-9]+/")
_DETECTION_SUFFIX = re.compile(r"(![A-Za-z0-9]+|\.[A-Za-z]{1,3})$")
MIN_MATCH_KEY = 4


def name_match_key(name: str) -> str:
    """A deliberately strict key for "do these two names mean the same actor / malware":
    detection-name wrapper removed, lowercased, only ASCII letters and digits kept. `APT 28`,
    `apt-28` and `APT28` agree; `Trojan:Win32/Gh0stRAT!MTB` gives `gh0strat`. No spelling tolerance
    (`GhostRAT` is NOT `gh0st RAT`): a wrong link would pin one group's activity on another.
    Keys shorter than MIN_MATCH_KEY are empty: `BR` or `Rex` would match unrelated names.
    `repository`'s SQL applies the same lowercase-and-strip to the stored names."""
    core = (name or "").strip()
    if _DETECTION_PREFIX.match(core):   # only a detection name carries a variant suffix (`.A`, `!MTB`)
        core = _DETECTION_SUFFIX.sub("", _DETECTION_PREFIX.sub("", core))
    key = re.sub(r"[^a-z0-9]", "", core.lower())
    return key if len(key) >= MIN_MATCH_KEY else ""
