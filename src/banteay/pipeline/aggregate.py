"""Turning several sources' opinions into one verdict - and saying why.

Aggregation is where "explainable" is won or lost. A single number that hides which
source said what is the thing the platform exists to avoid, so the result carries its own
reasons: every opinion used, every source that stayed silent, whether sources disagree,
and how confident the platform is in the verdict *and why that much*.

Rules (all constants below; this file is pure - no I/O, no clock, no database):

1. **Only opinions count.** A source has an opinion when it ANSWERED (`ok`) with a verdict
   other than `unknown`. `not_found`, `unknown` ("silence is not innocence"), and every
   non-answer are listed as silent, never averaged in - otherwise AbuseIPDB's "no
   reports" would drag a malicious indicator towards clean.
2. **Score = reliability-weighted mean** of the sources' 0-100 scores (weights come from
   the source rows: VirusTotal 1.5, AbuseIPDB 1.0, OTX 0.8).
3. **Verdict from the score**, not from a vote: >= 70 malicious, >= 30 suspicious, else
   benign.
4. **Disagreement is surfaced, not resolved by arithmetic alone.** If one source says
   malicious and another benign, the verdict is whatever the mean gives (usually
   `suspicious`) AND `disagreement` is True with the two sides named - an analyst must see
   that this is a conflict, not a moderate threat.
5. **Confidence** = how much independent, reliable evidence there is, discounted by how
   much of it agrees:  `W / (W + 1.5) * (0.4 + 0.6 * agreement)`  where W is the total
   weight of the opinions and `agreement` is the weight share within 25 points of the
   mean score. One grade-A source alone is 50; two agreeing sources ~60; a conflict falls
   to the low 20s. It is a statement about the evidence, not the threat.
6. **Reports corroborate, they do not vote.** A grade A/B publisher (Talos, CISA, Microsoft...)
   naming the indicator in a report adds `REPORT_WEIGHT_SHARE` of its weight to W for the
   confidence, at most `MAX_REPORT_PUBLISHERS` of them - but only when sources already flag it
   and do not disagree. A report never moves the score or the verdict: the extractor finds
   every indicator in a post, including a legitimate site the post only mentions.
7. **Warninglists are evidence, not votes** (ADR 0024). A match on a `benign` or `scanner`
   list sets `benign_context` and adds a line to the rationale; the score, verdict and
   confidence never move. This works with no source at all (zero-key mode).
8. **Old evidence counts for less** (ADR 0027). An IP that was a C2 server in March is probably
   someone else's by September. Each opinion's weight IN THE CONFIDENCE is multiplied by
   `decay_factor(kind, age)`, where age is the time since we last confirmed that answer
   (`checked_at`): no change during a grace period, then halved every half-life, never below
   `DECAY_FLOOR`. IPs and URLs age fast, domains slower, file hashes not at all (a malicious file
   stays malicious). The score and the verdict never move - they are what the sources said - and
   report corroboration is scaled by the freshest source's factor. A Refresh that gets the same
   answer again advances `checked_at` and so restores the confidence. Without `now` (or for an
   opinion with no `checked_at`) nothing decays, so the rule is opt-in for callers.
"""

from __future__ import annotations

import datetime as dt
import math
from dataclasses import dataclass, field
from typing import Any

MALICIOUS_AT = 70
SUSPICIOUS_AT = 30
#: One reliable source is worth W=1.5 of "evidence half-saturation".
CONFIDENCE_HALF_WEIGHT = 1.5
#: A source agrees with the aggregate if its own score is within this many points of it.
AGREEMENT_BAND = 25
#: Fallback score when a source gave a verdict but no number.
DEFAULT_SCORE = {"malicious": 90, "suspicious": 50, "benign": 0}
#: Sources that describe an indicator but never judge it (ADR 0032: Shodan InternetDB - open ports and
#: CVEs are exposure, not malice; ADR 0034: RDAP - registration data says who and when, not whether). Left out of the aggregate entirely: not a vote, and not "silent"
#: either, which would make "2 of 4 sources flag it" read weaker than "2 of 3". The case file still
#: lists them, with their summary, beside the sources that do vote.
CONTEXT_ONLY = frozenset({"shodan-internetdb", "rdap", "urlscan"})
#: A report counts for this share of its publisher's weight (a report is not an analysis of it).
REPORT_WEIGHT_SHARE = 0.5
#: At most this many distinct publishers corroborate; news re-reporting one post adds nothing new.
MAX_REPORT_PUBLISHERS = 2
#: Only these grades corroborate (C = news sites and trackers).
CORROBORATING_GRADES = ("A", "B")

#: Rule 8: (grace days, half-life days) per kind of indicator. A kind not listed never decays.
DECAY_RULES: dict[str, tuple[int, int]] = {
    "ip": (7, 30),         # addresses are reassigned and C2 servers move within weeks
    "url": (7, 30),        # a phishing page is taken down or moves within days to weeks
    "domain": (30, 90),    # registrations last months; parked and sinkholed later
}
#: Which kind each indicator type ages as. File hashes are absent on purpose: they never decay.
DECAY_KIND: dict[str, str] = {"ipv4": "ip", "ipv6": "ip", "cidr": "ip", "url": "url", "domain": "domain"}
#: How each ageing kind is named in a sentence.
DECAY_KIND_NAMES = {"ip": "IP address", "url": "URL", "domain": "domain"}
#: An answer never counts for less than this share of its weight: old evidence is weak, not absent.
DECAY_FLOOR = 0.1
_DAY = 86_400.0


def decay_kind(ioc_type: str | None) -> str | None:
    """The ageing kind of an indicator type (`ip`, `url`, `domain`), or None: it never decays."""
    return DECAY_KIND.get(ioc_type or "")


def age_days(checked_at: dt.datetime | None, now: dt.datetime | None) -> float | None:
    """Days since `checked_at`, never negative (a lookup's `now` is taken before its answers are
    stamped). None when either is unknown. A naive datetime is read as UTC."""
    if checked_at is None or now is None:
        return None
    if checked_at.tzinfo is None:
        checked_at = checked_at.replace(tzinfo=dt.UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=dt.UTC)
    return max(0.0, (now - checked_at).total_seconds() / _DAY)


def decay_factor(ioc_type: str | None, age: float | None) -> float:
    """The share of its weight an answer of this `age` (days) keeps, in [DECAY_FLOOR, 1]."""
    rule = DECAY_RULES.get(decay_kind(ioc_type) or "")
    if rule is None or age is None or not math.isfinite(age):
        return 1.0
    grace, half_life = rule
    if age <= grace:
        return 1.0
    return max(DECAY_FLOOR, 0.5 ** ((age - grace) / half_life))


@dataclass(frozen=True, slots=True)
class Opinion:
    """One source's answer, reduced to what aggregation needs."""

    source: str
    name: str
    grade: str
    weight: float
    status: str
    verdict: str
    score: int | None
    summary: str = ""
    #: This source's own evidence says "known benign infrastructure" (OTX whitelist,
    #: AbuseIPDB whitelist, VirusTotal popularity).
    benign_context: bool = False
    #: When we last confirmed this answer (`source_observations.checked_at`): its age (rule 8).
    checked_at: dt.datetime | None = None

    @property
    def has_opinion(self) -> bool:
        return self.status == "ok" and self.verdict in DEFAULT_SCORE


@dataclass(frozen=True, slots=True)
class Aggregate:
    verdict: str
    score: int | None
    confidence: int
    disagreement: bool
    benign_context: bool
    #: The opinions that counted, strongest reliability first.
    opinions: tuple[Opinion, ...] = ()
    #: Sources that answered without an opinion, or did not answer at all.
    silent: tuple[Opinion, ...] = ()
    rationale: tuple[str, ...] = field(default_factory=tuple)
    #: Report publishers that raised the confidence (names), per rule 6.
    corroborated_by: tuple[str, ...] = ()
    #: Rule 8, when the caller gave `now`: how ageing changed the confidence (see `_decay_summary`).
    decay: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        ages = {d["source"]: d for d in (self.decay or {}).get("sources", [])}

        def line(o: Opinion) -> dict[str, Any]:
            out = {"source": o.source, "name": o.name, "grade": o.grade, "weight": o.weight,
                   "status": o.status, "verdict": o.verdict, "score": o.score, "summary": o.summary}
            if o.source in ages:
                out["age_days"], out["decay_factor"] = ages[o.source]["age_days"], ages[o.source]["factor"]
            return out

        return {"verdict": self.verdict, "score": self.score, "confidence": self.confidence,
                "disagreement": self.disagreement, "benign_context": self.benign_context,
                "opinions": [line(o) for o in self.opinions], "silent": [line(o) for o in self.silent],
                "rationale": list(self.rationale), "corroborated_by": list(self.corroborated_by),
                "decay": None if self.decay is None else {k: v for k, v in self.decay.items() if k != "sources"}}


def _score_of(o: Opinion) -> int:
    return o.score if o.score is not None else DEFAULT_SCORE[o.verdict]


def aggregate(opinions: list[Opinion], publishers: list[dict[str, Any]] | None = None,
              listed: list[dict[str, Any]] | None = None, *, now: dt.datetime | None = None,
              ioc_type: str | None = None) -> Aggregate:
    """The one verdict, with its reasons. See the module docstring for the rules.

    `publishers`: the sources whose reports name this indicator (`source`, `name`, `grade`, `weight`).
    `listed`: the warninglist matches that weigh against blocking (rule 7), each with `title` and `kind`.
    `now`, `ioc_type`: for rule 8 (evidence ageing). Passed in, so this function still reads no clock."""
    listed = listed or []
    opinions = [o for o in opinions if o.source not in CONTEXT_ONLY]
    listed_note = ("Listed as " + "; ".join(
        f"{'a known internet scanner' if x['kind'] == 'scanner' else 'known benign'}: {x['title']}" for x in listed)
        + " (MISP warninglist). Weighs against blocking; does not change the score.") if listed else ""
    voting = sorted((o for o in opinions if o.has_opinion), key=lambda o: (-o.weight, o.source))
    silent = tuple(sorted((o for o in opinions if not o.has_opinion), key=lambda o: o.source))
    silent_note = _silent_note(silent)

    if not voting:
        why = ["No source has an opinion yet."] + [n for n in (listed_note, silent_note) if n]
        return Aggregate("unknown", None, 0, False, bool(listed) or any(o.benign_context for o in opinions),
                         (), silent, tuple(why))

    total = sum(o.weight for o in voting)
    mean = sum(o.weight * _score_of(o) for o in voting) / total if total > 0 else 0.0
    score = max(0, min(100, round(mean)))
    verdict = "malicious" if score >= MALICIOUS_AT else "suspicious" if score >= SUSPICIOUS_AT else "benign"

    bad = [o for o in voting if o.verdict == "malicious"]
    good = [o for o in voting if o.verdict == "benign"]
    disagreement = bool(bad and good)

    agreeing = sum(o.weight for o in voting if abs(_score_of(o) - mean) <= AGREEMENT_BAND)
    agreement = agreeing / total if total > 0 else 0.0
    corroborating = [] if verdict == "benign" or disagreement else sorted(
        (p for p in publishers or [] if p.get("grade") in CORROBORATING_GRADES),
        key=lambda p: (-float(p["weight"]), p["source"]))[:MAX_REPORT_PUBLISHERS]
    reported = sum(REPORT_WEIGHT_SHARE * float(p["weight"]) for p in corroborating)
    factors = {o.source: decay_factor(ioc_type, age_days(o.checked_at, now)) for o in voting}
    freshest = max(factors.values())
    fresh_confidence = _confidence(total + reported, agreement)
    confidence = _confidence(sum(o.weight * factors[o.source] for o in voting) + reported * freshest, agreement)
    decay = None if now is None else _decay_summary(voting, factors, now, ioc_type, fresh_confidence, confidence)

    rationale = [
        f"{o.name} (grade {o.grade}, weight {o.weight:g}): {o.verdict}"
        + (f" {o.score}/100" if o.score is not None else "") + (f" - {o.summary}" if o.summary else "")
        for o in voting
    ]
    if disagreement:
        rationale.append(
            "SOURCES DISAGREE: " + ", ".join(o.name for o in bad) + " say malicious while "
            + ", ".join(o.name for o in good) + " say benign. Treat as a conflict to investigate, "
            "not as a moderate threat.")
    if listed_note:
        rationale.append(listed_note)
    if silent_note:
        rationale.append(silent_note)
    if decay and decay["applied"]:
        rationale.append(
            f"Evidence ageing: confidence lowered from {fresh_confidence}% to {confidence}% because the most recent "
            f"confirmation is {decay['newest_age_days']} days old ({DECAY_KIND_NAMES[decay['kind']]} evidence keeps its full "
            f"weight for {decay['grace_days']} days, then loses half every {decay['half_life_days']} days). "
            f"The score is unchanged; Refresh re-checks it.")
    rationale.append(
        f"Confidence {confidence}%: {len(voting)} source{'s' if len(voting) != 1 else ''} with an opinion "
        f"(total weight {total:g}), {round(agreement * 100)}% of that weight agreeing with the mean score"
        + (f"; corroborated by reports from {', '.join(p['name'] for p in corroborating)} "
           f"(raises the confidence, not the score)" if corroborating else "") + ".")

    return Aggregate(verdict, score, confidence, disagreement, bool(listed) or any(o.benign_context for o in voting),
                     tuple(voting), silent, tuple(rationale), tuple(p["name"] for p in corroborating), decay)


def _confidence(evidence: float, agreement: float) -> int:
    """Rule 5. `evidence` is never negative (weights are), so the denominator is never zero."""
    return round(100 * (evidence / (evidence + CONFIDENCE_HALF_WEIGHT)) * (0.4 + 0.6 * agreement))


def _decay_summary(voting: list[Opinion], factors: dict[str, float], now: dt.datetime, ioc_type: str | None,
                   fresh_confidence: int, confidence: int) -> dict[str, Any]:
    """What rule 8 did, for the case file and the UI. Ages are whole days (floor); factors 3 decimals."""
    kind = decay_kind(ioc_type)
    grace, half_life = DECAY_RULES.get(kind or "", (None, None))
    ages = {o.source: age_days(o.checked_at, now) for o in voting}
    known = [a for a in ages.values() if a is not None]
    return {
        "applied": confidence < fresh_confidence,
        "kind": kind, "grace_days": grace, "half_life_days": half_life, "floor": DECAY_FLOOR,
        "confidence_before": fresh_confidence,
        "newest_age_days": int(min(known)) if known else None,
        "oldest_age_days": int(max(known)) if known else None,
        "sources": [{"source": o.source, "age_days": None if ages[o.source] is None else int(ages[o.source]),  # type: ignore[arg-type]
                     "factor": round(factors[o.source], 3)} for o in voting],
    }


def _silent_note(silent: tuple[Opinion, ...]) -> str:
    if not silent:
        return ""
    parts = []
    for o in silent:
        reason = {"ok": "no opinion (silence is not innocence)", "not_found": "has never seen it"}.get(
            o.status, o.status.replace("_", " "))
        parts.append(f"{o.name}: {reason}")
    return "Not counted - " + "; ".join(parts) + "."


def benign_context_from(source_slug: str, evidence: dict[str, Any] | None) -> bool:
    """Does this source's own evidence say "known benign infrastructure"?

    The one place that knows the evidence keys of each adapter for this purpose, so the
    coupling is in a single, tested function rather than spread through the pipeline."""
    e = evidence or {}
    if source_slug == "otx":
        return e.get("benign_infrastructure") is True
    if source_slug == "abuseipdb":
        return e.get("is_whitelisted") is True
    if source_slug == "virustotal":
        ranks = e.get("popularity_ranks")
        return isinstance(ranks, dict) and sum(1 for r in ranks.values() if isinstance(r, int) and 0 < r <= 1000) >= 2
    return False
