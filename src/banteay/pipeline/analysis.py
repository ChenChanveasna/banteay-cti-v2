"""Rule-based threat assessment: a case file in, an analyst-style write-up out. No model, no network.

The case file already holds every fact (what each source said, merged facts, edges, attributions,
feed reports) and the aggregate already holds the verdict, the confidence and why. What an analyst
still has to do is turn that into a judgment they can act on. This module does it with fixed rules,
so it works with zero keys (ADR 0003), gives the same answer every time, and is the fallback and the
yardstick for an LLM engine later (ADR 0019).

The method is the one v1 settled on (ICD 203 style), made checkable:

* **Fact is separated from judgment.** Every finding has a `kind`: `fact` (a named source reported
  it), `judgment` (our conclusion from facts) or `caveat` (a limit on what can be concluded).
* **Every finding cites its evidence** as ids that exist in the case file: `source:<slug>`,
  `fact:<field>`, `entity:<node id>`, `edge:<relationship id>`, `report:<id>`, `host:<lookup key>`,
  `warninglist:<list name>`, `analyst:<verdict id>`. `validate()` checks
  them - the same check an LLM's output will have to pass (invariant 12).
* **The confidence number is explained,** never stated bare: source count, reliability grades,
  agreement.
* **Disagreement is named, not averaged away,** and a non-malicious explanation is offered when the
  evidence supports one (known infrastructure, a single weak source).
* **Recommendations scale with confidence,** not just with the verdict: containment only when two or
  more sources agree without dispute; otherwise corroborate first. Silence is never "benign".

Pure: `assess()` takes `CaseFile.as_dict()` and reads nothing else, so it is tested on case files
built from recorded source responses.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from .aggregate import CONTEXT_ONLY, DECAY_KIND_NAMES
from .warninglists import is_counterweight

ENGINE = "rules"
#: Bump when a rule changes what an assessment says, so a stored assessment can be told apart.
VERSION = "3"   # 2: CVE assessments use EPSS (ADR 0026); 3: evidence ageing (ADR 0027)

HIGH_CONFIDENCE = 75
#: A CVE whose EPSS percentile is at least this is called likely to be exploited (top 5 % of all CVEs).
EPSS_LIKELY_PERCENTILE = 0.95
MODERATE_CONFIDENCE = 45
#: A domain registered this recently before it was analysed is a classic phishing/malware trait.
NEW_DOMAIN_DAYS = 90

_TYPE_NAMES = {"ipv4": "IP address", "ipv6": "IP address", "domain": "Domain", "url": "URL", "md5": "File",
               "sha1": "File", "sha256": "File", "sha512": "File", "email": "Email address", "cve": "Vulnerability"}
_FILE_TYPES = {"md5", "sha1", "sha256", "sha512"}
_ATTRIBUTION = {"threat_actor", "malware_family", "campaign", "intrusion_set", "tool"}
_SILENCE = {
    "ok": "answered but has no opinion (no reports, no detections) - silence is not a clean bill of health",
    "not_found": "has never seen it",
    "no_key": "was not asked: no API key is configured",
    "unsupported": "does not cover this kind of indicator",
    "rate_limited": "could not be asked: its request limit was reached",
    "error": "did not answer (error)",
    "disabled": "was not asked: an admin has switched it off",
    "excluded": "was not asked: it was left out of this search",
}
_CONTAIN = {
    "domain": ["Block the domain at the DNS resolver and web proxy.",
               "Search DNS and proxy logs for any host that resolved or visited it."],
    "ip": ["Block the address at the perimeter firewall.",
           "Search firewall and NetFlow logs for connections to or from it."],
    "url": ["Block the URL at the web proxy.", "Search proxy logs for any host that requested it."],
    "file": ["Add the hash to the EDR blocklist.", "Sweep endpoints for the file and quarantine any copy found."],
    "email": ["Block the sender at the mail gateway.", "Search mail logs for messages from it and pull them."],
}


@dataclass(frozen=True, slots=True)
class Finding:
    kind: str                         # fact | judgment | caveat
    text: str
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Recommendation:
    action: str
    why: str


@dataclass(slots=True)
class Assessment:
    subject: str                      # lookup_key
    verdict: str
    score: int | None
    confidence: int
    confidence_label: str             # high | moderate | low | none
    summary: str
    findings: list[Finding] = field(default_factory=list)
    recommendations: list[Recommendation] = field(default_factory=list)
    attack_techniques: list[str] = field(default_factory=list)
    engine: str = ENGINE
    version: str = VERSION
    generated_at: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"subject": self.subject, "verdict": self.verdict, "score": self.score, "confidence": self.confidence,
                "confidence_label": self.confidence_label, "summary": self.summary,
                "findings": [{"kind": f.kind, "text": f.text, "evidence": list(f.evidence)} for f in self.findings],
                "recommendations": [{"action": r.action, "why": r.why} for r in self.recommendations],
                "attack_techniques": self.attack_techniques, "engine": self.engine, "version": self.version,
                "generated_at": self.generated_at}


# ================================================================== entry point
def assess(case: dict[str, Any]) -> Assessment:
    """The assessment of one case file (`CaseFile.as_dict()`)."""
    ind = case["indicator"]
    if ind["type"] == "cve":
        out = _assess_cve(case)
    elif case.get("entity") is not None:
        out = _assess_entity(case)
    else:
        out = _assess_observable(case)
    out.generated_at = str(case.get("generated_at") or "")
    out.attack_techniques = sorted({e["name"] for e in case.get("entities", []) if e["type"] == "attack_technique"
                                    and str(e["name"]).upper().startswith("T")}
                                   | ({ind["value"].upper()} if ind["type"] == "attack_technique" else set()))
    return out


def confidence_label(confidence: int, *, has_opinion: bool = True) -> str:
    if not has_opinion:
        return "none"
    return "high" if confidence >= HIGH_CONFIDENCE else "moderate" if confidence >= MODERATE_CONFIDENCE else "low"


# ================================================================== observables
def _assess_observable(case: dict[str, Any]) -> Assessment:
    ind, agg = case["indicator"], case["aggregate"]
    kind = _kind(ind["type"])
    opinions, silent = agg["opinions"], agg["silent"]
    flagged = [o for o in opinions if o["verdict"] in ("malicious", "suspicious")]
    cleared = [o for o in opinions if o["verdict"] == "benign"]
    label = confidence_label(agg["confidence"], has_opinion=bool(opinions))
    findings: list[Finding] = _analyst_findings(case)

    # ---- facts: what each source said, strongest first; then who stayed silent and why
    for o in opinions:
        findings.append(Finding("fact", f"{o['name']} (grade {o['grade']}): {o['summary']}", (f"source:{o['source']}",)))
    for o in silent:
        findings.append(Finding("fact", f"{o['name']} {_SILENCE.get(o['status'], 'did not answer')}.",
                                (f"source:{o['source']}",)))
    for slug, status in _unasked(case).items():
        findings.append(Finding("caveat", f"{_source_name(case, slug)} {_SILENCE[status]}.", (f"source:{slug}",)))

    # ---- judgment: why the confidence is what it is (always present)
    findings.append(_confidence_finding(agg))
    if agg["disagreement"]:
        findings.append(Finding(
            "judgment",
            f"Sources disagree: {_names(flagged)} flag it while {_names(cleared)} call it benign. This is not "
            f"resolved by averaging; weigh the reliability and evidence of each side before acting.",
            tuple(f"source:{o['source']}" for o in flagged + cleared)))
    if agg["benign_context"]:
        listed = [f"warninglist:{w['name']}" for w in case.get("warninglists", []) if is_counterweight(w)]
        findings.append(Finding(
            "judgment",
            "It is recognised as known, widely used infrastructure (a whitelist, a popularity ranking, a "
            "CDN/resolver owner or a warninglist). Detections against such infrastructure are often "
            "false positives, or mean a compromised account on a shared platform rather than a malicious host.",
            tuple(f"source:{o['source']}" for o in opinions) + tuple(listed)))
    if len(flagged) == 1 and not agg["disagreement"]:
        findings.append(Finding(
            "caveat",
            f"Only {flagged[0]['name']} flags it. A single source cannot rule out shared hosting, a proxy or Tor "
            f"exit, or a scanner; treat it as a lead to corroborate, not a confirmed verdict.",
            (f"source:{flagged[0]['source']}",)))

    findings += _tor_exit(case, flagged)
    findings += _warninglists(case, flagged)
    findings += _domain_age(case)
    findings += _infrastructure(case)
    findings += _host_findings(case)
    attribution = _attribution(case)
    findings += attribution
    findings += _report_findings(case)
    findings += _data_caveats(case)

    return Assessment(
        subject=ind["lookup_key"], verdict=agg["verdict"], score=agg["score"], confidence=agg["confidence"],
        confidence_label=label,
        summary=" ".join(filter(None, [_analyst_sentence(case), _summary(case, label, flagged, cleared, attribution)])),
        findings=findings, recommendations=_recommendations(case, kind, flagged))


def _confidence_finding(agg: dict[str, Any]) -> Finding:
    opinions = agg["opinions"]
    cited = tuple(f"source:{o['source']}" for o in opinions)
    if not opinions:
        return Finding("caveat", "No source has an opinion on it, so there is no verdict to be confident about. "
                                 "Unknown is not the same as clean.", tuple(f"source:{o['source']}" for o in agg["silent"]))
    strong = [o for o in opinions if o["grade"] in ("A", "B")]
    decay = agg.get("decay") or {}
    pct = f"Confidence {agg['confidence']}%" + (
        f" (lowered from {decay['confidence_before']}% because the evidence is old)" if decay.get("applied") else "")
    if agg["disagreement"]:
        text = f"{pct}: {len(opinions)} sources answered but do not agree, which lowers confidence whatever their number."
    elif len(opinions) == 1:
        o = opinions[0]
        backing = agg.get("corroborated_by") or []
        text = (f"{pct}: it rests on one source ({o['name']}, grade {o['grade']})"
                + (f", corroborated by a report from {', '.join(backing)}." if backing
                   else " with nothing to corroborate it."))
    elif len(strong) >= 2:
        text = f"{pct}: {len(strong)} independent grade A/B sources agree ({_names(strong)})."
    else:
        grades = ", ".join(sorted({o["grade"] for o in opinions}))
        text = (f"{pct}: {len(opinions)} sources agree ({_names(opinions)}), but only {len(strong)} is grade A/B "
                f"(grades {grades}), so the agreement is only partly independent-and-reliable.")
    return Finding("judgment", text, cited)


def _tor_exit(case: dict[str, Any], flagged: list[dict[str, Any]]) -> list[Finding]:
    facts = case.get("facts") or {}
    if not facts.get("is_tor_exit"):
        return []
    src = ((facts.get("field_sources") or {}).get("is_tor_exit") or {}).get("source")
    cite = ("fact:is_tor_exit",) + ((f"source:{src}",) if src else ())
    out = [Finding("fact", "It is a Tor exit node.", cite)]
    if flagged:
        out.append(Finding("judgment", "Traffic from a Tor exit is relayed for many anonymous users, so its abuse "
                                       "reports describe what Tor users did, not the operator. It is not attacker "
                                       "infrastructure in the usual sense.", cite))
    return out


def _analyst_label(case: dict[str, Any]) -> str:
    v, flagged = case["analyst"]["verdict"]["verdict"], case["aggregate"]["verdict"] in ("malicious", "suspicious")
    return "BENIGN (a false positive)" if v == "benign" and flagged else "MALICIOUS (confirmed)" if v == "malicious" \
        else v.upper()


def _analyst_sentence(case: dict[str, Any]) -> str:
    v = (case.get("analyst") or {}).get("verdict")
    if not v:
        return ""
    return (f"An analyst ({v['username'] or 'a deleted account'}) marked it {_analyst_label(case)} on "
            f"{str(v['created_at'])[:10]}: {v['reason']} The sources' own assessment follows.")


def _analyst_findings(case: dict[str, Any]) -> list[Finding]:
    """The team's verdict comes first; a caveat when the sources changed their answer after it."""
    v = (case.get("analyst") or {}).get("verdict")
    if not v:
        return []
    cite = (f"analyst:{v['id']}",)
    out = [Finding("fact", f"Analyst {v['username'] or '(deleted account)'} marked it {_analyst_label(case)} on "
                           f"{str(v['created_at'])[:10]}. Reason: {v['reason']}", cite)]
    decided, checked, now = _date(v["created_at"]), _date(case.get("last_analysed_at")), case["aggregate"]["verdict"]
    if decided and checked and checked > decided and now not in ("unknown", v["verdict"]):
        out.append(Finding("caveat", f"The sources were checked again after the analyst's verdict and now say "
                                     f"{now.upper()}. Review whether the verdict still holds.", cite))
    return out


def _warninglists(case: dict[str, Any], flagged: list[dict[str, Any]]) -> list[Finding]:
    """One fact per warninglist it is on; a judgment when a flagged address is a known scanner."""
    out = []
    for w in case.get("warninglists", []):
        where = f"Its host {w['matched']} is" if w["via_host"] else "It is"
        out.append(Finding("fact", f"{where} on the MISP warninglist \"{w['title']}\" ({w['kind']}). {w['note']}",
                           (f"warninglist:{w['name']}",)))
    scanners = [f"warninglist:{w['name']}" for w in case.get("warninglists", [])
                if w["kind"] == "scanner" and is_counterweight(w)]
    if scanners and flagged:
        out.append(Finding("judgment", "A known internet-wide scanner reaches every address, so abuse reports about it "
                                       "describe background scanning, not an attack aimed at you.", tuple(scanners)))
    return out


def _domain_age(case: dict[str, Any]) -> list[Finding]:
    facts = case.get("facts") or {}
    registered = _date(facts.get("registered_at"))
    analysed = _date(case.get("last_analysed_at")) or _date(case.get("generated_at"))
    if registered is None or analysed is None:
        return []
    days = (analysed - registered).days
    src = ((facts.get("field_sources") or {}).get("registered_at") or {}).get("source")
    cite = ("fact:registered_at",) + ((f"source:{src}",) if src else ())
    registrar = f" through {facts['registrar']}" if facts.get("registrar") else ""
    out = [Finding("fact", f"Registered {registered.date().isoformat()}{registrar}, {days} days before it was "
                           f"last analysed.", cite)]
    if 0 <= days <= NEW_DOMAIN_DAYS:
        out.append(Finding("judgment", f"A domain {days} days old is newly registered; most phishing and malware "
                                       f"domains are used within weeks of registration.", cite))
    return out


def _infrastructure(case: dict[str, Any]) -> list[Finding]:
    """What it resolves to, or what resolves to it - from the graph, not a guess."""
    out = []
    for rel, direction, phrase in (("resolves-to", "out", "Resolves to"), ("resolves-to", "in", "Resolved to by"),
                                   ("communicates-with", "out", "Communicates with"),
                                   ("communicates-with", "in", "Contacted by"), ("hosted-on", "out", "Hosted on")):
        edges = [e for e in case.get("edges", []) if e["rel_type"] == rel and e["direction"] == direction]
        if edges:
            names = ", ".join(e["other_name"] for e in edges[:5]) + (f" and {len(edges) - 5} more" if len(edges) > 5 else "")
            sources = sorted({s for e in edges for s in e.get("sources") or ()})
            out.append(Finding("fact", f"{phrase} {names} (according to {', '.join(sources) or 'the graph'}).",
                               tuple(f"edge:{e['id']}" for e in edges[:5])))
    return out


def _host_findings(case: dict[str, Any]) -> list[Finding]:
    """A URL's host, as already stored. Stated beside the URL's verdict, never merged into it."""
    host = case.get("host")
    if not host or host["verdict"] not in ("malicious", "suspicious"):
        return []
    return [Finding(
        "judgment",
        f"Its host {host['value']} is itself assessed {host['verdict']} (score {host['score']}, confidence "
        f"{host['confidence']}%). This URL's own verdict does not include that: treat the URL as suspect "
        f"until a source has checked it.", (f"host:{host['lookup_key']}",))]


def _attribution(case: dict[str, Any]) -> list[Finding]:
    named = [e for e in case.get("entities", []) if e["type"] in _ATTRIBUTION]
    if not named:
        return []
    names = {o["source"]: o["name"] for o in case["aggregate"]["opinions"] + case["aggregate"]["silent"]}
    out = []
    for e in named[:6]:
        how = {"attributed-to": "attributed to", "indicates": "linked to"}.get(e["rel_type"], e["rel_type"])
        who = ", ".join(names.get(s, s) for s in e["sources"]) or "The graph"
        out.append(Finding("fact", f"{who}: {how} {e['type'].replace('_', ' ')} {e['name']}.", (f"entity:{e['node_id']}",)))
    sources = {s for e in named for s in e["sources"]}
    graded = {o["source"]: o["grade"] for o in case["aggregate"]["opinions"]}
    if len(sources) == 1 and graded.get(next(iter(sources)), "C") not in ("A", "B"):
        out.append(Finding("caveat", f"The attribution comes from one community source "
                                     f"({names.get(next(iter(sources)), next(iter(sources)))}); "
                                     f"treat it as a lead, not an established link.",
                           tuple(f"entity:{e['node_id']}" for e in named[:6])))
    return out


def _report_findings(case: dict[str, Any]) -> list[Finding]:
    reports = case.get("reports") or []
    mentions = [r for r in reports if r.get("role", "mention") == "mention"]
    victims = [r for r in reports if r.get("role") == "victim"]
    out = []
    if mentions:
        r = mentions[0]
        more = f" (and {len(mentions) - 1} more)" if len(mentions) > 1 else ""
        out.append(Finding("fact", f"Named in {r['source_name']}'s \"{r['title'][:120]}\" ({_day(r.get('published_at'))})"
                                   f"{more}.", tuple(f"report:{x['id']}" for x in mentions[:5])))
    if victims:
        r = victims[0]
        out.append(Finding("fact", f"Listed as a ransomware victim by {r['source_name']}: \"{r['title'][:120]}\" "
                                   f"({_day(r.get('published_at'))}).", tuple(f"report:{x['id']}" for x in victims[:5])))
        out.append(Finding("judgment", "A leak-site listing names a victim, not an attacker: this organisation was "
                                       "breached. It says nothing about whether its infrastructure is malicious.",
                           (f"report:{r['id']}",)))
    return out


def _data_caveats(case: dict[str, Any]) -> list[Finding]:
    ind = case["indicator"]
    out = []
    if not ind.get("sendable", True):
        out.append(Finding("caveat", f"This value is never sent to outside sources ({ind.get('block_reason') or 'internal'}"
                                     f"), so the assessment rests on local data only.", ()))
    decay = (case.get("aggregate") or {}).get("decay") or {}
    if decay.get("applied"):
        aged = [o for o in case["aggregate"]["opinions"] if (o.get("decay_factor") or 1) < 1]
        kind = DECAY_KIND_NAMES.get(decay["kind"], "this")
        out.append(Finding(
            "caveat", f"The most recent source answer is {decay['newest_age_days']} days old. "
                      f"{kind[:1].upper() + kind[1:]} evidence ages: after {decay['grace_days']} days it counts half every {decay['half_life_days']} days, so "
                      f"confidence is {case['aggregate']['confidence']}%, not {decay['confidence_before']}%. The score is what the "
                      f"sources said then; press Refresh to see whether they still say it.",
            tuple(f"source:{o['source']}" for o in aged)))
    elif case.get("stale") and case.get("data_age_seconds"):
        out.append(Finding("caveat", f"The source answers are {case['data_age_seconds'] // 86400} days old; press "
                                     f"Refresh before acting on them.", ()))
    return out


def _summary(case: dict[str, Any], label: str, flagged: list[dict[str, Any]], cleared: list[dict[str, Any]],
             attribution: list[Finding]) -> str:
    ind, agg = case["indicator"], case["aggregate"]
    what = f"{_TYPE_NAMES.get(ind['type'], ind['type'])} {ind['display']}"
    if not agg["opinions"]:
        unasked = _unasked(case)
        why = ("It is never sent to outside sources." if not ind.get("sendable", True) else
               "Some sources were not asked (" + ", ".join(f"{_source_name(case, k)}: {v.replace('_', ' ')}"
                                                          for k, v in unasked.items()) + "); fix that and press Refresh."
               if unasked else "The sources that were asked have no opinion on it.")
        return f"{what}: no source has an opinion on it, so it is UNKNOWN - not cleared. {why}"
    parts = [f"{what} is assessed as {agg['verdict'].upper()} with {label} confidence ({agg['confidence']}%), "
             f"score {agg['score']}/100."]
    if agg["disagreement"]:
        parts.append(f"The sources disagree: {_names(flagged)} against {_names(cleared)}.")
    elif flagged:
        parts.append(f"{len(flagged)} of {len(agg['opinions']) + len(agg['silent'])} sources flag it "
                     f"({_names(flagged)}).")
    if agg["benign_context"]:
        parts.append("It is recognised as known infrastructure, which weighs against blocking it.")
    names = [e["name"] for e in case.get("entities", []) if e["type"] in _ATTRIBUTION]
    if names:
        parts.append(f"It is linked to {', '.join(names[:3])}"
                     + (" by a single community source." if any(f.kind == "caveat" for f in attribution) else "."))
    return " ".join(parts)


def _recommendations(case: dict[str, Any], kind: str, flagged: list[dict[str, Any]]) -> list[Recommendation]:
    agg = case["aggregate"]
    verdict, conf = agg["verdict"], agg["confidence"]
    recs: list[Recommendation] = []
    analyst = (case.get("analyst") or {}).get("verdict")
    if analyst:
        # A person on the team has decided; the actions follow their decision, not the sources'.
        why = f"Analyst {analyst['username'] or '(deleted account)'}: {analyst['reason']}"
        if analyst["verdict"] == "malicious":
            recs += [Recommendation(a, why) for a in _CONTAIN.get(kind, [])]
        elif analyst["verdict"] == "suspicious":
            recs.append(Recommendation("Monitor it; do not block yet.", why))
        else:
            recs.append(Recommendation("No action needed; do not block it.", why))
            if flagged:
                recs.append(Recommendation(f"Report the false positive to {_names(flagged)}.",
                                           "Their detection will keep flagging it for everyone else."))
        if case.get("stale"):
            recs.append(Recommendation("Press Refresh before acting.", "The stored answers are out of date."))
        return recs
    corroborated = len(flagged) >= 2 and not agg["disagreement"] and conf >= MODERATE_CONFIDENCE
    tor = bool((case.get("facts") or {}).get("is_tor_exit"))
    if verdict in ("malicious", "suspicious") and tor:
        recs.append(Recommendation("Decide by policy whether to block Tor exits; do not treat this one as a targeted "
                                   "attacker.", "Blocking it blocks every Tor user behind it; it is relay infrastructure."))
        recs.append(Recommendation("Search firewall and NetFlow logs for connections from it.",
                                   "Tor traffic reaching you is still worth knowing about."))
    elif verdict in ("malicious", "suspicious") and corroborated and not agg["benign_context"]:
        why = f"{len(flagged)} sources agree with {confidence_label(conf)} confidence."
        recs += [Recommendation(a, why) for a in _CONTAIN.get(kind, [])]
        related = [e["other_name"] for e in case.get("edges", []) if e["rel_type"] == "resolves-to"][:3]
        if related:
            recs.append(Recommendation(f"Check the related infrastructure too: {', '.join(related)}.",
                                       "It shares the verdict's evidence through the graph."))
        if case.get("entities") and any(e["type"] == "attack_technique" for e in case["entities"]):
            recs.append(Recommendation("Check detection coverage for the mapped ATT&CK techniques.",
                                       "Sandboxes observed these behaviours."))
    elif verdict in ("malicious", "suspicious"):
        reason = ("the sources disagree" if agg["disagreement"] else
                  "it is known infrastructure" if agg["benign_context"] else
                  "only one source flags it" if len(flagged) == 1 else "confidence is low")
        recs.append(Recommendation("Do not block yet; monitor it and look for a second, independent source.",
                                   f"Containment is not justified while {reason}."))
        recs.append(Recommendation("Expand its relationships (resolutions, communicating files) for more context.",
                                   "Related infrastructure often settles a single-source verdict."))
    elif verdict == "benign":
        recs.append(Recommendation("No action needed.", "The sources that answered consider it benign."
                                   + (" Blocking known infrastructure causes collateral damage." if agg["benign_context"] else "")))
    else:
        recs.append(Recommendation("Treat it as unknown, not safe.", "No source has an opinion on it."))
    if any(o["status"] == "no_key" for o in agg["silent"]) or "no_key" in _unasked(case).values():
        recs.append(Recommendation("Configure the missing source API keys.", "More sources raise confidence."))
    if case.get("stale"):
        recs.append(Recommendation("Press Refresh before acting.", "The stored answers are out of date."))
    return recs


# ================================================================== CVEs
def _assess_cve(case: dict[str, Any]) -> Assessment:
    ind, facts, entity = case["indicator"], case.get("facts") or {}, case.get("entity") or {}
    findings: list[Finding] = []
    title = entity.get("name") or ind["value"]
    score = facts.get("cvss_v31_score") or facts.get("cvss_v2_score")
    if facts.get("description") or entity.get("description"):
        findings.append(Finding("fact", str(facts.get("description") or entity.get("description"))[:400],
                                ("fact:description",) if facts.get("description") else ()))
    if score is not None:
        findings.append(Finding("fact", f"CVSS {'3.1' if facts.get('cvss_v31_score') else '2'} base score {score}"
                                        f"{' (' + facts['cvss_v31_severity'] + ')' if facts.get('cvss_v31_severity') else ''}.",
                                ("fact:cvss_v31_score" if facts.get("cvss_v31_score") else "fact:cvss_v2_score",)))
    if facts.get("in_kev"):
        findings.append(Finding("fact", f"In CISA's Known Exploited Vulnerabilities catalogue since "
                                        f"{facts.get('kev_date_added')}: it is being exploited in the wild.",
                                ("fact:in_kev", "fact:kev_date_added")))
        if facts.get("kev_ransomware_use") == "Known":
            findings.append(Finding("fact", "CISA records known use in ransomware campaigns.", ("fact:kev_ransomware_use",)))
    epss, percentile = facts.get("epss_score"), facts.get("epss_percentile")
    if epss is not None and percentile is not None:
        findings.append(Finding("fact", f"EPSS: {float(epss):.1%} probability of exploitation in the next "
                                        f"30 days, higher than {float(percentile):.1%} of all CVEs (FIRST, scored "
                                        f"{facts.get('epss_date')}).", ("fact:epss_score", "fact:epss_percentile")))
    findings += _report_findings(case)
    exploited = bool(facts.get("in_kev"))
    likely = percentile is not None and float(percentile) >= EPSS_LIKELY_PERCENTILE
    urgent = exploited or likely or (score is not None and float(score) >= 9)
    if exploited:
        judgment = "Exploitation in the wild is confirmed by CISA; patch it ahead of higher-scored but unexploited vulnerabilities."
        if percentile is not None and not likely:
            judgment += " EPSS rates it lower, but it is a prediction; CISA's confirmation outranks it."
    elif likely:
        judgment = (f"Not confirmed exploited, but EPSS ranks it in the top {1 - EPSS_LIKELY_PERCENTILE:.0%} most likely to be "
                    "exploited soon; treat it as urgent.")
    else:
        judgment = "No confirmed exploitation is recorded; prioritise it by severity and exposure."
    findings.append(Finding("judgment", judgment, tuple(k for k, on in (("fact:in_kev", exploited),
                                                                       ("fact:epss_percentile", likely)) if on)))
    who = " ".join(x for x in (facts.get("vendor"), facts.get("product")) if x)
    recs = [Recommendation(f"Find every {who or 'affected'} asset and patch it"
                           + (f" (CISA's federal deadline was {facts['kev_due_date']})" if facts.get("kev_due_date") else "")
                           + ".", "Exploited in the wild." if exploited else "Likely to be exploited soon (EPSS)." if likely
                           else "Severity and exposure decide the urgency.")]
    if facts.get("kev_required_action"):
        recs.append(Recommendation(str(facts["kev_required_action"])[:300], "CISA's required action."))
    summary = (f"{ind['value']} ({title}) " + ("is exploited in the wild (CISA KEV)" if exploited else "is not in CISA KEV")
               + (f", CVSS {score}" if score is not None else "") + (f", EPSS {float(epss):.1%}" if epss is not None else "")
               + (", with known ransomware use" if
               facts.get("kev_ransomware_use") == "Known" else "") + (". Patch urgently." if urgent else "."))
    # A CVE has no malicious/benign verdict and so no confidence in one; its urgency is the summary.
    return Assessment(subject=ind["lookup_key"], verdict=case["aggregate"]["verdict"], score=None,
                      confidence=0, confidence_label="none", summary=summary,
                      findings=findings, recommendations=recs)


# ================================================================== other entities
def _assess_entity(case: dict[str, Any]) -> Assessment:
    ind, entity = case["indicator"], case["entity"]
    findings = []
    if entity.get("description"):
        findings.append(Finding("fact", str(entity["description"])[:400], ()))
    if entity.get("aliases"):
        findings.append(Finding("fact", f"Also known as {', '.join(entity['aliases'][:8])}.", ()))
    linked = [e for e in case.get("edges", [])][:8]
    if linked:
        findings.append(Finding("fact", "In the graph it is linked to " + ", ".join(e["other_name"] for e in linked) + ".",
                                tuple(f"edge:{e['id']}" for e in linked)))
    findings += _report_findings(case)
    return Assessment(subject=ind["lookup_key"], verdict=case["aggregate"]["verdict"], score=None, confidence=0,
                      confidence_label="none",
                      summary=_entity_title(entity, ind) + ": reference entry, not an indicator to block.",
                      findings=findings,
                      recommendations=[Recommendation("Use it to pivot: open the linked indicators and reports.",
                                                      "An entity has no verdict of its own.")])


def _entity_title(entity: dict[str, Any], ind: dict[str, Any]) -> str:
    name, ext = entity.get("name") or ind["display"], entity.get("external_id")
    kind = str(entity.get("ent_type") or ind["type"]).replace("_", " ")
    return f"{name} ({kind}{', ' + ext if ext and ext != name else ''})"


# ================================================================== validation (invariant 12)
def validate(assessment: Assessment | dict[str, Any], case: dict[str, Any]) -> list[str]:
    """Problems with `assessment` measured against `case`; empty means it may be shown. Every cited id
    must exist in the case file, every ATT&CK id must be in its graph, and the verdict must be the
    aggregate's. The rule engine must always pass; an LLM's output will have to."""
    a = assessment.as_dict() if isinstance(assessment, Assessment) else assessment
    known = evidence_ids(case)
    problems = [f"finding cites {ref}, which is not in the case file"
                for f in a["findings"] for ref in f["evidence"] if ref not in known]
    graph_techniques = {str(e["name"]).upper() for e in case.get("entities", []) if e["type"] == "attack_technique"}
    if case["indicator"]["type"] == "attack_technique":
        graph_techniques.add(case["indicator"]["value"].upper())
    problems += [f"ATT&CK id {t} is not in the graph" for t in a["attack_techniques"] if t.upper() not in graph_techniques]
    if case["indicator"]["type"] != "cve" and a["verdict"] != case["aggregate"]["verdict"]:
        problems.append(f"verdict {a['verdict']} differs from the aggregate's {case['aggregate']['verdict']}")
    if a["subject"] != case["indicator"]["lookup_key"]:
        problems.append("the assessment is about a different indicator")
    return problems


def evidence_ids(case: dict[str, Any]) -> set[str]:
    """Every evidence id a finding may cite for `case` (the rule engine's and the LLM's)."""
    known = {f"source:{s['source']}" for s in case.get("sources", [])}
    known |= {f"source:{o['source']}" for o in case["aggregate"]["opinions"] + case["aggregate"]["silent"]}
    known |= {f"fact:{k}" for k, v in (case.get("facts") or {}).items() if v not in (None, [], "")}
    known |= {f"entity:{e['node_id']}" for e in case.get("entities", [])}
    known |= {f"edge:{e['id']}" for e in case.get("edges", [])}
    known |= {f"report:{r['id']}" for r in case.get("reports", [])}
    known |= {f"host:{case['host']['lookup_key']}"} if case.get("host") else set()
    known |= {f"warninglist:{w['name']}" for w in case.get("warninglists", [])}
    known |= {f"analyst:{v['id']}"} if (v := (case.get("analyst") or {}).get("verdict")) else set()
    known |= {f"source:{e['source']}" for e in (case.get("last_job") or {}).get("events") or [] if e.get("source")}
    known |= {f"passage:{p['id']}" for p in case.get("passages") or []}   # the AI summary's (ADR 0044)
    return known


# ================================================================== helpers
def _unasked(case: dict[str, Any]) -> dict[str, str]:
    """Sources the last lookup could not ask (no key, rate limit, error) and that have no stored answer.
    A `no_key` answer is never stored (ADR 0003), so the job's event log is the only record of it.
    Context-only sources (ADR 0032) are left out: they never vote, so missing one weakens nothing."""
    answered = {o["source"] for o in case["aggregate"]["opinions"] + case["aggregate"]["silent"]}
    events = (case.get("last_job") or {}).get("events") or []
    return {e["source"]: e["status"] for e in events
            if e.get("source") and e.get("status") in ("no_key", "rate_limited", "error", "disabled", "excluded")
            and e["source"] not in answered and e["source"] not in CONTEXT_ONLY}


def _source_name(case: dict[str, Any], slug: str) -> str:
    known = {o["source"]: o["name"] for o in case["aggregate"]["opinions"] + case["aggregate"]["silent"]}
    return known.get(slug) or {"virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB", "otx": "AlienVault OTX"}.get(slug, slug)


def _kind(ioc_type: str) -> str:
    return "ip" if ioc_type in ("ipv4", "ipv6") else "file" if ioc_type in _FILE_TYPES else ioc_type


def _names(opinions: list[dict[str, Any]]) -> str:
    return ", ".join(o["name"] for o in opinions) or "no source"


def _date(value: Any) -> dt.datetime | None:
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.UTC)
    try:
        parsed = dt.datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.UTC)


def _day(value: Any) -> str:
    d = _date(value)
    return d.date().isoformat() if d else "undated"


# ================================================================== from the database
@dataclass(frozen=True, slots=True)
class AssessmentResult:
    status: str                       # ok | not_found | unsupported
    message: str = ""
    assessment: Assessment | None = None
    problems: tuple[str, ...] = ()
    case: dict[str, Any] | None = None   # the case file assessed (`CaseFile.as_dict()`), for the LLM engine


def assessment_for(session: Any, query: str, *, now: dt.datetime | None = None) -> AssessmentResult:
    """The assessment of what is STORED for `query`: never queries a source, so any role may ask.
    Free-text names are not resolved here (several entities can share one); pass an indicator, a CVE
    or an ATT&CK id - the lookup's case file carries the lookup key to use."""
    from ..indicators import IocType
    from .attack import resolve_attack_id
    from .casefile import build_casefile
    from .lookup import resolve_query

    indicator = resolve_query(session, query)
    if indicator.type is IocType.KEYWORD:
        return AssessmentResult("unsupported", "An assessment needs an indicator, a CVE or an ATT&CK id, not a "
                                               "free-text name. Look the name up and use its lookup key.")
    case = build_casefile(session, indicator, now=now)
    if case is None:
        replacement, note = resolve_attack_id(session, indicator)
        case = build_casefile(session, replacement, now=now) if note else None
    if case is None:
        return AssessmentResult("not_found", f"{indicator.value} is not in the database yet. Look it up first.")
    data = case.as_dict()
    result = assess(data)
    return AssessmentResult("ok", assessment=result, problems=tuple(validate(result, data)), case=data)
