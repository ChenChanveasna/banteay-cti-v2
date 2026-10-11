"""WHEN a scheduled run sends a Telegram alert (ADR 0028). Change the rules here.

`decide()` looks at one finished run and answers "send or not, and why". It is pure (no database, no
network), so a change here is tested by calling it with a made-up run - see
tests/unit/test_alert_rules.py.

The defaults keep the chat quiet: a message only when something got worse or appeared, never for a
first run (it is the baseline), never for "nothing changed", never for "no longer returned" alone.
A schedule only alerts at all when an admin has switched its `notify` on.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# ---------------------------------------------------------------- the knobs
#: A NEW linked indicator with one of these verdicts is worth a message.
ALERT_VERDICTS = frozenset({"malicious", "suspicious"})
#: Alert when the watched indicator's own verdict gets worse (benign -> suspicious, suspicious -> malicious).
ALERT_ON_WORSE_VERDICT = True
#: Alert when a new intel report mentions the watched indicator or name.
ALERT_ON_NEW_REPORTS = True
#: Alert when a run fails, but at most once per schedule in this many hours.
ALERT_ON_FAILURE = True
FAILURE_ALERT_EVERY_HOURS = 24

#: Higher = worse. "unknown" sits above "benign" but a move to unknown is never an alert on its own
#: (it means the evidence went quiet, not that the indicator got worse).
VERDICT_RANK = {"benign": 0, "unknown": 1, "suspicious": 2, "malicious": 3}


@dataclass(frozen=True, slots=True)
class Decision:
    send: bool
    kind: str                     # "run" | "failure" | "" (nothing to send)
    reasons: tuple[str, ...]      # why it sends; or the one reason it does not


def _verdict(value: Any) -> str | None:
    """A verdict name, or None for anything else (fuzz finding F3: a list here raised TypeError)."""
    return value if isinstance(value, str) else None


def _detail(hit: Any) -> dict[str, Any]:
    detail = hit.get("detail") if isinstance(hit, dict) else None
    return detail if isinstance(detail, dict) else {}


def worse_verdict(before: Any, now: Any) -> bool:
    before, now = _verdict(before), _verdict(now)
    if not before or not now or now not in ALERT_VERDICTS:
        return False
    return VERDICT_RANK.get(now, 1) > VERDICT_RANK.get(before, 1)


def decide(status: str, summary: dict[str, Any], hits: list[dict[str, Any]]) -> Decision:
    """`status`: the run's job status; `summary`: `jobs.parameters.summary`; `hits`: the run's hits
    (each with kind, is_new, detail.verdict)."""
    if status == "failed":
        if ALERT_ON_FAILURE:
            return Decision(True, "failure", ("the run failed",))
        return Decision(False, "", ("the run failed (failure alerts are off)",))
    if summary.get("first_run"):
        return Decision(False, "", ("first run: it is the baseline",))

    reasons = []
    before, now = summary.get("verdict_before"), summary.get("verdict_now")
    if ALERT_ON_WORSE_VERDICT and worse_verdict(before, now):
        reasons.append(f"verdict got worse ({before} -> {now})")
    new = [h for h in hits if isinstance(h, dict) and h.get("is_new") is True]
    bad = [h for h in new if h.get("kind") == "node" and _verdict(_detail(h).get("verdict")) in ALERT_VERDICTS]
    if bad:
        reasons.append(f"{len(bad)} new malicious or suspicious indicator{'s' if len(bad) != 1 else ''}")
    reports = [h for h in new if h.get("kind") == "report"]
    if ALERT_ON_NEW_REPORTS and reports:
        reasons.append(f"{len(reports)} new report{'s' if len(reports) != 1 else ''}")
    if reasons:
        return Decision(True, "run", tuple(reasons))
    return Decision(False, "", ("nothing that matters changed",))
