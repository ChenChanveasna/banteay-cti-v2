"""Data validation, in two layers.

    contracts.py  at the boundary  - nothing malformed enters the system
    checks.py     at rest          - audits what is already stored

They catch different failures. A contract stops a source that started
returning a string where a number was expected. A check finds the damage a
bug did before the contract existed, and catches invariants that code is
supposed to maintain and quietly stopped maintaining.
"""

from .checks import CHECKS, Check, CheckResult, run_checks, verify_canonical_drift
from .contracts import (
    ContractError,
    DomainFactsContract,
    FeedItem,
    FileFactsContract,
    IpFactsContract,
    Observation,
    validate_feed_item,
    validate_observation,
)

__all__ = [
    "CHECKS",
    "Check",
    "CheckResult",
    "ContractError",
    "DomainFactsContract",
    "FeedItem",
    "FileFactsContract",
    "IpFactsContract",
    "Observation",
    "run_checks",
    "validate_feed_item",
    "validate_observation",
    "verify_canonical_drift",
]
