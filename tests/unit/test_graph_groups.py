"""Every relationship type has a group name in the graph explorer (ADR 0038).

The explorer names each group of edges from the parent's side ("Communicating files" is
`communicates-with`, arriving). A relation added to `RelType` without a rule in
`frontend/src/graphGroups.ts` is still drawn, but under its raw name; this catches the "added a
relation, forgot the picture" bug the way `test_every_indicator_type_is_reachable` does for IocType.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from banteay.indicators import RelType

pytestmark = pytest.mark.unit

RULES = Path(__file__).resolve().parents[2] / "frontend" / "src" / "graphGroups.ts"


def test_every_relation_has_a_group_name_in_both_directions() -> None:
    named = set(re.findall(r"\['([a-z-]+)', '(out|in)'", RULES.read_text(encoding="utf-8")))
    missing = sorted((r.value, d) for r in RelType for d in ("out", "in") if (r.value, d) not in named)
    assert not missing, f"no group rule in {RULES.name} for {missing}: add one to RULES"
