"""Command line entry point.

    banteay check              run every data-integrity check against the database
    banteay migrate            apply pending migrations
    banteay lookup <value>     serve an indicator from the database, or query the sources
    banteay lookup <value> --refresh   query the sources again (cooled down server-side)
    banteay quota              how much of each source's request budget is spent
    banteay feed list          the feeds that can be run
    banteay feed run <slug>    collect a feed (cisa-kev, nvd, ransomware-live, ransomlook) into the graph
"""

from __future__ import annotations

import argparse
import sys

from .db.session import session_scope
from .validation import run_checks, verify_canonical_drift

_GREEN, _RED, _YELLOW, _DIM, _RESET = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[0m"


def cmd_check(args: argparse.Namespace) -> int:
    with session_scope() as session:
        results = run_checks(session, only=args.only)
        drift = verify_canonical_drift(session) if not args.only else []

    errors = warnings = 0
    for result in results:
        if result.passed:
            print(f"  {_GREEN}PASS{_RESET}  {result.check.name}")
            continue
        is_error = result.check.severity == "error"
        errors += is_error
        warnings += not is_error
        colour = _RED if is_error else _YELLOW
        label = "FAIL" if is_error else "WARN"
        print(f"  {colour}{label}{_RESET}  {result.check.name}  "
              f"({result.violations} row(s))")
        print(f"        {_DIM}{result.check.description}{_RESET}")
        for sample in result.samples:
            print(f"        {_DIM}- {sample}{_RESET}")

    if drift:
        errors += 1
        print(f"  {_RED}FAIL{_RESET}  canonical_drift  ({len(drift)} row(s))")
        print(f"        {_DIM}Stored lookup_keys no longer match what the current "
              f"normalisation code produces. Layer 0 changed without a "
              f"backfill migration.{_RESET}")
        for sample in drift[:5]:
            print(f"        {_DIM}- {sample}{_RESET}")

    total = len(results) + (1 if drift else 0)
    print(f"\n  {total - errors - warnings}/{total} checks passed"
          f"{f', {errors} error(s)' if errors else ''}"
          f"{f', {warnings} warning(s)' if warnings else ''}")
    return 1 if errors else 0


# ---------------------------------------------------------------- lookup
_VERDICT_COLOUR = {"malicious": _RED, "suspicious": _YELLOW, "benign": _GREEN, "unknown": _DIM}


def _fmt_age(seconds: int | None) -> str:
    if seconds is None:
        return "never"
    for limit, unit, size in ((60, "s", 1), (3600, "m", 60), (86400, "h", 3600)):
        if seconds < limit:
            return f"{seconds // size}{unit} ago"
    return f"{seconds // 86400}d ago"


def render_lookup(result: object, *, colour: bool = True) -> str:
    """A `LookupResult` as text. Pure: no database, no clock, so it is testable and reusable."""
    from .pipeline.lookup import LookupResult

    assert isinstance(result, LookupResult)
    paint = (lambda text, c: f"{c}{text}{_RESET}") if colour else (lambda text, c: text)
    out: list[str] = []
    case = result.casefile
    if case is None:
        return f"{result.status.upper()}: {result.message}"

    ind, agg = case.indicator, case.aggregate
    out.append(f"{ind['display']}  [{ind['type']}]")
    out.append(f"  verdict     {paint(agg.verdict.upper(), _VERDICT_COLOUR[agg.verdict])}"
               + (f"   score {agg.score}/100" if agg.score is not None else "")
               + f"   confidence {agg.confidence}%"
               + ("   " + paint("SOURCES DISAGREE", _YELLOW) if agg.disagreement else "")
               + ("   known benign infrastructure" if agg.benign_context else ""))
    out.append(f"  served      {'from the database (no API call)' if case.served_from == 'database' else 'live from the sources'}"
               f"   last analysed {_fmt_age(case.data_age_seconds)}"
               + (paint("   stale", _YELLOW) if case.stale else ""))
    r = case.refresh
    out.append("  refresh     " + ("available" if r.available else f"available in {r.retry_after_seconds}s (cooldown {r.cooldown_seconds}s)"))
    out.append("")
    out.append("  why:")
    out.extend(f"    - {line}" for line in agg.rationale)
    if case.facts and ind["type"] == "cve":
        f = case.facts
        out.append("")
        if f.get("cvss_v31_score") is not None:
            out.append(f"  cvss        {f['cvss_v31_score']} {f.get('cvss_v31_severity') or ''}   {f.get('cvss_v31_vector') or ''}".rstrip())
        if f.get("in_kev"):
            out.append("  " + paint("KNOWN EXPLOITED (CISA KEV)", _RED) + f"   added {f.get('kev_date_added')}, "
                       f"federal due date {f.get('kev_due_date')}, ransomware use: {f.get('kev_ransomware_use') or 'unknown'}")
        if f.get("cwe_ids"):
            out.append("  weakness    " + ", ".join(f["cwe_ids"]))
        if f.get("vendor") or f.get("product"):
            out.append(f"  affects     {f.get('vendor') or ''} {f.get('product') or ''}".rstrip())
        if f.get("description"):
            out.append(f"  description {str(f['description'])[:220]}{'...' if len(str(f['description'])) > 220 else ''}")
    elif case.facts:
        shown = {k: v for k, v in case.facts.items() if k not in ("field_sources", "updated_at") and v not in (None, [], "")}
        out.append("")
        out.append("  facts:  " + ", ".join(f"{k}={v}" for k, v in list(shown.items())[:8]))
    if case.reports:
        out.append("")
        out.append(f"  mentioned in {case.report_count} report{'s' if case.report_count != 1 else ''}:")
        for report in case.reports[:5]:
            when = str(report["published_at"])[:10] if report["published_at"] else "undated"
            out.append(f"    - {when}  {str(report['title'])[:80]}  [{report['source_name'] or 'unknown source'}]")
    if case.entities:
        out.append("  entities:  " + ", ".join(f"{e['name']} ({e['rel_type']})" for e in case.entities))
    if case.edges:
        kinds: dict[str, int] = {}
        for e in case.edges:
            kinds[e["rel_type"]] = kinds.get(e["rel_type"], 0) + 1
        out.append("  graph:  " + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())))
    if case.last_job and case.served_from == "live":
        problems = [e for e in case.last_job["events"] if e["level"] in ("error", "warning")]
        for e in problems:
            out.append(f"  {paint('!', _YELLOW)} {e['message']}")
    out.append("")
    out.append(f"  {result.message}")
    return "\n".join(out)


def cmd_lookup(args: argparse.Namespace) -> int:
    import json

    from .pipeline import lookup

    with session_scope() as session:
        result = lookup(session, args.value, refresh=args.refresh)
        payload = result.casefile.as_dict() if result.casefile else None
        if args.json:
            print(json.dumps({"status": result.status, "message": result.message,
                              "retry_after_seconds": result.retry_after_seconds, "casefile": payload}, indent=2, default=str))
        else:
            print(render_lookup(result, colour=sys.stdout.isatty()))
    return 0 if result.status in ("served", "fetched") else 2


def cmd_quota(args: argparse.Namespace) -> int:
    from .pipeline import ensure_sources, usage

    with session_scope() as session:
        for _slug, source in sorted(ensure_sources(session).items()):
            windows = usage(session, source)
            text = ", ".join(f"{k} {v['used']}/{v['limit']}" for k, v in windows.items()) or "no limit configured"
            print(f"  {source.name:<16} {text}")
    return 0


def cmd_feed(args: argparse.Namespace) -> int:
    from .pipeline import default_feed_adapters, run_feed

    adapters = default_feed_adapters()
    if args.action == "list":
        for slug, adapter in sorted(adapters.items()):
            print(f"  {slug:<18} {adapter.spec.name:<18} {adapter.spec.category:<5} {adapter.spec.description[:70]}")
        return 0
    chosen = adapters.get(args.slug or "")
    if chosen is None:
        print(f"unknown feed {args.slug!r}; known: {', '.join(sorted(adapters))}", file=sys.stderr)
        return 2
    adapter = chosen
    if args.slug == "nvd" and args.limit is None:
        args.limit = 50   # the default window is 24 hours of modified CVEs; do not pull thousands by accident
    with session_scope() as session:
        result = run_feed(session, adapter, limit=args.limit)
    st = result.stats
    print(f"  {adapter.spec.name}: {result.status}  ({st.requests} request{'s' if st.requests != 1 else ''}, {st.items} items)")
    if st.vulnerabilities:
        print(f"    vulnerabilities written: {st.vulnerabilities}")
    if st.reports_created or st.reports_changed or st.reports_unchanged:
        print(f"    reports: {st.reports_created} new, {st.reports_changed} changed, {st.reports_unchanged} unchanged; "
              f"{st.report_links} indicator links")
    print(f"    nodes created: {st.nodes_created}")
    for message in st.messages:
        print(f"    ! {message}")
    return 0 if result.status in ("completed", "unsupported") else 1


def cmd_migrate(args: argparse.Namespace) -> int:
    from .db.migrate import main as migrate_main

    return migrate_main([])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="banteay")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="run data-integrity checks")
    check.add_argument("--only", help="run only checks whose name contains this")
    check.set_defaults(func=cmd_check)

    migrate = sub.add_parser("migrate", help="apply pending migrations")
    migrate.set_defaults(func=cmd_migrate)

    look = sub.add_parser("lookup", help="look an indicator up (from the database, or from the sources)")
    look.add_argument("value", help="an IP, domain, URL, file hash, ...")
    look.add_argument("--refresh", action="store_true", help="query the sources again (subject to the cooldown)")
    look.add_argument("--json", action="store_true", help="print the whole case file as JSON")
    look.set_defaults(func=cmd_lookup)

    quota = sub.add_parser("quota", help="show each source's request budget")
    quota.set_defaults(func=cmd_quota)

    feed = sub.add_parser("feed", help="list or run the bulk feeds (KEV, NVD, RSS)")
    feed.add_argument("action", choices=["list", "run"])
    feed.add_argument("slug", nargs="?", help="which feed to run")
    feed.add_argument("--limit", type=int, help="collect at most this many items")
    feed.set_defaults(func=cmd_feed)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
