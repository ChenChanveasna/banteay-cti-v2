"""Command line entry point.

    banteay check              run every data-integrity check against the database
    banteay migrate            apply pending migrations
    banteay lookup <value>     serve an indicator from the database, or query the sources
    banteay lookup <value> --refresh   query the sources again (cooled down server-side)
    banteay quota              how much of each source's request budget is spent
    banteay source list|enable|disable <slug>   switch a source on or off for every request
    banteay source health [--days N]   is each source answering: failures, timeouts, speed
    banteay analyse <value>    a written threat assessment of what is stored (rule-based, no source queried;
                               --llm: written by DeepSeek, checked against the case file;
                               --passages: the report text the model would be given, database only)
    banteay feed list          the feeds that can be run
    banteay feed run <slug>    collect a feed (cisa-kev, nvd, or an RSS feed: see `banteay feed list` / GET /feeds) into the graph
    banteay feed schedule      when each feed last ran and is next due
    banteay feed run-due       one scheduler pass: collect every feed whose interval has passed (for cron)
    banteay feed prune         delete feed-created indicators that nothing links to any more (--dry-run lists them)
    banteay feed groups        link every stored leak-site posting to its ransomware group (ADR 0037; idempotent)
    banteay batch run <file|-> look up one indicator per line as one job (resumable)
    banteay batch resume <id>  continue a paused or interrupted batch
    banteay batch show <id>    every line of a batch with its verdict (--json, --csv)
    banteay batch list         recent batches and their progress
    banteay batch cancel <id>  stop a batch; its pending lines are not looked up
    banteay attack seed        load the MITRE ATT&CK reference data (groups, software, techniques)
    banteay attack status      which ATT&CK version is loaded
    banteay lookup "APT29"     free text searches names and aliases ("Cozy Bear", "LockBit", "T1059")
    banteay graph <value>      the relationship graph around an indicator or name (database only)
    banteay expand <value> <source> <group> [--more]   fetch one page of a relationship group
    banteay alert status       Telegram alerts: configured or not, the team chat, other groups
    banteay alert discover     read the bot's updates now: record the groups it joined or left
    banteay alert use <chat>   make that group the team chat
    banteay alert test         send a test message to the team chat
    banteay alert notify <schedule id> on|off   alerts for one scheduled search
    banteay export stix <value> [-o file]   the case file as a STIX 2.1 bundle (database only)
    banteay export markdown <value> [-o file]   the case file as a Markdown report (database only)
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from .db.session import session_scope
from .sources.attack import ATTRIBUTION as ATTACK_ATTRIBUTION
from .validation import run_checks, verify_canonical_drift

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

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


def _plain(description: str) -> str:
    """ATT&CK descriptions are markdown with citation markers; stored verbatim, shown as prose:
    `[APT29](https://...) is ...(Citation: X)` -> `APT29 is ...`."""
    import re

    text_out = re.sub(r"\[([^\]]+)\]\((?:https?://[^)]*)\)", r"\1", description)
    text_out = re.sub(r"\s*\(Citation:[^)]*\)", "", text_out)
    return " ".join(text_out.split())


def _cve_lines(f: dict[str, Any], paint: Callable[[str, str], str]) -> list[str]:
    """The CVE facts block (CVSS, KEV, weakness, product, description), shared by both renderings."""
    lines: list[str] = []
    if f.get("cvss_v31_score") is not None:
        lines.append(f"  cvss        {f['cvss_v31_score']} {f.get('cvss_v31_severity') or ''}   {f.get('cvss_v31_vector') or ''}".rstrip())
    if f.get("in_kev"):
        lines.append("  " + paint("KNOWN EXPLOITED (CISA KEV)", _RED) + f"   added {f.get('kev_date_added')}, "
                     f"federal due date {f.get('kev_due_date')}, ransomware use: {f.get('kev_ransomware_use') or 'unknown'}")
    if f.get("epss_score") is not None:
        pct = f.get("epss_percentile")
        lines.append(f"  epss        {float(f['epss_score']):.1%} chance of exploitation in 30 days"
                     + (f", higher than {float(pct):.1%} of CVEs" if pct is not None else "") + f"   (scored {f.get('epss_date')})")
    if f.get("cwe_ids"):
        lines.append("  weakness    " + ", ".join(f["cwe_ids"]))
    if f.get("vendor") or f.get("product"):
        lines.append(f"  affects     {f.get('vendor') or ''} {f.get('product') or ''}".rstrip())
    if f.get("description"):
        lines.append(f"  description {str(f['description'])[:220]}{'...' if len(str(f['description'])) > 220 else ''}")
    return lines


def render_lookup(result: object, *, colour: bool = True) -> str:
    """A `LookupResult` as text. Pure: no database, no clock, so it is testable and reusable."""
    from .pipeline.lookup import LookupResult

    assert isinstance(result, LookupResult)
    paint = (lambda text, c: f"{c}{text}{_RESET}") if colour else (lambda text, c: text)
    out: list[str] = []
    case = result.casefile
    shows_attack = bool(case and str(case.indicator.get("type", "")).startswith("attack_")) or any(
        str(m.get("ent_type", "")).startswith("attack_") for m in result.matches)
    footer = ["", f"  {_DIM if colour else ''}{ATTACK_ATTRIBUTION}{_RESET if colour else ''}"] if shows_attack else []
    if result.matches and (case is None or len(result.matches) > 1):
        out.append(f"{len(result.matches)} match{'es' if len(result.matches) != 1 else ''}:")
        for m in result.matches[:20]:
            ident = m["external_id"] or m["lookup_key"]
            aliases = [a for a in m["aliases"] if a != m["name"]][:4]
            out.append(f"  {ident:<12} {m['name'][:40]:<40} {m['ent_type']:<16} [{m['match']}]"
                       + (f"  aka {', '.join(aliases)}" if aliases else ""))
        out.append("")
    reports = getattr(result, "reports", [])
    if reports:
        total = getattr(result, "report_total", len(reports))
        out.append(f"{total} report{'s' if total != 1 else ''} mention it, newest first:")
        for r in reports:
            out.append(f"  {str(r.get('published_at') or '')[:10]:<10}  {r['title'][:80]}  [{r['source_name']}]")
        out.append("")
    if case is None:
        return "\n".join([*out, f"{result.status.upper()}: {result.message}", *footer])

    ind, agg = case.indicator, case.aggregate
    ent = case.entity
    if ent and not agg.opinions:   # reference data (ATT&CK object, CVE without a source verdict): a profile
        title = ent["name"] if ent["name"] == ind["value"] else f"{ent['name']} ({ind['value']})"
        out.append(f"{title}  [{ind['type']}]")
        if ent["aliases"]:
            out.append("  aka         " + ", ".join(ent["aliases"][:12]))
        attrs = ent["attributes"] or {}
        for label, key in (("tactics", "tactics"), ("platforms", "platforms"), ("kind", "software_kind"),
                           ("parent", "parent"), ("version", "attack_version")):
            if attrs.get(key):
                value = attrs[key]
                out.append(f"  {label:<11} " + (", ".join(value) if isinstance(value, list) else str(value)))
        if ind["type"] == "cve" and case.facts:
            out.extend(ln for ln in _cve_lines(case.facts, paint) if not ln.startswith("  description"))
        if ent["external_url"]:
            out.append(f"  reference   {ent['external_url']}")
        if ent["description"]:
            desc = _plain(str(ent["description"]))
            out.append(f"  about       {desc[:300]}{'...' if len(desc) > 300 else ''}")
        if case.edges:
            edge_kinds: dict[str, int] = {}
            for e in case.edges:
                edge_kinds[e["rel_type"]] = edge_kinds.get(e["rel_type"], 0) + 1
            out.append("  graph       " + ", ".join(f"{n} {k}" for k, n in sorted(edge_kinds.items()))
                       + (" (first 100)" if len(case.edges) >= 100 else ""))
        out.append("")
        out.append(f"  {result.message}")
        return "\n".join([*out, *footer])
    out.append(f"{ind['display']}  [{ind['type']}]")
    if (mine := case.analyst.get("verdict")) is not None:
        out.append(f"  analyst     {paint(mine['verdict'].upper(), _VERDICT_COLOUR[mine['verdict']])}"
                   f"   by {mine['username'] or '(deleted account)'} on {str(mine['created_at'])[:10]}: {mine['reason']}")
    if case.analyst.get("tags"):
        out.append("  tags        " + ", ".join(t["tag"] for t in case.analyst["tags"]))
    out.append(f"  verdict     {paint(agg.verdict.upper(), _VERDICT_COLOUR[agg.verdict])}"
               + (f"   score {agg.score}/100" if agg.score is not None else "")
               + f"   confidence {agg.confidence}%"
               + ("   " + paint("SOURCES DISAGREE", _YELLOW) if agg.disagreement else "")
               + ("   known benign infrastructure" if agg.benign_context else ""))
    served = ("nothing sent (never leaves the platform)" if result.status == "unsupported"
              else "from the database (no API call)" if case.served_from == "database" else "live from the sources")
    out.append(f"  served      {served}"
               f"   last analysed {_fmt_age(case.data_age_seconds)}"
               + (paint("   stale", _YELLOW) if case.stale else ""))
    if case.host:
        h = case.host
        out.append(f"  host        {h['value']} is {paint(h['verdict'].upper(), _VERDICT_COLOUR[h['verdict']])}"
                   + (f" {h['score']}/100" if h["score"] is not None else "")
                   + "   (its own lookup; not counted in this verdict)")
    for w in case.warninglists:
        out.append(f"  listed      {w['title']} [{w['kind']}]" + (f"  (host {w['matched']})" if w["via_host"] else ""))
    r = case.refresh
    cooling = ", ".join(f"{slug} {wait}s" for slug, wait in sorted(r.cooling.items()))
    out.append("  refresh     " + ("not applicable" if not ind.get("sendable", True)
                                   else (f"available (still cooling: {cooling})" if cooling else "available") if r.available
                                   else f"available in {r.retry_after_seconds}s (cooldown {r.cooldown_seconds}s per source)"))
    out.append("")
    out.append("  why:")
    out.extend(f"    - {line}" for line in agg.rationale)
    context = [s for s in case.sources if s.get("context_only") and s["status"] in ("ok", "not_found")]
    if context:
        out.append("  context (describes it, never judges it):")
        out.extend(f"    - {s['name']}: {s['summary']}" for s in context)
    if case.facts and ind["type"] == "cve":
        out.append("")
        out.extend(_cve_lines(case.facts, paint))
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
    return "\n".join([*out, *footer])


def cmd_attack(args: argparse.Namespace) -> int:
    from .pipeline.attack import AttackFileError, attack_status, load_attack_file, seed_attack

    if args.action == "status":
        with session_scope() as session:
            st = attack_status(session)
        if not st["versions"]:
            print("  ATT&CK reference data is not loaded. Run: banteay attack seed")
        for version, n in st["versions"].items():
            print(f"  ATT&CK {version}: {n} objects")
        for ent_type, n in st["counts"].items():
            print(f"    {ent_type:<18} {n}")
        if st["not_in_reference_data"]:
            print(f"  {st['not_in_reference_data']} ATT&CK ids were seen by a source but are not in the reference data")
        print(f"\n  {ATTACK_ATTRIBUTION}")
        return 0
    try:
        catalogue = load_attack_file(args.file)
    except AttackFileError as exc:
        print(f"cannot load ATT&CK: {exc}", file=sys.stderr)
        return 2
    print(f"  loading ATT&CK {catalogue.version}: {len(catalogue.objects)} objects, {len(catalogue.uses)} uses ...", flush=True)
    with session_scope() as session:
        result = seed_attack(session, catalogue)
    print("  written: " + ", ".join(f"{n} {k} ({result.created.get(k, 0)} new)" for k, n in sorted(result.counts.items())))
    print(f"  edges: {result.edges_created} new of {result.edges_total}")
    print(f"  source-named actors/malware linked to ATT&CK by exact name: {result.named_links}")
    if result.not_in_this_version:
        print(f"  {result.not_in_this_version} objects from an earlier version are not in {result.version} (kept)")
    if result.skipped:
        print(f"  ! skipped malformed entries: {result.skipped}")
    print(f"\n  {ATTACK_ATTRIBUTION}")
    return 0


def render_graph(result: object, *, colour: bool = True) -> str:
    """A `GraphResult` as an indented tree (tree edges), then the extra edges and the expand menu.
    Pure: testable without a terminal."""
    from .pipeline.graph import GraphResult

    assert isinstance(result, GraphResult)
    paint = (lambda text, c: f"{c}{text}{_RESET}") if colour else (lambda text, c: text)
    if result.subgraph is None:
        lines = [f"{result.status.upper()}: {result.message}"]
        lines += [f"  {m['external_id'] or m['lookup_key']:<14} {m['name'][:50]}  [{m['match']}]" for m in result.matches[:15]]
        return "\n".join(lines)
    g = result.subgraph
    nodes = {n["id"]: n for n in g.nodes}
    children: dict[int, list[tuple[dict, dict]]] = {}
    for e in g.edges:
        if e["tree"]:
            parent, child = (e["source"], e["target"]) if nodes[e["target"]]["hop"] > nodes[e["source"]]["hop"] else (e["target"], e["source"])
            children.setdefault(parent, []).append((e, nodes[child]))

    def label(n: dict) -> str:
        verdict = f" {paint(n['verdict'].upper(), _VERDICT_COLOUR.get(n['verdict'], _DIM))}" if n.get("verdict") not in (None, "unknown") else ""
        more = paint(f"  +{n['hidden']} more", _DIM) if n["hidden"] else ""
        name = n["label"] if not n["external_id"] or n["external_id"] == n["label"] else f"{n['label']} ({n['external_id']})"
        return f"{name} [{n['type']}]{verdict}{more}"

    out = [label(g.nodes[0])]
    def walk(nid: int, prefix: str) -> None:
        kids = children.get(nid, [])
        for i, (edge, child) in enumerate(kids):
            last = i == len(kids) - 1
            arrow = f"--{edge['rel_type']}-->" if edge["source"] == nid else f"<--{edge['rel_type']}--"
            src = f" ({', '.join(edge['sources'])})" if edge["sources"] else ""
            out.append(f"{prefix}{'└─' if last else '├─'} {arrow} {label(child)}{paint(src, _DIM)}")
            walk(child["id"], prefix + ("   " if last else "│  "))
    walk(g.nodes[0]["id"], "")
    extra = [e for e in g.edges if not e["tree"]]
    cut = [k for k, v in g.truncated.items() if v]
    out.append("")
    out.append(f"  {len(g.nodes)} nodes, {len(g.edges)} edges ({len(extra)} besides the tree)"
               + (paint(f"; limited by {', '.join(cut)}", _YELLOW) if cut else ""))
    if result.expansions:
        out.append("  expand:")
        for m in result.expansions:
            where = ("not fetched yet" if not m["ever_fetched"] else
                     f"{m['fetched']} of {m['total'] if m['total'] is not None else '?'}" + (" - more available" if m["has_more"] else " - complete"))
            failed = paint(f"  (last attempt: {m['last_status']})", _YELLOW) if m["last_status"] not in (None, "ok", "not_found") else ""
            out.append(f"    {m['source']:<11} {m['group']:<20} {where}{failed}")
    if result.message:
        out.append(f"  {result.message}")
    return "\n".join(out)


def cmd_graph(args: argparse.Namespace) -> int:
    import json

    from .pipeline.graph import graph_for
    from .repository.neighbourhood import GraphQueryError

    limits = {k: v for k, v in {"depth": args.depth, "max_nodes": args.max_nodes, "per_node": args.per_node,
                                "rel_types": args.rel, "node_types": args.type, "sources": args.source,
                                "min_confidence": args.min_confidence}.items() if v is not None}
    with session_scope() as session:
        try:
            result = graph_for(session, args.value, **limits)
        except GraphQueryError as exc:
            print(f"bad request: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result.as_dict(), indent=2) if args.json else render_graph(result, colour=sys.stdout.isatty()))
    return 0 if result.status == "ok" else 2


def cmd_expand(args: argparse.Namespace) -> int:
    from .pipeline import expand

    with session_scope() as session:
        r = expand(session, args.value, source=args.source, group=args.group, more=args.more, limit=args.limit)
    print(f"  {r.page.source} {r.page.group}: {r.page.status} - {r.page.summary}")
    if r.page.status == "ok" and r.job_id:
        print(f"  {len(r.page.relations)} relations, {r.nodes_created} new nodes, {r.relationships_created} new edges"
              + (f"; {r.page.total} in total" if r.page.total is not None else "")
              + ("; more available (use --more)" if r.page.next_cursor else ""))
    return 0 if r.page.status in ("ok", "not_found") else 1


def render_assessment(a: object, *, colour: bool = True) -> str:
    """An `Assessment` as text. Pure, like `render_lookup`."""
    import textwrap

    from .pipeline.analysis import Assessment

    assert isinstance(a, Assessment)
    paint = (lambda text, c: f"{c}{text}{_RESET}") if colour else (lambda text, c: text)
    wrap = lambda text, pad: textwrap.fill(text, 100, initial_indent=pad, subsequent_indent=pad + "  ")  # noqa: E731
    out = [f"{a.subject}   {paint(a.verdict.upper(), _VERDICT_COLOUR.get(a.verdict, _DIM))}   "
           f"confidence {a.confidence}% ({a.confidence_label})   engine {a.engine} v{a.version}", "",
           wrap(a.summary, "  "), ""]
    marks = {"fact": "fact", "judgment": "judg", "caveat": "note"}
    for f in a.findings:
        cite = paint(f"  [{', '.join(f.evidence)}]", _DIM) if f.evidence else ""
        out.append(wrap(f"{marks[f.kind]}  {f.text}", "  ") + cite)
    out.append("")
    out += [wrap(f"->  {r.action}  ({r.why})", "  ") for r in a.recommendations]
    if a.attack_techniques:
        out.append(f"\n  ATT&CK: {', '.join(a.attack_techniques)}")
    return "\n".join(out)


def cmd_analyse(args: argparse.Namespace) -> int:
    import json

    from .pipeline.analysis import assessment_for
    from .pipeline.passages import passages_for

    with session_scope() as session:
        result = assessment_for(session, args.value)
        passages = passages_for(session, result.case) if result.case and (args.llm or args.passages) else []
    if result.assessment is None:
        print(f"  {result.message}", file=sys.stderr)
        return 2
    if result.problems:
        print("  the assessment failed its evidence check: " + "; ".join(result.problems), file=sys.stderr)
        return 1
    assessment = result.assessment
    if args.llm:   # ADR 0036: the model writes it after the session is closed; the rules are the fallback
        from .pipeline.llm import summarise

        out = summarise(result.case or {}, passages)
        if out.assessment is None:
            print(f"  {out.message}", file=sys.stderr)
        for reason in out.dropped:
            print(f"  dropped: {reason}", file=sys.stderr)
        assessment = out.assessment or assessment
    print(json.dumps(assessment.as_dict(), indent=2) if args.json
          else render_assessment(assessment, colour=sys.stdout.isatty()))
    if args.passages:
        print(json.dumps(passages, indent=2, default=str) if args.json else render_passages(passages))
    return 0


def render_passages(passages: list[dict]) -> str:
    """The passages an AI summary is given (ADR 0044), one block each."""
    if not passages:
        return "\n  passages: none (no linked report with text, and no name in the case file matched one)"
    out = ["\n  passages:"]
    for p in passages:
        why = ("reference text" + (f", matched by name to {p['same_name_as']}, not linked"
                                   if p.get("same_name_as") else "")) if p["kind"] == "entity" else (
            "names this indicator" if p["linked"] else "mentions " + ", ".join(p["matched"] or ["(stemmed match)"]))
        date = str(p["published_at"] or "")[:10]
        out.append(f"  [{p['id']}] {p['title'][:90]} - {p['publisher']}{' ' + date if date else ''} ({why})")
        out.append("      " + " ".join(p["text"].split())[:300] + ("..." if len(p["text"]) > 300 else ""))
        if p.get("url"):
            out.append(f"      {p['url']}")
    return "\n".join(out)


def cmd_lookup(args: argparse.Namespace) -> int:
    import json

    from .pipeline import SourceSelectionError, lookup

    only = frozenset(x.strip() for x in args.sources.split(",") if x.strip()) if args.sources else None
    with session_scope() as session:
        try:
            result = lookup(session, args.value, refresh=args.refresh, only=only)
        except SourceSelectionError as exc:
            print(f"  {exc}", file=sys.stderr)
            return 2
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


def cmd_source(args: argparse.Namespace) -> int:
    from .pipeline import ensure_sources

    if args.action == "health":
        from .pipeline.health import source_health

        with session_scope() as session:
            rows_h = source_health(session, days=args.days)
        print(f"  {'source':<24} {'status':<9} {'requests':>8} {'failed':>6} {'timeouts':>8} {'p50':>7} {'p95':>7}  why")
        def ms(v: int | None) -> str:
            return f"{v / 1000:.1f}s" if v is not None else "-"

        for h in rows_h:
            print(f"  {h.slug:<24} {h.status:<9} {h.requests:>8} {h.failures:>6} {h.timeouts:>8} {ms(h.p50_ms):>7} "
                  f"{ms(h.p95_ms):>7}  {h.reason}")
        return 0
    with session_scope() as session:
        rows = ensure_sources(session)
        if args.action == "list":
            for slug, each in sorted(rows.items(), key=lambda kv: (kv[1].category, kv[0])):
                state = "on " if each.is_enabled else "OFF"
                print(f"  {state}  {slug:<24} {each.category:<10} grade {each.reliability_grade}  {each.name}")
            return 0
        row = rows.get(args.slug or "")
        if row is None:
            print(f"unknown source {args.slug!r}; known: {', '.join(sorted(rows))}", file=sys.stderr)
            return 2
        row.is_enabled = args.action == "enable"
        print(f"  {row.name} is now {'on' if row.is_enabled else 'OFF: no request of any kind will ask it'}")
    return 0


def cmd_darkweb(args: argparse.Namespace) -> int:
    """Dark-web search (ADR 0045): `status` (is Tor there), `purge` (drop stored links the current filter withholds)."""
    from .config import settings
    from .pipeline.darkweb import refilter_stored
    from .sources.darkweb import tor_status

    if args.action == "status":
        status = tor_status(deep=True, timeout=5.0)
        print(f"  {'ok  ' if status.is_tor else 'FAIL'} {status.detail}")
        print(f"  (TOR_SOCKS_URL {'is set' if settings.tor_socks_url else 'is not valid'}; the address is not printed)")
        return 0 if status.is_tor else 1
    with session_scope() as session:
        removed = refilter_stored(session)
    print(f"  removed {removed} stored link{'s' if removed != 1 else ''} the current rules drop (content filter, or an engine's menu or ad)")
    return 0


def cmd_alert(args: argparse.Namespace) -> int:
    """Telegram alerts (ADR 0028). Someone with this shell has the database, so no role check here."""
    from .pipeline.alerts import alerts_status, discover_chats, send_test
    from .repository.alert_chats import AlertChatError, use_chat
    from .repository.schedules import get_schedule, update_schedule

    with session_scope() as session:
        if args.action == "discover":
            found = discover_chats(session)
            for change in found.changes:
                print(f"  {change}")
            if found.error:
                print(f"  ! {found.error}", file=sys.stderr)
                return 1
            if not found.changes:
                print("  no new group events (add the bot to the group, or send /start@<bot> in it)")
        elif args.action == "use":
            try:
                chat = use_chat(session, int(args.target or 0), now=_utcnow())
            except (AlertChatError, ValueError) as exc:
                print(f"  ! {exc}", file=sys.stderr)
                return 2
            print(f"  alerts now go to {chat.title or chat.chat_id}")
        elif args.action == "test":
            result = send_test(session)
            for change in result.get("changes", []):
                print(f"  {change}")
            if result["status"] != "sent":
                print(f"  ! not sent: {result['reason']}", file=sys.stderr)
                return 1
            print(f"  test message sent to {result['chat']['title'] or result['chat']['chat_id']}")
        elif args.action == "notify":
            schedule = get_schedule(session, int(args.target)) if (args.target or "").isdigit() else None
            if schedule is None or args.state not in ("on", "off"):
                print("  usage: banteay alert notify <schedule id> on|off", file=sys.stderr)
                return 2
            update_schedule(session, schedule, notify=args.state == "on", now=_utcnow())
            print(f"  {schedule.name}: Telegram alerts {args.state}")
        status = alerts_status(session)
    print(f"  telegram   {'configured' if status['configured'] else status['problem']}")
    chat = status["chat"]
    print(f"  team chat  {chat['title'] + ' (' + str(chat['chat_id']) + ')' if chat else 'none yet'}")
    for c in status["chats"]:
        if c["state"] != "active":
            print(f"  {c['state']:<10} {c['title'] or '-'} ({c['chat_id']})")
    if not status["public_url"]:
        print("  link       none (set BANTEAY_PUBLIC_URL to add an 'Open this run' link)")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    """STIX 2.1 (ADR 0029) or Markdown (ADR 0040) export. Same rules as the API: internal values and
    TLP:AMBER/RED never exported."""
    import json
    from pathlib import Path

    from .indicators import IocType, detect
    from .pipeline.markdown import export_markdown
    from .pipeline.stix import ExportRefused, export_stix

    indicator = detect(args.value)
    if indicator.type is IocType.KEYWORD:
        print("  ! free text cannot be exported: give an indicator, CVE or ATT&CK id", file=sys.stderr)
        return 2
    with session_scope() as session:
        try:
            if args.format == "markdown":
                md = export_markdown(session, indicator)
            else:
                out = export_stix(session, indicator)
        except ExportRefused as exc:
            print(f"  ! {exc}", file=sys.stderr)
            return 2
    if args.format == "markdown":
        path = Path(args.output or md.filename)
        path.write_text(md.text, encoding="utf-8")
        print(f"  wrote {path} ({len(md.text.splitlines())} lines"
              + (f", {md.withheld} withheld: internal or TLP:AMBER/RED" if md.withheld else "") + ")")
        return 0
    path = Path(args.output or out.filename)
    path.write_text(json.dumps(out.bundle, indent=2), encoding="utf-8")
    print(f"  wrote {path} ({len(out.bundle['objects'])} STIX objects"
          + (f", {out.withheld} withheld: internal or TLP:AMBER/RED" if out.withheld else "") + ")")
    return 0


def _utcnow() -> Any:
    import datetime as dt

    return dt.datetime.now(dt.UTC)


def cmd_feed(args: argparse.Namespace) -> int:
    from .pipeline import default_feed_adapters, feed_schedule, run_due_feeds, run_feed

    adapters = default_feed_adapters()
    if args.action == "list":
        for slug, adapter in sorted(adapters.items()):
            print(f"  {slug:<24} {adapter.spec.name:<24} {adapter.spec.category:<5} {adapter.spec.description[:70]}")
        return 0
    if args.action == "schedule":
        with session_scope() as session:
            rows = feed_schedule(session, adapters)
        print(f"  {'feed':<24} {'every':>6}  {'last run (UTC)':<17} {'result':<22} next")
        for f in rows:
            every = f"{f.every_seconds // 3600}h" if f.every_seconds else "manual"
            last = f.last_started_at.strftime("%Y-%m-%d %H:%M") if f.last_started_at else "never"
            outcome = f"{f.last_status} ({f.last_trigger})" if f.last_status else ""
            nxt = ("disabled" if not f.enabled else "-" if not f.every_seconds else "due now" if f.due
                   else f.next_due_at.strftime("%H:%M") if f.next_due_at else "")
            print(f"  {f.slug:<24} {every:>6}  {last:<17} {outcome:<22} {nxt}")
        return 0
    if args.action == "prune":
        from .repository import prune_unlinked_feed_nodes

        with session_scope() as session:
            gone = prune_unlinked_feed_nodes(session, dry_run=args.dry_run)
        for key in gone[:50]:
            print(f"  {key}")
        if len(gone) > 50:
            print(f"  … and {len(gone) - 50} more")
        print(f"  {len(gone)} unlinked feed indicator(s) {'would be removed' if args.dry_run else 'removed'}")
        return 0
    if args.action == "groups":
        from .pipeline.ransomware import backfill

        with session_scope() as session:
            linked = backfill(session)
        print(f"  {linked} leak-site posting(s) linked to their ransomware group")
        return 0
    if args.action == "run-due":
        with session_scope() as session:
            ran = run_due_feeds(session, adapters)
        if ran is None:
            print("  another scheduler is running; nothing done")
            return 0
        for r in ran:
            print(f"  {r.source:<24} {r.status:<22} {r.stats.items} items, {r.stats.reports_created} new reports")
        print(f"  {len(ran)} feed(s) were due")
        return 0 if all(r.status in ("completed", "unsupported") for r in ran) else 1
    chosen = adapters.get(args.slug or "")
    if chosen is None:
        print(f"unknown feed {args.slug!r}; known: {', '.join(sorted(adapters))}", file=sys.stderr)
        return 2
    adapter = chosen
    if args.slug == "nvd" and args.limit is None:
        args.limit = 50   # the default window is 24 hours of modified CVEs; do not pull thousands by accident
    with session_scope() as session:
        result = run_feed(session, adapter, limit=args.limit, reextract=args.reextract)
    st = result.stats
    print(f"  {adapter.spec.name}: {result.status}  ({st.requests} request{'s' if st.requests != 1 else ''}, {st.items} items)")
    if st.vulnerabilities:
        print(f"    vulnerabilities written: {st.vulnerabilities}")
    if st.reports_created or st.reports_changed or st.reports_unchanged:
        print(f"    reports: {st.reports_created} new, {st.reports_changed} changed, {st.reports_unchanged} unchanged; "
              f"{st.report_links} indicator links" + (f", {st.report_links_removed} removed" if st.report_links_removed else ""))
    print(f"    nodes created: {st.nodes_created}")
    for message in st.messages:
        print(f"    ! {message}")
    return 0 if result.status in ("completed", "unsupported") else 1


# ---------------------------------------------------------------- batch
def render_batch_report(report: object, *, colour: bool = True) -> str:
    """A `BatchReport` as text. Pure, like `render_lookup`."""
    from .pipeline.batch import BatchReport

    assert isinstance(report, BatchReport)
    paint = (lambda text, c: f"{c}{text}{_RESET}") if colour else (lambda text, c: text)
    job = report.job
    out = [f"batch {job['id']}{'  ' + repr(job['label']) if job['label'] else ''}   {job['status']}"
           + ("   refresh" if job["refresh"] else "")]
    out.append("  lines     " + ", ".join(f"{n} {s}" for s, n in sorted(report.counts.items())))
    if report.verdicts:
        out.append("  verdicts  " + ", ".join(f"{n} {v}" for v, n in sorted(report.verdicts.items())))
    if job["paused"]:
        out.append("  " + paint(f"paused: {job['paused']['reason']}", _YELLOW))
    out.append("")
    for r in report.rows:
        verdict = r["verdict"] or ""
        shown = paint(verdict.upper(), _VERDICT_COLOUR.get(verdict, _DIM)) if verdict else ""
        score = f" {r['score']}" if r["score"] is not None else ""
        note = f"  {paint(r['note'][:90], _DIM)}" if r["status"] not in ("served", "fetched") and r["note"] else ""
        out.append(f"  {r['line']:>4}  {r['raw_input'][:60]:<60}  {r['status']:<11} {shown}{score}{note}")
    return "\n".join(out)


def _run_and_print(session: Session, job_id: int, args: argparse.Namespace) -> int:
    import time

    from sqlalchemy import func, select

    from .db.models import JobTarget
    from .pipeline import run_batch
    from .pipeline.batch import TargetOutcome

    total = session.scalar(select(func.count()).select_from(JobTarget).where(JobTarget.job_id == job_id))

    def progress(o: TargetOutcome) -> None:
        verdict = (f"  {o.verdict}" + (f" {o.score}" if o.score is not None else "")) if o.verdict else ""
        print(f"  [{o.position + 1:>4}/{total}] {o.raw_input[:60]:<60} {o.status}{verdict}", flush=True)

    def waiting(seconds: float) -> None:
        print(f"  ... source quota used up; waiting {int(seconds)}s", flush=True)
        time.sleep(seconds)

    try:
        result = run_batch(session, job_id, wait_for_quota=not args.no_wait, max_wait_seconds=args.max_wait,
                           sleep=waiting, on_progress=progress)
    except KeyboardInterrupt:
        print(f"\n  interrupted; finished lines are saved. Continue with: banteay batch resume {job_id}", file=sys.stderr)
        return 130
    print(f"\n  batch {job_id}: {result.status}. {result.message}  ({result.remaining} left)")
    if result.status in ("paused", "stopped", "yielded"):
        print(f"  continue with: banteay batch resume {job_id}")
        return 3
    return 0 if result.status == "completed" else 1


def cmd_hunt(args: argparse.Namespace) -> int:
    """Retro-hunt (ADR 0033): which indicators in a log does the database already know? Sends nothing."""
    import json

    from .pipeline import HuntInputError, hunt, hunt_report, list_hunts

    if args.action == "list":
        with session_scope() as session:
            for h in list_hunts(session):
                print(f"  {h['id']:>6}  {str(h['started_at'])[:19]}  {h['lines']:>6} lines  {h['indicators']:>5} indicators  "
                      f"{h['known']:>4} known  {h['flagged']:>4} flagged  {h['label'] or ''}")
        return 0
    if not args.target:
        print("give a log file (or - for standard input) to run, or a hunt id to show", file=sys.stderr)
        return 2
    result: dict[str, Any] | None
    if args.action == "run":
        try:
            if args.target == "-":
                log_text = sys.stdin.read()
            else:
                with open(args.target, encoding="utf-8", errors="replace") as handle:
                    log_text = handle.read()
            with session_scope() as session:
                result = hunt(session, log_text, label=args.label or args.target)
        except (HuntInputError, OSError) as exc:
            print(f"cannot run the hunt: {exc}", file=sys.stderr)
            return 2
    else:
        try:
            job_id = int(args.target)
        except ValueError:
            print(f"give a hunt id (see: banteay hunt list), not {args.target!r}", file=sys.stderr)
            return 2
        with session_scope() as session:
            result = hunt_report(session, job_id)
        if result is None:
            print(f"there is no hunt {job_id}", file=sys.stderr)
            return 2
    if args.json:
        print(json.dumps(result, indent=2, default=str))
        return 0
    print(f"  hunt {result['id']}: {result['lines']} lines, {result['indicators']} indicators, "
          f"{result['known']} known, {result['flagged']} flagged, {result['unknown_count']} unknown (nothing was sent)")
    for h in result["hits"]:
        verdict = f"{h['analyst_verdict']} (analyst)" if h["analyst_verdict"] else (h["verdict"] or "-")
        score = "" if h["score"] is None else f" {h['score']}"
        lines = ", ".join(map(str, h["lines"])) + (" ..." if h["line_count"] > len(h["lines"]) else "")
        print(f"  {'!' if h['flagged'] else ' '} {h['lookup_key']:<45} {verdict + score:<24} lines {lines}")
    if result["unknown"]:
        print(f"  not in the database ({result['unknown_count']}): {', '.join(result['unknown'][:10])}"
              + (" ..." if result["unknown_count"] > 10 else ""))
    return 0


def cmd_batch(args: argparse.Namespace) -> int:
    import csv
    import json

    from .db.session import get_session
    from .pipeline import (
        BatchInputError,
        batch_report,
        cancel_batch,
        create_batch,
        list_batches,
        parse_batch_input,
    )

    if args.action == "list":
        with session_scope() as session:
            for b in list_batches(session):
                print(f"  {b['id']:>6}  {b['status']:<22} {b['total']:>5} lines  {b['pending']:>5} pending  "
                      f"{b['errors']:>3} errors  {str(b['started_at'])[:19]}  {b['label'] or ''}")
        return 0
    if args.action == "run":
        if not args.target:
            print("give a file with one indicator per line, or - for standard input", file=sys.stderr)
            return 2
        try:
            if args.target == "-":
                text_in = sys.stdin.read()
            else:
                with open(args.target, encoding="utf-8", errors="replace") as handle:
                    text_in = handle.read()
            with session_scope() as session:
                created = create_batch(session, parse_batch_input(text_in), refresh=args.refresh, label=args.label)
        except (BatchInputError, OSError) as exc:
            print(f"cannot create the batch: {exc}", file=sys.stderr)
            return 2
        print(f"  batch {created.job_id}: {created.total} lines, {created.pending} to look up, "
              f"{created.duplicates} duplicate, {created.invalid} not an indicator")
        job_id = created.job_id
    else:
        try:
            job_id = int(args.target or "")
        except ValueError:
            print(f"give a batch id (see: banteay batch list), not {args.target!r}", file=sys.stderr)
            return 2

    session = get_session()   # run_batch commits after every line itself
    try:
        if args.action in ("run", "resume"):
            return _run_and_print(session, job_id, args)
        if args.action == "cancel":
            n = cancel_batch(session, job_id)
            session.commit()
            print(f"  batch {job_id} cancelled; {n} lines not looked up")
            return 0
        report = batch_report(session, job_id)
        if args.json:
            print(json.dumps(report.as_dict(), indent=2, default=str))
        elif args.csv:
            writer = csv.writer(sys.stdout)
            columns = ["line", "raw_input", "status", "ioc_type", "lookup_key", "verdict", "score", "confidence", "note"]
            writer.writerow(columns)
            for r in report.rows:
                writer.writerow([r[c] if r[c] is not None else "" for c in columns])
        else:
            print(render_batch_report(report, colour=sys.stdout.isatty()))
        return 0
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    finally:
        session.close()


def cmd_migrate(args: argparse.Namespace) -> int:
    from .db.migrate import main as migrate_main

    return migrate_main([])


def cmd_user(args: argparse.Namespace) -> int:
    """Accounts from the terminal. This is how the FIRST admin is made: the API can only create
    accounts for an admin who is already logged in (there is no sign-up, ADR 0017)."""
    import getpass

    from .api.security import hash_password, password_problems
    from .repository.users import (
        UserError,
        create_user,
        list_users,
        set_password,
        user_by_username,
    )

    if args.action == "list":
        with session_scope() as session:
            for u in list_users(session):
                state = "active" if u.is_active else "disabled"
                print(f"  {u.id:>4}  {u.username:<24} {u.role:<8} {state:<8}"
                      f"{'  must change password' if u.must_change_password else ''}")
        return 0
    if not args.username:
        print("give a username", file=sys.stderr)
        return 2
    if args.password_stdin:   # for scripts: the first line of standard input (never an argument: `ps` shows those)
        password = sys.stdin.readline().rstrip("\r\n")
    elif not sys.stdin.isatty():
        print("no terminal to type the password in: run this in your own terminal, "
              "or pipe it in with --password-stdin", file=sys.stderr)
        return 2
    else:
        password = getpass.getpass("password: ")
    problems = password_problems(password, username=args.username)
    if problems:
        print("choose another password: " + "; ".join(problems), file=sys.stderr)
        return 2
    if not args.password_stdin and getpass.getpass("again: ") != password:
        print("the passwords differ", file=sys.stderr)
        return 2
    with session_scope() as session:
        try:
            if args.action == "create":
                user = create_user(session, username=args.username, role=args.role, password_hash=hash_password(password),
                                   must_change_password=False)   # typed by its owner, at the terminal
            else:
                found = user_by_username(session, args.username)
                if found is None:
                    print(f"no account {args.username!r}", file=sys.stderr)
                    return 2
                user = found
                set_password(session, user, hash_password(password), must_change=False)
        except UserError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(f"  {args.action}d: {user.username} ({user.role})" if args.action == "create" else
              f"  new password set for {user.username}; their sessions have ended")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .config import settings

    if not settings.secret_key:
        print("  ! BANTEAY_SECRET_KEY is not set: sessions end whenever the server restarts", file=sys.stderr)
    scheduler = None
    if not args.no_scheduler:
        # In this process, not in the app: uvicorn --reload re-imports the app on every save, and a
        # thread there would start again each time. Several servers are safe: one tick holds a lock.
        from .pipeline import FeedScheduler, default_feed_adapters

        scheduler = FeedScheduler(default_feed_adapters)
        scheduler.start()
        print("  feed scheduler on (banteay feed schedule shows it; --no-scheduler turns it off)", file=sys.stderr)
    try:
        # No --forwarded-allow-ips / proxy headers: the audit log records the address that connected.
        uvicorn.run("banteay.api:create_app", factory=True, host=args.host, port=args.port, reload=args.reload,
                    proxy_headers=False)
    finally:
        if scheduler is not None:
            scheduler.stop(timeout=5)
    return 0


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
    look.add_argument("--sources", help="ask only these sources, comma-separated (e.g. virustotal,otx)")
    look.set_defaults(func=cmd_lookup)

    src = sub.add_parser("source", help="list the sources, or switch one on or off for every request")
    src.add_argument("action", choices=["list", "enable", "disable", "health"])
    src.add_argument("--days", type=int, default=7, help="health: look back this many days (default 7)")
    src.add_argument("slug", nargs="?", help="which source (see: banteay source list)")
    src.set_defaults(func=cmd_source)

    darkweb = sub.add_parser("darkweb", help="dark-web search: Tor status, or purge stored links the current rules drop")
    darkweb.add_argument("action", choices=["status", "purge"])
    darkweb.set_defaults(func=cmd_darkweb)

    alert = sub.add_parser("alert", help="Telegram alerts from scheduled searches: status, team chat, test")
    alert.add_argument("action", choices=["status", "discover", "use", "test", "notify"])
    alert.add_argument("target", nargs="?", help="use: the chat id; notify: the schedule id")
    alert.add_argument("state", nargs="?", help="notify: on or off")
    alert.set_defaults(func=cmd_alert)

    export = sub.add_parser("export", help="export a case file (STIX 2.1 or Markdown)")
    export.add_argument("format", choices=["stix", "markdown"])
    export.add_argument("value", help="an indicator, CVE or ATT&CK id already in the database")
    export.add_argument("-o", "--output", help="file to write (default banteay-<value>.stix.json or .md)")
    export.set_defaults(func=cmd_export)

    analyse = sub.add_parser("analyse", help="a written threat assessment of what is stored (no source is queried)")
    analyse.add_argument("value", help="an indicator, CVE or ATT&CK id that has been looked up")
    analyse.add_argument("--json", action="store_true", help="print the assessment as JSON")
    analyse.add_argument("--llm", action="store_true",
                         help="have DeepSeek write it (needs DEEPSEEK_API_KEY; TLP:AMBER/RED and internal values are never sent)")
    analyse.add_argument("--passages", action="store_true",
                         help="also print the report and reference passages the model is given (database only)")
    analyse.set_defaults(func=cmd_analyse)

    quota = sub.add_parser("quota", help="show each source's request budget")
    quota.set_defaults(func=cmd_quota)

    feed = sub.add_parser("feed", help="list or run the bulk feeds (KEV, NVD, RSS)")
    feed.add_argument("action", choices=["list", "run", "schedule", "run-due", "prune", "groups"],
                      help="schedule: when each feed last ran and is next due; run-due: one scheduler pass (cron); "
                           "prune: delete feed indicators nothing refers to any more; "
                           "groups: link stored leak-site postings to their ransomware group")
    feed.add_argument("--dry-run", action="store_true", help="with prune: list what would be removed, remove nothing")
    feed.add_argument("slug", nargs="?", help="which feed to run")
    feed.add_argument("--limit", type=int, help="collect at most this many items")
    feed.add_argument("--reextract", action="store_true",
                      help="with run: extract every item again, even unchanged ones, and replace its links")
    feed.set_defaults(func=cmd_feed)

    batch = sub.add_parser("batch", help="look up many indicators as one resumable job")
    batch.add_argument("action", choices=["run", "resume", "show", "list", "cancel"])
    batch.add_argument("target", nargs="?", help="run: a file with one indicator per line, or -; otherwise a batch id")
    batch.add_argument("--refresh", action="store_true", help="run: query the sources again for known indicators")
    batch.add_argument("--label", help="run: a name for the batch")
    batch.add_argument("--no-wait", action="store_true", help="pause when a source's quota is used up instead of waiting")
    batch.add_argument("--max-wait", type=int, default=90, help="longest quota wait in seconds before pausing (default 90)")
    batch.add_argument("--json", action="store_true", help="show: the whole report as JSON")
    batch.add_argument("--csv", action="store_true", help="show: one CSV row per line")
    batch.set_defaults(func=cmd_batch)

    hunt = sub.add_parser("hunt", help="retro-hunt: match the indicators in a log against the database (sends nothing)")
    hunt.add_argument("action", choices=["run", "show", "list"])
    hunt.add_argument("target", nargs="?", help="run: a log file, or -; show: a hunt id")
    hunt.add_argument("--label", help="run: a name for the hunt (default: the file name)")
    hunt.add_argument("--json", action="store_true", help="the whole result as JSON")
    hunt.set_defaults(func=cmd_hunt)

    graph = sub.add_parser("graph", help="the relationship graph around an indicator or name (no API call)")
    graph.add_argument("value")
    graph.add_argument("--depth", type=int, help="hops from the root, 0-3 (default 1)")
    graph.add_argument("--max-nodes", type=int, dest="max_nodes", help="1-500 (default 150)")
    graph.add_argument("--per-node", type=int, dest="per_node", help="edges any one node contributes, 1-200 (default 25)")
    graph.add_argument("--rel", action="append", help="only this relationship type (repeatable)")
    graph.add_argument("--type", action="append", help="only nodes of this type (repeatable)")
    graph.add_argument("--source", action="append", help="only edges this source asserted (repeatable)")
    graph.add_argument("--min-confidence", type=int, dest="min_confidence")
    graph.add_argument("--json", action="store_true")
    graph.set_defaults(func=cmd_graph)

    exp = sub.add_parser("expand", help="fetch one page of a relationship group (spends one request)")
    exp.add_argument("value")
    exp.add_argument("source", help="virustotal | otx | crt-sh")
    exp.add_argument("group", help="e.g. resolutions, communicating_files, passive_dns (see: banteay graph <value>)")
    exp.add_argument("--more", action="store_true", help="the next page after the last one fetched")
    exp.add_argument("--limit", type=int, default=10)
    exp.set_defaults(func=cmd_expand)

    attack = sub.add_parser("attack", help="load or inspect the MITRE ATT&CK reference data")
    attack.add_argument("action", choices=["seed", "status"])
    attack.add_argument("--file", help="seed: an extract built by scripts/build_attack.py (default: the shipped one)")
    attack.set_defaults(func=cmd_attack)

    user = sub.add_parser("user", help="create an account (the first admin), reset a password, list accounts")
    user.add_argument("action", choices=["create", "password", "list"])
    user.add_argument("username", nargs="?")
    user.add_argument("--role", choices=["admin", "analyst", "viewer"], default="analyst")
    user.add_argument("--password-stdin", action="store_true", dest="password_stdin",
                      help="read the password from the first line of standard input (for scripts)")
    user.set_defaults(func=cmd_user)

    serve = sub.add_parser("serve", help="run the HTTP API (docs at /api/docs)")
    serve.add_argument("--host", default="127.0.0.1", help="default 127.0.0.1 (this machine only)")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--reload", action="store_true", help="restart on code changes (development)")
    serve.add_argument("--no-scheduler", action="store_true", help="do not collect feeds on their schedule")
    serve.set_defaults(func=cmd_serve)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
