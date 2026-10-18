"""Hostile and broken input against every endpoint: the API must answer, never crash.

The rule under test is the one the UI depends on: whatever a client sends - a NUL byte, a 20-digit
id, a lone surrogate, a date that does not exist, JSON that is not JSON - the answer is a 2xx or a
4xx in the documented error shape `{"error": {"code", "message"}}`. Never a 500, never a traceback,
never a database message, and never a request to a third party for a value that is not an indicator.

The values are the ones that broke something somewhere: the previous build, the fuzzing of layer 0
(CLAUDE.md, "Known defects"), or well-known classes (SQL/LIKE/regex metacharacters, integer
overflow at the bigint boundary, invalid UTF-8, formula injection).
"""

from __future__ import annotations

import json

import pytest
from api_helpers import Api
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

pytestmark = [pytest.mark.db, pytest.mark.fuzz]

HOSTILE_TEXT = [
    "", " ", "\t\n", "\x00", "a\x00b", "%00", "%", "_", "\\", "%_%", "'", '"', "''; DROP TABLE users;--",
    "' OR '1'='1", "<script>alert(1)</script>", "../../etc/passwd", "{{7*7}}", "${jndi:ldap://x/a}",
    "‮gnp.exe", "​", "💀" * 60, "A" * 5000, "1" * 400, "-1", "NaN", "Infinity", "1e309",
    "null", "[]", "{}", "0x7fffffff", "*", "(", "[", "\\m", "a|b", "(?i)x", "CVE-9999-99999999",
    "T9999.999", "999.999.999.999", "::", "0.0.0.0", "127.0.0.1", "169.254.169.254", "10.0.0.5",
    "http://[::1]:80/", "hxxps://evil[.]com/a?b=c", "1.2.3.4:443", "http://evil.com\\@good.com/",
    "=HYPERLINK(\"http://x\")", "http://a.com/" + "p" * 3000, "apt29", "Conti",
]
BAD_IDS = ["0", "-1", "9223372036854775807", "9223372036854775808", "18446744073709551616",
           "99999999999999999999999", "abc", "1.5", "1e3", " 1", "%00", "NaN"]
BAD_DATES = ["2026-13-45", "yesterday", "0000-01-01", "9999-12-31T99:00", "2026-09-22T00:00:00+99:00",
             "-2026-01-01", "2026-02-30", "1" * 30]
BAD_NUMBERS = ["nan", "inf", "-inf", "1e999", "-0", "\uff11", "0x10", "", "true", "10.5.5"]

GET_ROUTES = {
    "/api/v1/lookup": ["q"],
    "/api/v1/graph": ["q", "depth", "max_nodes", "per_node", "rel", "type", "source", "min_confidence"],
    "/api/v1/reports": ["q", "source", "since", "until", "has_indicators", "sort", "limit", "offset"],
    "/api/v1/cves": ["q", "kev", "ransomware", "min_cvss", "min_epss", "due_before", "added_since", "sort", "limit", "offset"],
    "/api/v1/observables": ["q", "type", "verdict", "min_score", "include_synthetic", "sort", "analyst_verdict", "tag",
                            "limit", "offset"],
    "/api/v1/entities": ["q", "type", "sort", "limit", "offset"],
    "/api/v1/batches": ["limit"],
    "/api/v1/admin/audit": ["limit", "offset", "user_id", "action"],
    "/api/v1/history": ["limit", "offset"],
    "/api/v1/dashboard": ["q"],          # takes no parameters: an unknown one must be ignored
    "/api/v1/attack/matrix": ["q"],
    # added with Tier 1/2 (ADR 0019-0031); routes that take no parameter get "q" to prove it is ignored
    "/api/v1/analysis": ["q"],
    "/api/v1/export/stix": ["q"],
    "/api/v1/export/markdown": ["q"],
    "/api/v1/sources": ["q"],
    "/api/v1/sources/health": ["days"],
    "/api/v1/attack/status": ["q"],
    "/api/v1/tags": ["q"],
    "/api/v1/analyst/decisions": ["verdict", "disagreeing", "limit", "offset"],
    "/api/v1/analyst/activity": ["limit", "offset"],
    "/api/v1/schedules": ["q"],
    "/api/v1/feeds": ["q"],
    "/api/v1/admin/alerts": ["q"],
    "/api/v1/hunts": ["limit"],
}
ID_ROUTES = [("get", "/api/v1/reports/{}"), ("get", "/api/v1/batches/{}"), ("get", "/api/v1/hunts/{}"), ("post", "/api/v1/batches/{}/resume"),
             ("post", "/api/v1/batches/{}/cancel"), ("patch", "/api/v1/admin/users/{}"),
             ("post", "/api/v1/admin/users/{}/reset-password"), ("delete", "/api/v1/admin/users/{}"),
             ("post", "/api/v1/nodes/{}/verdict"), ("post", "/api/v1/nodes/{}/notes"), ("delete", "/api/v1/notes/{}"),
             ("put", "/api/v1/nodes/{}/tags/x"), ("delete", "/api/v1/nodes/{}/tags/x"),
             ("get", "/api/v1/schedules/{}"), ("patch", "/api/v1/schedules/{}"), ("delete", "/api/v1/schedules/{}"),
             ("post", "/api/v1/schedules/{}/run"), ("get", "/api/v1/schedules/runs/{}"),
             ("post", "/api/v1/admin/alerts/chats/{}/use"),
             ("patch", "/api/v1/sources/{}"), ("patch", "/api/v1/feeds/{}"), ("post", "/api/v1/feeds/{}/run")]


def assert_answered(r, where: str) -> None:
    """The contract: a 2xx with JSON (or a CSV / Markdown file), or a 4xx with the error shape. Never 5xx."""
    assert r.status_code < 500, f"{where} -> {r.status_code}"
    if r.status_code == 204:
        return
    if r.headers.get("content-type", "").startswith(("text/csv", "text/markdown")):
        return
    body = r.json()
    if r.status_code >= 400 and r.status_code != 429:
        err = body.get("error")
        assert isinstance(err, dict) and err.get("code") and err.get("message"), f"{where}: {body}"
        text = json.dumps(body).lower()
        for leak in ("traceback", "psycopg2", "sqlalchemy", "select ", "insert ", 'file "'):
            assert leak not in text, f"{where} leaks {leak!r}: {text[:300]}"


def still_logged_in(api: Api, where: str) -> None:
    """A write that ended the caller's own session (reset or disabled itself) turns every later request
    into a 401 at the door, which `assert_answered` accepts: the fuzz would silently test nothing."""
    assert api.as_("root").get("/api/v1/auth/me").status_code == 200, f"{where}: root's session was lost"


@pytest.fixture
def admin(api: Api) -> Api:
    api.user("root", "admin")
    return api


def test_every_query_parameter_survives_every_hostile_value(admin: Api):
    for path, params in GET_ROUTES.items():
        for param in params:
            for value in [*HOSTILE_TEXT, *BAD_IDS, *BAD_DATES, *BAD_NUMBERS]:
                r = admin.as_("root").get(path, params={"q": "8.8.8.8", param: value} if param != "q" else {"q": value})
                assert_answered(r, f"GET {path}?{param}={value[:40]!r}")


def test_every_id_in_a_path_survives_every_bad_id(api: Api):
    # " 1" parses as id 1. If id 1 were the caller, resetting its own password would end its session and
    # every later route would be refused at the door (found 2026-10-11): id 1 is a throwaway account.
    api.user("first", "viewer")
    api.user("root", "admin")
    admin = api
    for method, template in ID_ROUTES:
        for value in [*BAD_IDS, "..%2f..%2fetc", "%2e%2e"]:
            r = getattr(admin.as_("root"), method)(template.format(value), **({"json": {}} if method == "patch" else {}))
            assert_answered(r, f"{method.upper()} {template.format(value)}")
            # a 401 would mean the token died (e.g. root reset its own password) and every later
            # route was refused at the door: the fuzz would test nothing behind it
            assert r.status_code != 401, f"{method.upper()} {template.format(value)} -> 401: token lost"
    still_logged_in(admin, "bad ids")


BODY_ROUTES = [("post", "/api/v1/auth/login"), ("post", "/api/v1/auth/password"), ("post", "/api/v1/expand"),
               ("post", "/api/v1/batches"), ("post", "/api/v1/hunts"), ("post", "/api/v1/admin/users"), ("patch", "/api/v1/admin/users/1"),
               ("post", "/api/v1/feeds/nvd/run"), ("post", "/api/v1/nodes/1/verdict"), ("post", "/api/v1/nodes/1/notes"),
               ("post", "/api/v1/schedules"), ("patch", "/api/v1/schedules/1"), ("patch", "/api/v1/sources/virustotal"),
               ("patch", "/api/v1/feeds/cisa-kev")]
BAD_BODIES: list[tuple[str, dict[str, str]]] = [
    ("", {"content-type": "application/json"}),
    ("not json", {"content-type": "application/json"}),
    ("{", {"content-type": "application/json"}),
    ("[]", {"content-type": "application/json"}),
    ("null", {"content-type": "application/json"}),
    ('"text"', {"content-type": "application/json"}),
    ('{"a": ' * 200 + "1" + "}" * 200, {"content-type": "application/json"}),
    ("username=a&password=b", {"content-type": "application/x-www-form-urlencoded"}),
    ("\xff\xfe", {"content-type": "application/json"}),
]


def test_every_body_survives_broken_json(admin: Api):
    for method, path in BODY_ROUTES:
        for raw, headers in BAD_BODIES:
            r = admin.client.request(method.upper(), path, content=raw.encode("utf-8", "surrogateescape"),
                                     headers={**headers, **admin.as_("root").headers})
            assert_answered(r, f"{method.upper()} {path} body={raw[:30]!r}")
    still_logged_in(admin, "broken bodies")


FIELD_VALUES = [None, 0, -1, 2**63, 2**70, 1.5, True, [], {}, "", "\x00", "a\x00b", "💀" * 300, "x" * 100_000,
                "'; DROP TABLE users;--", "‮", float("nan")]


def test_every_json_field_survives_every_wrong_type(admin: Api):
    shapes = {
        "/api/v1/auth/login": {"username": "root", "password": "x"},
        "/api/v1/auth/password": {"current_password": "x", "new_password": "y"},
        "/api/v1/expand": {"q": "facaai3.com", "source": "virustotal", "group": "resolutions", "more": False, "limit": 10},
        "/api/v1/batches": {"text": "8.8.8.8", "refresh": False, "label": "x"},
        "/api/v1/hunts": {"text": "DST=8.8.8.8", "label": "x"},
        "/api/v1/admin/users": {"username": "dara", "role": "viewer", "display_name": "", "email": None, "password": None},
    }
    for path, shape in shapes.items():
        for field in shape:
            for value in FIELD_VALUES:
                body = {**shape, field: value}
                try:
                    content = json.dumps(body, allow_nan=True)
                except (TypeError, ValueError):
                    continue
                r = admin.client.post(path, content=content,
                                      headers={"content-type": "application/json", **admin.as_("root").headers})
                assert_answered(r, f"POST {path} {field}={str(value)[:30]!r}")
    for field, values in {"role": FIELD_VALUES, "is_active": FIELD_VALUES, "email": FIELD_VALUES,
                          "display_name": FIELD_VALUES}.items():
        for value in values:
            try:
                content = json.dumps({field: value}, allow_nan=True)
            except (TypeError, ValueError):
                continue
            r = admin.client.patch("/api/v1/admin/users/1", content=content,
                                   headers={"content-type": "application/json", **admin.as_("root").headers})
            assert_answered(r, f"PATCH user {field}={str(value)[:30]!r}")
    still_logged_in(admin, "wrong-type fields")


def test_invalid_utf8_and_raw_bytes_in_the_url_are_answered(admin: Api):
    for raw in ("%ED%A0%80", "%C0%AF", "%FF%FE", "%00", "%E2%80%AE", "%25%00"):
        for path in ("/api/v1/lookup", "/api/v1/entities", "/api/v1/cves", "/api/v1/graph"):
            r = admin.client.get(f"{path}?q={raw}", headers=admin.as_("root").headers)
            assert_answered(r, f"GET {path}?q={raw}")


def test_hostile_login_names_never_crash_and_never_reveal_anything(api: Api):
    api.user("root", "admin")
    first = None
    for name in [*HOSTILE_TEXT, "ROOT", " root ", "root\x00", "r" * 64]:
        r = api.client.post("/api/v1/auth/login", json={"username": name or "x", "password": "wrong-pass-1"})
        assert_answered(r, f"login {name[:30]!r}")
        if r.status_code == 401:
            first = first or r.json()
            assert r.json() == first     # one message for every failure


def test_nothing_hostile_reaches_a_third_party(admin: Api):
    for value in HOSTILE_TEXT:
        if value in ("apt29", "Conti", "hxxps://evil[.]com/a?b=c", "1.2.3.4:443", "http://a.com/" + "p" * 3000,
                     "http://evil.com\\@good.com/", "999.999.999.999"):
            continue      # these are (or may be) real indicators: sending them is the feature
        admin.net.requests.clear()
        admin.as_("root").get("/api/v1/lookup", params={"q": value})
        hosts = {req.url.host for req in admin.net.requests}
        assert not hosts, f"{value[:40]!r} was sent to {hosts}"


# ----------------------------------------------------------------- property-based
FUZZ = settings(max_examples=150, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
ANY_TEXT = st.text(st.characters(codec="utf-8"), max_size=300)
TEXTY = st.one_of(ANY_TEXT, st.sampled_from(HOSTILE_TEXT), st.from_regex(r"[\x00-\x7f]{0,60}", fullmatch=True))


@FUZZ
@given(q=TEXTY, path=st.sampled_from(["/api/v1/reports", "/api/v1/cves", "/api/v1/observables",
                                      "/api/v1/entities", "/api/v1/graph"]))
def test_random_search_text_never_crashes_a_read(admin: Api, q: str, path: str):
    assert_answered(admin.as_("root").get(path, params={"q": q}), f"GET {path}?q={q[:40]!r}")
    assert not admin.net.requests     # a read never calls a source


@FUZZ
@given(text=TEXTY, label=st.one_of(st.none(), ANY_TEXT))
def test_random_batch_text_never_crashes(admin: Api, text: str, label: str | None):
    r = admin.as_("root").post("/api/v1/batches", json={"text": text, "label": label})
    assert_answered(r, f"POST /batches text={text[:40]!r}")
    if r.status_code == 202:
        body = r.json()
        assert body["total"] == body["pending"] + body["duplicates"] + body["invalid"]


@FUZZ
@given(text=TEXTY, label=st.one_of(st.none(), ANY_TEXT))
def test_random_hunt_text_never_crashes_and_never_calls_a_source(admin: Api, text: str, label: str | None):
    r = admin.as_("root").post("/api/v1/hunts", json={"text": text, "label": label})
    assert_answered(r, f"POST /hunts text={text[:40]!r}")
    assert not admin.net.requests     # a hunt is database only
    if r.status_code == 200:
        body = r.json()
        assert body["indicators"] == body["known"] + body["unknown_count"] + body["internal_unknown"]



# ------------------------------------------- Tier 1/2 writes: hostile values stored, then read back
def node_of(api: Api, q: str = "facaai3.com") -> int:
    r = api.as_("root").get("/api/v1/lookup", params={"q": q})
    assert r.status_code == 200, r.text
    return r.json()["casefile"]["node_id"]


def reads_still_work(api: Api, where: str) -> None:
    """What was stored must not break the pages that show it (a 500 there would hide every indicator)."""
    for path, params in (("/api/v1/lookup", {"q": "facaai3.com"}), ("/api/v1/analysis", {"q": "facaai3.com"}),
                         ("/api/v1/export/stix", {"q": "facaai3.com"}), ("/api/v1/export/markdown", {"q": "facaai3.com"}),
                         ("/api/v1/tags", {}),
                         ("/api/v1/analyst/decisions", {}), ("/api/v1/analyst/activity", {}),
                         ("/api/v1/schedules", {}), ("/api/v1/observables", {})):
        r = api.as_("root").get(path, params=params)
        assert r.status_code == 200, f"{where}: GET {path} -> {r.status_code} {r.text[:300]}"


def test_every_new_json_field_survives_every_wrong_type(admin: Api):
    node = node_of(admin)
    admin.user("ana", "analyst")
    shapes = {
        ("post", f"/api/v1/nodes/{node}/verdict"): {"verdict": "benign", "reason": "ours"},
        ("post", f"/api/v1/nodes/{node}/notes"): {"body": "a note"},
        ("post", "/api/v1/schedules"): {"name": "watch", "query": "8.8.8.8", "every_hours": 24, "refresh": False,
                                        "run_now": False, "notify": False},
        ("patch", "/api/v1/sources/otx"): {"enabled": True},
        ("patch", "/api/v1/feeds/cisa-kev"): {"enabled": True},
    }
    for (method, path), shape in shapes.items():
        for field in shape:
            for value in FIELD_VALUES:
                try:
                    content = json.dumps({**shape, field: value}, allow_nan=True)
                except (TypeError, ValueError):
                    continue
                r = admin.client.request(method.upper(), path, content=content,
                                         headers={"content-type": "application/json", **admin.as_("root").headers})
                assert_answered(r, f"{method.upper()} {path} {field}={str(value)[:30]!r}")
    sid = admin.as_("root").post("/api/v1/schedules", json={"name": "w", "query": "8.8.8.8"}).json()["id"]
    for field in ("name", "every_hours", "refresh", "is_active", "notify"):
        for value in FIELD_VALUES:
            try:
                content = json.dumps({field: value}, allow_nan=True)
            except (TypeError, ValueError):
                continue
            r = admin.client.patch(f"/api/v1/schedules/{sid}", content=content,
                                   headers={"content-type": "application/json", **admin.as_("root").headers})
            assert_answered(r, f"PATCH schedule {field}={str(value)[:30]!r}")
    reads_still_work(admin, "after the wrong-type writes")
    still_logged_in(admin, "new wrong-type fields")


def test_hostile_tags_in_the_path_never_crash_and_never_break_a_page(admin: Api):
    from urllib.parse import quote

    node = node_of(admin)
    for tag in [*HOSTILE_TEXT, "Phishing", "PHISHING", "a/b", "a%2Fb", "..", ".", "t" * 51]:
        path = f"/api/v1/nodes/{node}/tags/{quote(tag, safe='')}"
        put = admin.as_("root").put(path)
        assert_answered(put, f"PUT tag {tag[:30]!r}")
        if put.status_code == 200:
            r = admin.as_("root").get("/api/v1/observables", params={"tag": tag[:50]})
            assert_answered(r, f"GET /observables?tag={tag[:30]!r}")
        assert_answered(admin.as_("root").delete(path), f"DELETE tag {tag[:30]!r}")
    reads_still_work(admin, "after hostile tags")


@FUZZ
@given(reason=TEXTY, body=TEXTY, verdict=st.sampled_from(["malicious", "suspicious", "benign", None]))
def test_random_verdicts_and_notes_are_stored_safely_and_read_back(admin: Api, reason: str, body: str,
                                                                    verdict: str | None):
    node = node_of(admin)
    for r in (admin.as_("root").post(f"/api/v1/nodes/{node}/verdict", json={"verdict": verdict, "reason": reason}),
              admin.as_("root").post(f"/api/v1/nodes/{node}/notes", json={"body": body})):
        assert_answered(r, f"POST {r.request.url.path} {reason[:30]!r}/{body[:30]!r}")
    reads_still_work(admin, f"verdict {reason[:30]!r}, note {body[:30]!r}")


@FUZZ
@given(name=TEXTY, query=TEXTY, hours=st.integers(-(2**40), 2**40))
def test_random_schedules_are_refused_or_stored_safely(admin: Api, name: str, query: str, hours: int):
    r = admin.as_("root").post("/api/v1/schedules", json={"name": name, "query": query, "every_hours": hours})
    assert_answered(r, f"POST /schedules {name[:30]!r} {query[:30]!r} {hours}")
    if r.status_code == 201:
        assert 1 <= r.json()["every_hours"] <= 720
        assert_answered(admin.as_("root").get(f"/api/v1/schedules/{r.json()['id']}"), "GET the schedule")
    assert_answered(admin.as_("root").get("/api/v1/schedules"), "GET /schedules")
