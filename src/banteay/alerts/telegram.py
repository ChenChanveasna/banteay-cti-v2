"""The Telegram Bot API, and nothing else: send a message, read the bot's updates (ADR 0028).

Like a source adapter (ADR 0010) this never touches the database and never raises: every call returns
a result with a status, so a Telegram outage can never break a scheduled run.

Facts about the Bot API used here are from its public documentation [doc], not yet recorded against
the real service (no bot token yet):

* every call is `POST https://api.telegram.org/bot<TOKEN>/<method>` and answers
  `{"ok": true, "result": ...}` or `{"ok": false, "error_code": n, "description": "...",
  "parameters": {...}}`;
* `429` carries `parameters.retry_after` (seconds); a group upgraded to a supergroup answers `400`
  with `parameters.migrate_to_chat_id`; a bot removed from the group gets `403`;
* `getUpdates` returns what happened to the bot in the last 24 hours. Asking with `offset` = last
  `update_id` + 1 confirms (forgets) everything before it. A `my_chat_member` update says the bot was
  added to or removed from a chat; it is delivered by default.

**The token is a password and it sits in the URL path.** httpx logs every request URL at INFO, so a
filter on the `httpx` logger blanks the token in those lines, and every error text built here is
scrubbed before it leaves this module.
"""

from __future__ import annotations

import logging
import re
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

log = logging.getLogger(__name__)

API = "https://api.telegram.org"
TIMEOUT_SECONDS = 15.0
MAX_TEXT = 4096                   # Telegram's limit for one message
MAX_RETRY_AFTER = 30              # wait and retry once on 429 only if Telegram asks for <= this
#: `123456789:AA...` - checked before the token goes into a URL, so a stray `/` or `?` cannot change
#: which endpoint is called.
TOKEN_SHAPE = re.compile(r"^\d{3,20}:[A-Za-z0-9_-]{20,100}$")
_TOKEN_IN_TEXT = re.compile(r"bot\d{3,20}:[A-Za-z0-9_-]{20,100}")
GROUP_TYPES = frozenset({"group", "supergroup"})
_IN_CHAT = frozenset({"member", "administrator", "creator"})
_OUT_OF_CHAT = frozenset({"left", "kicked"})


def scrub(text: str, token: str = "") -> str:
    """Remove a bot token from any text (an error message, a URL)."""
    if token:
        text = text.replace(token, "<token>")
    return _TOKEN_IN_TEXT.sub("bot<token>", text)


class _HideToken(logging.Filter):
    """Blanks the token in httpx's "HTTP Request: POST https://api.telegram.org/bot<TOKEN>/..." lines."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(scrub(str(a)) if isinstance(a, str | httpx.URL) else a for a in record.args)
        if isinstance(record.msg, str):
            record.msg = scrub(record.msg)
        return True


_HIDE_TOKEN = _HideToken()
if _HIDE_TOKEN not in logging.getLogger("httpx").filters:
    logging.getLogger("httpx").addFilter(_HIDE_TOKEN)


@dataclass(frozen=True, slots=True)
class SendResult:
    status: str                            # "sent" | "failed"
    reason: str = ""                       # why it failed, for people (token-free)
    message_id: int | None = None
    migrate_to_chat_id: int | None = None  # the group became a supergroup with this id
    chat_gone: bool = False                # 403: the bot is no longer in that chat


@dataclass(frozen=True, slots=True)
class ChatEvent:
    """Something the bot's updates say about a group. present: True = the bot is in it, False = it
    left or was removed. migrate_to: the group became a supergroup with this new id."""

    update_id: int
    chat_id: int
    chat_type: str
    title: str
    present: bool
    migrate_to: int | None = None


def token_problem(token: str) -> str | None:
    if not token:
        return "Telegram is not configured (TELEGRAM_BOT_TOKEN is empty)."
    if not TOKEN_SHAPE.match(token):
        return "TELEGRAM_BOT_TOKEN does not look like a bot token (expected 123456789:ABC...)."
    return None


def _call(client: httpx.Client | None, token: str, method: str, payload: dict[str, Any],
          timeout: float = TIMEOUT_SECONDS) -> tuple[dict[str, Any] | None, str]:
    """(the decoded answer, "") or (None or the answer, why it failed). Never raises."""
    problem = token_problem(token)
    if problem:
        return None, problem
    active = client or httpx.Client(timeout=timeout)
    try:
        response = active.post(f"{API}/bot{token}/{method}", json=payload, timeout=timeout)
    except httpx.TimeoutException:
        return None, f"Telegram did not answer within {timeout:g} s."
    except httpx.HTTPError as exc:
        return None, scrub(f"Could not reach Telegram ({type(exc).__name__}).", token)
    finally:
        if client is None:
            active.close()
    try:
        body = response.json()
    except ValueError:
        return None, f"Telegram answered HTTP {response.status_code} with something that is not JSON."
    if not isinstance(body, dict):
        return None, f"Telegram answered HTTP {response.status_code} with an unexpected shape."
    if body.get("ok") is True:
        return body, ""
    desc = str(body.get("description") or f"HTTP {response.status_code}")[:200]
    return body, scrub(f"Telegram refused: {desc}", token)


def _params(body: dict[str, Any] | None) -> dict[str, Any]:
    p = (body or {}).get("parameters")
    return p if isinstance(p, dict) else {}


INT64_MIN, INT64_MAX = -(2**63), 2**63 - 1


def _int(value: Any) -> int | None:
    """An integer a BIGINT column can hold, else None (fuzz finding F4: 2**63 made every retry of
    discovery fail on the same update)."""
    if isinstance(value, int) and not isinstance(value, bool) and INT64_MIN <= value <= INT64_MAX:
        return value
    return None


def _clean_title(value: Any) -> str:
    """No control or format characters (fuzz finding F7: a NUL byte cannot be stored in PostgreSQL)."""
    if not isinstance(value, str):
        return ""
    return "".join(c for c in value if unicodedata.category(c) not in ("Cc", "Cf"))[:256]


def send_message(client: httpx.Client | None, token: str, chat_id: int, text: str, *,
                 sleep: Callable[[float], None] = time.sleep) -> SendResult:
    """Send one HTML message with link previews off. One retry on 429 if Telegram asks for a short wait."""
    payload = {"chat_id": chat_id, "text": text[:MAX_TEXT], "parse_mode": "HTML",
               "link_preview_options": {"is_disabled": True}}
    for attempt in (1, 2):
        body, error = _call(client, token, "sendMessage", payload)
        if not error and body is not None:
            result = body.get("result")
            message_id = _int(result.get("message_id")) if isinstance(result, dict) else None
            return SendResult("sent", message_id=message_id)
        code = _int((body or {}).get("error_code"))
        params = _params(body)
        wait = _int(params.get("retry_after"))
        if code == 429 and attempt == 1 and wait is not None and 0 <= wait <= MAX_RETRY_AFTER:
            sleep(wait)
            continue
        return SendResult("failed", reason=error, migrate_to_chat_id=_int(params.get("migrate_to_chat_id")),
                          chat_gone=code == 403)
    return SendResult("failed", reason="Telegram kept answering 429 (too many messages).")  # pragma: no cover


def get_updates(client: httpx.Client | None, token: str, offset: int | None = None) -> tuple[list[dict[str, Any]], str]:
    """(updates, "") or ([], why). Short poll (timeout 0): returns at once."""
    payload: dict[str, Any] = {"timeout": 0, "limit": 100, "allowed_updates": ["message", "my_chat_member"]}
    if offset is not None:
        payload["offset"] = offset
    body, error = _call(client, token, "getUpdates", payload)
    if error or body is None:
        return [], error
    result = body.get("result")
    return ([u for u in result if isinstance(u, dict)] if isinstance(result, list) else []), ""


def get_me(client: httpx.Client | None, token: str) -> tuple[dict[str, Any], str]:
    """The bot's own account ({"username": ...}), to check the token works."""
    body, error = _call(client, token, "getMe", {})
    result = (body or {}).get("result")
    return (result if isinstance(result, dict) and not error else {}), error


def chat_events(updates: list[dict[str, Any]]) -> list[ChatEvent]:
    """What the updates say about groups, oldest first. Private chats and channels are ignored: the
    team chat is a group. Anything malformed is skipped, never fatal."""
    out = []
    for u in updates:
        uid = _int(u.get("update_id"))
        if uid is None:
            continue
        member = u.get("my_chat_member")
        message = u.get("message")
        if isinstance(member, dict):
            chat = member.get("chat")
            new = member.get("new_chat_member")
            status = new.get("status") if isinstance(new, dict) else None
            if status == "restricted":        # still in the group unless is_member is false
                status = "member" if new.get("is_member") else "left"  # type: ignore[union-attr]
            present = True if status in _IN_CHAT else False if status in _OUT_OF_CHAT else None
            event = _event(uid, chat, present)
        elif isinstance(message, dict):
            chat = message.get("chat")
            migrate = _int(message.get("migrate_to_chat_id"))
            event = _event(uid, chat, migrate is None, migrate)
        else:
            continue
        if event is not None:
            out.append(event)
    return out


def _event(uid: int, chat: Any, present: bool | None, migrate_to: int | None = None) -> ChatEvent | None:
    if not isinstance(chat, dict) or present is None:
        return None
    chat_id, chat_type = _int(chat.get("id")), chat.get("type")
    if chat_id is None or chat_type not in GROUP_TYPES:
        return None
    return ChatEvent(uid, chat_id, str(chat_type), _clean_title(chat.get("title")), present, migrate_to)
