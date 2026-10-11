"""The Telegram groups the alert bot is in (migration 012, ADR 0028). Written here and nowhere else.

Nobody types a chat id. The bot's updates say which groups it joined or left (`ChatEvent`), and
`record_chat_event` keeps this table in step:

Takes plain values (layer 2 never imports the alerts package): what one Telegram update said.

* the first group the bot is in becomes the team chat (`active`);
* any other group is a `candidate`: it never takes over on its own. Somebody outside the team could
  add the bot to their group; if that silently became the team chat, alerts would go to them.
  An admin promotes a candidate with `use_chat` (CLI `banteay alert use`, API).
* a group the bot left is `left` (kept for history). If the team chat is left and exactly one
  candidate remains, it is NOT promoted automatically either, for the same reason.
* a group upgraded to a supergroup gets a new id; the new id inherits the old one's state.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.models import AlertChat


class AlertChatError(ValueError):
    """A request about chats that cannot be done; the message is for the person asking."""


def active_chat(session: Session) -> AlertChat | None:
    return session.scalars(select(AlertChat).where(AlertChat.state == "active")).first()


def list_chats(session: Session) -> list[AlertChat]:
    order = {"active": 0, "candidate": 1, "left": 2}
    return sorted(session.scalars(select(AlertChat)), key=lambda c: (order.get(c.state, 3), -c.last_seen.timestamp()))


def _join_state(session: Session) -> str:
    return "candidate" if active_chat(session) is not None else "active"


def record_chat_event(session: Session, chat_id: int, *, chat_type: str, title: str, present: bool,
                      migrate_to: int | None = None, now: dt.datetime) -> str | None:
    """Apply what one update said about a group (present: the bot is in it; migrate_to: it became a
    supergroup with that id). Returns what changed in words (for logs and the CLI), or None."""
    if migrate_to is not None:
        return _migrate(session, chat_id, migrate_to, now=now)
    row = session.get(AlertChat, chat_id)
    if not present:
        if row is None or row.state == "left":
            return None
        row.state, row.last_seen = "left", now
        session.flush()
        return f"left {row.title or row.chat_id}"
    if row is None:
        row = AlertChat(chat_id=chat_id, title=title, chat_type=chat_type,
                        state=_join_state(session), first_seen=now, last_seen=now)
        session.add(row)
        session.flush()
        return f"joined {row.title or row.chat_id} ({row.state})"
    row.last_seen, row.chat_type = now, chat_type
    if title:
        row.title = title
    if row.state == "left":
        row.state = _join_state(session)
        session.flush()
        return f"re-joined {row.title or row.chat_id} ({row.state})"
    session.flush()
    return None


def _migrate(session: Session, chat_id: int, new_id: int, *, now: dt.datetime) -> str | None:
    old = session.get(AlertChat, chat_id)
    if old is None or old.state == "left" or session.get(AlertChat, new_id) is not None:
        return None
    state = old.state
    old.state, old.last_seen = "left", now
    session.flush()                       # free the one-active slot before the new id takes it
    session.add(AlertChat(chat_id=new_id, title=old.title, chat_type="supergroup", state=state,
                          first_seen=now, last_seen=now))
    session.flush()
    return f"{old.title or old.chat_id} became a supergroup ({new_id}, {state})"


def use_chat(session: Session, chat_id: int, *, now: dt.datetime) -> AlertChat:
    """An admin makes this group the team chat; the previous one becomes a candidate."""
    row = session.get(AlertChat, chat_id)
    if row is None:
        raise AlertChatError(f"The bot has not seen chat {chat_id}. Add it to the group, then run discovery.")
    if row.state == "left":
        raise AlertChatError(f"The bot is no longer in {row.title or chat_id}. Add it back first.")
    current = active_chat(session)
    if current is not None and current.chat_id != chat_id:
        current.state = "candidate"
        session.flush()
    row.state, row.last_seen = "active", now
    session.flush()
    return row


def chat_gone(session: Session, chat_id: int, *, now: dt.datetime) -> None:
    """Telegram said the bot is not in this chat any more (403 on send)."""
    row = session.get(AlertChat, chat_id)
    if row is not None and row.state != "left":
        row.state, row.last_seen = "left", now
        session.flush()


def chat_moved(session: Session, chat_id: int, new_id: int, *, now: dt.datetime) -> AlertChat | None:
    """Telegram said the group is now a supergroup with `new_id` (400 on send)."""
    _migrate(session, chat_id, new_id, now=now)
    return session.get(AlertChat, new_id)
