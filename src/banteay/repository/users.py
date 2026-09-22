"""Accounts, the audit log and search history (migrations 006, 007) - the only code that writes them.

Password hashing is not here: this layer stores the hash it is given and never sees a password.
Hashing, tokens and the role -> permission table live in `banteay.api.security`, the one place
that decides who may do what.

Two rules this module enforces because the database alone cannot:
  * there is always at least one active admin - demoting or disabling the last one is refused,
    otherwise nobody could ever create or re-enable an account again (short of SQL by hand);
  * anything that changes what an account may do (role, disabled, new password) bumps
    `token_version`, which revokes every access token issued before the change.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from ..db.jsonsafe import clean_text, json_safe
from ..db.models import AuditLog, SearchHistory, User

UTC = dt.UTC

ROLES = ("admin", "analyst", "viewer")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}$")


class UserError(ValueError):
    """An account change that cannot be made, with the reason to show the caller. `conflict` is
    true when the request is well-formed but clashes with what exists (a taken name, the last admin)."""

    def __init__(self, message: str, *, conflict: bool = False) -> None:
        super().__init__(message)
        self.conflict = conflict


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def normalise_username(username: str) -> str:
    return (username or "").strip().lower()


def _check_fields(*, username: str | None = None, role: str | None = None, email: str | None = None,
                  display_name: str | None = None) -> None:
    if username is not None and not USERNAME_RE.fullmatch(username):
        raise UserError("the username must be 3-32 characters: letters, digits, '.', '_' or '-', "
                        "starting with a letter or digit")
    if role is not None and role not in ROLES:
        raise UserError(f"the role must be one of {', '.join(ROLES)}")
    if email is not None and (len(email) > 254 or not _EMAIL_RE.fullmatch(email)):
        raise UserError("that is not an email address")
    if display_name is not None and len(display_name) > 100:
        raise UserError("the display name is limited to 100 characters")


def get_user(session: Session, user_id: int) -> User | None:
    return session.get(User, user_id)


def user_by_username(session: Session, username: str) -> User | None:
    return session.scalar(select(User).where(User.username == normalise_username(username)))


def list_users(session: Session) -> list[User]:
    return list(session.scalars(select(User).order_by(User.username)))


def create_user(session: Session, *, username: str, role: str, password_hash: str,
                display_name: str = "", email: str | None = None,
                must_change_password: bool = True) -> User:
    """A new account. `must_change_password` is true for any account an admin creates: the
    password travelled to its owner some way outside this system, so it is not a secret any more."""
    username = normalise_username(username)
    email = (email or "").strip() or None
    display_name = clean_text(display_name.strip())
    _check_fields(username=username, role=role, email=email, display_name=display_name)
    if user_by_username(session, username) is not None:
        raise UserError(f"the username {username!r} is taken", conflict=True)
    if email and session.scalar(select(User.id).where(func.lower(User.email) == email.lower())):
        raise UserError("that email address belongs to another account", conflict=True)
    user = User(username=username, role=role, password_hash=password_hash, display_name=display_name,
                email=email, must_change_password=must_change_password)
    session.add(user)
    session.flush()
    return user


def _active_admins(session: Session, *, lock: bool = False) -> list[int]:
    query = select(User.id).where(User.role == "admin", User.is_active.is_(True))
    return list(session.scalars(query.with_for_update() if lock else query))


def update_user(session: Session, user: User, *, role: str | None = None, is_active: bool | None = None,
                display_name: str | None = None, email: str | None = None) -> list[str]:
    """Change an account; None leaves a field as it is, and email "" removes the address.
    Returns the names of the fields that changed. Refuses to leave the system with no active admin."""
    if display_name is not None:
        display_name = clean_text(display_name.strip())
    if email is not None:
        email = email.strip()
    _check_fields(role=role, display_name=display_name, email=email or None)
    loses_admin = user.role == "admin" and user.is_active and (
        (role is not None and role != "admin") or is_active is False)
    if loses_admin and _active_admins(session, lock=True) == [user.id]:
        raise UserError("this is the last active admin; make another account an admin first", conflict=True)
    if email and session.scalar(select(User.id).where(func.lower(User.email) == email.lower(), User.id != user.id)):
        raise UserError("that email address belongs to another account", conflict=True)

    changed: list[str] = []
    for name, value in (("role", role), ("is_active", is_active), ("display_name", display_name)):
        if value is not None and getattr(user, name) != value:
            setattr(user, name, value)
            changed.append(name)
    if email is not None and (email or None) != user.email:   # "" removes the address
        user.email = email or None
        changed.append("email")
    if {"role", "is_active"} & set(changed):
        user.token_version += 1          # what the old tokens allowed is no longer true
    if is_active is True and "is_active" in changed:
        user.failed_logins, user.locked_until = 0, None
    if changed:
        user.updated_at = _now()
        session.flush()
    return changed


def set_password(session: Session, user: User, password_hash: str, *, must_change: bool,
                 now: dt.datetime | None = None) -> None:
    """A new password. Revokes every token issued so far and clears any lockout.
    `must_change=True` when an admin resets it (the admin knows it); False when the owner chose it."""
    now = now or _now()
    user.password_hash = password_hash
    user.must_change_password = must_change
    user.token_version += 1
    user.failed_logins, user.locked_until = 0, None
    user.password_changed_at = user.updated_at = now
    session.flush()


def record_login_failure(session: Session, user: User, *, now: dt.datetime, max_failures: int,
                         lock_seconds: int) -> bool:
    """Count a wrong password; lock the account after `max_failures` in a row. Returns whether
    this failure locked it. Atomic, so two parallel guesses cannot both slip under the limit."""
    failures = session.execute(
        update(User).where(User.id == user.id).values(failed_logins=User.failed_logins + 1)
        .returning(User.failed_logins)).scalar_one()
    session.refresh(user)
    if failures >= max_failures:
        user.locked_until = now + dt.timedelta(seconds=lock_seconds)
        user.failed_logins = 0
        session.flush()
        return True
    return False


def record_login_success(session: Session, user: User, *, now: dt.datetime) -> None:
    user.failed_logins, user.locked_until, user.last_login_at = 0, None, now
    session.flush()


def delete_user(session: Session, user: User) -> None:
    """Remove an account. Its audit entries stay (user_id becomes NULL, the username is kept)."""
    if user.role == "admin" and user.is_active and _active_admins(session, lock=True) == [user.id]:
        raise UserError("this is the last active admin; make another account an admin first", conflict=True)
    session.delete(user)
    session.flush()


# ------------------------------------------------------------------- audit
def record_audit(session: Session, *, action: str, user_id: int | None = None, username: str = "",
                 target: str = "", outcome: str = "ok", client_ip: str | None = None,
                 detail: dict[str, Any] | None = None, at: dt.datetime | None = None) -> AuditLog:
    """Append one audit entry. An address that does not parse is stored as NULL, never guessed."""
    try:
        ip = str(ipaddress.ip_address(client_ip)) if client_ip else None
    except ValueError:
        ip = None
    entry = AuditLog(action=action, user_id=user_id, username=clean_text(username)[:64],
                     target=clean_text(target)[:512], outcome=outcome, client_ip=ip,
                     detail=json_safe(detail or {}))
    if at is not None:
        entry.at = at
    session.add(entry)
    session.flush()
    return entry


def audit_entries(session: Session, *, limit: int = 100, offset: int = 0, user_id: int | None = None,
                  action: str | None = None) -> list[AuditLog]:
    query = select(AuditLog)
    if user_id is not None:
        query = query.where(AuditLog.user_id == user_id)
    if action:
        query = query.where(AuditLog.action == action)
    return list(session.scalars(query.order_by(AuditLog.at.desc(), AuditLog.id.desc()).limit(limit).offset(offset)))


# ----------------------------------------------------------------- search history
def record_search(session: Session, *, user_id: int, query: str, lookup_key: str | None, status: str,
                  verdict: str | None) -> None:
    session.add(SearchHistory(user_id=user_id, query=clean_text(query)[:4096], lookup_key=lookup_key,
                              status=status, verdict=verdict))
    session.flush()


def search_history(session: Session, user_id: int, *, limit: int = 50, offset: int = 0) -> list[SearchHistory]:
    return list(session.scalars(select(SearchHistory).where(SearchHistory.user_id == user_id)
                                .order_by(SearchHistory.at.desc(), SearchHistory.id.desc()).limit(limit).offset(offset)))
