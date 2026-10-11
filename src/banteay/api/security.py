"""Passwords, access tokens and who may do what (ADR 0017).

Everything the API enforces about access is decided here and nowhere else. The UI may hide a
button a role cannot use, but that is cosmetic: every route declares the permission it needs and
the check runs on the server (invariant 13).

Roles are fixed in code, not rows in a table. Three roles cover the product:

    viewer   read what is already in the database - never spends a source's quota
    analyst  + look indicators up at the sources, Refresh, expand the graph, run batches,
               give an indicator a verdict, write notes and tags
    admin    + manage accounts, run the feeds, read the audit log, Telegram alerts (ADR 0028)

Tokens are short-lived signed JWTs (HS256) carrying the user id and the account's
`token_version`. Every request re-reads the account, so a disabled account, a new role or a new
password takes effect on the very next request - bumping `token_version` revokes old tokens.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import logging
import secrets
from dataclasses import dataclass
from typing import Any

import bcrypt
import jwt

UTC = dt.UTC
log = logging.getLogger(__name__)

PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"intel:read"}),
    "analyst": frozenset({"intel:read", "lookup:fetch", "graph:expand", "batch:write", "schedule:write",
                          "annotation:write"}),
    "admin": frozenset({"intel:read", "lookup:fetch", "graph:expand", "batch:write", "schedule:write", "annotation:write",
                        "feed:run", "source:admin", "user:admin", "audit:read", "alert:admin"}),
}
ALL_PERMISSIONS = frozenset().union(*PERMISSIONS.values())

#: bcrypt work factor: 12 is ~0.25 s per hash on this machine. Tests lower it (never production).
BCRYPT_ROUNDS = 12
MIN_PASSWORD = 10
MAX_PASSWORD = 256
_ALGORITHM = "HS256"


# ------------------------------------------------------------------ passwords
def _prehash(password: str) -> bytes:
    """bcrypt silently ignores everything after byte 72; a SHA-256 pre-hash (base64, 44 bytes)
    makes every byte of a long password count."""
    return base64.b64encode(hashlib.sha256(password.encode("utf-8")).digest())


def hash_password(password: str, *, rounds: int | None = None) -> str:
    return bcrypt.hashpw(_prehash(password), bcrypt.gensalt(rounds=rounds or BCRYPT_ROUNDS)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(_prehash(password), password_hash.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        return False


#: Checked against when the username does not exist, so a wrong username takes as long as a
#: wrong password and the response time does not reveal which accounts exist.
_DUMMY_HASH: list[str] = []


def burn_verify(password: str) -> None:
    if not _DUMMY_HASH:   # made on first use, not at import (bcrypt is deliberately slow)
        _DUMMY_HASH.append(hash_password(secrets.token_urlsafe(16)))
    verify_password(password, _DUMMY_HASH[0])


def password_problems(password: str, *, username: str = "") -> list[str]:
    """What is wrong with a new password, in words for the person choosing it."""
    problems = []
    if len(password) < MIN_PASSWORD:
        problems.append(f"it must be at least {MIN_PASSWORD} characters")
    if len(password) > MAX_PASSWORD:
        problems.append(f"it must be at most {MAX_PASSWORD} characters")
    if not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        problems.append("it must contain a letter and a digit")
    if username and username.lower() in password.lower():
        problems.append("it must not contain the username")
    return problems


# --------------------------------------------------------------------- tokens
class TokenError(ValueError):
    """The token is missing, malformed, expired or signed with another key."""


@dataclass(frozen=True, slots=True)
class TokenSigner:
    key: str
    minutes: int

    @classmethod
    def from_settings(cls, key: str, minutes: int) -> TokenSigner:
        if not key:
            log.warning("BANTEAY_SECRET_KEY is not set: using a random key; every restart logs everyone out")
            key = secrets.token_urlsafe(48)
        elif len(key) < 32:
            raise ValueError("BANTEAY_SECRET_KEY must be at least 32 characters")
        return cls(key, minutes)

    def issue(self, user_id: int, token_version: int, *, now: dt.datetime | None = None) -> tuple[str, int]:
        now = now or dt.datetime.now(UTC)
        expires_in = self.minutes * 60
        claims = {"sub": str(user_id), "ver": token_version, "iat": int(now.timestamp()),
                  "exp": int(now.timestamp()) + expires_in}
        return jwt.encode(claims, self.key, algorithm=_ALGORITHM), expires_in

    def read(self, token: str) -> tuple[int, int]:
        """(user id, token version). Tests make an expired token with `issue(now=<the past>)`."""
        try:
            claims: dict[str, Any] = jwt.decode(token, self.key, algorithms=[_ALGORITHM],
                                                options={"require": ["sub", "exp", "iat"]})
            return int(claims["sub"]), int(claims.get("ver", -1))
        except (jwt.PyJWTError, ValueError, TypeError, KeyError) as exc:
            raise TokenError(str(exc)) from None


# ---------------------------------------------------------------- the caller
@dataclass(frozen=True, slots=True)
class CurrentUser:
    """The authenticated caller, as plain data. Built on the request's own thread from a short
    read, so no ORM object (or Session) is handed between threads (ADR 0002)."""

    id: int
    username: str
    role: str
    must_change_password: bool

    @property
    def permissions(self) -> frozenset[str]:
        return PERMISSIONS.get(self.role, frozenset())

    def can(self, permission: str) -> bool:
        return permission in self.permissions
