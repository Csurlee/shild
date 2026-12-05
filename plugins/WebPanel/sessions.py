"""Server-side login sessions for WebPanel. No supybot import --
unit-testable with plain pytest.

A session lives only in this process: a bot restart or `@reload WebPanel`
ends them all. The store keeps a SHA-256 of each token, never the token
itself, and ties every session to the credentials it was created with, so
changing the panel password ends the sessions made with the old one.

The panel is plain HTTP (see auth.py), so the cookie has no Secure flag
and a LAN eavesdropper can read it, as they could the password.
"""
from __future__ import annotations

import base64
import hashlib
import os
import threading
import time
from dataclasses import dataclass
from typing import Optional

COOKIE_NAME = "shildpanel"
_COOKIE_ATTRS = "Path=/panel; HttpOnly; SameSite=Strict"
_MAX_COOKIE_HEADER_LEN = 8192


def fingerprint(username: str, password_hash: str) -> str:
    return hashlib.sha256(
        f"{username}\0{password_hash}".encode("utf-8")).hexdigest()


def token_from_cookie(header: Optional[str]) -> Optional[str]:
    """The panel's session token out of a Cookie header, or None."""
    if not header or len(header) > _MAX_COOKIE_HEADER_LEN:
        return None
    for part in header.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name == COOKIE_NAME and value:
            return value
    return None


def set_cookie(token: str) -> str:
    return f"{COOKIE_NAME}={token}; {_COOKIE_ATTRS}"


def clear_cookie() -> str:
    return f"{COOKIE_NAME}=; Max-Age=0; {_COOKIE_ATTRS}"


@dataclass
class _Session:
    username: str
    fingerprint: str
    created: float
    last_used: float


class SessionStore:
    def __init__(self, idle_secs: float, max_secs: float, max_sessions: int = 32):
        self._idle = idle_secs
        self._max = max_secs
        self._max_sessions = max_sessions
        self._sessions: dict[str, _Session] = {}
        # One bound address means one HTTP thread, two means two.
        self._lock = threading.Lock()

    @staticmethod
    def _key(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _expired(self, session: _Session, now: float) -> bool:
        return (now - session.last_used >= self._idle
                or now - session.created >= self._max)

    def create(self, username: str, creds: str, now: Optional[float] = None) -> str:
        now = time.time() if now is None else now
        token = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
        with self._lock:
            for key in [k for k, s in self._sessions.items() if self._expired(s, now)]:
                del self._sessions[key]
            while len(self._sessions) >= self._max_sessions:
                del self._sessions[min(
                    self._sessions, key=lambda k: self._sessions[k].last_used)]
            self._sessions[self._key(token)] = _Session(username, creds, now, now)
        return token

    def lookup(self, token: Optional[str], creds: str,
               now: Optional[float] = None) -> Optional[str]:
        """The username if `token` is a live session made with the current
        credentials (and marks it used), else None."""
        if not token:
            return None
        now = time.time() if now is None else now
        key = self._key(token)
        with self._lock:
            session = self._sessions.get(key)
            if session is None:
                return None
            if self._expired(session, now) or session.fingerprint != creds:
                del self._sessions[key]
                return None
            session.last_used = now
            return session.username

    def destroy(self, token: Optional[str]) -> None:
        if token:
            with self._lock:
                self._sessions.pop(self._key(token), None)
