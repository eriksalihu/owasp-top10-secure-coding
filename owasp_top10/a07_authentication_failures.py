"""A07:2025 Authentication Failures: guessable session ids, session fixation and no expiry."""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable


class VulnerableSessionStore:
    """VULNERABLE session handling.

    - Session ids are a counter, so the next user's id is easy to guess.
    - ``login`` keeps a session id supplied by the client (session fixation).
    - Sessions never expire.
    """

    def __init__(self) -> None:
        self._next_id = 1000
        self._sessions: dict[str, str] = {}

    def login(self, username: str, session_id: str | None = None) -> str:
        if session_id is None:
            self._next_id += 1
            session_id = str(self._next_id)
        self._sessions[session_id] = username
        return session_id

    def get_user(self, session_id: str) -> str | None:
        return self._sessions.get(session_id)


class FixedSessionStore:
    """Session handling that resists guessing, fixation and replay of old sessions.

    - Ids come from ``secrets.token_urlsafe`` (256 bits).
    - Every login creates a new id; anything the client sent is ignored.
    - Sessions expire after ``ttl_seconds``, and logout deletes them.
    """

    def __init__(self, ttl_seconds: float = 1800, clock: Callable[[], float] = time.monotonic) -> None:
        self._ttl = ttl_seconds
        self._clock = clock
        self._sessions: dict[str, tuple[str, float]] = {}

    def login(self, username: str, session_id: str | None = None) -> str:
        if session_id is not None:
            self._sessions.pop(session_id, None)
        new_id = secrets.token_urlsafe(32)
        self._sessions[new_id] = (username, self._clock() + self._ttl)
        return new_id

    def get_user(self, session_id: str) -> str | None:
        entry = self._sessions.get(session_id)
        if entry is None:
            return None
        username, expires_at = entry
        if self._clock() >= expires_at:
            del self._sessions[session_id]
            return None
        return username

    def logout(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)


def demo() -> list[str]:
    """Guess the next session id, and plant a session id before the victim logs in."""
    lines = []
    store = VulnerableSessionStore()
    attacker_id = store.login("mallory")
    store.login("alice")
    guessed = str(int(attacker_id) + 1)
    lines.append(f"vulnerable: attacker has id {attacker_id}, guesses {guessed} -> user {store.get_user(guessed)!r}")
    store.login("alice", session_id="planted-by-attacker")
    lines.append(f"vulnerable: planted id 'planted-by-attacker' -> user {store.get_user('planted-by-attacker')!r}")
    fixed = FixedSessionStore()
    fixed.login("alice", session_id="planted-by-attacker")
    lines.append(f"fixed:      planted id 'planted-by-attacker' -> user {fixed.get_user('planted-by-attacker')!r}")
    return lines
