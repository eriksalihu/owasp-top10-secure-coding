"""A06:2025 Insecure Design: a login flow with no protection against password guessing."""

from __future__ import annotations

import time
from collections.abc import Callable

CheckCredentials = Callable[[str, str], bool]


class TooManyAttempts(Exception):
    """Raised when an account is temporarily locked after repeated failures."""


class VulnerableLogin:
    """VULNERABLE: allows unlimited attempts, so an attacker can try a whole password list."""

    def __init__(self, check_credentials: CheckCredentials) -> None:
        self._check = check_credentials

    def login(self, username: str, password: str) -> bool:
        return self._check(username, password)


class ThrottledLogin:
    """Lock an account for ``lockout_seconds`` after ``max_failures`` failed attempts.

    While locked, the password is not checked at all, so the attacker learns
    nothing from further guesses. A successful login clears the counter.
    """

    def __init__(
        self,
        check_credentials: CheckCredentials,
        max_failures: int = 5,
        lockout_seconds: float = 900,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._check = check_credentials
        self._max_failures = max_failures
        self._lockout_seconds = lockout_seconds
        self._clock = clock
        self._failures: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}

    def login(self, username: str, password: str) -> bool:
        now = self._clock()
        if self._locked_until.get(username, 0.0) > now:
            raise TooManyAttempts(f"account {username!r} is locked, try again later")
        if self._check(username, password):
            self._failures.pop(username, None)
            self._locked_until.pop(username, None)
            return True
        failures = self._failures.get(username, 0) + 1
        self._failures[username] = failures
        if failures >= self._max_failures:
            self._locked_until[username] = now + self._lockout_seconds
            self._failures[username] = 0
        return False


def _demo_check(username: str, password: str) -> bool:
    return (username, password) == ("alice", "guess-29")


def demo() -> list[str]:
    """Try 50 guesses, with the right one at position 30, against both versions."""
    guesses = [f"guess-{i}" for i in range(50)]
    lines = []
    vulnerable = VulnerableLogin(_demo_check)
    found = next((i for i, g in enumerate(guesses, 1) if vulnerable.login("alice", g)), None)
    lines.append(f"vulnerable: password found after {found} guesses")
    throttled = ThrottledLogin(_demo_check, max_failures=5)
    tried = 0
    try:
        for guess in guesses:
            tried += 1
            if throttled.login("alice", guess):
                break
    except TooManyAttempts as exc:
        lines.append(f"fixed:      locked after {tried - 1} wrong guesses -> TooManyAttempts: {exc}")
    return lines
