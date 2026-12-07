"""A08:2025 Software or Data Integrity Failures: insecure deserialization of a cookie."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import pickle  # nosec B403
from typing import Any


class IntegrityError(Exception):
    """Raised when signed data was changed or is malformed."""


def vulnerable_dump_preferences(prefs: dict[str, Any]) -> str:
    """Serialise preferences with pickle (used by the vulnerable version)."""
    return base64.b64encode(pickle.dumps(prefs)).decode()


def vulnerable_load_preferences(cookie: str) -> dict[str, Any]:
    """VULNERABLE: unpickles a value the client controls.

    Unpickling can call any importable function, so a crafted cookie runs the
    attacker's code on the server.
    """
    # Intentionally vulnerable.
    return pickle.loads(base64.b64decode(cookie))  # noqa: S301  # nosec B301


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def fixed_dump_preferences(prefs: dict[str, Any], key: bytes) -> str:
    """Serialise as JSON (data only, no code) and sign it with HMAC-SHA256."""
    payload = _b64(json.dumps(prefs, separators=(",", ":"), sort_keys=True).encode())
    signature = _b64(hmac.new(key, payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{signature}"


def fixed_load_preferences(cookie: str, key: bytes) -> dict[str, Any]:
    """Check the signature in constant time before parsing, and accept only a JSON object."""
    try:
        payload, signature = cookie.split(".")
    except ValueError as exc:
        raise IntegrityError("malformed cookie") from exc
    expected = _b64(hmac.new(key, payload.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(signature, expected):
        raise IntegrityError("signature mismatch")
    data = json.loads(_unb64(payload))
    if not isinstance(data, dict):
        raise IntegrityError("cookie is not an object")
    return data


EXPLOIT_LOG: list[str] = []


def record_exploit(message: str) -> None:
    """Harmless stand-in for attacker code: it only records that it was called."""
    EXPLOIT_LOG.append(message)


class Exploit:
    """A pickle payload that calls ``record_exploit`` while it is being loaded."""

    def __reduce__(self) -> tuple[Any, tuple[str]]:
        return (record_exploit, ("code ran during unpickling",))


def demo() -> list[str]:
    """Send a crafted cookie to both versions."""
    lines = []
    evil = base64.b64encode(pickle.dumps(Exploit())).decode()
    EXPLOIT_LOG.clear()
    vulnerable_load_preferences(evil)
    lines.append(f"vulnerable: crafted cookie -> attacker-chosen function ran: {EXPLOIT_LOG}")
    key = b"demo-key-only-not-secret"
    good = fixed_dump_preferences({"theme": "dark"}, key)
    lines.append(f"fixed:      signed cookie loads -> {fixed_load_preferences(good, key)}")
    try:
        fixed_load_preferences(evil, key)
    except IntegrityError as exc:
        lines.append(f"fixed:      crafted cookie -> IntegrityError: {exc}")
    return lines
