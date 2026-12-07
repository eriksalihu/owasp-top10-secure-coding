"""A10:2025 Mishandling of Exceptional Conditions: failing open and leaking error details."""

from __future__ import annotations

import logging
import secrets
import traceback
from collections.abc import Callable, Collection

logger = logging.getLogger(__name__)

RoleLookup = Callable[[str], str]


def vulnerable_can_access(user: str, allowed_roles: Collection[str], lookup_role: RoleLookup) -> bool:
    """VULNERABLE: if the role service fails, everyone is let in ("fail open")."""
    try:
        return lookup_role(user) in allowed_roles
    except Exception:  # noqa: BLE001
        return True


def fixed_can_access(user: str, allowed_roles: Collection[str], lookup_role: RoleLookup) -> bool:
    """Deny access when the decision cannot be made ("fail closed"), and log why."""
    try:
        return lookup_role(user) in allowed_roles
    except Exception:
        logger.exception("role lookup failed for user=%r, denying access", user)
        return False


def vulnerable_error_response(exc: BaseException) -> dict[str, object]:
    """VULNERABLE: sends the exception and full stack trace to the client."""
    return {"error": repr(exc), "trace": traceback.format_exception(exc)}


def fixed_error_response(exc: BaseException) -> dict[str, object]:
    """Log the details on the server and give the client only a generic message and an id."""
    error_id = secrets.token_hex(8)
    logger.error("error_id=%s unhandled exception", error_id, exc_info=exc)
    return {"error": "Internal server error", "error_id": error_id}


def _broken_lookup(user: str) -> str:
    raise TimeoutError("role service did not answer within 2s (db=10.0.0.5:5432)")


def demo() -> list[str]:
    """Simulate a role service outage and an internal error."""
    granted_vulnerable = vulnerable_can_access("mallory", {"admin"}, _broken_lookup)
    granted_fixed = fixed_can_access("mallory", {"admin"}, _broken_lookup)
    lines = [
        f"vulnerable: role service down -> access granted: {granted_vulnerable}",
        f"fixed:      role service down -> access granted: {granted_fixed}",
    ]
    try:
        _broken_lookup("x")
    except TimeoutError as exc:
        leaked = vulnerable_error_response(exc)["error"]
        safe = fixed_error_response(exc)
    lines.append(f"vulnerable: error response -> {leaked}")
    lines.append(f"fixed:      error response -> {safe}")
    return lines
