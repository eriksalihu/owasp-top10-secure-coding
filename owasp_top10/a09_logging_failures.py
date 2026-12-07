"""A09:2025 Security Logging and Alerting Failures: leaky, forgeable logs and no alerts."""

from __future__ import annotations

import io
import logging
from collections import defaultdict


def vulnerable_log_login(logger: logging.Logger, username: str, password: str, success: bool) -> None:
    """VULNERABLE login logging.

    - The password ends up in the log file.
    - A newline in the username forges extra log lines.
    - Failures are logged at the same level as successes, so nothing stands out.
    """
    logger.info("login user=%s password=%s success=%s", username, password, success)


def sanitize(value: str, limit: int = 64) -> str:
    """Escape CR/LF and other control characters and truncate, so a value stays on one line."""
    cleaned = "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in value)
    return cleaned[:limit]


class LoginAuditor:
    """Log logins without secrets, and raise an alert when one source fails too often.

    The password is not even a parameter, so it cannot be logged by mistake.
    """

    def __init__(self, logger: logging.Logger, alert_threshold: int = 5) -> None:
        self._logger = logger
        self._threshold = alert_threshold
        self._failures: defaultdict[str, int] = defaultdict(int)

    def record(self, username: str, source_ip: str, success: bool) -> None:
        user, ip = sanitize(username), sanitize(source_ip)
        if success:
            self._failures.pop(ip, None)
            self._logger.info("event=auth.success user=%s ip=%s", user, ip)
            return
        self._failures[ip] += 1
        self._logger.warning("event=auth.failure user=%s ip=%s count=%d", user, ip, self._failures[ip])
        if self._failures[ip] == self._threshold:
            self._logger.error("event=auth.alert reason=possible_brute_force ip=%s failures=%d", ip, self._threshold)


def demo() -> list[str]:
    """Log a forged username with the vulnerable version, then a burst of failures with the fixed one."""
    stream = io.StringIO()
    logger = logging.getLogger("owasp_top10.demo.a09")
    logger.propagate = False
    logger.setLevel(logging.INFO)
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    logger.addHandler(handler)
    try:
        vulnerable_log_login(logger, "alice success=True\nINFO login user=admin", "hunter2", False)
        auditor = LoginAuditor(logger, alert_threshold=3)
        for _ in range(3):
            auditor.record("alice\nINFO forged", "203.0.113.7", success=False)
    finally:
        logger.removeHandler(handler)
    return ["log output:"] + [f"  {line}" for line in stream.getvalue().splitlines()]
