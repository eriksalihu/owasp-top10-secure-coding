import logging

import pytest

from owasp_top10.a09_logging_failures import LoginAuditor, sanitize, vulnerable_log_login

LOGGER = "owasp_top10.test.a09"


def test_vulnerable_logs_password_and_allows_forged_lines(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger=LOGGER)
    vulnerable_log_login(logging.getLogger(LOGGER), "alice\nINFO login user=admin", "hunter2", False)
    message = caplog.records[0].getMessage()
    assert "hunter2" in message
    assert "\nINFO login user=admin" in message
    assert caplog.records[0].levelno == logging.INFO


def test_sanitize_keeps_values_on_one_line() -> None:
    assert sanitize("alice\nINFO forged\r\t") == "alice\\nINFO forged\\r\\t"
    assert len(sanitize("x" * 500)) == 64


def test_fixed_failures_are_warnings_without_newlines(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger=LOGGER)
    LoginAuditor(logging.getLogger(LOGGER)).record("alice\nINFO forged", "203.0.113.7", success=False)
    record = caplog.records[0]
    assert record.levelno == logging.WARNING
    assert "\n" not in record.getMessage()
    assert "event=auth.failure" in record.getMessage()


def test_fixed_alerts_once_at_threshold(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger=LOGGER)
    auditor = LoginAuditor(logging.getLogger(LOGGER), alert_threshold=3)
    for _ in range(5):
        auditor.record("alice", "203.0.113.7", success=False)
    alerts = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(alerts) == 1
    assert "possible_brute_force" in alerts[0].getMessage()


def test_fixed_success_resets_count_and_logs_info(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger=LOGGER)
    auditor = LoginAuditor(logging.getLogger(LOGGER), alert_threshold=3)
    auditor.record("alice", "203.0.113.7", success=False)
    auditor.record("alice", "203.0.113.7", success=False)
    auditor.record("alice", "203.0.113.7", success=True)
    auditor.record("alice", "203.0.113.7", success=False)
    assert not [r for r in caplog.records if r.levelno == logging.ERROR]
    assert caplog.records[2].levelno == logging.INFO
