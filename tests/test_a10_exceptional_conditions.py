import logging

import pytest

from owasp_top10.a10_exceptional_conditions import (
    fixed_can_access,
    fixed_error_response,
    vulnerable_can_access,
    vulnerable_error_response,
)


def admin_lookup(user: str) -> str:
    return "admin" if user == "root" else "user"


def broken_lookup(user: str) -> str:
    raise TimeoutError("role service did not answer (db=10.0.0.5:5432)")


def test_both_versions_agree_when_service_works() -> None:
    for check in (vulnerable_can_access, fixed_can_access):
        assert check("root", {"admin"}, admin_lookup) is True
        assert check("alice", {"admin"}, admin_lookup) is False


def test_vulnerable_fails_open() -> None:
    assert vulnerable_can_access("mallory", {"admin"}, broken_lookup) is True


def test_fixed_fails_closed_and_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.ERROR)
    assert fixed_can_access("mallory", {"admin"}, broken_lookup) is False
    assert "denying access" in caplog.text


def test_vulnerable_error_leaks_internals() -> None:
    response = vulnerable_error_response(TimeoutError("db=10.0.0.5:5432"))
    assert "10.0.0.5" in str(response)


def test_fixed_error_is_generic_and_logged(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.ERROR)
    response = fixed_error_response(TimeoutError("db=10.0.0.5:5432"))
    assert response["error"] == "Internal server error"
    assert "10.0.0.5" not in str(response)
    assert f"error_id={response['error_id']}" in caplog.text
