import pytest

from owasp_top10.a05_injection import (
    create_demo_db,
    fixed_find_user,
    fixed_ping,
    vulnerable_find_user,
    vulnerable_ping,
)

SQLI = "' OR '1'='1"


def test_vulnerable_sql_injection_returns_every_user() -> None:
    rows = vulnerable_find_user(create_demo_db(), SQLI)
    assert {row[1] for row in rows} == {"alice", "admin"}


def test_fixed_finds_real_user() -> None:
    assert fixed_find_user(create_demo_db(), "alice") == [(1, "alice", "user")]


@pytest.mark.parametrize("payload", [SQLI, "alice' --", "x'; DROP TABLE users; --"])
def test_fixed_treats_payload_as_data(payload: str) -> None:
    conn = create_demo_db()
    assert fixed_find_user(conn, payload) == []
    assert conn.execute("SELECT COUNT(*) FROM users").fetchone() == (2,)


def test_vulnerable_command_injection_runs_second_command() -> None:
    assert vulnerable_ping("example.com; echo INJECTED").splitlines() == ["pinging example.com", "INJECTED"]


def test_fixed_ping_accepts_valid_host() -> None:
    assert fixed_ping("example.com") == "pinging example.com\n"


@pytest.mark.parametrize("host", ["example.com; echo INJECTED", "$(id)", "a.com && ls", "-n", "a b"])
def test_fixed_ping_rejects_shell_metacharacters(host: str) -> None:
    with pytest.raises(ValueError, match="invalid host name"):
        fixed_ping(host)
