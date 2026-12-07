"""A05:2025 Injection: SQL injection and OS command injection."""

from __future__ import annotations

import re
import shutil
import sqlite3
import subprocess  # nosec B404

HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")


def create_demo_db() -> sqlite3.Connection:
    """Return an in-memory database with two users."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    conn.executemany("INSERT INTO users (username, role) VALUES (?, ?)", [("alice", "user"), ("admin", "admin")])
    return conn


def vulnerable_find_user(conn: sqlite3.Connection, username: str) -> list[tuple]:
    """VULNERABLE: the username is pasted into the SQL text.

    ``' OR '1'='1`` turns the WHERE clause into something that is always true.
    """
    # Intentionally vulnerable.
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"  # noqa: S608  # nosec B608
    return conn.execute(query).fetchall()


def fixed_find_user(conn: sqlite3.Connection, username: str) -> list[tuple]:
    """Pass the username as a bound parameter, so it is only ever treated as data."""
    return conn.execute("SELECT id, username, role FROM users WHERE username = ?", (username,)).fetchall()


def vulnerable_ping(host: str) -> str:
    """VULNERABLE: builds a shell command from user input.

    ``example.com; echo INJECTED`` runs a second command. ``echo`` stands in for
    ``ping`` so the example never touches the network.
    """
    # Intentionally vulnerable.
    result = subprocess.run(  # noqa: S602  # nosec B602
        f"echo pinging {host}", shell=True, capture_output=True, text=True, check=False
    )
    return result.stdout


def fixed_ping(host: str) -> str:
    """Validate the host name, then run the program directly with an argument list and no shell."""
    if not HOSTNAME.fullmatch(host):
        raise ValueError(f"invalid host name: {host!r}")
    echo = shutil.which("echo")
    if echo is None:
        raise RuntimeError("echo not found")
    # Safe: fixed program path, validated argument, no shell.
    result = subprocess.run(  # noqa: S603  # nosec B603
        [echo, "pinging", host], capture_output=True, text=True, check=True
    )
    return result.stdout


def demo() -> list[str]:
    """Send the classic payloads to both versions."""
    conn = create_demo_db()
    payload = "' OR '1'='1"
    lines = [
        f"vulnerable: find_user({payload!r}) -> {vulnerable_find_user(conn, payload)}",
        f"fixed:      find_user({payload!r}) -> {fixed_find_user(conn, payload)}",
    ]
    command = "example.com; echo INJECTED"
    lines.append(f"vulnerable: ping({command!r}) -> {vulnerable_ping(command).splitlines()}")
    try:
        fixed_ping(command)
    except ValueError as exc:
        lines.append(f"fixed:      ping({command!r}) -> ValueError: {exc}")
    return lines
