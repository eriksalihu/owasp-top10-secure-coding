"""A03:2025 Software Supply Chain Failures: unverified downloads and unpinned dependencies."""

from __future__ import annotations

import hashlib
import hmac
import re
import tempfile
from pathlib import Path

PLUGIN_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")
PINNED = re.compile(r"^[A-Za-z0-9._-]+(\[[A-Za-z0-9,._-]+\])?==[A-Za-z0-9.!+_-]+")


class IntegrityError(Exception):
    """Raised when a downloaded artifact does not match what was expected."""


def vulnerable_install_plugin(archive: bytes, install_dir: Path, name: str) -> Path:
    """VULNERABLE: installs whatever bytes were downloaded, under whatever name was given.

    A compromised mirror or a man-in-the-middle can swap the file, and a name
    such as ``../../evil`` writes outside the plugin folder.
    """
    target = install_dir / f"{name}.plugin"
    target.write_bytes(archive)
    return target


def fixed_install_plugin(archive: bytes, install_dir: Path, name: str, expected_sha256: str) -> Path:
    """Install the plugin only if its SHA-256 matches the pinned value and its name is safe."""
    if not PLUGIN_NAME.fullmatch(name):
        raise ValueError(f"invalid plugin name: {name!r}")
    actual = hashlib.sha256(archive).hexdigest()
    if not hmac.compare_digest(actual, expected_sha256.lower()):
        raise IntegrityError(f"SHA-256 mismatch for {name}: expected {expected_sha256}, got {actual}")
    target = install_dir / f"{name}.plugin"
    target.write_bytes(archive)
    return target


def find_unpinned_requirements(text: str) -> list[str]:
    """Return the requirement lines that do not pin an exact version with ``==``.

    Unpinned dependencies install whatever version is newest at install time,
    including a malicious release published after the code was reviewed.
    """
    unpinned = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-r", "-c", "--")):
            continue
        if not PINNED.match(line):
            unpinned.append(line)
    return unpinned


def demo() -> list[str]:
    """Install a tampered plugin with both versions and audit a requirements file."""
    lines = []
    original = b"plugin v1.0"
    pinned_hash = hashlib.sha256(original).hexdigest()
    tampered = b"plugin v1.0 + backdoor"
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        path = vulnerable_install_plugin(tampered, folder, "reports")
        lines.append(f"vulnerable: tampered plugin installed as {path.name}")
        try:
            fixed_install_plugin(tampered, folder, "reports", pinned_hash)
        except IntegrityError:
            lines.append("fixed:      tampered plugin -> IntegrityError (SHA-256 mismatch)")
    requirements = "flask==3.1.3\nrequests>=2.0\nurllib3\n"
    lines.append(f"audit:      unpinned requirements -> {find_unpinned_requirements(requirements)}")
    return lines
