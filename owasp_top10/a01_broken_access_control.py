"""A01:2025 Broken Access Control: insecure direct object reference and path traversal."""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path


class AccessDenied(Exception):
    """Raised when a user asks for something they are not allowed to see."""


@dataclass(frozen=True)
class Invoice:
    id: int
    owner: str
    amount: int


INVOICES: dict[int, Invoice] = {
    1: Invoice(id=1, owner="alice", amount=120),
    2: Invoice(id=2, owner="bob", amount=75),
}


def vulnerable_get_invoice(user: str, invoice_id: int) -> Invoice:
    """VULNERABLE: returns any invoice whose id is known. ``user`` is never checked."""
    return INVOICES[invoice_id]


def fixed_get_invoice(user: str, invoice_id: int) -> Invoice:
    """Return the invoice only if ``user`` owns it.

    A missing invoice and someone else's invoice raise the same error, so an
    attacker cannot use the response to find out which ids exist.
    """
    invoice = INVOICES.get(invoice_id)
    if invoice is None or invoice.owner != user:
        raise AccessDenied("invoice not found")
    return invoice


def vulnerable_read_upload(base_dir: Path, filename: str) -> str:
    """VULNERABLE: joins the user's file name to the upload folder without checking it.

    ``../secret.txt`` or an absolute path reads files outside the folder.
    """
    return (base_dir / filename).read_text(encoding="utf-8")


def fixed_read_upload(base_dir: Path, filename: str) -> str:
    """Read a file only if its resolved path is still inside ``base_dir``."""
    base = base_dir.resolve()
    target = (base / filename).resolve()
    if not target.is_relative_to(base):
        raise AccessDenied("path outside the upload folder")
    return target.read_text(encoding="utf-8")


def demo() -> list[str]:
    """Run both attacks against both versions and describe the outcome."""
    lines = []
    stolen = vulnerable_get_invoice("alice", 2)
    lines.append(f"vulnerable: alice reads invoice 2 owned by {stolen.owner} (amount {stolen.amount})")
    try:
        fixed_get_invoice("alice", 2)
    except AccessDenied as exc:
        lines.append(f"fixed:      alice reads invoice 2 -> AccessDenied: {exc}")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        uploads = root / "uploads"
        uploads.mkdir()
        (root / "secret.txt").write_text("db_password=example-only", encoding="utf-8")
        lines.append(f"vulnerable: '../secret.txt' -> {vulnerable_read_upload(uploads, '../secret.txt')!r}")
        try:
            fixed_read_upload(uploads, "../secret.txt")
        except AccessDenied as exc:
            lines.append(f"fixed:      '../secret.txt' -> AccessDenied: {exc}")
    return lines
