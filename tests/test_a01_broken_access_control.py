from pathlib import Path

import pytest

from owasp_top10.a01_broken_access_control import (
    AccessDenied,
    fixed_get_invoice,
    fixed_read_upload,
    vulnerable_get_invoice,
    vulnerable_read_upload,
)


@pytest.fixture()
def uploads(tmp_path: Path) -> Path:
    folder = tmp_path / "uploads"
    folder.mkdir()
    (folder / "report.txt").write_text("quarterly report", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("not for users", encoding="utf-8")
    return folder


def test_vulnerable_idor_leaks_another_users_invoice() -> None:
    assert vulnerable_get_invoice("alice", 2).owner == "bob"


def test_fixed_returns_own_invoice() -> None:
    assert fixed_get_invoice("alice", 1).owner == "alice"


@pytest.mark.parametrize("invoice_id", [2, 999])
def test_fixed_denies_foreign_and_missing_invoices_the_same_way(invoice_id: int) -> None:
    with pytest.raises(AccessDenied, match="invoice not found"):
        fixed_get_invoice("alice", invoice_id)


def test_vulnerable_path_traversal_reads_outside_folder(uploads: Path) -> None:
    assert vulnerable_read_upload(uploads, "../secret.txt") == "not for users"


def test_fixed_reads_normal_file(uploads: Path) -> None:
    assert fixed_read_upload(uploads, "report.txt") == "quarterly report"


@pytest.mark.parametrize("name", ["../secret.txt", "../../etc/passwd", "/etc/passwd", "sub/../../secret.txt"])
def test_fixed_blocks_traversal(uploads: Path, name: str) -> None:
    with pytest.raises(AccessDenied):
        fixed_read_upload(uploads, name)
