import hashlib
from pathlib import Path

import pytest

from owasp_top10.a03_supply_chain import (
    IntegrityError,
    find_unpinned_requirements,
    fixed_install_plugin,
    vulnerable_install_plugin,
)

ORIGINAL = b"plugin v1.0"
PINNED_HASH = hashlib.sha256(ORIGINAL).hexdigest()


def test_vulnerable_installs_tampered_file(tmp_path: Path) -> None:
    path = vulnerable_install_plugin(b"backdoor", tmp_path, "reports")
    assert path.read_bytes() == b"backdoor"


def test_vulnerable_name_escapes_folder(tmp_path: Path) -> None:
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    path = vulnerable_install_plugin(ORIGINAL, plugins, "../evil")
    assert path.resolve().parent == tmp_path.resolve()


def test_fixed_installs_matching_file(tmp_path: Path) -> None:
    path = fixed_install_plugin(ORIGINAL, tmp_path, "reports", PINNED_HASH)
    assert path.read_bytes() == ORIGINAL


def test_fixed_rejects_tampered_file(tmp_path: Path) -> None:
    with pytest.raises(IntegrityError, match="SHA-256 mismatch"):
        fixed_install_plugin(b"backdoor", tmp_path, "reports", PINNED_HASH)
    assert not (tmp_path / "reports.plugin").exists()


@pytest.mark.parametrize("name", ["../evil", "Reports", "a/b", ""])
def test_fixed_rejects_bad_names(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="invalid plugin name"):
        fixed_install_plugin(ORIGINAL, tmp_path, name, PINNED_HASH)


def test_find_unpinned_requirements() -> None:
    text = """
    # comment
    -r base.txt
    flask==3.1.3
    bandit[toml]==1.9.4
    requests>=2.0
    urllib3
    django~=5.0  # compatible release is not an exact pin
    """
    assert find_unpinned_requirements(text) == ["requests>=2.0", "urllib3", "django~=5.0"]
