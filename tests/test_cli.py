import pytest

from owasp_top10 import CATEGORIES
from owasp_top10.__main__ import main


def test_list(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["list"]) == 0
    assert capsys.readouterr().out.count("\n") == len(CATEGORIES)


def test_demo_all_runs_every_category(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["demo", "all"]) == 0
    out = capsys.readouterr().out
    for title, _ in CATEGORIES.values():
        assert title in out


def test_unknown_category_exits_with_usage_error() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["demo", "a99"])
    assert exc.value.code == 2
