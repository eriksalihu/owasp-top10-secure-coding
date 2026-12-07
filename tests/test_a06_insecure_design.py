import pytest

from owasp_top10.a06_insecure_design import ThrottledLogin, TooManyAttempts, VulnerableLogin

GUESSES = [f"guess-{i}" for i in range(50)]


def check(username: str, password: str) -> bool:
    return (username, password) == ("alice", "guess-29")


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_vulnerable_allows_unlimited_guessing() -> None:
    login = VulnerableLogin(check)
    assert any(login.login("alice", guess) for guess in GUESSES)


def test_fixed_locks_after_max_failures_even_for_right_password() -> None:
    login = ThrottledLogin(check, max_failures=5, clock=FakeClock())
    for guess in GUESSES[:5]:
        assert login.login("alice", guess) is False
    with pytest.raises(TooManyAttempts):
        login.login("alice", "guess-29")


def test_fixed_unlocks_after_lockout_period() -> None:
    clock = FakeClock()
    login = ThrottledLogin(check, max_failures=3, lockout_seconds=900, clock=clock)
    for guess in GUESSES[:3]:
        login.login("alice", guess)
    clock.now = 901
    assert login.login("alice", "guess-29") is True


def test_fixed_success_resets_failure_count() -> None:
    login = ThrottledLogin(check, max_failures=3, clock=FakeClock())
    login.login("alice", "wrong")
    login.login("alice", "wrong")
    assert login.login("alice", "guess-29") is True
    login.login("alice", "wrong")
    login.login("alice", "wrong")
    assert login.login("alice", "guess-29") is True


def test_fixed_lockout_is_per_account() -> None:
    login = ThrottledLogin(check, max_failures=2, clock=FakeClock())
    login.login("bob", "a")
    login.login("bob", "b")
    assert login.login("alice", "guess-29") is True
