from owasp_top10.a07_authentication_failures import FixedSessionStore, VulnerableSessionStore


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_vulnerable_session_ids_are_guessable() -> None:
    store = VulnerableSessionStore()
    attacker = store.login("mallory")
    store.login("alice")
    assert store.get_user(str(int(attacker) + 1)) == "alice"


def test_vulnerable_session_fixation() -> None:
    store = VulnerableSessionStore()
    store.login("alice", session_id="planted")
    assert store.get_user("planted") == "alice"


def test_fixed_ids_are_random_and_long() -> None:
    store = FixedSessionStore()
    ids = {store.login("alice") for _ in range(50)}
    assert len(ids) == 50
    assert all(len(i) >= 43 for i in ids)


def test_fixed_ignores_planted_session_id() -> None:
    store = FixedSessionStore()
    new_id = store.login("alice", session_id="planted")
    assert new_id != "planted"
    assert store.get_user("planted") is None
    assert store.get_user(new_id) == "alice"


def test_fixed_sessions_expire() -> None:
    clock = FakeClock()
    store = FixedSessionStore(ttl_seconds=60, clock=clock)
    session = store.login("alice")
    clock.now = 59
    assert store.get_user(session) == "alice"
    clock.now = 60
    assert store.get_user(session) is None


def test_fixed_logout_removes_session() -> None:
    store = FixedSessionStore()
    session = store.login("alice")
    store.logout(session)
    assert store.get_user(session) is None
