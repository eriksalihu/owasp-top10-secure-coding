import base64
import pickle

import pytest

from owasp_top10 import a08_integrity_failures as a08

KEY = b"test-key-not-a-secret"


def test_vulnerable_roundtrip_works() -> None:
    cookie = a08.vulnerable_dump_preferences({"theme": "dark"})
    assert a08.vulnerable_load_preferences(cookie) == {"theme": "dark"}


def test_vulnerable_unpickling_runs_attacker_chosen_code() -> None:
    a08.EXPLOIT_LOG.clear()
    evil = base64.b64encode(pickle.dumps(a08.Exploit())).decode()
    a08.vulnerable_load_preferences(evil)
    assert a08.EXPLOIT_LOG == ["code ran during unpickling"]


def test_fixed_roundtrip_works() -> None:
    cookie = a08.fixed_dump_preferences({"theme": "dark", "lang": "sq"}, KEY)
    assert a08.fixed_load_preferences(cookie, KEY) == {"theme": "dark", "lang": "sq"}


def test_fixed_rejects_tampered_payload() -> None:
    cookie = a08.fixed_dump_preferences({"role": "user"}, KEY)
    _, signature = cookie.split(".")
    forged_payload = a08.fixed_dump_preferences({"role": "admin"}, b"attacker-key").split(".")[0]
    with pytest.raises(a08.IntegrityError, match="signature mismatch"):
        a08.fixed_load_preferences(f"{forged_payload}.{signature}", KEY)


def test_fixed_rejects_wrong_key() -> None:
    cookie = a08.fixed_dump_preferences({"theme": "dark"}, b"attacker-key")
    with pytest.raises(a08.IntegrityError):
        a08.fixed_load_preferences(cookie, KEY)


def test_fixed_never_unpickles() -> None:
    a08.EXPLOIT_LOG.clear()
    evil = base64.b64encode(pickle.dumps(a08.Exploit())).decode()
    with pytest.raises(a08.IntegrityError):
        a08.fixed_load_preferences(evil, KEY)
    assert a08.EXPLOIT_LOG == []
