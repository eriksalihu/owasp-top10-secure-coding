import random

from owasp_top10.a04_cryptographic_failures import (
    fixed_hash_password,
    fixed_reset_token,
    fixed_verify_password,
    vulnerable_hash_password,
    vulnerable_reset_token,
    vulnerable_verify_password,
)


def test_vulnerable_hash_is_unsalted_and_crackable_with_a_table() -> None:
    assert vulnerable_hash_password("summer2026") == vulnerable_hash_password("summer2026")
    leaked_table = {vulnerable_hash_password(p): p for p in ["123456", "password", "summer2026"]}
    assert leaked_table[vulnerable_hash_password("summer2026")] == "summer2026"
    assert vulnerable_verify_password("summer2026", vulnerable_hash_password("summer2026"))


def test_fixed_hash_is_salted() -> None:
    assert fixed_hash_password("summer2026") != fixed_hash_password("summer2026")


def test_fixed_verify_accepts_right_and_rejects_wrong_password() -> None:
    stored = fixed_hash_password("correct horse")
    assert stored.startswith("scrypt$")
    assert fixed_verify_password("correct horse", stored)
    assert not fixed_verify_password("wrong horse", stored)


def test_fixed_verify_rejects_malformed_or_foreign_hashes() -> None:
    assert not fixed_verify_password("x", "not-a-hash")
    assert not fixed_verify_password("x", vulnerable_hash_password("x"))
    assert not fixed_verify_password("x", "md5$1$1$1$00$00")


def test_vulnerable_token_is_reproducible_from_generator_state() -> None:
    random.seed(1234)
    first = vulnerable_reset_token()
    random.seed(1234)
    assert vulnerable_reset_token() == first


def test_fixed_tokens_are_long_and_unique() -> None:
    tokens = {fixed_reset_token() for _ in range(100)}
    assert len(tokens) == 100
    assert all(len(t) >= 43 for t in tokens)
