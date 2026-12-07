"""A04:2025 Cryptographic Failures: fast unsalted password hashes and predictable tokens."""

from __future__ import annotations

import hashlib
import hmac
import random
import secrets

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SALT_BYTES = 16
KEY_BYTES = 32


def vulnerable_hash_password(password: str) -> str:
    """VULNERABLE: MD5 is fast and unsalted.

    The same password always gives the same hash, so one precomputed table
    cracks every user who chose it, and GPUs try billions of guesses a second.
    """
    # Intentionally vulnerable: suppressed so CI stays green; see the scanner coverage table.
    return hashlib.md5(password.encode()).hexdigest()  # noqa: S324  # nosec B324


def vulnerable_verify_password(password: str, stored: str) -> bool:
    """VULNERABLE: compares with ``==``, which can stop at the first differing character."""
    return vulnerable_hash_password(password) == stored


def fixed_hash_password(password: str) -> str:
    """Hash with scrypt, a slow memory-hard function, and a random salt per password.

    The parameters and salt are stored with the hash so they can be raised later.
    """
    salt = secrets.token_bytes(SALT_BYTES)
    key = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=KEY_BYTES)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${key.hex()}"


def fixed_verify_password(password: str, stored: str) -> bool:
    """Recompute the scrypt hash with the stored parameters and compare in constant time."""
    try:
        algorithm, n, r, p, salt_hex, key_hex = stored.split("$")
        if algorithm != "scrypt":
            return False
        key = hashlib.scrypt(
            password.encode(), salt=bytes.fromhex(salt_hex), n=int(n), r=int(r), p=int(p), dklen=KEY_BYTES
        )
    except ValueError:
        return False
    return hmac.compare_digest(key.hex(), key_hex)


def vulnerable_reset_token() -> str:
    """VULNERABLE: ``random`` is a predictable generator meant for simulations, not secrets."""
    # Intentionally vulnerable.
    return f"{random.getrandbits(64):016x}"  # nosec B311


def fixed_reset_token() -> str:
    """Return a token from the operating system's cryptographically secure generator."""
    return secrets.token_urlsafe(32)


def demo() -> list[str]:
    """Hash one password twice with each version, and show token predictability."""
    lines = []
    leaked_table = {vulnerable_hash_password(p): p for p in ("123456", "password", "summer2026")}
    md5 = vulnerable_hash_password("summer2026")
    lines.append(f"vulnerable: hash('summer2026') = {md5}, found in leaked table -> {leaked_table.get(md5)!r}")
    first, second = fixed_hash_password("summer2026"), fixed_hash_password("summer2026")
    lines.append(f"fixed:      two hashes of the same password differ: {first != second}")
    random.seed(2026)
    token = vulnerable_reset_token()
    random.seed(2026)
    lines.append(f"vulnerable: same generator state gives the same token again: {token == vulnerable_reset_token()}")
    lines.append(f"fixed:      token length {len(fixed_reset_token())} characters from secrets.token_urlsafe")
    return lines
