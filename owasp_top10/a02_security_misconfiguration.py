"""A02:2025 Security Misconfiguration: insecure defaults in application settings."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

MIN_SECRET_KEY_LENGTH = 32


class ConfigError(Exception):
    """Raised when the configuration is missing or unsafe."""


@dataclass(frozen=True)
class AppConfig:
    debug: bool
    secret_key: str
    cors_origins: tuple[str, ...]


def vulnerable_load_config(env: Mapping[str, str]) -> AppConfig:
    """VULNERABLE: every setting falls back to a convenient but unsafe default.

    Forgetting one environment variable in production silently gives you debug
    mode, a publicly known secret key and a CORS policy that allows any site.
    """
    return AppConfig(
        debug=env.get("APP_DEBUG", "true").lower() == "true",
        secret_key=env.get("APP_SECRET_KEY", "dev"),
        cors_origins=tuple(env.get("APP_CORS_ORIGINS", "*").split(",")),
    )


def fixed_load_config(env: Mapping[str, str]) -> AppConfig:
    """Load settings with safe defaults, and refuse to start when a required one is unsafe.

    - Debug is off unless explicitly set to ``true``.
    - The secret key is required and must be long enough.
    - CORS origins must be listed explicitly; ``*`` is rejected.
    """
    secret_key = env.get("APP_SECRET_KEY", "")
    if len(secret_key) < MIN_SECRET_KEY_LENGTH:
        raise ConfigError(f"APP_SECRET_KEY must be set and at least {MIN_SECRET_KEY_LENGTH} characters")

    origins = tuple(o.strip() for o in env.get("APP_CORS_ORIGINS", "").split(",") if o.strip())
    if "*" in origins:
        raise ConfigError("APP_CORS_ORIGINS must list origins explicitly, not '*'")
    if any(not o.startswith("https://") for o in origins):
        raise ConfigError("APP_CORS_ORIGINS must use https:// origins")

    return AppConfig(
        debug=env.get("APP_DEBUG", "false").lower() == "true",
        secret_key=secret_key,
        cors_origins=origins,
    )


def demo() -> list[str]:
    """Load an empty environment with both versions."""
    lines = []
    config = vulnerable_load_config({})
    lines.append(
        f"vulnerable: empty environment -> debug={config.debug}, "
        f"secret_key={config.secret_key!r}, cors_origins={config.cors_origins}"
    )
    try:
        fixed_load_config({})
    except ConfigError as exc:
        lines.append(f"fixed:      empty environment -> ConfigError: {exc}")
    return lines
