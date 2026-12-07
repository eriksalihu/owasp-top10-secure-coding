import pytest

from owasp_top10.a02_security_misconfiguration import ConfigError, fixed_load_config, vulnerable_load_config

GOOD_KEY = "k" * 40


def test_vulnerable_defaults_are_unsafe() -> None:
    config = vulnerable_load_config({})
    assert config.debug is True
    assert config.secret_key == "dev"
    assert config.cors_origins == ("*",)


def test_fixed_refuses_to_start_without_secret_key() -> None:
    with pytest.raises(ConfigError, match="APP_SECRET_KEY"):
        fixed_load_config({})


def test_fixed_rejects_short_secret_key() -> None:
    with pytest.raises(ConfigError):
        fixed_load_config({"APP_SECRET_KEY": "short"})


@pytest.mark.parametrize("origins", ["*", "https://a.example,*", "http://insecure.example"])
def test_fixed_rejects_unsafe_cors(origins: str) -> None:
    with pytest.raises(ConfigError, match="APP_CORS_ORIGINS"):
        fixed_load_config({"APP_SECRET_KEY": GOOD_KEY, "APP_CORS_ORIGINS": origins})


def test_fixed_safe_defaults() -> None:
    config = fixed_load_config({"APP_SECRET_KEY": GOOD_KEY})
    assert config.debug is False
    assert config.cors_origins == ()


def test_fixed_accepts_explicit_settings() -> None:
    config = fixed_load_config(
        {"APP_SECRET_KEY": GOOD_KEY, "APP_CORS_ORIGINS": "https://a.example, https://b.example", "APP_DEBUG": "true"}
    )
    assert config.debug is True
    assert config.cors_origins == ("https://a.example", "https://b.example")
