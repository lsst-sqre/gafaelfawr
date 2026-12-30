"""Test configuration parsing."""

from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from pydantic import SecretStr, ValidationError
from safir.testing.data import Data

from gafaelfawr.config import Config, OIDCConfig
from gafaelfawr.models.token import Token


@pytest.fixture(autouse=True)
def _environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Set up environment variables that provide secrets."""
    session_secret = Fernet.generate_key().decode()
    postgres_url = "postgresql://gafaelfawr@localhost/gafaelfawr"
    redis_persistent_url = "redis://localhost/0"
    monkeypatch.setenv("GAFAELFAWR_BOOTSTRAP_TOKEN", str(Token()))
    monkeypatch.setenv("GAFAELFAWR_DATABASE__PASSWORD", "password")
    monkeypatch.setenv("GAFAELFAWR_DATABASE__URL", postgres_url)
    monkeypatch.setenv("GAFAELFAWR_GITHUB__CLIENT_SECRET", "github-secret")
    monkeypatch.setenv("GAFAELFAWR_REDIS_EPHEMERAL_URL", "redis://localhost/1")
    monkeypatch.setenv("GAFAELFAWR_REDIS_PASSWORD", "password")
    monkeypatch.setenv("GAFAELFAWR_REDIS_PERSISTENT_URL", redis_persistent_url)
    monkeypatch.setenv("GAFAELFAWR_SESSION_SECRET", session_secret)


def config_path(data: Data, path: str) -> Path:
    """Return the path to a test configuration file.

    Parameters
    ----------
    data
        Test data manager.
    path
        The base name of a test configuration file or template.

    Returns
    -------
    Path
        The path to that file.
    """
    return data.path(f"config/{path}.yaml")


def test_config_alembic(monkeypatch: pytest.MonkeyPatch) -> None:
    """Check the configuration used for Alembic operations."""
    monkeypatch.delenv("GAFAELFAWR_BASE_URL")
    monkeypatch.delenv("GAFAELFAWR_BASE_INTERNAL_URL")
    monkeypatch.delenv("GAFAELFAWR_BOOTSTRAP_TOKEN")
    monkeypatch.delenv("GAFAELFAWR_GITHUB__CLIENT_SECRET")
    monkeypatch.delenv("GAFAELFAWR_SESSION_SECRET")
    path = Path(__file__).parent.parent / "alembic" / "gafaelfawr.yaml"
    Config.from_file(path)


def test_config_no_provider(data: Data) -> None:
    with pytest.raises(ValidationError, match="No authentication provider"):
        Config.from_file(config_path(data, "no-provider"))


def test_config_both_providers(
    data: Data, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAFAELFAWR_OIDC__CLIENT_SECRET", "oidc-secret")
    with pytest.raises(ValidationError, match=r"Only one of .* may be used"):
        Config.from_file(config_path(data, "both-providers"))


def test_config_invalid_log_level(data: Data) -> None:
    with pytest.raises(ValidationError, match="logLevel"):
        Config.from_file(config_path(data, "bad-log-level"))


def test_config_invalid_scope(data: Data) -> None:
    with pytest.raises(ValidationError, match="invalid scope"):
        Config.from_file(config_path(data, "bad-scope"))


def test_config_missing_scope(data: Data) -> None:
    with pytest.raises(ValidationError, match=r"required scope .* missing"):
        Config.from_file(config_path(data, "missing-scope"))


def test_config_invalid_token(
    data: Data, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAFAELFAWR_BOOTSTRAP_TOKEN", "bad-token")
    with pytest.raises(ValidationError, match="Token does not start with gt-"):
        Config.from_file(config_path(data, "github"))


def test_config_invalid_lifetime(data: Data) -> None:
    with pytest.raises(ValidationError, match=r"must be longer than"):
        Config.from_file(config_path(data, "bad-lifetime"))


def test_config_bad_groups(data: Data) -> None:
    with pytest.raises(ValidationError, match="Input should be a valid list"):
        Config.from_file(config_path(data, "bad-groups"))


def test_config_scope_mismatch(data: Data) -> None:
    with pytest.raises(ValidationError, match=r"Scope .* assigned but not in"):
        Config.from_file(config_path(data, "scope-mismatch"))


def test_config_cilogon(data: Data, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAFAELFAWR_CILOGON__CLIENT_SECRET", "some-secret")
    monkeypatch.setenv(
        "GAFAELFAWR_CILOGON__REDIRECT_URL", "https://example.com/login"
    )
    config = Config.from_file(config_path(data, "cilogon"))
    assert config.oidc == OIDCConfig.model_validate(
        {
            "client_id": "some-cilogon-client-id",
            "client_secret": SecretStr("some-secret"),
            "audience": "some-cilogon-client-id",
            "login_url": "https://cilogon.org/authorize",
            "login_params": {},
            "token_url": "https://cilogon.org/oauth2/token",
            "issuer": "https://cilogon.org",
            "redirect_url": "https://example.com/login",
            "scopes": ["email", "org.cilogon.userinfo"],
            "username_claim": "username",
        }
    )
    assert str(config.oidc.redirect_url) == "https://example.com/login"


def test_config_cilogon_test(
    data: Data, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAFAELFAWR_CILOGON__CLIENT_SECRET", "some-secret")
    monkeypatch.setenv(
        "GAFAELFAWR_CILOGON__REDIRECT_URL", "https://example.com/login"
    )
    config = Config.from_file(config_path(data, "cilogon-test"))
    assert config.oidc == OIDCConfig.model_validate(
        {
            "client_id": "some-cilogon-client-id",
            "client_secret": SecretStr("some-secret"),
            "audience": "some-cilogon-client-id",
            "enrollment_url": "https://id.example.com/some-enrollment",
            "login_url": "https://test.cilogon.org/authorize",
            "login_params": {},
            "token_url": "https://test.cilogon.org/oauth2/token",
            "issuer": "https://test.cilogon.org",
            "redirect_url": "https://example.com/login",
            "scopes": ["email", "org.cilogon.userinfo"],
            "username_claim": "username",
        }
    )
    assert str(config.oidc.redirect_url) == "https://example.com/login"


def test_config_github_token_exchange(data: Data) -> None:
    config = Config.from_file(config_path(data, "github-token-exchange"))
    assert config.github_token_exchange
    assert config.github_token_exchange.enabled
    assert config.github_token_exchange.audience == "https://example.com"
    assert config.github_token_exchange.max_lifetime == timedelta(hours=6)
    lifetime = config.github_token_exchange.jwks_cache_lifetime
    assert lifetime == timedelta(hours=1)

    # The block is dropped entirely if the exchange is disabled.
    path = config_path(data, "github-token-exchange-disabled")
    config = Config.from_file(path)
    assert config.github_token_exchange is None

    # The block is also absent if the configuration doesn't mention it or
    # sets it to null.
    config = Config.from_file(config_path(data, "github"))
    assert config.github_token_exchange is None
    config = Config.from_file(config_path(data, "github-token-exchange-null"))
    assert config.github_token_exchange is None


def test_config_github_token_exchange_options(
    data: Data, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAFAELFAWR_OIDC_CLIENT_SECRET", "oidc-secret")
    path = config_path(data, "github-token-exchange-options")
    config = Config.from_file(path)
    assert config.oidc
    assert config.github_token_exchange
    assert config.github_token_exchange.enabled
    assert config.github_token_exchange.audience == "https://data.example.com"
    assert config.github_token_exchange.max_lifetime == timedelta(hours=2)
    lifetime = config.github_token_exchange.jwks_cache_lifetime
    assert lifetime == timedelta(minutes=10)


def test_config_github_token_exchange_bad_lifetime(data: Data) -> None:
    path = config_path(data, "github-token-exchange-bad-lifetime")
    with pytest.raises(ValidationError, match=r"must be longer than"):
        Config.from_file(path)
