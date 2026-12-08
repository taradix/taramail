"""Unit tests for the admin module."""

import pytest

from taramail.admin import (
    AdminAuth,
    AdminAuthError,
    AdminDeniedError,
    ApiTokenAlreadyExistsError,
    ApiTokenCreate,
    ApiTokenManager,
    ApiTokenNotFoundError,
    ApiTokenValidationError,
    hash_token,
    is_loopback,
)


@pytest.fixture
def tokens(db_session):
    return ApiTokenManager(db_session)


@pytest.fixture
def auth(tokens):
    return AdminAuth(tokens=tokens, client_id="taramail-cli", admin_group="mail-admin")


@pytest.mark.parametrize("host, expected", [
    ("127.0.0.1", True),
    ("127.0.0.2", True),
    ("::1", True),
    ("172.22.1.5", False),
    ("192.168.1.10", False),
    ("testclient", False),
    ("", False),
    (None, False),
])
def test_is_loopback(host, expected):
    """Only loopback addresses should be loopback, and names should not be."""
    assert is_loopback(host) is expected


def test_api_token_manager_create_token(tokens):
    """A new token should be stored by its hash, never as itself."""
    model, token = tokens.create_token(ApiTokenCreate(name="laptop"))
    assert model.token_hash == hash_token(token)
    assert model.token_hash != token
    assert [m.name for m in tokens.get_tokens()] == ["laptop"]


def test_api_token_manager_create_token_unique(tokens):
    """New tokens should differ, even with the same access."""
    _, first = tokens.create_token(ApiTokenCreate(name="first"))
    _, second = tokens.create_token(ApiTokenCreate(name="second"))
    assert first != second


def test_api_token_manager_create_token_duplicate_name(tokens):
    """Creating a token with the name of another should raise."""
    tokens.create_token(ApiTokenCreate(name="laptop"))
    with pytest.raises(ApiTokenAlreadyExistsError):
        tokens.create_token(ApiTokenCreate(name="laptop"))


def test_api_token_manager_create_token_empty_name(tokens):
    """Creating a token without a name should raise."""
    with pytest.raises(ApiTokenValidationError):
        tokens.create_token(ApiTokenCreate(name=" "))


def test_api_token_manager_delete_token_unknown(tokens):
    """Deleting an unknown token should raise."""
    with pytest.raises(ApiTokenNotFoundError):
        tokens.delete_token(0)


def test_api_token_manager_use_token(tokens):
    """Using a token should record when."""
    model, token = tokens.create_token(ApiTokenCreate(name="laptop"))
    assert model.last_used is None
    assert tokens.use_token(token) is model
    assert model.last_used is not None


def test_api_token_manager_use_token_unknown(tokens):
    """Using an unknown token should return None."""
    assert tokens.use_token("unknown") is None


@pytest.mark.parametrize("access, method", [
    ("rw", "GET"),
    ("rw", "POST"),
    ("rw", "DELETE"),
    ("ro", "GET"),
    ("ro", "HEAD"),
])
def test_admin_auth_api_token(auth, tokens, access, method):
    """A token should authenticate requests its access allows, without a provider."""
    _, token = tokens.create_token(ApiTokenCreate(name="laptop", access=access))
    assert auth.authenticate(token, method) == "token:laptop"


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
def test_admin_auth_api_token_read_only(auth, tokens, method):
    """A read-only token should be denied writes."""
    _, token = tokens.create_token(ApiTokenCreate(name="monitor", access="ro"))
    with pytest.raises(AdminDeniedError):
        auth.authenticate(token, method)


@pytest.mark.parametrize("token", [None, "", "unknown"])
def test_admin_auth_invalid_token(auth, tokens, token):
    """A missing or unknown token should not authenticate without a provider."""
    tokens.create_token(ApiTokenCreate(name="laptop"))
    with pytest.raises(AdminAuthError):
        auth.authenticate(token, "GET")


@pytest.mark.parametrize("claims", [
    {"active": False},
    {"active": "true", "client_id": "taramail-cli", "groups": ["mail-admin"]},
    {"active": True, "client_id": "mail", "groups": ["mail-admin"]},
    {"active": True, "groups": ["mail-admin"]},
])
def test_admin_auth_check_claims_invalid(auth, claims):
    """Inactive tokens, and tokens of another client, should be invalid."""
    with pytest.raises(AdminAuthError):
        auth.check_claims({"sub": "alice", **claims})


@pytest.mark.parametrize("groups", [None, [], ["mail"], "mail"])
def test_admin_auth_check_claims_not_admin(auth, groups):
    """A valid token of an account outside the admin group should be denied."""
    with pytest.raises(AdminDeniedError):
        auth.check_claims({"sub": "alice", "active": True, "client_id": "taramail-cli", "groups": groups})


def test_admin_auth_check_claims_without_admin_group(tokens):
    """Without an admin group, no account should be an admin."""
    auth = AdminAuth(tokens=tokens, client_id="taramail-cli")
    with pytest.raises(AdminDeniedError):
        auth.check_claims({"sub": "alice", "active": True, "client_id": "taramail-cli"})


@pytest.mark.parametrize("groups", [["mail", "mail-admin"], "mail-admin"])
def test_admin_auth_check_claims_admin(auth, groups):
    """A valid token of an account in the admin group should return its name."""
    claims = {"sub": "alice", "preferred_username": "alice@example.com", "active": True, "client_id": "taramail-cli", "groups": groups}
    assert auth.check_claims(claims) == "alice@example.com"
