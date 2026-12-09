"""Unit tests for the admin module."""

import pytest

from taramail.admin import (
    AdminAuth,
    AdminAuthError,
    AdminDeniedError,
)
from taramail.api_token import (
    ApiTokenCreate,
    ApiTokenManager,
)

PEER = "172.22.1.5"


@pytest.fixture
def tokens(db_session):
    return ApiTokenManager(db_session)


@pytest.fixture
def auth(tokens):
    return AdminAuth(tokens=tokens, client_id="taramail-cli", admin_group="mail-admin")


@pytest.mark.parametrize("client_host", ["127.0.0.1", "127.0.0.2", "::1"])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_admin_auth_loopback(auth, client_host, method):
    """A client on loopback should be an admin without a token."""
    assert auth.authenticate(None, method, client_host) == "localhost"


@pytest.mark.parametrize("client_host", [PEER, "192.168.1.10", "localhost", "testclient", "", None])
def test_admin_auth_not_loopback(auth, client_host):
    """A client elsewhere, or named rather than addressed, should need a token."""
    with pytest.raises(AdminAuthError):
        auth.authenticate(None, "GET", client_host)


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
    assert auth.authenticate(token, method, PEER) == "token:laptop"


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
def test_admin_auth_api_token_read_only(auth, tokens, method):
    """A read-only token should be denied writes."""
    _, token = tokens.create_token(ApiTokenCreate(name="monitor", access="ro"))
    with pytest.raises(AdminDeniedError):
        auth.authenticate(token, method, PEER)


@pytest.mark.parametrize("token", [None, "", "unknown"])
def test_admin_auth_invalid_token(auth, tokens, token):
    """A missing or unknown token should not authenticate without a provider."""
    tokens.create_token(ApiTokenCreate(name="laptop"))
    with pytest.raises(AdminAuthError):
        auth.authenticate(token, "GET", PEER)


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


def test_admin_auth_check_claims_not_admin_names_account(auth):
    """The denial should name the account by its username, not its sub."""
    claims = {"sub": "be465a2d", "preferred_username": "alice@example.com", "active": True, "client_id": "taramail-cli"}
    with pytest.raises(AdminDeniedError, match=r"alice@example\.com is not in the admin group"):
        auth.check_claims(claims)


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
