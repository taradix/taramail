"""Unit tests for the admin module."""

import pytest

from taramail.admin import (
    AdminAuth,
    AdminAuthError,
    AdminDeniedError,
)

auth = AdminAuth(api_token="secret", client_id="taramail-cli", admin_group="mail-admin")


def test_admin_auth_api_token():
    """The API token should authenticate without a provider."""
    assert auth.authenticate("secret") == "API_TOKEN"


@pytest.mark.parametrize("token", ["wrong", "", "secret2"])
def test_admin_auth_wrong_token(token):
    """Another token should not authenticate without a provider."""
    with pytest.raises(AdminAuthError):
        auth.authenticate(token)


def test_admin_auth_without_api_token():
    """Without an API token, no token should match it, not even an empty one."""
    with pytest.raises(AdminAuthError):
        AdminAuth().authenticate("")


@pytest.mark.parametrize("claims", [
    {"active": False},
    {"active": "true", "client_id": "taramail-cli", "groups": ["mail-admin"]},
    {"active": True, "client_id": "mail", "groups": ["mail-admin"]},
    {"active": True, "groups": ["mail-admin"]},
])
def test_admin_auth_check_claims_invalid(claims):
    """Inactive tokens, and tokens of another client, should be invalid."""
    with pytest.raises(AdminAuthError):
        auth.check_claims({"sub": "alice", **claims})


@pytest.mark.parametrize("groups", [None, [], ["mail"], "mail"])
def test_admin_auth_check_claims_not_admin(groups):
    """A valid token of an account outside the admin group should be denied."""
    with pytest.raises(AdminDeniedError):
        auth.check_claims({"sub": "alice", "active": True, "client_id": "taramail-cli", "groups": groups})


def test_admin_auth_check_claims_without_admin_group():
    """Without an admin group, no account should be an admin."""
    with pytest.raises(AdminDeniedError):
        AdminAuth(client_id="taramail-cli").check_claims({"sub": "alice", "active": True, "client_id": "taramail-cli"})


@pytest.mark.parametrize("groups", [["mail", "mail-admin"], "mail-admin"])
def test_admin_auth_check_claims_admin(groups):
    """A valid token of an account in the admin group should return its name."""
    claims = {"sub": "alice", "preferred_username": "alice@example.com", "active": True, "client_id": "taramail-cli", "groups": groups}
    assert auth.check_claims(claims) == "alice@example.com"
