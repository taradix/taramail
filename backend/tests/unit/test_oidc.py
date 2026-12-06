"""Unit tests for the oidc module."""

import pytest
import requests

from taramail.oidc import OIDCError


def test_oidc_client_unreachable(oidc_client, oidc_provider):
    """An unreachable provider should raise OIDCError."""
    oidc_provider.error = requests.ConnectionError("unreachable")
    with pytest.raises(OIDCError):
        oidc_client.metadata()


def test_oidc_client_token_refused(oidc_client):
    """A code the provider refuses should raise OIDCError."""
    with pytest.raises(OIDCError):
        oidc_client.token("unknown", "https://mail.test.local/sso/callback", "verifier")


def test_oidc_client_userinfo_issuer(oidc_client, oidc_provider):
    """Userinfo should return the account's claims with the provider's issuer."""
    sub = oidc_provider.add_user(email="alice@example.com")
    oidc_provider.access_tokens["token"] = sub
    assert oidc_client.userinfo("token")["iss"] == oidc_provider.issuer


def test_oidc_client_logout_url_without_end_session(oidc_client, oidc_provider):
    """A provider without an end_session_endpoint should have no logout URL."""
    oidc_provider.end_session_endpoint = False
    assert oidc_client.logout_url("https://mail.test.local/SOGo/", None) is None
