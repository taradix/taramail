"""Keycloak fixtures."""

import time
import uuid
from secrets import token_urlsafe

import pytest
from jwcrypto import jwk, jwt
from keycloak import (
    KeycloakOpenID,
    KeycloakPostError,
)


class FakeKeycloakOpenID(KeycloakOpenID):
    """KeycloakOpenID with local accounts and signing key instead of a Keycloak server.

    `users` holds the claims of each account by sub: tokens carry their
    current claims, so changing them shows on the next refresh.
    """

    def __init__(self, realm_name="taram", client_id="mail"):
        super().__init__(server_url="http://keycloak.test", realm_name=realm_name, client_id=client_id)
        self.key = jwk.JWK.generate(kty="RSA", size=2048, kid="test")
        self.users = {}
        self.codes = {}
        self.sessions = {}

    def add_user(self, **claims):
        """Add an account and return its sub."""
        sub = str(uuid.uuid4())
        self.users[sub] = {"sub": sub, **claims}
        return sub

    def login(self, sub):
        """Sign in the account and return the code of its login."""
        code = token_urlsafe(16)
        self.codes[code] = sub
        return code

    def well_known(self):
        return {"authorization_endpoint": "https://id.test.local/auth/realms/taram/protocol/openid-connect/auth"}

    def certs(self):
        return {"keys": [self.key.export_public(as_dict=True)]}

    def token(self, grant_type="authorization_code", code="", **kwargs):
        try:
            sub = self.codes.pop(code)
        except KeyError:
            raise KeycloakPostError("invalid_grant", response_code=400) from None

        return self._tokens(sub)

    def refresh_token(self, refresh_token, grant_type="refresh_token"):
        try:
            sub = self.sessions.pop(refresh_token)
        except KeyError:
            raise KeycloakPostError("invalid_grant", response_code=400) from None

        return self._tokens(sub)

    def logout(self, refresh_token):
        self.sessions.pop(refresh_token, None)
        return {}

    def _tokens(self, sub):
        now = int(time.time())
        claims = {"azp": self.client_id, "iat": now, "exp": now + 300, **self.users[sub]}
        access_token = jwt.JWT(header={"alg": "RS256", "kid": "test"}, claims=claims)
        access_token.make_signed_token(self.key)
        refresh_token = token_urlsafe(16)
        self.sessions[refresh_token] = sub
        return {
            "access_token": access_token.serialize(),
            "refresh_token": refresh_token,
            "refresh_expires_in": 1800,
        }


@pytest.fixture
def keycloak_openid():
    return FakeKeycloakOpenID()
