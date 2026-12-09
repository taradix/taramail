"""OpenID Connect fixtures."""

import uuid
from base64 import urlsafe_b64encode
from collections.abc import Callable
from hashlib import sha256
from secrets import token_urlsafe
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
from attrs import define, field

from taramail.oidc import DEVICE_CODE_GRANT, OIDCClient


@define
class FakeResponse:

    status_code: int
    data: dict = field(factory=dict)

    @property
    def ok(self):
        return self.status_code < 400

    def json(self):
        return self.data

    def raise_for_status(self):
        if not self.ok:
            raise requests.HTTPError(f"{self.status_code}", response=self)


@define
class FakeOIDCProvider:
    """Provider behind the HTTP session of an `OIDCClient`, instead of a server.

    `users` holds the claims of each account by sub: userinfo returns their
    current claims, so changing them shows on the next refresh. `error` is
    raised by every request, like an unreachable provider. Without
    `rotate_refresh_tokens`, a refresh keeps its refresh token and returns
    none. `on_refresh` runs during a refresh, like a request arriving
    meanwhile. `token_clients` holds the client of each access token, the
    provider's client by default. `device_codes` holds the account that
    approved each device login, None while pending: logins of
    `public_client_id` need no secret.
    """

    issuer: str = "https://id.test.local/realms/taram"
    client_id: str = "mail"
    client_secret: str = "secret"  # noqa: S105
    public_client_id: str = "taramail-cli"
    device_codes: dict = field(factory=dict)
    users: dict = field(factory=dict)
    codes: dict = field(factory=dict)
    access_tokens: dict = field(factory=dict)
    refresh_tokens: dict = field(factory=dict)
    token_clients: dict = field(factory=dict)
    end_session_endpoint: bool = True
    error: Exception | None = None
    rotate_refresh_tokens: bool = True
    issue_refresh_tokens: bool = True
    refresh_expires_in: int | None = 1800
    on_refresh: Callable[[], None] | None = None

    @property
    def discovery_url(self):
        return f"{self.issuer}/.well-known/openid-configuration"

    def add_user(self, **claims):
        """Add an account and return its sub."""
        sub = str(uuid.uuid4())
        self.users[sub] = {"sub": sub, **claims}
        return sub

    def login(self, sub, auth_url):
        """Sign in the account at the login URL and return the code of its login."""
        query = parse_qs(urlsplit(auth_url).query)
        code = token_urlsafe(16)
        self.codes[code] = (sub, query["code_challenge"][0], query["redirect_uri"][0])
        return code

    def approve(self, sub, device_code):
        """Approve the device login of `device_code` as the account."""
        self.device_codes[device_code] = sub

    def end_sessions(self):
        """End the sessions of every account, like a logout at the provider."""
        self.refresh_tokens.clear()

    def request(self, method, url, data=None, headers=None, auth=None, timeout=None):
        if self.error:
            raise self.error

        endpoint = url.removeprefix(self.issuer)
        if endpoint == "/.well-known/openid-configuration":
            metadata = {
                "issuer": self.issuer,
                "authorization_endpoint": f"{self.issuer}/auth",
                "token_endpoint": f"{self.issuer}/token",
                "userinfo_endpoint": f"{self.issuer}/userinfo",
                "introspection_endpoint": f"{self.issuer}/introspect",
                "device_authorization_endpoint": f"{self.issuer}/device",
            }
            if self.end_session_endpoint:
                metadata["end_session_endpoint"] = f"{self.issuer}/logout"

            return FakeResponse(200, metadata)

        client_id = self._client_id(data, auth)
        if endpoint == "/token" and client_id:
            return self._token(data, client_id)

        if endpoint == "/device" and client_id:
            device_code = token_urlsafe(16)
            self.device_codes[device_code] = None
            return FakeResponse(200, {
                "device_code": device_code,
                "user_code": "ABCD-EFGH",
                "verification_uri": f"{self.issuer}/device",
                "verification_uri_complete": f"{self.issuer}/device?user_code=ABCD-EFGH",
                "interval": 5,
            })

        if endpoint == "/introspect" and auth == (self.client_id, self.client_secret):
            sub = self.access_tokens.get(data["token"])
            if sub not in self.users:
                return FakeResponse(200, {"active": False})

            client_id = self.token_clients.get(data["token"], self.client_id)
            return FakeResponse(200, {**self.users[sub], "active": True, "client_id": client_id})

        if endpoint == "/userinfo":
            sub = self.access_tokens.get((headers or {}).get("Authorization", "").removeprefix("Bearer "))
            if sub in self.users:
                return FakeResponse(200, self.users[sub])

        return FakeResponse(401)

    def _client_id(self, data, auth):
        if auth == (self.client_id, self.client_secret):
            return self.client_id

        if auth is None and (data or {}).get("client_id") == self.public_client_id:
            return self.public_client_id

        return None

    def _device_token(self, device_code, client_id):
        if device_code not in self.device_codes:
            return FakeResponse(400, {"error": "expired_token"})

        if self.device_codes[device_code] is None:
            return FakeResponse(400, {"error": "authorization_pending"})

        return self._issue(self.device_codes.pop(device_code), client_id, self.issue_refresh_tokens)

    def _token(self, data, client_id):
        if data["grant_type"] == DEVICE_CODE_GRANT:
            return self._device_token(data["device_code"], client_id)

        if data["grant_type"] == "authorization_code":
            sub, challenge, redirect_uri = self.codes.pop(data["code"], (None, None, None))
            verifier_challenge = urlsafe_b64encode(sha256(data["code_verifier"].encode()).digest()).rstrip(b"=").decode()
            if sub is None or challenge != verifier_challenge or redirect_uri != data["redirect_uri"]:
                return FakeResponse(400, {"error": "invalid_grant"})
            new_refresh_token = self.issue_refresh_tokens
        else:
            sub = self.refresh_tokens.get(data["refresh_token"])
            if sub is None:
                return FakeResponse(400, {"error": "invalid_grant"})

            if self.rotate_refresh_tokens:
                del self.refresh_tokens[data["refresh_token"]]

            if self.on_refresh:
                self.on_refresh()

            new_refresh_token = self.rotate_refresh_tokens

        return self._issue(sub, client_id, new_refresh_token)

    def _issue(self, sub, client_id, new_refresh_token):
        access_token = token_urlsafe(16)
        self.access_tokens[access_token] = sub
        self.token_clients[access_token] = client_id
        tokens = {"access_token": access_token, "id_token": f"id-{sub}", "expires_in": 300}
        if new_refresh_token:
            tokens["refresh_token"] = token_urlsafe(16)
            self.refresh_tokens[tokens["refresh_token"]] = sub

        if self.refresh_expires_in is not None:
            tokens["refresh_expires_in"] = self.refresh_expires_in

        return FakeResponse(200, tokens)


@pytest.fixture
def oidc_provider():
    return FakeOIDCProvider()


@pytest.fixture
def oidc_client(oidc_provider):
    return OIDCClient(
        discovery_url=oidc_provider.discovery_url,
        client_id=oidc_provider.client_id,
        client_secret=oidc_provider.client_secret,
        session=oidc_provider,
    )
