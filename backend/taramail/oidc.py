"""OpenID Connect client of any provider, from its discovery document."""

from urllib.parse import urlencode

import requests
from attrs import define, field

DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


class OIDCError(Exception):
    """Raised when the provider refuses a request, with its OAuth error code if any."""

    def __init__(self, message: str, error: str | None = None):
        super().__init__(message)
        self.error = error


@define(frozen=True)
class OIDCClient:
    """Client of the authorization code and device authorization flows.

    Claims come from the userinfo endpoint, which the API reaches directly,
    so no token signature needs checking. Without `client_secret`, the
    client is public, like a command line, and sends only its `client_id`.
    """

    discovery_url: str
    client_id: str
    client_secret: str | None = None
    scopes: str = "openid email profile"
    session: requests.Session = field(factory=requests.Session)

    def metadata(self) -> dict:
        return self._request("GET", self.discovery_url)

    def auth_url(self, redirect_uri: str, state: str, code_challenge: str) -> str:
        query = urlencode({
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "scope": self.scopes,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        })
        return f"{self.metadata()['authorization_endpoint']}?{query}"

    def token(self, code: str, redirect_uri: str, code_verifier: str) -> dict:
        return self._token({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        })

    def refresh(self, refresh_token: str) -> dict:
        return self._token({"grant_type": "refresh_token", "refresh_token": refresh_token})

    def device_authorization(self) -> dict:
        """Start a device login, returning its device_code and the URL where the user approves it."""
        return self._request(
            "POST",
            self.metadata()["device_authorization_endpoint"],
            **self._client_auth({"scope": self.scopes}),
        )

    def device_token(self, device_code: str) -> dict:
        """Return the tokens of an approved device login, or raise OIDCError with its error, like authorization_pending."""
        return self._token({"grant_type": DEVICE_CODE_GRANT, "device_code": device_code})

    def userinfo(self, access_token: str) -> dict:
        """Return the claims of the account, with the issuer of the provider."""
        metadata = self.metadata()
        claims = self._request("GET", metadata["userinfo_endpoint"], headers={"Authorization": f"Bearer {access_token}"})
        return {**claims, "iss": metadata["issuer"]}

    def introspect(self, token: str) -> dict:
        """Return the claims of a token, with active false when the provider doesn't accept it."""
        return self._request(
            "POST",
            self.metadata()["introspection_endpoint"],
            **self._client_auth({"token": token}),
        )

    def logout_url(self, post_logout_redirect_uri: str, id_token: str | None) -> str | None:
        """Return the URL that ends the session at the provider, if it has one."""
        endpoint = self.metadata().get("end_session_endpoint")
        if endpoint is None:
            return None

        query = {"client_id": self.client_id, "post_logout_redirect_uri": post_logout_redirect_uri}
        if id_token:
            query["id_token_hint"] = id_token

        return f"{endpoint}?{urlencode(query)}"

    def _token(self, data: dict) -> dict:
        return self._request("POST", self.metadata()["token_endpoint"], **self._client_auth(data))

    def _client_auth(self, data: dict) -> dict:
        if self.client_secret is None:
            return {"data": {**data, "client_id": self.client_id}}

        return {"data": data, "auth": (self.client_id, self.client_secret)}

    def _request(self, method: str, url: str, **kwargs) -> dict:
        try:
            response = self.session.request(method, url, timeout=10, **kwargs)
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as e:
            raise OIDCError(f"{method} {url} failed: {e}", _error_code(e)) from e


def _error_code(e: Exception) -> str | None:
    if not isinstance(e, requests.RequestException) or e.response is None:
        return None
    try:
        return e.response.json().get("error")
    except (AttributeError, ValueError):
        return None
