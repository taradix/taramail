"""OpenID Connect client of any provider, from its discovery document."""

from urllib.parse import urlencode

import requests
from attrs import define, field


class OIDCError(Exception):
    """Raised when the provider refuses a request."""


@define(frozen=True)
class OIDCClient:
    """Client of the authorization code flow.

    Claims come from the userinfo endpoint, which the API reaches directly,
    so no token signature needs checking.
    """

    discovery_url: str
    client_id: str
    client_secret: str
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
            data={"token": token},
            auth=(self.client_id, self.client_secret),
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
        return self._request("POST", self.metadata()["token_endpoint"], data=data, auth=(self.client_id, self.client_secret))

    def _request(self, method: str, url: str, **kwargs) -> dict:
        try:
            response = self.session.request(method, url, timeout=10, **kwargs)
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as e:
            raise OIDCError(f"{method} {url} failed: {e}") from e
