"""Admin authentication of the API."""

from hmac import compare_digest

from attrs import define

from taramail.oidc import OIDCClient


class AdminAuthError(Exception):
    """Raised when a token is missing, unknown or expired."""


class AdminDeniedError(Exception):
    """Raised when a valid token belongs to an account that isn't an admin."""


@define(frozen=True)
class AdminAuth:
    """Authenticate admins of the API by bearer token.

    A token is either `api_token`, set on the server, or an OAuth access
    token issued to `client_id` by the provider of `oidc`, for an account in
    `admin_group`.
    """

    api_token: str | None = None
    oidc: OIDCClient | None = None
    client_id: str | None = None
    admin_group: str | None = None
    groups_claim: str = "groups"

    def authenticate(self, token: str | None) -> str:
        """Return the name of the admin, for logs."""
        if not token:
            raise AdminAuthError("Missing token")

        if self.api_token and compare_digest(token.encode(), self.api_token.encode()):
            return "API_TOKEN"

        if self.oidc is None or self.client_id is None:
            raise AdminAuthError("Invalid token")

        return self.check_claims(self.oidc.introspect(token))

    def check_claims(self, claims: dict) -> str:
        """Return the name of the admin from the introspection claims of an access token."""
        # The provider introspects tokens of any of its clients, so only accept those of client_id.
        if claims.get("active") is not True or claims.get("client_id") != self.client_id:
            raise AdminAuthError("Invalid token")

        groups = claims.get(self.groups_claim) or []
        if isinstance(groups, str):
            groups = [groups]

        if self.admin_group is None or self.admin_group not in groups:
            raise AdminDeniedError(f"{claims.get('sub')} is not in the admin group")

        return claims.get("preferred_username") or claims["sub"]
