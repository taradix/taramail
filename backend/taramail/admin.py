"""Admin authentication of the API."""

from ipaddress import ip_address

from attrs import define

from taramail.api_token import ApiTokenManager
from taramail.oidc import OIDCClient

READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class AdminAuthError(Exception):
    """Raised when a token is missing, unknown or expired."""


class AdminDeniedError(Exception):
    """Raised when a valid token may not make the request."""


def _is_loopback(host: str | None) -> bool:
    try:
        return host is not None and ip_address(host).is_loopback
    except ValueError:
        return False


@define(frozen=True)
class AdminAuth:
    """Authenticate admins of the API.

    An admin is a client on loopback, or the bearer of one of `tokens`, or
    of an OAuth access token issued to `client_id` by the provider of
    `oidc`, for an account in `admin_group`.
    """

    tokens: ApiTokenManager
    oidc: OIDCClient | None = None
    client_id: str | None = None
    admin_group: str | None = None
    groups_claim: str = "groups"

    def authenticate(self, token: str | None, method: str, client_host: str | None) -> str:
        """Return the name of the admin making a request, for logs.

        `client_host` must be the TCP peer, never from a header like X-Real-IP
        or X-Forwarded-For: only a client inside the API container, like
        `docker compose exec api taramail`, connects from loopback.
        """
        if _is_loopback(client_host):
            return "localhost"

        if not token:
            raise AdminAuthError("Missing token")

        if model := self.tokens.use_token(token):
            if model.access != "rw" and method not in READ_METHODS:
                raise AdminDeniedError(f"Token {model.name} is read-only")

            return f"token:{model.name}"

        if self.oidc is None or self.client_id is None:
            raise AdminAuthError("Invalid token")

        return self.check_claims(self.oidc.introspect(token))

    def check_claims(self, claims: dict) -> str:
        """Return the name of the admin from the introspection claims of an access token."""
        # The provider introspects tokens of any of its clients, so only accept those of client_id.
        if claims.get("active") is not True or claims.get("client_id") != self.client_id:
            raise AdminAuthError("Invalid token")

        name = claims.get("preferred_username") or claims.get("sub")
        if not name:
            raise AdminAuthError("Invalid token")
        groups = claims.get(self.groups_claim) or []
        if isinstance(groups, str):
            groups = [groups]

        if self.admin_group is None or self.admin_group not in groups:
            raise AdminDeniedError(f"{name} is not in the admin group")

        return name
