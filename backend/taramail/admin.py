"""Admin authentication of the API."""

from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import ip_address
from secrets import token_urlsafe

from attrs import define
from pydantic import BaseModel, ConfigDict
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from taramail.db import DBSession
from taramail.models import ApiTokenAccess, ApiTokenModel
from taramail.oidc import OIDCClient

READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class AdminAuthError(Exception):
    """Raised when a token is missing, unknown or expired."""


class AdminDeniedError(Exception):
    """Raised when a valid token may not make the request."""


class ApiTokenAlreadyExistsError(Exception):
    """Raised when a token already has the name."""


class ApiTokenNotFoundError(Exception):
    """Raised when no token has the id."""


class ApiTokenValidationError(Exception):
    """Raised when a token is invalid."""


class ApiTokenCreate(BaseModel):

    name: str
    access: ApiTokenAccess = "rw"


class ApiTokenDetails(BaseModel):

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    access: ApiTokenAccess
    created: datetime
    last_used: datetime | None


class ApiTokenCreated(ApiTokenDetails):
    """Details of a new token, with the token itself: the only time it is shown."""

    token: str


def hash_token(token: str) -> str:
    """Hash of a token to store: SHA-256 is enough for random tokens, and can be looked up."""
    return sha256(token.encode()).hexdigest()


def is_loopback(host: str | None) -> bool:
    """Whether the host is a loopback address, like a client inside the API container."""
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


@define(frozen=True)
class ApiTokenManager:

    db: DBSession

    def get_tokens(self) -> list[ApiTokenModel]:
        return self.db.scalars(select(ApiTokenModel).order_by(ApiTokenModel.id)).all()

    def create_token(self, create: ApiTokenCreate) -> tuple[ApiTokenModel, str]:
        """Return the new token's model and the token, which only the caller sees."""
        name = create.name.strip()
        if not name:
            raise ApiTokenValidationError("Name cannot be empty")

        token = token_urlsafe(32)
        model = ApiTokenModel(name=name, token_hash=hash_token(token), access=create.access)
        self.db.add(model)
        try:
            self.db.flush()
        except IntegrityError as e:
            raise ApiTokenAlreadyExistsError(f"Token already exists: {name}") from e

        return model, token

    def delete_token(self, token_id: int) -> None:
        result = self.db.execute(delete(ApiTokenModel).where(ApiTokenModel.id == token_id))
        if result.rowcount == 0:
            raise ApiTokenNotFoundError(f"Token {token_id} not found")

    def use_token(self, token: str) -> ApiTokenModel | None:
        """Return the model of the token, recording its use, or None for an unknown token."""
        model = self.db.scalars(
            select(ApiTokenModel).where(ApiTokenModel.token_hash == hash_token(token))
        ).one_or_none()
        if model is not None:
            model.last_used = datetime.now(UTC)

        return model


@define(frozen=True)
class AdminAuth:
    """Authenticate admins of the API by bearer token.

    A token is either one of `tokens`, or an OAuth access token issued to
    `client_id` by the provider of `oidc`, for an account in `admin_group`.
    """

    tokens: ApiTokenManager
    oidc: OIDCClient | None = None
    client_id: str | None = None
    admin_group: str | None = None
    groups_claim: str = "groups"

    def authenticate(self, token: str | None, method: str) -> str:
        """Return the name of the admin making a request with the method, for logs."""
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

        groups = claims.get(self.groups_claim) or []
        if isinstance(groups, str):
            groups = [groups]

        if self.admin_group is None or self.admin_group not in groups:
            raise AdminDeniedError(f"{claims.get('sub')} is not in the admin group")

        return claims.get("preferred_username") or claims["sub"]
