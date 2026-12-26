"""API token management."""

from collections.abc import Sequence
from datetime import UTC, datetime
from hashlib import sha256
from secrets import token_urlsafe
from typing import cast

from attrs import define
from pydantic import BaseModel, ConfigDict
from sqlalchemy import CursorResult, delete, select
from sqlalchemy.exc import IntegrityError

from taramail.db import DBSession
from taramail.models import ApiTokenAccess, ApiTokenModel


class ApiTokenError(Exception):
    """Base exception for API token errors."""


class ApiTokenAlreadyExistsError(ApiTokenError):
    """Raised when a token already has the name."""


class ApiTokenNotFoundError(ApiTokenError):
    """Raised when no token has the id."""


class ApiTokenValidationError(ApiTokenError):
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


def hash_api_token(token: str) -> str:
    """Hash of a token to store: SHA-256 is enough for random tokens, and can be looked up."""
    return sha256(token.encode()).hexdigest()


@define(frozen=True)
class ApiTokenManager:

    db: DBSession

    def get_tokens(self) -> Sequence[ApiTokenModel]:
        return self.db.scalars(select(ApiTokenModel).order_by(ApiTokenModel.id)).all()

    def create_token(self, create: ApiTokenCreate) -> tuple[ApiTokenModel, str]:
        """Return the new token's model and the token, which only the caller sees."""
        name = create.name.strip()
        if not name:
            raise ApiTokenValidationError("Name cannot be empty")

        token = token_urlsafe(32)
        model = ApiTokenModel(name=name, token_hash=hash_api_token(token), access=create.access)
        self.db.add(model)
        try:
            self.db.flush()
        except IntegrityError as e:
            raise ApiTokenAlreadyExistsError(f"Token already exists: {name}") from e

        return model, token

    def delete_token(self, token_id: int) -> None:
        result = cast(CursorResult, self.db.execute(delete(ApiTokenModel).where(ApiTokenModel.id == token_id)))
        if result.rowcount == 0:
            raise ApiTokenNotFoundError(f"Token {token_id} not found")

    def use_token(self, token: str) -> ApiTokenModel | None:
        """Return the model of the token, recording its use, or None for an unknown token."""
        model = self.db.scalars(
            select(ApiTokenModel).where(ApiTokenModel.token_hash == hash_api_token(token))
        ).one_or_none()
        if model is not None:
            model.last_used = datetime.now(UTC)

        return model
