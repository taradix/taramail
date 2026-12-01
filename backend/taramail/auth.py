"""Authentication layer."""

from abc import (
    ABC,
    abstractmethod,
)

from attrs import define
from pydantic import (
    BaseModel,
    EmailStr,
)
from sqlalchemy import select

from taramail.db import DBSession
from taramail.models import (
    DomainModel,
    MailboxModel,
    UserAttributesModel,
)
from taramail.password import verify_password


class AuthDeniedError(Exception):
    """Raised when the password is right, but the account does not allow this login."""


class AuthContext(BaseModel):

    ip: str
    service: str


class AuthBackend(ABC):

    @abstractmethod
    def authenticate(self, username: EmailStr, password: str, context: AuthContext) -> bool:
        """Authenticate a username and password."""


@define(frozen=True)
class AuthMailboxBackend(AuthBackend):

    db: DBSession

    def authenticate(self, username: EmailStr, password: str, context: AuthContext) -> bool:
        """Authenticate a mailbox.

        Raises AuthDeniedError when the password is right, but the mailbox or
        its domain is inactive, or the service has its access flag off.
        """
        query = (
            select(
                MailboxModel.password,
                MailboxModel.active,
                DomainModel.active,
            )
            .join(DomainModel, MailboxModel.domain == DomainModel.domain)
            .where(
                MailboxModel.kind.not_in(["location", "thing", "group"]),
                MailboxModel.username == username,
            )
        )
        # Like mailcow, a service with an access flag (eas, dav) must be allowed.
        if access := getattr(UserAttributesModel, f"{context.service}_access", None):
            query = query.add_columns(access).join(
                UserAttributesModel, MailboxModel.username == UserAttributesModel.username,
            )

        row = self.db.execute(query.limit(1)).first()
        if row is None or not verify_password(password, row[0]):
            return False

        if not all(row[1:]):
            raise AuthDeniedError(f"Login denied for {username}")

        return True


@define(frozen=True)
class AuthManager:

    backends: list[AuthBackend]

    def authenticate(self, username: EmailStr, password: str, context: AuthContext) -> bool:
        """Return whether a backend authenticates the login.

        Raises AuthDeniedError when no backend does, but one denied it.
        """
        denied = None
        for backend in self.backends:
            try:
                if backend.authenticate(username, password, context):
                    return True
            except AuthDeniedError as error:
                denied = error

        if denied:
            raise denied

        return False
