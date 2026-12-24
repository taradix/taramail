"""Webmail single sign-on with an OpenID Connect provider."""

import json
from base64 import urlsafe_b64encode
from collections.abc import Callable
from hashlib import sha256
from secrets import token_urlsafe
from time import time

from attrs import define, field
from sqlalchemy import select

from taramail.db import DBSession
from taramail.models import (
    DomainModel,
    IdentityLinkModel,
    MailboxModel,
    UserAttributesModel,
)
from taramail.oidc import (
    OIDCClient,
    OIDCError,
)
from taramail.store import Store

SESSION_COOKIE = "taramail_sso"
STATE_COOKIE = "taramail_sso_state"


class SSOError(Exception):
    """Raised when an account may not sign in to the webmail."""


class SSOStateError(SSOError):
    """Raised when a login comes back with an unknown or expired state."""


@define(frozen=True)
class SSOManager:
    """Sessions of the webmail, signed in by the provider.

    With `allowed_groups`, the account must be in one of them, in the
    `groups_claim` of its claims.
    """

    db: DBSession
    store: Store
    oidc: OIDCClient
    base_url: str
    allowed_groups: frozenset[str] = field(factory=frozenset)
    groups_claim: str = "groups"
    refresh_interval: int = 300
    session_ttl: int = 86400
    clock: Callable[[], float] = time

    @property
    def redirect_uri(self) -> str:
        return f"{self.base_url}/sso/callback"

    def start_login(self) -> tuple[str, str]:
        """Return the provider's login URL and its state."""
        state = token_urlsafe(32)
        verifier = token_urlsafe(64)
        challenge = urlsafe_b64encode(sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        self.store.set(f"sso:state:{state}", verifier, 600)
        return self.oidc.auth_url(self.redirect_uri, state, challenge), state

    def finish_login(self, code: str, state: str) -> str:
        """Exchange the code of a login for a new session ID.

        Raises SSOError when the state is unknown or the account may not sign in.
        """
        verifier = self.store.get(f"sso:state:{state}")
        if verifier is None:
            raise SSOStateError("Unknown or expired login state")

        self.store.delete(f"sso:state:{state}")
        tokens = self.oidc.token(code, self.redirect_uri, verifier)
        if "refresh_token" not in tokens:
            raise OIDCError("The provider issued no refresh token, needed to check the account again")

        session = {"username": self._resolve_mailbox(tokens)}
        session_id = token_urlsafe(32)
        self._save_session(session_id, session, tokens)
        return session_id

    def get_session_username(self, session_id: str) -> str | None:
        """Return the mailbox of a session, or None once it ended.

        The session ends when the provider no longer refreshes its token, or
        the account may no longer sign in to the mailbox.
        """
        session = self._load_session(session_id)
        if session is None:
            return None

        if self.clock() - session["checked"] >= self.refresh_interval:
            # Mark it checked first, so the requests SOGo sends meanwhile don't reuse the refresh token.
            session["checked"] = self.clock()
            self.store.set(f"sso:session:{session_id}", json.dumps(session), session["ttl"])
            try:
                tokens = self.oidc.refresh(session["refresh_token"])
                username = self._resolve_mailbox(tokens)
            except (OIDCError, SSOError):
                username = None

            if username != session["username"]:
                self.store.delete(f"sso:session:{session_id}")
                return None

            self._save_session(session_id, session, tokens)

        return session["username"]

    def logout(self, session_id: str | None) -> str | None:
        """End the session, and return the URL that ends it at the provider, if any."""
        session = (session_id and self._load_session(session_id)) or {}
        if session_id:
            self.store.delete(f"sso:session:{session_id}")

        try:
            return self.oidc.logout_url(f"{self.base_url}/SOGo/", session.get("id_token"))
        except OIDCError:
            return None

    def _load_session(self, session_id: str) -> dict | None:
        data = self.store.get(f"sso:session:{session_id}")
        return json.loads(data) if data else None

    def _save_session(self, session_id: str, session: dict, tokens: dict) -> None:
        """Save the session with its new tokens; a refresh may keep the previous ones."""
        session = {
            **session,
            "refresh_token": tokens.get("refresh_token", session.get("refresh_token")),
            "id_token": tokens.get("id_token", session.get("id_token")),
            "checked": self.clock(),
            # refresh_expires_in is Keycloak's; other providers keep session_ttl.
            "ttl": tokens.get("refresh_expires_in", self.session_ttl),
        }
        self.store.set(f"sso:session:{session_id}", json.dumps(session), session["ttl"])

    def _resolve_mailbox(self, tokens: dict) -> str:
        """Return the mailbox of the account, linking it on the first login by verified email."""
        claims = self.oidc.userinfo(tokens["access_token"])
        issuer, subject = claims["iss"], claims["sub"]
        groups = claims.get(self.groups_claim) or []
        if isinstance(groups, str):
            groups = [groups]

        if self.allowed_groups and not self.allowed_groups & set(groups):
            raise SSOError(f"{subject} is not in an allowed group")

        query = (
            select(MailboxModel, DomainModel.active, UserAttributesModel.sogo_access)
            .join(DomainModel, MailboxModel.domain == DomainModel.domain)
            .join(UserAttributesModel, MailboxModel.username == UserAttributesModel.username)
            .outerjoin(IdentityLinkModel, MailboxModel.username == IdentityLinkModel.username)
            .where(MailboxModel.kind.not_in(["location", "thing", "group"]))
        )
        row = self.db.execute(query.where(
            IdentityLinkModel.issuer == issuer,
            IdentityLinkModel.subject == subject,
        )).first()
        # Some providers send email_verified as a string.
        email_verified = str(claims.get("email_verified")).lower() == "true"
        if row is None and email_verified and claims.get("email"):
            row = self.db.execute(query.where(
                MailboxModel.username == claims["email"].lower(),
                IdentityLinkModel.username.is_(None),
            )).first()
            if row:
                self.db.add(IdentityLinkModel(username=row[0].username, issuer=issuer, subject=subject))

        if row is None:
            raise SSOError(f"No mailbox for {subject}")

        mailbox, domain_active, sogo_access = row
        if not (mailbox.active and domain_active and sogo_access):
            raise SSOError(f"Webmail denied for {mailbox.username}")

        return mailbox.username
