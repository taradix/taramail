"""Webmail single sign-on with an OpenID Connect provider."""

import json
from base64 import urlsafe_b64encode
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


@define(frozen=True)
class SSOManager:
    """Sessions of the webmail, signed in by the provider.

    With `allowed_groups`, the account must be in one of them, in the
    `groups_claim` of its claims.
    """

    db: DBSession
    store: Store
    oidc: OIDCClient
    redirect_uri: str
    allowed_groups: frozenset[str] = field(factory=frozenset)
    groups_claim: str = "groups"
    refresh_interval: int = 300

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
            raise SSOError("Unknown login state")

        self.store.delete(f"sso:state:{state}")
        tokens = self.oidc.token(code, self.redirect_uri, verifier)
        username = self._get_username(tokens)
        session_id = token_urlsafe(32)
        self._save_session(session_id, username, tokens)
        return session_id

    def get_session_username(self, session_id: str) -> str | None:
        """Return the mailbox of a session, or None once it ended.

        The session ends when the provider no longer refreshes its token, or
        the account may no longer sign in to the mailbox.
        """
        session = self._load_session(session_id)
        if session is None:
            return None

        if time() - session["checked"] >= self.refresh_interval:
            try:
                tokens = self.oidc.refresh(session["refresh_token"])
                username = self._get_username(tokens)
            except (OIDCError, SSOError):
                username = None

            if username != session["username"]:
                self.store.delete(f"sso:session:{session_id}")
                return None

            self._save_session(session_id, username, tokens)

        return session["username"]

    def logout(self, session_id: str, post_logout_redirect_uri: str) -> str | None:
        """End the session, and return the URL that ends it at the provider, if any."""
        session = self._load_session(session_id) or {}
        self.store.delete(f"sso:session:{session_id}")
        try:
            return self.oidc.logout_url(post_logout_redirect_uri, session.get("id_token"))
        except OIDCError:
            return None

    def _load_session(self, session_id: str) -> dict | None:
        data = self.store.get(f"sso:session:{session_id}")
        return data and json.loads(data)

    def _save_session(self, session_id: str, username: str, tokens: dict) -> None:
        session = {
            "username": username,
            "refresh_token": tokens["refresh_token"],
            "id_token": tokens.get("id_token"),
            "checked": time(),
        }
        self.store.set(f"sso:session:{session_id}", json.dumps(session), tokens.get("refresh_expires_in", 86400))

    def _get_username(self, tokens: dict) -> str:
        """Return the mailbox of the account, linking it on the first login by verified email."""
        claims = self.oidc.userinfo(tokens["access_token"])
        issuer, subject = claims["iss"], claims["sub"]
        if self.allowed_groups and not self.allowed_groups & set(claims.get(self.groups_claim) or []):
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
        if row is None and claims.get("email_verified") and claims.get("email"):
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
