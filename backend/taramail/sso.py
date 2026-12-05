"""Webmail single sign-on with Keycloak."""

import json
from contextlib import suppress
from secrets import token_urlsafe
from time import time

from attrs import define
from keycloak import (
    KeycloakError,
    KeycloakOpenID,
)
from keycloak.pkce_utils import (
    generate_code_challenge,
    generate_code_verifier,
)
from sqlalchemy import select

from taramail.db import DBSession
from taramail.models import (
    DomainModel,
    MailboxModel,
    UserAttributesModel,
)
from taramail.store import Store

SESSION_COOKIE = "taramail_sso"
STATE_COOKIE = "taramail_sso_state"
MAIL_GROUPS = {"mail", "mail-admin"}


class SSOError(Exception):
    """Raised when a Keycloak account may not sign in to the webmail."""


@define(frozen=True)
class SSOManager:

    db: DBSession
    store: Store
    keycloak_openid: KeycloakOpenID
    redirect_uri: str
    refresh_interval: int = 300

    def start_login(self) -> tuple[str, str]:
        """Return the Keycloak login URL and its state."""
        state = token_urlsafe(32)
        verifier = generate_code_verifier()
        challenge, method = generate_code_challenge(verifier)
        self.store.set(f"sso:state:{state}", verifier, 600)
        url = self.keycloak_openid.auth_url(
            self.redirect_uri,
            scope="openid",
            state=state,
            code_challenge=challenge,
            code_challenge_method=method,
        )
        return url, state

    def finish_login(self, code: str, state: str) -> str:
        """Exchange the code of a Keycloak login for a new session ID.

        Raises SSOError when the state is unknown or the account may not sign in.
        """
        verifier = self.store.get(f"sso:state:{state}")
        if verifier is None:
            raise SSOError("Unknown login state")

        self.store.delete(f"sso:state:{state}")
        tokens = self.keycloak_openid.token(
            grant_type="authorization_code",
            code=code,
            redirect_uri=self.redirect_uri,
            code_verifier=verifier,
        )
        username = self._get_username(tokens)
        session_id = token_urlsafe(32)
        self._save_session(session_id, username, tokens)
        return session_id

    def get_session_username(self, session_id: str) -> str | None:
        """Return the mailbox of a session, or None once it ended.

        The session ends when Keycloak no longer refreshes its token, or the
        account may no longer sign in to the mailbox.
        """
        data = self.store.get(f"sso:session:{session_id}")
        if data is None:
            return None

        session = json.loads(data)
        if time() - session["checked"] >= self.refresh_interval:
            try:
                tokens = self.keycloak_openid.refresh_token(session["refresh_token"])
                username = self._get_username(tokens)
            except (KeycloakError, SSOError):
                username = None

            if username != session["username"]:
                self.store.delete(f"sso:session:{session_id}")
                return None

            self._save_session(session_id, session["username"], tokens)

        return session["username"]

    def logout(self, session_id: str) -> None:
        """End the session, and the Keycloak session with it."""
        data = self.store.get(f"sso:session:{session_id}")
        if data is None:
            return

        self.store.delete(f"sso:session:{session_id}")
        with suppress(KeycloakError):
            self.keycloak_openid.logout(json.loads(data)["refresh_token"])

    def _save_session(self, session_id: str, username: str, tokens: dict) -> None:
        session = {"username": username, "refresh_token": tokens["refresh_token"], "checked": time()}
        self.store.set(f"sso:session:{session_id}", json.dumps(session), tokens["refresh_expires_in"])

    def _get_username(self, tokens: dict) -> str:
        """Return the mailbox of the account, linking it on the first login by verified email."""
        claims = self.keycloak_openid.decode_token(tokens["access_token"])
        if not MAIL_GROUPS & set(claims.get("groups", [])):
            raise SSOError(f"{claims['sub']} is not in a mail group")

        query = (
            select(MailboxModel, DomainModel.active, UserAttributesModel.sogo_access)
            .join(DomainModel, MailboxModel.domain == DomainModel.domain)
            .join(UserAttributesModel, MailboxModel.username == UserAttributesModel.username)
            .where(MailboxModel.kind.not_in(["location", "thing", "group"]))
        )
        row = self.db.execute(query.where(MailboxModel.keycloak_id == claims["sub"])).first()
        if row is None and claims.get("email_verified"):
            row = self.db.execute(query.where(
                MailboxModel.username == claims["email"].lower(),
                MailboxModel.keycloak_id.is_(None),
            )).first()

        if row is None:
            raise SSOError(f"No mailbox for {claims['sub']}")

        mailbox, domain_active, sogo_access = row
        if not (mailbox.active and domain_active and sogo_access):
            raise SSOError(f"Webmail denied for {mailbox.username}")

        mailbox.keycloak_id = claims["sub"]
        return mailbox.username
