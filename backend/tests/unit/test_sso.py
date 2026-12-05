"""Unit tests for the sso module."""

from urllib.parse import parse_qs, urlsplit

import pytest

from taramail.models import (
    DomainModel,
    MailboxModel,
    UserAttributesModel,
)
from taramail.sso import (
    SSOError,
    SSOManager,
)

REDIRECT_URI = "https://mail.test.local/sso/callback"


@pytest.fixture
def sso_manager(db_session, keycloak_openid, redis_store):
    return SSOManager(db_session, redis_store, keycloak_openid, REDIRECT_URI)


@pytest.fixture
def mailbox(db_model, unique):
    domain = db_model(DomainModel)
    mailbox = db_model(MailboxModel, domain=domain.domain, username=f"{unique('text')}@{domain.domain}")
    db_model(UserAttributesModel, username=mailbox.username)
    return mailbox


def login(sso_manager, keycloak_openid, sub):
    """Sign in through Keycloak and return the session ID."""
    _url, state = sso_manager.start_login()
    return sso_manager.finish_login(keycloak_openid.login(sub), state)


def test_sso_manager_start_login(sso_manager):
    """Starting a login should redirect to Keycloak with the state, the callback and a PKCE challenge."""
    url, state = sso_manager.start_login()
    query = parse_qs(urlsplit(url).query)
    assert query["state"] == [state]
    assert query["redirect_uri"] == [REDIRECT_URI]
    assert query["code_challenge_method"] == ["S256"]


def test_sso_manager_finish_login_unknown_state(sso_manager, keycloak_openid, mailbox):
    """Finishing a login with a state that was not started should raise SSOError."""
    sub = keycloak_openid.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    with pytest.raises(SSOError):
        sso_manager.finish_login(keycloak_openid.login(sub), "unknown")


def test_sso_manager_finish_login_state_once(sso_manager, keycloak_openid, mailbox):
    """A login state should only finish one login."""
    sub = keycloak_openid.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    _url, state = sso_manager.start_login()
    sso_manager.finish_login(keycloak_openid.login(sub), state)
    with pytest.raises(SSOError):
        sso_manager.finish_login(keycloak_openid.login(sub), state)


@pytest.mark.parametrize("group", ["mail", "mail-admin"])
def test_sso_manager_login_links_verified_email(group, sso_manager, keycloak_openid, mailbox):
    """The first login of a mail account with a verified mailbox address should link it to the mailbox."""
    sub = keycloak_openid.add_user(groups=[group], email=mailbox.username.upper(), email_verified=True)
    session_id = login(sso_manager, keycloak_openid, sub)
    assert sso_manager.get_session_username(session_id) == mailbox.username
    assert mailbox.keycloak_id == sub


def test_sso_manager_login_linked_mailbox(sso_manager, keycloak_openid, mailbox, db_session, unique):
    """An account linked to a mailbox should sign in to it, whatever its email."""
    sub = keycloak_openid.add_user(groups=["mail"], email=unique("email"), email_verified=True)
    mailbox.keycloak_id = sub
    db_session.flush()
    session_id = login(sso_manager, keycloak_openid, sub)
    assert sso_manager.get_session_username(session_id) == mailbox.username


@pytest.mark.parametrize("claims", [
    {"groups": ["grafana"], "email_verified": True},
    {"groups": ["mail"], "email_verified": False},
])
def test_sso_manager_login_refused(claims, sso_manager, keycloak_openid, mailbox):
    """An account outside the mail groups, or with an unverified email, should not sign in."""
    sub = keycloak_openid.add_user(email=mailbox.username, **claims)
    with pytest.raises(SSOError):
        login(sso_manager, keycloak_openid, sub)


def test_sso_manager_login_email_of_linked_mailbox(sso_manager, keycloak_openid, mailbox, db_session, unique):
    """A verified email should not sign in to a mailbox linked to another account."""
    mailbox.keycloak_id = unique("text")
    db_session.flush()
    sub = keycloak_openid.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    with pytest.raises(SSOError):
        login(sso_manager, keycloak_openid, sub)


@pytest.mark.parametrize("model, key, attrs", [
    (MailboxModel, "username", {"active": False}),
    (DomainModel, "domain", {"active": False}),
    (UserAttributesModel, "username", {"sogo_access": False}),
])
def test_sso_manager_login_denied(model, key, attrs, sso_manager, keycloak_openid, mailbox, db_session):
    """An inactive mailbox or domain, or a mailbox without webmail access, should not sign in."""
    row = db_session.get(model, getattr(mailbox, key))
    for name, value in attrs.items():
        setattr(row, name, value)
    db_session.flush()

    sub = keycloak_openid.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    with pytest.raises(SSOError):
        login(sso_manager, keycloak_openid, sub)


def test_sso_manager_get_session_username_unknown(sso_manager):
    """An unknown session should have no username."""
    assert sso_manager.get_session_username("unknown") is None


def test_sso_manager_refresh_removed_from_groups(sso_manager, keycloak_openid, mailbox):
    """A session should end on refresh once its account leaves the mail groups."""
    sub = keycloak_openid.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    session_id = login(sso_manager, keycloak_openid, sub)
    keycloak_openid.users[sub]["groups"] = []
    manager = SSOManager(sso_manager.db, sso_manager.store, keycloak_openid, REDIRECT_URI, refresh_interval=0)
    assert manager.get_session_username(session_id) is None


def test_sso_manager_refresh_keycloak_session_ended(sso_manager, keycloak_openid, mailbox):
    """A session should end on refresh once Keycloak ends its session."""
    sub = keycloak_openid.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    session_id = login(sso_manager, keycloak_openid, sub)
    keycloak_openid.sessions.clear()
    manager = SSOManager(sso_manager.db, sso_manager.store, keycloak_openid, REDIRECT_URI, refresh_interval=0)
    assert manager.get_session_username(session_id) is None


def test_sso_manager_refresh_keeps_session(sso_manager, keycloak_openid, mailbox):
    """A session should keep its mailbox on refresh while its account may still sign in."""
    sub = keycloak_openid.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    session_id = login(sso_manager, keycloak_openid, sub)
    manager = SSOManager(sso_manager.db, sso_manager.store, keycloak_openid, REDIRECT_URI, refresh_interval=0)
    manager.get_session_username(session_id)
    assert manager.get_session_username(session_id) == mailbox.username


def test_sso_manager_logout(sso_manager, keycloak_openid, mailbox):
    """Logging out should end the session and its Keycloak session."""
    sub = keycloak_openid.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    session_id = login(sso_manager, keycloak_openid, sub)
    sso_manager.logout(session_id)
    assert sso_manager.get_session_username(session_id) is None
    assert keycloak_openid.sessions == {}
