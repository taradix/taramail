"""Unit tests for the sso module."""

from urllib.parse import parse_qs, urlsplit

import pytest

from taramail.models import (
    DomainModel,
    IdentityLinkModel,
    MailboxModel,
    UserAttributesModel,
)
from taramail.oidc import OIDCError
from taramail.sso import (
    SSOError,
    SSOManager,
    SSOStateError,
)

BASE_URL = "https://mail.test.local"


@pytest.fixture
def sso_manager(db_session, oidc_client, redis_store):
    return SSOManager(db_session, redis_store, oidc_client, BASE_URL, frozenset({"mail", "mail-admin"}))


def refreshing(sso_manager):
    """The same manager, refreshing on every request."""
    return SSOManager(
        sso_manager.db, sso_manager.store, sso_manager.oidc, BASE_URL, sso_manager.allowed_groups, refresh_interval=0,
    )


@pytest.fixture
def mailbox(db_model, unique):
    domain = db_model(DomainModel)
    mailbox = db_model(MailboxModel, domain=domain.domain, username=f"{unique('text')}@{domain.domain}")
    db_model(UserAttributesModel, username=mailbox.username)
    return mailbox


def login(sso_manager, oidc_provider, sub):
    """Sign in at the provider and return the session ID."""
    url, state = sso_manager.start_login()
    return sso_manager.finish_login(oidc_provider.login(sub, url), state)


def test_sso_manager_start_login(sso_manager):
    """Starting a login should redirect to the provider with the state, the callback and a PKCE challenge."""
    url, state = sso_manager.start_login()
    query = parse_qs(urlsplit(url).query)
    assert query["state"] == [state]
    assert query["redirect_uri"] == [f"{BASE_URL}/sso/callback"]
    assert query["code_challenge_method"] == ["S256"]


def test_sso_manager_finish_login_unknown_state(sso_manager, oidc_provider, mailbox):
    """Finishing a login with a state that was not started should raise SSOError."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    with pytest.raises(SSOStateError):
        sso_manager.finish_login(oidc_provider.login(sub, sso_manager.start_login()[0]), "unknown")


def test_sso_manager_finish_login_state_once(sso_manager, oidc_provider, mailbox):
    """A login state should only finish one login."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    url, state = sso_manager.start_login()
    sso_manager.finish_login(oidc_provider.login(sub, url), state)
    with pytest.raises(SSOError):
        sso_manager.finish_login(oidc_provider.login(sub, url), state)


@pytest.mark.parametrize("group", ["mail", "mail-admin"])
def test_sso_manager_login_links_verified_email(group, sso_manager, oidc_provider, mailbox, db_session):
    """The first login of a mail account with a verified mailbox address should link it to the mailbox."""
    sub = oidc_provider.add_user(groups=[group], email=mailbox.username.upper(), email_verified=True)
    session_id = login(sso_manager, oidc_provider, sub)
    assert sso_manager.get_session_username(session_id) == mailbox.username
    db_session.flush()
    assert db_session.get(IdentityLinkModel, mailbox.username).subject == sub


def test_sso_manager_login_linked_mailbox(sso_manager, oidc_provider, mailbox, db_session, unique):
    """An account linked to a mailbox should sign in to it, whatever its email."""
    sub = oidc_provider.add_user(groups=["mail"], email=unique("email"), email_verified=True)
    db_session.add(IdentityLinkModel(username=mailbox.username, issuer=oidc_provider.issuer, subject=sub))
    db_session.flush()
    session_id = login(sso_manager, oidc_provider, sub)
    assert sso_manager.get_session_username(session_id) == mailbox.username


@pytest.mark.parametrize("claims", [
    {"groups": ["grafana"], "email_verified": True},
    {"groups": ["mail"], "email_verified": False},
    {"groups": ["mail"], "email_verified": "false"},
])
def test_sso_manager_login_refused(claims, sso_manager, oidc_provider, mailbox):
    """An account outside the mail groups, or with an unverified email, should not sign in."""
    sub = oidc_provider.add_user(email=mailbox.username, **claims)
    with pytest.raises(SSOError):
        login(sso_manager, oidc_provider, sub)


def test_sso_manager_login_email_of_linked_mailbox(sso_manager, oidc_provider, mailbox, db_session, unique):
    """A verified email should not sign in to a mailbox linked to another account."""
    db_session.add(IdentityLinkModel(username=mailbox.username, issuer=oidc_provider.issuer, subject=unique("text")))
    db_session.flush()
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    with pytest.raises(SSOError):
        login(sso_manager, oidc_provider, sub)


@pytest.mark.parametrize("model, key, attrs", [
    (MailboxModel, "username", {"active": False}),
    (DomainModel, "domain", {"active": False}),
    (UserAttributesModel, "username", {"sogo_access": False}),
])
def test_sso_manager_login_denied(model, key, attrs, sso_manager, oidc_provider, mailbox, db_session):
    """An inactive mailbox or domain, or a mailbox without webmail access, should not sign in."""
    row = db_session.get(model, getattr(mailbox, key))
    for name, value in attrs.items():
        setattr(row, name, value)
    db_session.flush()

    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    with pytest.raises(SSOError):
        login(sso_manager, oidc_provider, sub)


def test_sso_manager_get_session_username_unknown(sso_manager):
    """An unknown session should have no username."""
    assert sso_manager.get_session_username("unknown") is None


def test_sso_manager_refresh_removed_from_groups(sso_manager, oidc_provider, mailbox):
    """A session should end on refresh once its account leaves the mail groups."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    session_id = login(sso_manager, oidc_provider, sub)
    oidc_provider.users[sub]["groups"] = []
    manager = refreshing(sso_manager)
    assert manager.get_session_username(session_id) is None


def test_sso_manager_refresh_provider_session_ended(sso_manager, oidc_provider, mailbox):
    """A session should end on refresh once the provider ends its session."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    session_id = login(sso_manager, oidc_provider, sub)
    oidc_provider.end_sessions()
    manager = refreshing(sso_manager)
    assert manager.get_session_username(session_id) is None


def test_sso_manager_refresh_keeps_session(sso_manager, oidc_provider, mailbox):
    """A session should keep its mailbox on refresh while its account may still sign in.

    The second refresh uses the refresh token that the first one saved.
    """
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    session_id = login(sso_manager, oidc_provider, sub)
    manager = refreshing(sso_manager)
    manager.get_session_username(session_id)
    assert manager.get_session_username(session_id) == mailbox.username


def test_sso_manager_logout(sso_manager, oidc_provider, mailbox):
    """Logging out should end the session."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    session_id = login(sso_manager, oidc_provider, sub)
    sso_manager.logout(session_id)
    assert sso_manager.get_session_username(session_id) is None


def test_sso_manager_logout_url(sso_manager, oidc_provider, mailbox):
    """Logging out should return the provider's logout URL, with the ID token as hint."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    session_id = login(sso_manager, oidc_provider, sub)
    url = sso_manager.logout(session_id)
    query = parse_qs(urlsplit(url).query)
    assert query["id_token_hint"] == [f"id-{sub}"]
    assert query["post_logout_redirect_uri"] == [f"{BASE_URL}/SOGo/"]


def test_sso_manager_login_other_issuer(sso_manager, oidc_provider, mailbox, db_session):
    """An account linked by another provider should not sign in with the same subject."""
    sub = oidc_provider.add_user(groups=["mail"], email="other@example.com", email_verified=True)
    db_session.add(IdentityLinkModel(username=mailbox.username, issuer="https://other.example.com", subject=sub))
    db_session.flush()
    with pytest.raises(SSOError):
        login(sso_manager, oidc_provider, sub)


def test_sso_manager_without_allowed_groups(sso_manager, oidc_provider, mailbox):
    """Without allowed groups, any account with the mailbox's verified email should sign in."""
    manager = SSOManager(sso_manager.db, sso_manager.store, sso_manager.oidc, BASE_URL)
    sub = oidc_provider.add_user(email=mailbox.username, email_verified=True)
    session_id = login(manager, oidc_provider, sub)
    assert manager.get_session_username(session_id) == mailbox.username


def test_sso_manager_groups_claim(sso_manager, oidc_provider, mailbox):
    """The allowed groups should be read from the configured claim."""
    manager = SSOManager(
        sso_manager.db, sso_manager.store, sso_manager.oidc, BASE_URL, frozenset({"mail"}), groups_claim="roles",
    )
    sub = oidc_provider.add_user(roles=["mail"], email=mailbox.username, email_verified=True)
    session_id = login(manager, oidc_provider, sub)
    assert manager.get_session_username(session_id) == mailbox.username


def test_sso_manager_login_string_email_verified(sso_manager, oidc_provider, mailbox):
    """An email_verified sent as the string "true" should link the mailbox, as some providers send it."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified="true")
    session_id = login(sso_manager, oidc_provider, sub)
    assert sso_manager.get_session_username(session_id) == mailbox.username


def test_sso_manager_groups_claim_string(sso_manager, oidc_provider, mailbox):
    """A groups claim sent as a single string should be one group."""
    sub = oidc_provider.add_user(groups="mail", email=mailbox.username, email_verified=True)
    session_id = login(sso_manager, oidc_provider, sub)
    assert sso_manager.get_session_username(session_id) == mailbox.username


def test_sso_manager_login_without_refresh_token(sso_manager, oidc_provider, mailbox):
    """A provider that issues no refresh token should fail the login, since the session could not be checked again."""
    oidc_provider.issue_refresh_tokens = False
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    with pytest.raises(OIDCError):
        login(sso_manager, oidc_provider, sub)


def test_sso_manager_refresh_without_rotation(sso_manager, oidc_provider, mailbox):
    """A refresh that returns no new refresh token should keep the session, with the previous one."""
    oidc_provider.rotate_refresh_tokens = False
    oidc_provider.refresh_expires_in = None
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    session_id = login(sso_manager, oidc_provider, sub)
    manager = refreshing(sso_manager)
    manager.get_session_username(session_id)
    assert manager.get_session_username(session_id) == mailbox.username


def test_sso_manager_refresh_concurrent_request(sso_manager, oidc_provider, mailbox):
    """A request arriving during a refresh should keep the session, without reusing the refresh token."""
    now = [0.0]
    manager = SSOManager(
        sso_manager.db, sso_manager.store, sso_manager.oidc, BASE_URL, sso_manager.allowed_groups, clock=lambda: now[0],
    )
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox.username, email_verified=True)
    session_id = login(manager, oidc_provider, sub)
    concurrent = []
    oidc_provider.on_refresh = lambda: concurrent.append(manager.get_session_username(session_id))
    now[0] = manager.refresh_interval
    manager.get_session_username(session_id)
    assert concurrent == [mailbox.username]
