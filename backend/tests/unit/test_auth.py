"""Unit tests for the auth module."""

from unittest.mock import Mock

import pytest

from taramail.auth import (
    AuthBackend,
    AuthContext,
    AuthDeniedError,
    AuthMailboxBackend,
    AuthManager,
)
from taramail.models import (
    DomainModel,
    MailboxModel,
    UserAttributesModel,
)
from taramail.password import hash_password


@pytest.fixture
def auth_context(unique):
    ip, service = unique("ip"), unique("text")
    return AuthContext(ip=ip, service=service)


def test_auth_mailbox_backend_success(auth_context, db_model, db_session, unique):
    """Authenticating with a valid password should return True."""
    password = unique("password")
    hashed_password = hash_password(password)
    domain = db_model(DomainModel)
    mailbox = db_model(MailboxModel, domain=domain.domain, password=hashed_password)
    backend = AuthMailboxBackend(db_session)
    result = backend.authenticate(mailbox.username, password, auth_context)
    assert result is True


@pytest.mark.parametrize("domain_attrs, mailbox_attrs", [
    ({"active": False}, {}),
    ({}, {"active": False}),
])
def test_auth_mailbox_backend_denied(domain_attrs, mailbox_attrs, auth_context, db_model, db_session, unique):
    """Authenticating an inactive mailbox with the right password should raise AuthDeniedError."""
    password = unique("password")
    hashed_password = hash_password(password)
    domain = db_model(DomainModel, **domain_attrs)
    mailbox = db_model(MailboxModel, domain=domain.domain, password=hashed_password, **mailbox_attrs)
    backend = AuthMailboxBackend(db_session)
    with pytest.raises(AuthDeniedError):
        backend.authenticate(mailbox.username, password, auth_context)


@pytest.mark.parametrize("domain_attrs, mailbox_attrs, right_password", [
    ({}, {}, False),
    ({"active": False}, {}, False),
    ({}, {"active": False}, False),
    ({}, {"kind": "location"}, True),
])
def test_auth_mailbox_backend_failure(
    domain_attrs, mailbox_attrs, right_password, auth_context, db_model, db_session, unique,
):
    """Authenticating with a wrong password, or as a resource mailbox, should return False."""
    password = unique("password")
    domain = db_model(DomainModel, **domain_attrs)
    mailbox = db_model(MailboxModel, domain=domain.domain, password=hash_password(password), **mailbox_attrs)
    backend = AuthMailboxBackend(db_session)
    result = backend.authenticate(mailbox.username, password if right_password else unique("password"), auth_context)
    assert result is False


def test_auth_mailbox_backend_unknown(auth_context, db_session, unique):
    """Authenticating an unknown mailbox should return False."""
    backend = AuthMailboxBackend(db_session)
    result = backend.authenticate(unique("email"), unique("password"), auth_context)
    assert result is False


@pytest.mark.parametrize("service, attributes, expected", [
    ("eas", {"eas_access": True}, True),
    ("eas", {"eas_access": False}, False),
    ("eas", {"dav_access": False}, True),
    ("dav", {"dav_access": True}, True),
    ("dav", {"dav_access": False}, False),
    ("dav", {"eas_access": False}, True),
    ("api", {"eas_access": False, "dav_access": False}, True),
])
def test_auth_mailbox_backend_service_access(service, attributes, expected, db_model, db_session, unique):
    """A service with an access flag should only authenticate when the flag is set."""
    password = unique("password")
    domain = db_model(DomainModel)
    mailbox = db_model(MailboxModel, domain=domain.domain, password=hash_password(password))
    db_model(UserAttributesModel, username=mailbox.username, **attributes)
    backend = AuthMailboxBackend(db_session)
    context = AuthContext(ip=unique("ip"), service=service)
    if expected:
        assert backend.authenticate(mailbox.username, password, context) is True
    else:
        with pytest.raises(AuthDeniedError):
            backend.authenticate(mailbox.username, password, context)
        # A wrong password is a failure, not a denial.
        assert backend.authenticate(mailbox.username, unique("password"), context) is False


def test_auth_manager_authenticate_success(auth_context, unique):
    """Authenticating with a passing backend should return True."""
    username, password = unique("email"), unique("password")
    backends = [
        Mock(spec=AuthBackend, authenticate=Mock(return_value=False)),
        Mock(spec=AuthBackend, authenticate=Mock(return_value=True)),
    ]
    manager = AuthManager(backends)
    result = manager.authenticate(username, password, auth_context)
    assert result is True


def test_auth_manager_authenticate_failure(auth_context, unique):
    """Authenticating with all failing backends should return False."""
    username, password = unique("email"), unique("password")
    backends = [
        Mock(spec=AuthBackend, authenticate=Mock(return_value=False)),
        Mock(spec=AuthBackend, authenticate=Mock(return_value=False)),
    ]
    manager = AuthManager(backends)
    result = manager.authenticate(username, password, auth_context)
    assert result is False


def test_auth_manager_authenticate_denied_then_success(auth_context, unique):
    """A backend that authenticates should win over one that denied the login."""
    username, password = unique("email"), unique("password")
    backends = [
        Mock(spec=AuthBackend, authenticate=Mock(side_effect=AuthDeniedError)),
        Mock(spec=AuthBackend, authenticate=Mock(return_value=True)),
    ]
    manager = AuthManager(backends)
    assert manager.authenticate(username, password, auth_context) is True


def test_auth_manager_authenticate_denied(auth_context, unique):
    """When no backend authenticates and one denied the login, AuthDeniedError should be raised."""
    username, password = unique("email"), unique("password")
    backends = [
        Mock(spec=AuthBackend, authenticate=Mock(side_effect=AuthDeniedError)),
        Mock(spec=AuthBackend, authenticate=Mock(return_value=False)),
    ]
    manager = AuthManager(backends)
    with pytest.raises(AuthDeniedError):
        manager.authenticate(username, password, auth_context)
