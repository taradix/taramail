"""Testing fixtures."""

import os
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from taramail.api import app as _api_app
from taramail.api_token import (
    ApiTokenCreate,
    ApiTokenManager,
)
from taramail.deps import (
    get_db,
    get_memcached,
    get_oidc_client,
    get_queue,
    get_sogo_creds,
    get_store,
)
from taramail.exporter import app as _exporter_app
from taramail.sogo import SogoCreds


@pytest.fixture
def sogo_creds(tmp_path):
    """SOGo credentials file, like Dovecot generates on start."""
    path = tmp_path / "cron.creds"
    path.write_text("sogo@mail.local:sso-password")
    return SogoCreds(path)


@pytest.fixture
def api_app(db_session, oidc_client, memcached_store, redis_queue, redis_store, sogo_creds):
    """API testing app."""
    _api_app.dependency_overrides[get_db] = lambda: db_session
    _api_app.dependency_overrides[get_memcached] = lambda: memcached_store
    _api_app.dependency_overrides[get_oidc_client] = lambda: oidc_client
    _api_app.dependency_overrides[get_queue] = lambda: redis_queue
    _api_app.dependency_overrides[get_sogo_creds] = lambda: sogo_creds
    _api_app.dependency_overrides[get_store] = lambda: redis_store

    url = db_session.bind.engine.url
    env = {
        "DBDRIVER": url.drivername,
        "DBNAME": url.database,
        "SERVER_HOSTNAME": "mail.test.local",
        "OIDC_ALLOWED_GROUPS": "mail,mail-admin",
        "OIDC_API_CLIENT_ID": "taramail-cli",
        "OIDC_ADMIN_GROUP": "mail-admin",
    }

    _, token = ApiTokenManager(db_session).create_token(ApiTokenCreate(name="test"))
    headers = {"Authorization": f"Bearer {token}"}
    with patch.dict(os.environ, env), TestClient(_api_app, base_url="https://testserver", headers=headers) as client:
        yield client


@pytest.fixture
def exporter_app(db_session):
    """Exporter testing app."""
    _exporter_app.dependency_overrides[get_db] = lambda: db_session

    url = db_session.bind.engine.url
    env = {
        "DBDRIVER": url.drivername,
        "DBNAME": url.database,
    }

    with patch.dict(os.environ, env), TestClient(_exporter_app) as client:
        yield client
