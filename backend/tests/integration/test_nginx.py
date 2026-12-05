"""Integration tests for the nginx service."""

import pytest
from hamcrest import assert_that, ends_with, has_entries, has_properties, starts_with
from requests import HTTPError

from taramail.http import HTTPSession


def test_nginx_redirects_http_to_https(nginx_service):
    """The nginx service should redirect HTTP to HTTPS."""
    http_session = HTTPSession(f"http://{nginx_service.ip}/")
    response = http_session.get("/SOGo", allow_redirects=False)

    assert_that(response, has_properties(
        status_code=301,
        headers=has_entries(location=starts_with("https:")),
    ))


def test_nginx_redirects_root_to_sogo(nginx_session):
    """The nginx service should redirect the root to SOGo, over the self-signed dev cert."""
    response = nginx_session.get("/", allow_redirects=False)

    assert_that(response, has_properties(
        status_code=301,
        headers=has_entries(location=ends_with("/SOGo")),
    ))


def test_nginx_challenges_activesync_without_credentials(nginx_session):
    """ActiveSync requests without credentials should get a Basic challenge, as Outlook mobile expects."""
    with pytest.raises(HTTPError) as error:
        nginx_session.post("/Microsoft-Server-ActiveSync", params={"Cmd": "Sync"})

    assert_that(error.value.response, has_properties(
        status_code=401,
        headers=has_entries({"WWW-Authenticate": 'Basic realm="SOGo"'}),
    ))


def test_nginx_redirects_sogo_to_sso_login(nginx_session):
    """The webmail without an SSO session should redirect to the Keycloak sign-in, not SOGo's form."""
    response = nginx_session.get("/SOGo/", allow_redirects=False)

    assert_that(response, has_properties(
        status_code=302,
        headers=has_entries(location=ends_with("/sso/login")),
    ))


def test_nginx_challenges_dav_without_credentials(nginx_session):
    """DAV requests without credentials should still get a 401, not the sign-in redirect."""
    with pytest.raises(HTTPError) as error:
        nginx_session.request("PROPFIND", "/SOGo/dav/", allow_redirects=False)

    assert_that(error.value.response, has_properties(status_code=401))


@pytest.mark.parametrize("headers", [
    {},
    {"X-Forwarded-For": "192.168.1.10"},
])
def test_nginx_denies_api_from_docker_gateway(nginx_session, headers):
    """Clients that appear as the Docker bridge gateway, like those through the userland proxy, should not reach the API."""
    with pytest.raises(HTTPError) as error:
        nginx_session.get("/api/domains", headers=headers)

    assert_that(error.value.response, has_properties(status_code=403))
