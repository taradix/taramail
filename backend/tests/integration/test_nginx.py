"""Integration tests for the nginx service."""

import socket
import ssl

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


def proxy_protocol_get(ip, path, client="192.168.1.10"):
    """GET path from nginx's PROXY protocol listener, claiming client as the address, and return the status line."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((ip, 8443), timeout=10) as sock:
        sock.sendall(f"PROXY TCP4 {client} {ip} 50000 8443\r\n".encode())
        with context.wrap_socket(sock) as tls:
            tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode())
            return tls.makefile("rb").readline().decode().strip()


def test_nginx_proxy_protocol_listener(nginx_service):
    """The PROXY protocol listener on 8443 should serve the site like 443."""
    assert_that(proxy_protocol_get(nginx_service.ip, "/"), starts_with("HTTP/1.1 301"))


def test_nginx_proxy_protocol_denies_api(nginx_service):
    """A PROXY header claiming a LAN client should not reach the API: it is allowed by the connecting peer."""
    assert_that(proxy_protocol_get(nginx_service.ip, "/api/domains"), starts_with("HTTP/1.1 403"))
