"""Integration tests for the nginx service."""

import socket
import ssl

import pytest
from hamcrest import assert_that, contains_string, ends_with, equal_to, has_entries, has_properties, is_not, starts_with
from pytest_xdocker.docker import docker
from pytest_xdocker.retry import retry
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


def test_nginx_api_needs_token(nginx_session):
    """A client that isn't on the API's loopback should reach the API, which asks for a token."""
    with pytest.raises(HTTPError) as error:
        nginx_session.get("/api/domains")

    assert_that(error.value.response, has_properties(status_code=401))


def proxy_protocol_get(ip, path, client="192.168.1.10"):
    """GET path from nginx's PROXY protocol listener, claiming client as the address, and return the status line."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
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


def test_nginx_proxy_protocol_api(nginx_service):
    """A client through the PROXY protocol listener, like taramux, should reach the API, which asks for a token."""
    assert_that(proxy_protocol_get(nginx_service.ip, "/api/domains", client="203.0.113.7"), starts_with("HTTP/1.1 401"))


def test_nginx_sets_hsts_with_preload(nginx_session):
    """The nginx service should send a preload-eligible HSTS header."""
    response = nginx_session.get("/SOGo/", allow_redirects=False)

    assert_that(response.headers, has_entries({
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
    }))


def test_nginx_sets_csp_subset(nginx_session):
    """The nginx service should send the non-breaking CSP subset."""
    response = nginx_session.get("/SOGo/", allow_redirects=False)

    assert_that(response.headers, has_entries({
        "Content-Security-Policy": contains_string("frame-ancestors 'self'"),
    }))


def test_nginx_omits_deprecated_xss_protection(nginx_session):
    """The nginx service should not send the deprecated X-XSS-Protection header."""
    response = nginx_session.get("/SOGo/", allow_redirects=False)

    assert "X-XSS-Protection" not in response.headers


def _served_cert(ip):
    context = ssl._create_unverified_context()  # noqa: S323
    with socket.create_connection((ip, 443), timeout=10) as sock, context.wrap_socket(sock) as tls:
        return tls.getpeercert(binary_form=True)


def test_nginx_reloads_on_cert_change(nginx_service, certbot_service):
    """nginx should pick up a rotated certificate without a Docker-socket signal."""
    before = _served_cert(nginx_service.ip)

    # Overwrite the served certificate directly on the shared volume, bypassing
    # the deploy-hook, so only the in-container watcher can trigger the reload.
    rotate = (
        "openssl req -x509 -newkey rsa:2048 -nodes -days 1 "
        "-subj /CN=rotated.test.local "
        "-keyout /etc/letsencrypt/live/privkey.pem "
        "-out /etc/letsencrypt/live/fullchain.pem"
    )
    docker.exec_(certbot_service.name).with_command("sh", "-c", rotate).execute()

    retry(_served_cert, nginx_service.ip).until(is_not(equal_to(before)))
