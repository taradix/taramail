"""Unit tests for the audit module."""

import pytest
from fastapi.testclient import TestClient

from taramail.audit import (
    mask_secrets,
    printable,
)


def audit_lines(caplog):
    """Messages of the audit log of the API."""
    return [r.getMessage() for r in caplog.records if r.name == "taramail.audit"]


def test_log_api_writes_write(api_app, caplog, unique):
    """A write with a token should log the token's name, the request and its status."""
    domain = unique("domain")
    caplog.set_level("INFO", "taramail.audit")
    api_app.post("/api/domains", json={"domain": domain, "restart_sogo": False})
    api_app.delete(f"/api/domains/{domain}")
    assert audit_lines(caplog) == [
        f'token:test POST /api/domains 200 {{"domain": "{domain}", "restart_sogo": false}}',
        f"token:test DELETE /api/domains/{domain} 200",
    ]


def test_log_api_writes_read(api_app, caplog):
    """A read should not be logged."""
    caplog.set_level("INFO", "taramail.audit")
    api_app.get("/api/domains")
    assert audit_lines(caplog) == []


def test_log_api_writes_refused(api_app, caplog, unique):
    """A write refused before anyone was authenticated should be logged as -."""
    del api_app.headers["Authorization"]
    caplog.set_level("INFO", "taramail.audit")
    api_app.post("/api/domains", json={"domain": "example.com", "restart_sogo": False})
    assert audit_lines(caplog) == ['- POST /api/domains 401 {"domain": "example.com", "restart_sogo": false}']


def test_log_api_writes_loopback(api_app, caplog):
    """A write from loopback should be logged as localhost."""
    caplog.set_level("INFO", "taramail.audit")
    with TestClient(api_app.app, base_url="https://testserver", client=("127.0.0.1", 50000)) as client:
        client.delete("/api/tokens/0")

    assert audit_lines(caplog) == ["localhost DELETE /api/tokens/0 404"]


def test_log_api_writes_forged_line(api_app, caplog):
    """A newline in a token name should not start a forged audit line."""
    token = api_app.post("/api/tokens", json={"name": "evil\ntoken:admin"}).json()["token"]
    caplog.set_level("INFO", "taramail.audit")
    caplog.clear()
    api_app.delete("/api/tokens/0", headers={"Authorization": f"Bearer {token}"})
    assert audit_lines(caplog) == ["token:evil_token:admin DELETE /api/tokens/0 404"]


@pytest.mark.parametrize("value, expected", [
    ("/api/domains", "/api/domains"),
    ("/api/tokens/0\ntoken:admin", "/api/tokens/0_token:admin"),
    ("a\rb\x00c\x7fd", "a_b_c_d"),
])
def test_printable(value, expected):
    """Control characters should be replaced, so a value cannot start a forged log line."""
    assert printable(value) == expected


def test_log_api_writes_password_masked(api_app, caplog, unique):
    """Passwords in the parameters of a write should be masked."""
    hostname = unique("domain")
    caplog.set_level("INFO", "taramail.audit")
    api_app.post("/api/relayhosts", json={"hostname": hostname, "username": "relay", "password": "Secret-123"})
    [line] = audit_lines(caplog)
    assert "Secret-123" not in line
    assert line.endswith(f' {{"hostname": "{hostname}", "username": "relay", "password": "*"}}')


def test_log_api_writes_invalid_json(api_app, caplog):
    """A body that is not JSON should be logged as -, never as is.

    FastAPI refuses it before authenticating, so the admin is - too.
    """
    caplog.set_level("INFO", "taramail.audit")
    api_app.post("/api/domains", content=b"password=Secret-123", headers={"Content-Type": "application/json"})
    assert audit_lines(caplog) == ["- POST /api/domains 422 -"]


@pytest.mark.parametrize("value, expected", [
    ({"password": "x", "name": "y"}, {"password": "*", "name": "y"}),
    ({"Password2": "x", "client_secret": "x", "api_key": "x", "token": "x"},
     {"Password2": "*", "client_secret": "*", "api_key": "*", "token": "*"}),
    ({"relay": {"password": "x"}, "list": [{"passwd": "x"}, "y"]}, {"relay": {"password": "*"}, "list": [{"passwd": "*"}, "y"]}),
    ({"password": {"nested": "x"}}, {"password": "*"}),
    (["x", 1, None], ["x", 1, None]),
])
def test_mask_secrets(value, expected):
    """Values of secret parameters should be masked at any depth."""
    assert mask_secrets(value) == expected
