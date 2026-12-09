"""Unit tests for the audit module."""

import pytest

from taramail.audit import (
    audit_line,
    mask_secrets,
    printable,
)


def test_audit_line():
    """The line should hold the admin, the request, its status and its parameters."""
    line = audit_line("token:laptop", "POST", "/api/domains", 200, b'{"domain": "example.com"}')
    assert line == 'token:laptop POST /api/domains 200 {"domain": "example.com"}'


def test_audit_line_without_body():
    """A request without a body should have no parameters."""
    assert audit_line("token:laptop", "DELETE", "/api/domains/example.com", 200, b"") == (
        "token:laptop DELETE /api/domains/example.com 200"
    )


def test_audit_line_password_masked():
    """Passwords in the parameters should be masked."""
    body = b'{"local_part": "bob", "password": "Secret-123", "password2": "Secret-123"}'
    line = audit_line("token:laptop", "POST", "/api/mailboxes", 200, body)
    assert "Secret-123" not in line
    assert line.endswith(' {"local_part": "bob", "password": "*", "password2": "*"}')


@pytest.mark.parametrize("body", [b"password=Secret-123", b"{", b"\xff"])
def test_audit_line_not_json(body):
    """A body that is not JSON should be logged as -, never as is."""
    assert audit_line("-", "POST", "/api/domains", 422, body) == "- POST /api/domains 422 -"


@pytest.mark.parametrize("admin, path, body", [
    ("evil\ntoken:admin", "/api/tokens/0", b""),
    ("token:laptop", "/api/tokens/0\ntoken:admin DELETE /api/domains/x 200", b""),
    ("token:laptop", "/api/domains", b'{"description": "x\\ntoken:admin DELETE /api/domains/x 200"}'),
])
def test_audit_line_forged_line(admin, path, body):
    """A newline in the admin, the path or the parameters should not start a forged line."""
    assert "\n" not in audit_line(admin, "POST", path, 200, body)


@pytest.mark.parametrize("value, expected", [
    ("/api/domains", "/api/domains"),
    ("/api/tokens/0\ntoken:admin", "/api/tokens/0_token:admin"),
    ("a\rb\x00c\x7fd", "a_b_c_d"),
])
def test_printable(value, expected):
    """Control characters should be replaced, so a value cannot start a forged log line."""
    assert printable(value) == expected


@pytest.mark.parametrize("value, expected", [
    ({"password": "x", "name": "y"}, {"password": "*", "name": "y"}),
    ({"Password2": "x", "client_secret": "x", "api_key": "x", "token": "x"},
     {"Password2": "*", "client_secret": "*", "api_key": "*", "token": "*"}),
    ({"relay": {"password": "x"}, "list": [{"passwd": "x"}, "y"]}, {"relay": {"password": "*"}, "list": [{"passwd": "*"}, "y"]}),
    ({"password": {"nested": "x"}}, {"password": "*"}),
    ({"key": "x", "private_key": "x", "key_size": 2048, "dkim_selector": "dkim"},
     {"key": "*", "private_key": "*", "key_size": 2048, "dkim_selector": "dkim"}),
    (["x", 1, None], ["x", 1, None]),
])
def test_mask_secrets(value, expected):
    """Values of secret parameters should be masked at any depth."""
    assert mask_secrets(value) == expected
