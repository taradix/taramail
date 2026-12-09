"""Unit tests for the cli module."""

import io
import json
import stat
from unittest.mock import Mock, patch

import pytest
import responses
from yarl import URL

from taramail.cli import (
    DEFAULT_API_URL,
    OAuthDeviceAuth,
    add_command_args,
    call_api,
    get_arg_type,
    get_openapi_schema,
    main,
    make_args_parser,
)
from taramail.http import HTTPSession
from taramail.oidc import OIDCClient, OIDCError

API_URL = "http://api.test.local/"


@pytest.mark.parametrize(
    "arg, expected",
    [
        ("boolean", bool),
        ("integer", int),
        ("number", float),
        ("string", str),
        ("test", str),
    ],
)
def test_get_arg_type(arg, expected):
    result = get_arg_type(arg)
    assert result == expected


def test_get_openapi_schema():
    """Getting the OpenAPI schema should return the body of openapi.json."""
    body = {"test": True}
    http_session = HTTPSession("http://localhost/")
    with patch.object(http_session, "get") as mock_get:
        mock_get.return_value = Mock(json=Mock(return_value=body))
        result = get_openapi_schema(http_session)

    assert result == body


def test_call_api():
    """Calling the API sould make a request with the given method."""
    body = {"test": True}
    http_session = HTTPSession("http://localhost/")
    with patch.object(http_session, "request") as mock_request:
        mock_request.return_value = Mock(json=Mock(return_value=body))
        result = call_api(http_session, "GET", "/test", {}, {})

    assert result == body


def test_add_command_args():
    """Adding command args should parse commands from the schema."""
    parser = make_args_parser()
    parser = add_command_args(parser, {
        "paths": {
            "test": {
                "get": {},
            },
        },
    })
    args = parser.parse_args(["get_test"])
    assert args.command == "get_test"


@pytest.mark.parametrize(
    "argv, expected",
    [
        (["--sender-acl", "a@b.c", "@d.e"], ["a@b.c", "@d.e"]),
        (["--sender-acl"], []),
        ([], None),
    ],
)
def test_add_command_args_array(argv, expected):
    """Array properties in the request body should parse as lists."""
    parser = make_args_parser()
    parser = add_command_args(parser, {
        "paths": {
            "test": {
                "put": {
                    "requestBody": {"content": {"application/json": {"schema": {
                        "properties": {
                            "sender_acl": {"anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "null"}]},
                        },
                    }}}},
                },
            },
        },
    })
    args = parser.parse_args(["put_test", *argv])
    assert args.sender_acl == expected


def test_add_command_args_error(capsys):
    """Adding empty command args should raise on unknown commands."""
    parser = make_args_parser()
    parser = add_command_args(parser, {})
    with pytest.raises(SystemExit):
        parser.parse_args(["get_test"])


@responses.activate
def test_main_help(capsys):
    """The main function should output usage when asked for --help."""
    url = URL(DEFAULT_API_URL).with_path("/api/openapi.json")
    responses.add(
        responses.GET,
        str(url),
        json={},
    )
    with pytest.raises(SystemExit):
        main(["--help"])

    captured = capsys.readouterr()
    assert "usage" in captured.out


@pytest.fixture
def sub(oidc_provider):
    return oidc_provider.add_user(preferred_username="alice")


@pytest.fixture
def polls():
    return []


@pytest.fixture
def device_auth(oidc_provider, sub, polls, tmp_path):
    """Auth of the public client, which approves every pending login on its second poll."""
    oidc = OIDCClient(oidc_provider.discovery_url, oidc_provider.public_client_id, session=oidc_provider)

    def sleep(interval):
        polls.append(interval)
        if len(polls) == 2:
            for device_code in oidc_provider.device_codes:
                oidc_provider.approve(sub, device_code)

    return OAuthDeviceAuth(oidc, tmp_path / "taramail" / "token.json", sleep=sleep, output=io.StringIO())


@pytest.fixture
def api_session(oidc_provider):
    """Session of an API that accepts the access tokens of the provider, and loopback without any."""
    def callback(request):
        authorization = request.headers.get("Authorization")
        if authorization is None and request.headers.get("X-Test-Loopback"):
            return 200, {}, "{}"
        if (authorization or "").removeprefix("Bearer ") in oidc_provider.access_tokens:
            return 200, {}, "{}"
        return 401, {}, "{}"

    with responses.RequestsMock() as rsps:
        rsps.add_callback(responses.POST, f"{API_URL}api/domains", callback=callback)
        yield HTTPSession(API_URL)


def test_oauth_device_auth_cached_token(device_auth, api_session, oidc_provider, sub):
    """A cached access token the API accepts should be sent without logging in."""
    oidc_provider.access_tokens["cached"] = sub
    device_auth.save({"access_token": "cached", "expires_in": 300})
    response = api_session.post("/api/domains", json={"domain": "example.com"}, auth=device_auth)
    assert response.request.headers["Authorization"] == "Bearer cached"
    assert oidc_provider.device_codes == {}


def test_oauth_device_auth_loopback(device_auth, api_session, oidc_provider):
    """Without a cached token, a request the API accepts should go without one, and not log in."""
    response = api_session.post("/api/domains", headers={"X-Test-Loopback": "1"}, auth=device_auth)
    assert "Authorization" not in response.request.headers
    assert oidc_provider.device_codes == {}


def test_oauth_device_auth_login(device_auth, api_session, polls):
    """A 401 without a refresh token should log in, poll until approved, and send the request again."""
    response = api_session.post("/api/domains", json={"domain": "example.com"}, auth=device_auth)
    assert response.status_code == 200
    assert response.history[0].status_code == 401
    assert json.loads(response.request.body) == {"domain": "example.com"}
    assert polls == [5, 5]
    assert "device?user_code=ABCD-EFGH" in device_auth.output.getvalue()
    assert "access_token" in device_auth.load()
    assert stat.S_IMODE(device_auth.cache_path.stat().st_mode) == 0o600


def test_oauth_device_auth_refresh_expired(device_auth, api_session, oidc_provider, sub, polls):
    """An expired access token should be refreshed before sending, so the API never refuses it."""
    oidc_provider.refresh_tokens["refresh"] = sub
    device_auth.save({"access_token": "expired", "refresh_token": "refresh"})
    response = api_session.post("/api/domains", auth=device_auth)
    assert response.status_code == 200
    assert response.history == []
    assert polls == []
    assert device_auth.load()["access_token"] != "expired"  # noqa: S105


def test_oauth_device_auth_refresh_on_401(device_auth, api_session, oidc_provider, sub, polls):
    """A 401 to an access token not yet expired should refresh instead of logging in."""
    oidc_provider.refresh_tokens["refresh"] = sub
    device_auth.save({"access_token": "revoked", "refresh_token": "refresh", "expires_in": 300})
    response = api_session.post("/api/domains", auth=device_auth)
    assert response.status_code == 200
    assert response.history[0].request.headers["Authorization"] == "Bearer revoked"
    assert polls == []


@pytest.mark.parametrize("tokens", [
    {"access_token": "expired"},
    {"access_token": "expired", "refresh_token": "ended"},
])
def test_oauth_device_auth_expired_not_sent(device_auth, api_session, polls, tokens):
    """An expired access token that can't be refreshed should not be sent, then the user should log in."""
    device_auth.save(tokens)
    response = api_session.post("/api/domains", auth=device_auth)
    assert response.status_code == 200
    assert "Authorization" not in response.history[0].request.headers
    assert polls == [5, 5]


def test_oauth_device_auth_login_expired(device_auth, oidc_provider):
    """A device login that expires before approval should raise its error."""
    device_auth.sleep = lambda interval: oidc_provider.device_codes.clear()
    with pytest.raises(OIDCError) as excinfo:
        device_auth.login()

    assert excinfo.value.error == "expired_token"
