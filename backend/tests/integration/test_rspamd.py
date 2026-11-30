"""Integration tests for the rspamd service."""

from textwrap import dedent

import pytest
from hamcrest import (
    equal_to,
    instance_of,
)
from pytest_xdocker.retry import (
    calling,
    retry,
)

from taramail.http import HTTPSession


def test_rspamd_service(rspamd_service):
    """The score for emails from monit@localhost should be 9999."""
    email = dedent("""\
        To: null@localhost
        From: monit@localhost

        Empty
    """)
    http_session = HTTPSession(f"http://{rspamd_service.ip}:11333/")

    def scan(_http_session=http_session):
        response = _http_session.post("/scan", data=email)
        return response.json()["default"]["required_score"]

    retry(calling(scan)).until(equal_to(9999.0))


@pytest.mark.parametrize(
    "client_ip, expected",
    [
        ("192.0.2.1", True),  # EXTERNAL_RELAY_IPS in env_vars.
        ("198.51.100.1", False),  # Direct client forging a Received header.
    ],
)
def test_rspamd_external_relay(rspamd_service, client_ip, expected):
    """Only a trusted relay's Received header sets the sender IP."""
    # RSPAMD_HOST matches the rspamd container IP, used here as the sender IP.
    email = dedent(f"""\
        Received: from sender.example (sender.example [{rspamd_service.ip}])
        \tby relay.example (Postfix) with ESMTP id 4ABC;
        \tMon, 1 Jan 2024 00:00:00 +0000
        To: null@localhost
        From: test@example.com

        Empty
    """)
    http_session = HTTPSession(f"http://{rspamd_service.ip}:11333/")

    def symbols(_http_session=http_session):
        response = _http_session.post(
            "/checkv2",
            data=email,
            headers={"IP": client_ip, "Helo": "relay.example"},
        )
        return response.json()["symbols"]

    result = retry(calling(symbols)).until(instance_of(dict))
    assert ("EXTERNAL_RELAY" in result) is expected
    assert ("RSPAMD_HOST" in result) is expected


@pytest.mark.parametrize(
    "client_ip, expected",
    [
        ("192.0.2.1", "add header"),  # Accepted by the relay: no backscatter.
        ("198.51.100.1", "reject"),  # Direct client: reject in-session.
    ],
)
def test_rspamd_external_relay_no_reject(rspamd_service, client_ip, expected):
    """Mail from the external relay is never rejected."""
    # GTUBE would skip all checks, including external_relay, so force a
    # reject with thresholds instead.
    email = dedent("""\
        Received: from sender.example (sender.example [203.0.113.5])
        \tby relay.example (Postfix) with ESMTP id 4ABC;
        \tMon, 1 Jan 2024 00:00:00 +0000
        To: null@localhost
        From: test@example.com

        Empty
    """)
    settings = '{"actions": {"reject": -100, "add header": -200, "greylist": null}}'
    http_session = HTTPSession(f"http://{rspamd_service.ip}:11333/")

    def action(_http_session=http_session):
        response = _http_session.post(
            "/checkv2",
            data=email,
            headers={"IP": client_ip, "Helo": "relay.example", "Settings": settings},
        )
        return response.json()["action"]

    assert retry(calling(action)).until(instance_of(str)) == expected
