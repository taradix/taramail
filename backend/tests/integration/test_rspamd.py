"""Integration tests for the rspamd service."""

from email.header import decode_header, make_header
from email.message import EmailMessage
from pathlib import Path
from textwrap import dedent

import pytest
from hamcrest import (
    assert_that,
    equal_to,
    has_entry,
    has_key,
    instance_of,
    not_,
)
from pytest_xdocker.docker import docker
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
        ("192.0.2.1", True),  # EXTERNAL_RELAY_IPS in compose_env.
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


def macro_message():
    """Return a message with a harmless Office macro attached."""
    message = EmailMessage()
    message["To"] = "null@localhost"
    message["From"] = "sender@example.com"
    message.set_content("See attached")
    # Harmless MsgBox "Hello World" macro from XlsxWriter's examples.
    macro = (Path(__file__).parent / "vbaProject.bin").read_bytes()
    message.add_attachment(macro, "application", "vnd.ms-office", filename="vbaProject.bin")
    return message


def test_rspamd_office_macro(clamd_service, rspamd_service):
    """An Office macro should score CLAM_MACRO_UNAUTH, not CLAM_VIRUS."""
    message = macro_message()
    http_session = HTTPSession(f"http://{rspamd_service.ip}:11333/")
    # Once greylisted, retries would short-circuit before the antivirus scan,
    # and rspamd skips the scan once the message reaches the reject score.
    http_session.headers["Settings"] = (
        '{"symbols_disabled": ["GREYLIST_CHECK", "GREYLIST_SAVE"], "actions": {"reject": 1000}}'
    )

    def symbols(headers=None, _http_session=http_session):
        response = _http_session.post("/checkv2", data=message.as_bytes(), headers=headers)
        return response.json()["symbols"]

    # The composite consumes CLAM_VIRUS_MACRO, so only CLAM_MACRO_UNAUTH remains.
    unauth = retry(calling(symbols)).until(has_key("CLAM_MACRO_UNAUTH"))
    assert_that(unauth, not_(has_key("CLAM_VIRUS")))

    auth = symbols({"User": "user@localhost"})
    assert_that(auth, has_key("CLAM_VIRUS_MACRO"))
    assert_that(auth, not_(has_key("CLAM_MACRO_UNAUTH")))


@pytest.mark.parametrize(
    "client_ip, expected",
    [
        ("203.0.113.9", True),  # Forwarding host: scanned past the reject score.
        ("203.0.113.10", False),  # Other client: filters stop at the reject score.
    ],
)
def test_rspamd_forwarding_host_pass_all(clamd_service, rspamd_service, redis_store, client_ip, expected):
    """Mail from a forwarding host runs every filter, even past the reject score."""
    redis_store.hset("WHITELISTED_FWD_HOST", "203.0.113.9", "forwarder.example")
    message = macro_message()
    http_session = HTTPSession(f"http://{rspamd_service.ip}:11333/")
    http_session.headers["Settings"] = '{"symbols_disabled": ["GREYLIST_CHECK", "GREYLIST_SAVE"]}'

    def symbols(_http_session=http_session):
        response = _http_session.post("/checkv2", data=message.as_bytes(), headers={"IP": client_ip})
        return response.json()["symbols"]

    try:
        result = retry(calling(symbols)).until(has_key("CLAM_MACRO_UNAUTH") if expected else instance_of(dict))
    finally:
        redis_store.hdel("WHITELISTED_FWD_HOST", "203.0.113.9")

    assert ("WHITELISTED_FWD_HOST" in result) is expected
    assert ("CLAM_MACRO_UNAUTH" in result) is expected


@pytest.mark.parametrize(
    "sender_ip, expected",
    [
        ("203.0.113.9", True),  # Forwarding host behind the relay.
        ("203.0.113.10", False),  # Other sender behind the relay.
    ],
)
def test_rspamd_forwarding_host_behind_external_relay(rspamd_service, redis_store, sender_ip, expected):
    """WHITELISTED_FWD_HOST matches the sender's IP, not the relay's."""
    redis_store.hset("WHITELISTED_FWD_HOST", "203.0.113.9", "forwarder.example")
    email = dedent(f"""\
        Received: from sender.example (sender.example [{sender_ip}])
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
            headers={"IP": "192.0.2.1", "Helo": "relay.example"},
        )
        return response.json()["symbols"]

    try:
        result = retry(calling(symbols)).until(instance_of(dict))
    finally:
        redis_store.hdel("WHITELISTED_FWD_HOST", "203.0.113.9")

    assert ("WHITELISTED_FWD_HOST" in result) is expected


@pytest.mark.parametrize(
    "sender_ip, expected",
    [
        ("203.0.113.5", "no action"),  # Keep-spam forwarding host behind the relay.
        ("203.0.113.6", "add header"),  # Other sender behind the relay.
    ],
)
def test_rspamd_keep_spam_behind_external_relay(rspamd_service, redis_store, sender_ip, expected):
    """KEEP_SPAM matches the sender's IP, not the relay's."""
    redis_store.hset("KEEP_SPAM", "203.0.113.5", "1")
    email = dedent(f"""\
        Received: from sender.example (sender.example [{sender_ip}])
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
            headers={"IP": "192.0.2.1", "Helo": "relay.example", "Settings": settings},
        )
        return response.json()["action"]

    try:
        assert retry(calling(action)).until(instance_of(str)) == expected
    finally:
        redis_store.hdel("KEEP_SPAM", "203.0.113.5")


@pytest.mark.parametrize(
    "handler, header, expected",
    [
        ("subject", "Subject", "[tag] Hello"),
        ("subfolder", "X-Mail-Tag", "YES"),  # Dovecot's sieve files it into the tag folder.
    ],
)
def test_rspamd_tagged_mail(api_session, rspamd_service, unique, handler, header, expected):
    """Mail to user+tag@domain should be handled as the mailbox requested."""
    local_part, domain, password = unique("text"), unique("domain"), unique("password")
    username = f"{local_part}@{domain}"
    api_session.post("/api/domains", json={"domain": domain})
    api_session.post("/api/mailboxes", json={
        "local_part": local_part,
        "domain": domain,
        "password": password,
        "password2": password,
        "tagged_mail_handler": handler,
    })
    email = dedent(f"""\
        To: {local_part}+tag@{domain}
        From: test@example.com
        Subject: Hello

        Empty
    """)
    # TAG_MAIL only runs for "no action", so raise the thresholds.
    settings = (
        '{"symbols_disabled": ["GREYLIST_CHECK", "GREYLIST_SAVE"],'
        ' "actions": {"add header": 1000, "rewrite subject": 1000, "reject": 1000}}'
    )
    http_session = HTTPSession(f"http://{rspamd_service.ip}:11333/")

    def milter(_http_session=http_session):
        response = _http_session.post(
            "/checkv2",
            data=email,
            headers={"Rcpt": f"{local_part}+tag@{domain}", "Settings": settings},
        )
        return response.json().get("milter", {})

    try:
        result = retry(calling(milter)).until(has_entry("add_headers", has_key(header)))
    finally:
        api_session.delete(f"/api/mailboxes/{username}")
        api_session.delete(f"/api/domains/{domain}")

    value = str(make_header(decode_header(result["add_headers"][header])))
    assert value == expected


def test_rspamd_reloads_on_sa_rules_change(rspamd_service):
    """Rspamd should load new SpamAssassin rules without a Docker-socket signal."""
    rules = "/etc/rspamd/custom/sa-rules"
    # Same layout as the Heinlein rules, which rspamd is known to parse.
    rule = (
        "\nheader TARAMAIL_RELOAD\t\tSubject:=~/taramail reload/"
        "\ndescribe TARAMAIL_RELOAD\t\tTaramail reload test"
        "\nscore TARAMAIL_RELOAD\t\t1\n"
    )
    docker.exec_(rspamd_service.name).with_command(
        "sh", "-c", f'touch {rules} && cp -p {rules} {rules}.bak && printf %s "$1" >> {rules}', "sh", rule,
    ).execute()
    http_session = HTTPSession(f"http://{rspamd_service.ip}:11333/")

    def symbols(_http_session=http_session):
        # The SpamAssassin rules skip mail without a From header.
        response = _http_session.post("/checkv2", data="From: test@example.com\nSubject: taramail reload\n\nEmpty\n")
        return response.json()["symbols"]

    try:
        retry(calling(symbols)).until(has_key("TARAMAIL_RELOAD"))
    finally:
        docker.exec_(rspamd_service.name).with_command("mv", f"{rules}.bak", rules).execute()
