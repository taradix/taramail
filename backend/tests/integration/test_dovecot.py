"""Integration tests for the Dovecot service."""

import imaplib
import socket
import ssl

import pytest
from hamcrest import (
    assert_that,
    equal_to,
    has_item,
    has_properties,
    is_not,
)
from pytest_xdocker.docker import docker
from pytest_xdocker.retry import retry


def test_dovecot_auth(dovecot_service):
    """The Dovecot auth service should return the VERSION on port 10001."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((dovecot_service.ip, 10001))
        result = s.recv(7)
        assert result == b"VERSION"


def test_dovecot_refuses_cleartext_login(dovecot_service):
    """Dovecot should refuse a password sent without TLS from outside its network."""
    client = imaplib.IMAP4(dovecot_service.ip, 143)
    with pytest.raises(imaplib.IMAP4.error, match="PRIVACYREQUIRED"):
        client.login("nobody@example.com", "wrong")
    client.logout()


def test_dovecot_stats(dovecot_exporter):
    """The Dovecot stats service should return metrics on port 9166."""
    metrics = dovecot_exporter.get_metrics()

    assert_that(metrics, has_item(has_properties(name="dovecot_build_info")))


def _served_cert(ip):
    context = ssl._create_unverified_context()  # noqa: S323
    with socket.create_connection((ip, 993), timeout=10) as sock, context.wrap_socket(sock) as tls:
        return tls.getpeercert(binary_form=True)


def test_dovecot_reloads_on_cert_change(dovecot_service, certbot_service):
    """Dovecot should pick up a rotated certificate without a Docker-socket signal."""
    before = _served_cert(dovecot_service.ip)

    # Overwrite the served certificate directly on the shared volume, bypassing
    # the deploy-hook, so only the in-container watcher can trigger the reload.
    rotate = (
        "openssl req -x509 -newkey rsa:2048 -nodes -days 1 "
        "-subj /CN=rotated.test.local "
        "-keyout /etc/letsencrypt/live/privkey.pem "
        "-out /etc/letsencrypt/live/fullchain.pem"
    )
    docker.exec_(certbot_service.name).with_command("sh", "-c", rotate).execute()

    retry(_served_cert, dovecot_service.ip).until(is_not(equal_to(before)))


def test_dovecot_scheduled_jobs(dovecot_service):
    """Dovecot should schedule its jobs itself, without a Docker-socket exec."""
    exec_ = docker.exec_(dovecot_service.name)
    exec_.with_command("supercronic", "-test", "/etc/crontab").execute()
    exec_.with_command("sh", "-c", "grep -lx supercronic /proc/[0-9]*/comm").execute()
