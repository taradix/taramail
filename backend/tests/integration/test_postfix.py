"""Integration tests for the Postfix service."""

import socket
from subprocess import CalledProcessError

from pytest_xdocker.docker import docker
from pytest_xdocker.retry import retry


def get_postfix_banner(server, port=589):
    """Get the banner from Postfix."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect((server, port))
        banner = s.recv(1024).decode("utf-8")
        return banner.strip()


def test_postfix_service(postfix_service):
    """The Postfix service should return a banner."""
    banner = get_postfix_banner(postfix_service.ip)
    assert "ESMTP Postfix" in banner


def test_postfix_tls_policy(postfix_service):
    """Postfix should get the MTA-STS policy of a domain that enforces it from postfix-tlspol."""
    command = docker.exec_(postfix_service.name).with_command(
        "postmap",
        "-q",
        "gmail.com",
        "socketmap:inet:taramail-postfix-tlspol:8642:QUERY",
    )
    result = retry(command.execute).catching(CalledProcessError)
    assert result.startswith("secure match=")
