"""Integration tests for the Postfix service."""

import socket
import ssl
from subprocess import CalledProcessError

from hamcrest import equal_to, greater_than, is_not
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


def _served_cert(ip):
    context = ssl._create_unverified_context()  # noqa: S323
    with socket.create_connection((ip, 465), timeout=10) as sock, context.wrap_socket(sock) as tls:
        return tls.getpeercert(binary_form=True)


def test_postfix_reloads_on_cert_change(postfix_service, certbot_service):
    """Postfix should pick up a rotated certificate without a Docker-socket signal."""
    before = _served_cert(postfix_service.ip)

    # Overwrite the served certificate directly on the shared volume, bypassing
    # the deploy-hook, so only the in-container watcher can trigger the reload.
    rotate = (
        "openssl req -x509 -newkey rsa:2048 -nodes -days 1 "
        "-subj /CN=rotated.test.local "
        "-keyout /etc/letsencrypt/live/privkey.pem "
        "-out /etc/letsencrypt/live/fullchain.pem"
    )
    docker.exec_(certbot_service.name).with_command("sh", "-c", rotate).execute()

    retry(_served_cert, postfix_service.ip).until(is_not(equal_to(before)))


def test_postfix_logs_reach_docker_logs(postfix_service):
    """Postfix should still log to docker logs, which netfilter follows, though it logs to a file."""
    logs = docker.logs(postfix_service.name)

    def connects():
        return logs.execute().count("connect from")

    before = connects()
    get_postfix_banner(postfix_service.ip)
    retry(connects).until(greater_than(before))
