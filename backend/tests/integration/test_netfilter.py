"""Integration tests for netfilter reading failed logins from the container logs.

The netfilter service needs host networking and nftables to ban, so these tests
assert on the rule matched from the container log line instead of a ban. The
client address is the private bridge gateway, which netfilter never bans anyway.
"""

import asyncio
import imaplib
import json
import socket
import ssl
import urllib.error
import urllib.request

import aiodocker
import pytest

from taramail.netfilter import ContainerLogs, NetfilterService, is_ip


async def match_logs(container, service, trigger):
    """Trigger a failed login, then return the first rule matched in the logs of the service."""
    docker = aiodocker.Docker()
    try:
        info = await (await docker.containers.get(container.name)).show()
        logs = ContainerLogs(docker, info["Config"]["Labels"]["com.docker.compose.project"], service)
        await asyncio.to_thread(trigger)
        async with asyncio.timeout(30):
            async for line in logs.lines():
                if match := NetfilterService(None, None).match(line, service):
                    return match
    finally:
        await docker.close()


def imap_failed_login(host):
    client = imaplib.IMAP4(host, 143)
    client.starttls(ssl_context=ssl._create_unverified_context())  # noqa: S323
    with pytest.raises(imaplib.IMAP4.error):
        client.login("nobody@example.com", "wrong")
    client.logout()


def smtp_non_smtp_command(host):
    with socket.create_connection((host, 587), timeout=10) as s:
        s.recv(1024)
        s.sendall(b"GET / HTTP/1.1\r\n")
        s.recv(1024)


def sogo_failed_login(host):
    request = urllib.request.Request(
        f"http://{host}:20000/SOGo/connect",
        data=json.dumps({"userName": "nobody@example.com", "password": "wrong"}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(request, timeout=10)  # noqa: S310


async def test_netfilter_dovecot_failed_login(dovecot_service):
    """A failed IMAP login should match the dovecot rule in the dovecot container log."""
    rule_id, address = await match_logs(dovecot_service, "dovecot", lambda: imap_failed_login(dovecot_service.ip))
    assert rule_id == 6
    assert is_ip(address)


async def test_netfilter_postfix_non_smtp_command(postfix_service):
    """A non-SMTP command should match the postfix rule in the postfix container log."""
    rule_id, address = await match_logs(postfix_service, "postfix", lambda: smtp_non_smtp_command(postfix_service.ip))
    assert rule_id == 4
    assert is_ip(address)


async def test_netfilter_sogo_failed_login(sogo_service):
    """A failed SOGo login should match the sogo rule in the sogo container log."""
    rule_id, address = await match_logs(sogo_service, "sogo", lambda: sogo_failed_login(sogo_service.ip))
    assert rule_id == 7
    assert is_ip(address)
