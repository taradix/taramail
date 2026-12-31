"""Integration tests for the SOGo service."""

import re
from subprocess import CalledProcessError

import pytest
from hamcrest import (
    assert_that,
    contains_string,
    equal_to,
)
from pytest_xdocker.docker import docker
from pytest_xdocker.retry import calling, retry
from requests.exceptions import ConnectionError as RequestsConnectionError

from taramail.http import HTTPSession

# SOGo restarts whenever a test creates a domain, so give it time to come back.
RESTART_TRIES = 120


def test_sogo_service(sogo_service, unique):
    """The SOGo service should return it's name."""
    http_session = HTTPSession(f"http://{sogo_service.ip}:20000/")
    response = retry(calling(http_session.get, "/SOGo.index")).catching(
        RequestsConnectionError, tries=RESTART_TRIES,
    )
    assert_that(response.text, contains_string("SOGo Groupware"))


@pytest.mark.parametrize("creds_file, service, login", [
    ("/etc/sogo/cron.creds", "smtp", "{user}"),  # sogo-ealarms-notify
    ("/etc/sogo/sieve.creds", "sieve", "nobody@example.com*{user}"),  # sogo-tool update-autoreply
])
def test_sogo_cron_creds(dovecot_service, sogo_service, creds_file, service, login):
    """The SOGo cron jobs should read their credentials as sogo, and Dovecot should accept them from SOGo."""
    read = docker.exec_(sogo_service.name).with_command("setpriv", "--reuid=sogo", "--regid=sogo", "--init-groups", "cat", creds_file)
    user, password = retry(read.execute).catching(CalledProcessError, tries=RESTART_TRIES).strip().split(":", 1)
    stat = docker.exec_(sogo_service.name).with_command("stat", "-c", "%a", creds_file)
    mode = retry(stat.execute).catching(CalledProcessError, tries=RESTART_TRIES)
    assert_that(mode.strip(), equal_to("640"))

    auth = docker.exec_(dovecot_service.name).with_command(
        "doveadm", "auth", "test", "-x", f"service={service}", "-x", f"rip={sogo_service.ip}",
        login.format(user=user), password,
    )
    assert_that(auth.execute(), contains_string("auth succeeded"))


def test_sogo_restarts_on_domain_change(api_session, sogo_service, unique):
    """SOGo should load a new domain without a Docker-socket signal, keeping its sessions."""
    plist = "/var/lib/sogo/GNUstep/Defaults/sogod.plist"

    def read():
        try:
            return docker.exec_(sogo_service.name).with_command("cat", plist).execute()
        except CalledProcessError:
            return ""  # Restarting

    def encryption_key(text):
        return re.search(r"<key>SOGoEncryptionKey</key>\s*<string>([^<]+)</string>", text).group(1)

    before = encryption_key(retry(read).until(contains_string("SOGoEncryptionKey"), tries=RESTART_TRIES))
    domain = unique("domain")
    api_session.post("/api/domains", json={"domain": domain})

    after = retry(read).until(contains_string(f"<key>{domain}</key>"), tries=RESTART_TRIES)
    assert_that(encryption_key(after), equal_to(before))


def test_sogo_scheduled_jobs(sogo_service):
    """SOGo should schedule its jobs itself, without a Docker-socket exec."""
    exec_ = docker.exec_(sogo_service.name)
    retry(exec_.with_command("supercronic", "-test", "/etc/crontab").execute).catching(
        CalledProcessError, tries=RESTART_TRIES,
    )
    running = exec_.with_command("sh", "-c", "grep -lx supercronic /proc/[0-9]*/comm")
    retry(running.execute).catching(CalledProcessError, tries=RESTART_TRIES)
