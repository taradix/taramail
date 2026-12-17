"""Integration tests for the borgmatic service."""

from subprocess import PIPE, STDOUT

import pytest
from pytest_xdocker.docker import docker
from sqlalchemy import text


def borgmatic(service, *args):
    """Run borgmatic in the service."""
    return docker.exec_(service.name).with_command("borgmatic", *args).execute()


def test_borgmatic_restore_database(borgmatic_service, db_engine, unique):
    """Restoring the latest archive should bring back a deleted row."""
    value = unique("text")
    with db_engine.begin() as connection:
        connection.execute(text("CREATE TABLE IF NOT EXISTS borgmatic_test (value VARCHAR(255))"))
        connection.execute(text("INSERT INTO borgmatic_test VALUES (:value)"), {"value": value})
    borgmatic(borgmatic_service, "create")
    with db_engine.begin() as connection:
        connection.execute(text("DELETE FROM borgmatic_test WHERE value = :value"), {"value": value})

    borgmatic(borgmatic_service, "restore", "--archive", "latest")

    with db_engine.connect() as connection:
        query = text("SELECT value FROM borgmatic_test WHERE value = :value")
        assert connection.execute(query, {"value": value}).scalar() == value


@pytest.fixture(scope="module")
def archived_paths(borgmatic_service, redis_client):
    """Paths in a new archive."""
    redis_client.save()
    borgmatic(borgmatic_service, "create")
    return borgmatic(borgmatic_service, "list", "--archive", "latest", "--format", "{path}{NL}").splitlines()


@pytest.mark.parametrize(
    "path",
    [
        "backup/crypt/ecprivkey.pem",
        "backup/redis/dump.rdb",
        "backup/rspamd-custom/global_rcpt_whitelist.map",
        "backup/vmail",
    ],
)
def test_borgmatic_archives_source(archived_paths, path):
    """The latest archive should contain each source."""
    assert path in archived_paths


def test_borgmatic_finds_latest_archive_from_a_new_container(archived_paths, compose_server):
    """A new container, like after a deploy, should find the archives of the previous one."""
    result = (
        compose_server("crond: crond")
        .compose(docker)
        .run("borgmatic")
        .with_remove()
        .with_command("borgmatic", "list", "--archive", "latest", "--format", "{path}{NL}")
        .execute(stdout=PIPE, stderr=STDOUT, text=True)
    )

    assert "backup/crypt/ecprivkey.pem" in result.stdout.splitlines()
