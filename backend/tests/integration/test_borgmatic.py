"""Integration tests for the borgmatic service."""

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


def test_borgmatic_archives_mail_crypt_keys(borgmatic_service):
    """The latest archive should contain the mail-crypt keys volume."""
    borgmatic(borgmatic_service, "create")

    result = borgmatic(borgmatic_service, "list", "--archive", "latest")

    assert "backup/crypt" in result
