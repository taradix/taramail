"""Integration tests for the MySQL service."""

from subprocess import CalledProcessError

from pytest_xdocker.docker import docker
from pytest_xdocker.retry import retry


def test_mysql_service(compose_env, mysql_service):
    """The MySQL service should allow connection from DBUSER."""
    command = docker.exec_(mysql_service.name).with_command(
        "mariadb",
        "--execute=SELECT VERSION();",
        f"--user={compose_env['DBUSER']}",
        f"--password={compose_env['DBPASS']}",
        compose_env["DBNAME"],
    )
    result = retry(command.execute).catching(CalledProcessError)
    assert "MariaDB" in result
