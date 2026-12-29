"""Integration testing fixtures."""

import pytest
from sqlalchemy import create_engine

from taramail.db import get_db_url


@pytest.fixture(scope="session")
def db_url(compose_env, mysql_service):
    """Database URL of the MySQL service."""
    return get_db_url({**compose_env, "DBHOST": mysql_service.ip})


@pytest.fixture(scope="session")
def db_engine(db_url):
    """Create a SQLAlchemy engine."""
    return create_engine(db_url, echo=True)
