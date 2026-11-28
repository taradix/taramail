"""Integration tests for the Redis service."""

import pytest
from redis import StrictRedis
from redis.exceptions import NoPermissionError


def test_redis_service(redis_client):
    """The Redis service should return true on PING."""
    assert redis_client.ping()


def test_redis_quota_notify_user(redis_service, redis_client, unique):
    """The quota_notify user should only be allowed to read QW_* keys."""
    key = f"QW_{unique('text')}"
    redis_client.set(key, "value")
    # nopass accepts any password.
    client = StrictRedis(host=redis_service.ip, username="quota_notify", password="any", decode_responses=True)

    assert client.get(key) == "value"
    with pytest.raises(NoPermissionError):
        client.set(key, "other")
