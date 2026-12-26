"""Key/value store abstraction layer."""

import json
import os
from abc import ABC, abstractmethod
from contextlib import suppress
from functools import wraps
from time import time
from typing import Any

from attrs import define, field
from pymemcache.client.hash import HashClient
from redis import StrictRedis
from redis.exceptions import ResponseError
from yarl import URL

from taramail.registry import registry_load


@define
class Store(ABC):

    @classmethod
    def from_url(cls, url: URL | str, registry=None) -> Store:
        if registry is None:
            registry = registry_load("taramail_store")
        scheme = URL(url).scheme
        storage_cls = registry["taramail_store"][scheme]
        return storage_cls.from_url(url)

    @abstractmethod
    def get(self, key: str) -> str | None:
        """Get the value of key."""

    @abstractmethod
    def set(self, key: str, value: str, ttl: int | None = None) -> bool:
        """Set key to hold the string value."""

    @abstractmethod
    def delete(self, *keys: str) -> int:
        """Removes the specified keys."""

    @abstractmethod
    def hget(self, key: str, field: str) -> str | None:
        """Returns the value associated with field in the hash stored at key."""

    @abstractmethod
    def hgetall(self, key: str) -> dict[str, Any]:
        """Returns all fields and values of the hash stored at key."""

    @abstractmethod
    def hset(self, key: str, field: str, value: str, ttl: int | None = None) -> int:
        """Sets the specified field to a value in the hash stored at key."""

    @abstractmethod
    def hdel(self, key: str, *fields) -> int:
        """Removes the specified fields from the hash stored at key."""

    @abstractmethod
    def hkeys(self, key: str) -> list[str]:
        """Returns all field names in the hash stored at key."""

    @abstractmethod
    def flushall(self) -> None:
        """Delete all the keys of all the existing databases, not just the currently selected one."""


@define(frozen=True)
class MemcachedStore(Store):
    """Memcached implementation of a store."""

    client = field()

    @classmethod
    def from_host(cls, host: str, port: int = 11211) -> MemcachedStore:
        server = f"{host}:{port}"
        return cls.from_server(server)

    @classmethod
    def from_server(cls, server: str) -> MemcachedStore:
        return cls.from_servers([server])

    @classmethod
    def from_servers(cls, servers: list[str]) -> MemcachedStore:
        parsed = []
        for server in servers:
            host, port = server.rsplit(":", 1)
            parsed.append((host, int(port)))
        client = HashClient(parsed, no_delay=True)
        return cls(client)

    @classmethod
    def from_url(cls, url: URL | str, registry=None) -> MemcachedStore:
        url = URL(url)
        return cls.from_host(url.host or "localhost", url.port or 11211)

    def get(self, key: str) -> str | None:
        """See `Store.get`."""
        value = self.client.get(key)
        if value is None:
            return None

        with suppress(ValueError):
            data = json.loads(value)
            if isinstance(data, dict):
                raise TypeError("Wrong type")

        return value.decode("utf-8")

    def set(self, key: str, value: str, ttl: int | None = None) -> bool:
        """See `Store.set`."""
        expire = 0 if ttl is None else ttl
        self.client.set(key, str(value), expire=expire)
        return True

    def delete(self, *keys: str) -> int:
        """See `Store.delete`."""
        return sum(self.client.delete(key, noreply=False) for key in keys)

    def hget(self, key: str, field: str) -> str | None:
        """See `Store.hget`."""
        payload = self.client.get(key)
        if payload is None:
            payload = "{}"

        try:
            data = json.loads(payload)
        except ValueError as e:
            raise TypeError(str(e)) from e

        return data.get(field)

    def hgetall(self, key: str) -> dict[str, Any]:
        """See `Store.hgetall`."""
        payload = self.client.get(key)
        if payload is None:
            payload = "{}"

        with suppress(ValueError):
            return json.loads(payload)

        raise TypeError("Wrong type")

    def hset(self, key: str, field: str, value: str, ttl: int | None = None) -> int:  # F402
        """See `Store.hset`."""
        payload = self.client.get(key)
        if payload is None:
            payload = "{}"

        try:
            data = json.loads(payload)
        except ValueError as e:
            raise TypeError(str(e)) from e

        count = 0 if field in data else 1
        data[field] = str(value)
        self.set(key, json.dumps(data), ttl)
        return count

    def hdel(self, key, *fields) -> int:
        """See `Store.hdel`."""
        count = 0
        data = self.hgetall(key)
        for f in fields:
            with suppress(KeyError):
                del data[f]
                count += 1

        if count:
            self.set(key, json.dumps(data))

        return count

    def hkeys(self, key: str) -> list[str]:
        """See `Store.hkeys`."""
        data = self.hgetall(key)
        return list(data.keys())

    def flushall(self) -> None:
        """See `Store.flushall`."""
        self.client.flush_all()


@define(frozen=True)
class MemoryRecord:

    data: str | dict[str, str]
    expires: float

    @classmethod
    def from_ttl(cls, data, ttl=None):
        expires = float('inf') if ttl is None else time() + ttl
        return cls(data, expires)

    @property
    def expired(self):
        return self.expires < time()



@define(frozen=True)
class MemoryStore(Store):
    """Memory implementation of a store."""

    records : dict[str, MemoryRecord] = field(factory=dict)

    @classmethod
    def from_url(cls, url: URL | str, registry=None) -> MemoryStore:
        return cls()

    def get(self, key: str) -> str | None:
        """See `Store.get`."""
        try:
            record = self.records[key]
        except KeyError:
            return None

        if record.expired:
            self.delete(key)
            return None

        if isinstance(record.data, dict):
            raise TypeError("Wrong type")

        return record.data

    def set(self, key: str, value: str, ttl: int | None = None) -> bool:
        """See `Store.set`."""
        record = MemoryRecord.from_ttl(str(value), ttl)
        self.records[key] = record
        return True

    def delete(self, *keys: str) -> int:
        """See `Store.delete`."""
        count = 0
        for key in keys:
            with suppress(KeyError):
                del self.records[key]
                count += 1

        return count

    def hget(self, key: str, field: str) -> str | None:
        """See `Store.hget`."""
        try:
            record = self.records[key]
        except KeyError:
            return None

        if record.expired:
            self.delete(key)
            return None

        if not isinstance(record.data, dict):
            raise TypeError("Wrong type")

        return record.data.get(field)

    def hgetall(self, key: str) -> dict[str, Any]:
        """See `Store.hgetall`."""
        try:
            record = self.records[key]
        except KeyError:
            return {}

        if record.expired:
            self.delete(key)
            return {}

        if not isinstance(record.data, dict):
            raise TypeError("Wrong type")

        return record.data

    def hset(self, key: str, field: str, value: str, ttl: int | None = None) -> int:  # F402
        """See `Store.hset`."""
        record = self.records.setdefault(key, MemoryRecord.from_ttl({}, ttl))
        if not isinstance(record.data, dict):
            raise TypeError("Wrong type")

        count = 0 if field in record.data else 1
        record.data[field] = str(value)
        return count

    def hdel(self, key, *fields) -> int:
        """See `Store.hdel`."""
        count = 0
        data = self.hgetall(key)
        for f in fields:
            with suppress(KeyError):
                del data[f]
                count += 1

        return count

    def hkeys(self, key: str) -> list[str]:
        """See `Store.hkeys`."""
        data = self.hgetall(key)
        return list(data.keys())

    def flushall(self) -> None:
        """See `Store.flushall`."""
        self.records.clear()


def wrap_response_error(func):
    """Wrap a Redis ResponseError as a TypeError."""
    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except ResponseError as e:
            if "WRONGTYPE" in str(e):
                raise TypeError(str(e)) from e
            else:
                raise

    return wrapper


# StrictRedis and Store both define set, flushall, hset and from_url, with different signatures.
class RedisStore(StrictRedis, Store):  # type: ignore[misc]
    """Redis implementation of a store."""

    @classmethod
    def from_env(cls, env=os.environ) -> RedisStore:
        host = env.get("IPV4_NETWORK", "172.22.1") + ".249"
        port = 6379
        password = env.get("REDIS_PASSWORD")
        return cls.from_host(host, port, password=password)

    @classmethod
    def from_host(cls, host: str, port: int = 6379, password: str | None = None) -> RedisStore:
        return cls(
            host=host,
            port=port,
            decode_responses=True,
            db=0,
            password=password,
        )

    @classmethod
    def from_url(cls, url: URL | str, registry=None) -> RedisStore:  # type: ignore[override]
        url = URL(url)
        return cls.from_host(url.host or "localhost", url.port or 6379, password=url.password)

    def hset(self, key: str, field: str, value: str, ttl: int | None = None) -> int:  # type: ignore[override]  # F402
        """See `Store.hset`."""
        ret = self._hset(key, field, value)
        if ttl is not None:
            self._hexpire(key, ttl, field)

        return ret

    get = wrap_response_error(StrictRedis.get)
    hget = wrap_response_error(StrictRedis.hget)
    hgetall = wrap_response_error(StrictRedis.hgetall)
    hkeys = wrap_response_error(StrictRedis.hkeys)
    _hset = wrap_response_error(StrictRedis.hset)
    _hexpire = wrap_response_error(StrictRedis.hexpire)
