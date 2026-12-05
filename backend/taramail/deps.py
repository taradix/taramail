"""FastAPI dependencies."""

import os
from functools import partial
from pathlib import Path
from typing import Annotated

from fastapi import Depends
from keycloak import KeycloakOpenID
from taraqueue import Queue
from taraqueue.redis import RedisQueue

from taramail.db import (
    DBSession,
    get_db_session,
)
from taramail.store import (
    MemcachedStore,
    RedisStore,
    Store,
)


async def get_db():
    with get_db_session() as db:
        yield db

DbDep = Annotated[DBSession, Depends(get_db)]

get_queue = RedisQueue.from_env
QueueDep = Annotated[Queue, Depends(get_queue)]

get_store = RedisStore.from_env
StoreDep = Annotated[Store, Depends(get_store)]

get_memcached = partial(MemcachedStore.from_host, "memcached")
MemcachedDep = Annotated[Store, Depends(get_memcached)]


def get_keycloak_openid():
    """Keycloak client of the webmail sign-in, or None without KEYCLOAK_URL to keep SOGo's own login."""
    if not os.environ.get("KEYCLOAK_URL"):
        return None

    return KeycloakOpenID(
        # urljoin keeps the path of KEYCLOAK_URL only with a trailing slash.
        server_url=os.environ["KEYCLOAK_URL"].rstrip("/") + "/",
        realm_name=os.environ["KEYCLOAK_REALM"],
        client_id=os.environ["KEYCLOAK_CLIENT_ID"],
        client_secret_key=os.environ["KEYCLOAK_CLIENT_SECRET"],
    )

KeycloakOpenIDDep = Annotated[KeycloakOpenID | None, Depends(get_keycloak_openid)]


def get_sogo_creds():
    """File of the password that Dovecot accepts for any mailbox from SOGo, generated on each start."""
    return Path("/etc/sogo/cron.creds")

SogoCredsDep = Annotated[Path, Depends(get_sogo_creds)]
