"""FastAPI dependencies."""

import os
from functools import partial
from pathlib import Path
from typing import Annotated

from fastapi import (
    Depends,
    HTTPException,
)
from taraqueue import Queue
from taraqueue.redis import RedisQueue

from taramail.db import (
    DBSession,
    get_db_session,
)
from taramail.oidc import OIDCClient
from taramail.sso import SSOManager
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


def get_oidc_client():
    """Client of the webmail sign-in, or None without OIDC_DISCOVERY_URL to keep SOGo's own login."""
    if not os.environ.get("OIDC_DISCOVERY_URL"):
        return None

    return OIDCClient(
        discovery_url=os.environ["OIDC_DISCOVERY_URL"],
        client_id=os.environ["OIDC_CLIENT_ID"],
        client_secret=os.environ["OIDC_CLIENT_SECRET"],
        scopes=os.environ.get("OIDC_SCOPES") or "openid email profile",
    )

OIDCClientDep = Annotated[OIDCClient | None, Depends(get_oidc_client)]


def get_optional_sso_manager(db: DbDep, store: StoreDep, oidc: OIDCClientDep):
    if oidc is None:
        return None

    return SSOManager(
        db,
        store,
        oidc,
        base_url=f"https://{os.environ['SERVER_HOSTNAME']}",
        allowed_groups=frozenset(filter(None, os.environ.get("OIDC_ALLOWED_GROUPS", "").split(","))),
        groups_claim=os.environ.get("OIDC_GROUPS_CLAIM") or "groups",
    )

OptionalSSOManagerDep = Annotated[SSOManager | None, Depends(get_optional_sso_manager)]


def get_sso_manager(sso: OptionalSSOManagerDep):
    if sso is None:
        raise HTTPException(404, "Single sign-on is not configured")

    return sso

SSOManagerDep = Annotated[SSOManager, Depends(get_sso_manager)]


def get_sogo_creds():
    """File of the password that Dovecot accepts for any mailbox from SOGo, generated on each start."""
    return Path("/etc/sogo/cron.creds")

SogoCredsDep = Annotated[Path, Depends(get_sogo_creds)]
