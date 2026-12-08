"""FastAPI dependencies."""

import logging
import os
from functools import partial
from typing import Annotated

from fastapi import (
    Depends,
    HTTPException,
)
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBearer,
)
from taraqueue import Queue
from taraqueue.redis import RedisQueue

from taramail.admin import (
    AdminAuth,
    AdminAuthError,
    AdminDeniedError,
)
from taramail.db import (
    DBSession,
    get_db_session,
)
from taramail.oidc import (
    OIDCClient,
    OIDCError,
)
from taramail.sogo import SogoCreds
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


def get_admin_auth(oidc: OIDCClientDep):
    return AdminAuth(
        api_token=os.environ.get("API_TOKEN") or None,
        oidc=oidc,
        client_id=os.environ.get("OIDC_API_CLIENT_ID") or None,
        admin_group=os.environ.get("OIDC_ADMIN_GROUP") or None,
        groups_claim=os.environ.get("OIDC_GROUPS_CLAIM") or "groups",
    )

AdminAuthDep = Annotated[AdminAuth, Depends(get_admin_auth)]

bearer = HTTPBearer(auto_error=False)


def require_admin(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    auth: AdminAuthDep,
) -> str:
    """Return the name of the admin making the request, or answer 401, 403 or 503."""
    try:
        return auth.authenticate(credentials and credentials.credentials)
    except AdminAuthError as e:
        raise HTTPException(401, str(e), headers={"WWW-Authenticate": "Bearer"}) from None
    except AdminDeniedError:
        raise HTTPException(403, "Not an admin") from None
    except OIDCError as e:
        logging.getLogger("uvicorn").warning("API: OIDC provider unavailable: %s", e)
        raise HTTPException(503, "The sign-in provider is unavailable, try again later") from None


def get_sogo_creds():
    return SogoCreds()

SogoCredsDep = Annotated[SogoCreds, Depends(get_sogo_creds)]
