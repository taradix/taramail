"""FastAPI dependencies."""

import logging
import os
from functools import partial
from typing import Annotated

from fastapi import (
    Depends,
    HTTPException,
    Request,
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
    ApiTokenManager,
    is_loopback,
)
from taramail.db import (
    DBSession,
    db_transaction,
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

# Functions without parameters: FastAPI would make from_env's env a query parameter.
def get_queue():
    return RedisQueue.from_env()

QueueDep = Annotated[Queue, Depends(get_queue)]

def get_store():
    return RedisStore.from_env()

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


def get_api_token_manager(db: DbDep):
    return ApiTokenManager(db)

ApiTokenManagerDep = Annotated[ApiTokenManager, Depends(get_api_token_manager)]


def get_admin_auth(tokens: ApiTokenManagerDep, oidc: OIDCClientDep):
    return AdminAuth(
        tokens=tokens,
        oidc=oidc,
        client_id=os.environ.get("OIDC_API_CLIENT_ID") or None,
        admin_group=os.environ.get("OIDC_ADMIN_GROUP") or None,
        groups_claim=os.environ.get("OIDC_GROUPS_CLAIM") or "groups",
    )

AdminAuthDep = Annotated[AdminAuth, Depends(get_admin_auth)]

bearer = HTTPBearer(auto_error=False)


def require_admin(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    auth: AdminAuthDep,
) -> str:
    """Return the name of the admin making the request, or answer 401, 403 or 503."""
    # The TCP peer, never X-Real-IP or X-Forwarded-For: only a client inside the
    # API container, like `docker compose exec api taramail`, connects from loopback.
    # Uvicorn only trusts X-Forwarded-For from loopback, so it can't fake this.
    if request.client and is_loopback(request.client.host):
        return "localhost"

    try:
        with db_transaction(auth.tokens.db):
            return auth.authenticate(credentials and credentials.credentials, request.method)
    except AdminAuthError as e:
        raise HTTPException(401, str(e), headers={"WWW-Authenticate": "Bearer"}) from None
    except AdminDeniedError as e:
        raise HTTPException(403, str(e)) from None
    except OIDCError as e:
        logging.getLogger("uvicorn").warning("API: OIDC provider unavailable: %s", e)
        raise HTTPException(503, "The sign-in provider is unavailable, try again later") from None


def get_sogo_creds():
    return SogoCreds()

SogoCredsDep = Annotated[SogoCreds, Depends(get_sogo_creds)]
